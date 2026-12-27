package assert

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
)

type Assertion struct {
	Target  string
	Ruleset string
	Expect  bool
	IsIP    bool
	Prefix  netip.Prefix
	Origin  string
}

func Load(path string) ([]Assertion, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open assertions %s: %w", path, err)
	}
	defer f.Close()

	var out []Assertion
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		origin := fmt.Sprintf("%s:%d", path, lineNo)
		cols := strings.Split(line, "\t")
		if len(cols) != 3 {
			return nil, fmt.Errorf("%s: expected 3 tab-separated columns (target, ruleset, expect), got %d", origin, len(cols))
		}
		target := cols[0]
		rsName := cols[1]
		expectStr := cols[2]

		if err := normalize.ValidateName(rsName); err != nil {
			return nil, fmt.Errorf("%s: %w", origin, err)
		}
		var expect bool
		switch expectStr {
		case "match":
			expect = true
		case "no-match":
			expect = false
		default:
			return nil, fmt.Errorf("%s: invalid expect %q (must be match or no-match)", origin, expectStr)
		}

		a := Assertion{
			Target:  target,
			Ruleset: rsName,
			Expect:  expect,
			Origin:  origin,
		}
		if p, err := normalize.NormalizeIP(target); err == nil {
			a.IsIP = true
			a.Prefix = p
		} else if d, err := normalize.NormalizeDomain(target, false); err == nil {
			a.Target = d
		} else {
			return nil, fmt.Errorf("%s: target %q is neither a valid lowercase ASCII domain nor canonical IP/CIDR", origin, target)
		}
		out = append(out, a)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read assertions %s: %w", path, err)
	}
	return out, nil
}

func MatchRuleset(rs model.Ruleset, a Assertion) bool {
	if a.IsIP {
		list := rs.IPv4
		if a.Prefix.Addr().Is6() {
			list = rs.IPv6
		}
		for _, p := range list {
			if p.Bits() <= a.Prefix.Bits() && p.Contains(a.Prefix.Addr()) {
				return true
			}
		}
		return false
	}
	for _, e := range rs.Exacts {
		if e == a.Target {
			return true
		}
	}
	for _, s := range rs.Suffixes {
		if normalize.DomainMatchesSuffix(a.Target, s) {
			return true
		}
	}
	return false
}

func Verify(assertions []Assertion, snap *model.Snapshot, distDir string, checkSingBoxBinary bool) (int, error) {
	singBoxBin := ""
	if checkSingBoxBinary {
		singBoxBin, _ = exec.LookPath("sing-box")
	}
	binChecked := 0
	for _, a := range assertions {
		rs, ok := snap.ByName[a.Ruleset]
		if !ok {
			return binChecked, fmt.Errorf("%s: unknown ruleset %q", a.Origin, a.Ruleset)
		}
		got := MatchRuleset(rs, a)
		if got != a.Expect {
			return binChecked, fmt.Errorf("%s: target %q in ruleset %q: got match=%v, want match=%v", a.Origin, a.Target, a.Ruleset, got, a.Expect)
		}
		if singBoxBin != "" && distDir != "" && rs.TotalCount() > 0 && !(a.IsIP && !a.Prefix.IsSingleIP()) {
			srsPath := filepath.Join(distDir, "sing-box", a.Ruleset+".srs")
			if _, err := os.Stat(srsPath); err == nil {
				probe := a.Target
				if a.IsIP {
					probe = a.Prefix.Addr().String()
				}
				cmd := exec.Command(singBoxBin, "rule-set", "match", "-f", "binary", srsPath, probe)
				out, err := cmd.CombinedOutput()
				if err != nil {
					return binChecked, fmt.Errorf("%s: sing-box match failed for %q in %s: %w: %s", a.Origin, probe, srsPath, err, strings.TrimSpace(string(out)))
				}
				// sing-box rule-set match writes match lines to stderr; scan lines so unrelated warnings do not break detection.
				sbMatched := false
				for _, line := range strings.Split(string(out), "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "match rules.") {
						sbMatched = true
						break
					}
				}
				if sbMatched != a.Expect {
					return binChecked, fmt.Errorf("%s: sing-box binary mismatch for %q in %s: got match=%v, want match=%v", a.Origin, probe, srsPath, sbMatched, a.Expect)
				}
				binChecked++
			}
		}
	}
	return binChecked, nil
}
