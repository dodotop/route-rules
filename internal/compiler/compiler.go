package compiler

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
	"gopkg.in/yaml.v3"
)

type Options struct {
	OutDir           string
	RequireCompilers bool
}

type CompilerStatus struct {
	Mihomo          string `json:"mihomo"`
	SingBox         string `json:"sing_box"`
	SurgeValidator  string `json:"surge_validator"`
	SurgeCLIProfile string `json:"surge_cli_profile"`
}

type RulesetSummary struct {
	Name     string              `json:"name"`
	Suffixes int                 `json:"suffixes"`
	Exacts   int                 `json:"exacts"`
	IPv4     int                 `json:"ipv4"`
	IPv6     int                 `json:"ipv6"`
	Total    int                 `json:"total"`
	Sources  []string            `json:"sources"`
	Licenses []model.LicenseInfo `json:"licenses"`
}

type Report struct {
	Stats     model.Stats       `json:"stats"`
	Compilers CompilerStatus    `json:"compilers"`
	Views     []RulesetSummary  `json:"views"`
	Artifacts map[string]string `json:"artifacts_sha256"`
}

const (
	formatMihomoDomainYAML = "mihomo-domain-yaml"
	formatMihomoIPCIDRYAML = "mihomo-ipcidr-yaml"
	formatSurgeRuleset     = "surge-ruleset"
	headerRepoLine         = "# repo: https://github.com/dodotop/route-rules"
)

var rulesHeaderRe = regexp.MustCompile(`^# rules: ([0-9]+) \(suffix=([0-9]+), exact=([0-9]+), ip=([0-9]+)\)$`)

func formatRulesetHeader(name, format string, suffixCount, exactCount, ipCount int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# name: %s\n", name)
	fmt.Fprintf(&b, "# format: %s\n", format)
	fmt.Fprintf(&b, "# rules: %d (suffix=%d, exact=%d, ip=%d)\n", suffixCount+exactCount+ipCount, suffixCount, exactCount, ipCount)
	b.WriteString(headerRepoLine)
	b.WriteByte('\n')
	return b.String()
}

func validateRulesetHeader(header [4]string, path, wantName, wantFormat string) (int, int, int, error) {
	name, ok := strings.CutPrefix(header[0], "# name: ")
	if !ok {
		return 0, 0, 0, fmt.Errorf("%s:1: invalid header name line %q", path, header[0])
	}
	if err := normalize.ValidateName(name); err != nil {
		return 0, 0, 0, fmt.Errorf("%s:1: invalid header name: %w", path, err)
	}
	if wantName != "" && name != wantName {
		return 0, 0, 0, fmt.Errorf("%s:1: header name %q does not match expected %q", path, name, wantName)
	}
	wantFmtLine := "# format: " + wantFormat
	if header[1] != wantFmtLine {
		return 0, 0, 0, fmt.Errorf("%s:2: invalid header format line %q (want %q)", path, header[1], wantFmtLine)
	}
	m := rulesHeaderRe.FindStringSubmatch(header[2])
	if m == nil {
		return 0, 0, 0, fmt.Errorf("%s:3: invalid header rules line %q", path, header[2])
	}
	wantTotal, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%s:3: invalid header total count %q: %w", path, m[1], err)
	}
	wantSuffix, err := strconv.Atoi(m[2])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%s:3: invalid header suffix count %q: %w", path, m[2], err)
	}
	wantExact, err := strconv.Atoi(m[3])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%s:3: invalid header exact count %q: %w", path, m[3], err)
	}
	wantIP, err := strconv.Atoi(m[4])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%s:3: invalid header ip count %q: %w", path, m[4], err)
	}
	if wantTotal != wantSuffix+wantExact+wantIP {
		return 0, 0, 0, fmt.Errorf("%s:3: header total %d does not equal suffix+exact+ip (%d)", path, wantTotal, wantSuffix+wantExact+wantIP)
	}
	if header[3] != headerRepoLine {
		return 0, 0, 0, fmt.Errorf("%s:4: invalid header repo line %q (want %q)", path, header[3], headerRepoLine)
	}
	return wantSuffix, wantExact, wantIP, nil
}

func RenderMihomoDomainYAML(rs model.Ruleset) string {
	var b strings.Builder
	b.WriteString(formatRulesetHeader(rs.Name, formatMihomoDomainYAML, len(rs.Suffixes), len(rs.Exacts), 0))
	b.WriteString("payload:\n")
	for _, s := range rs.Suffixes {
		b.WriteString("  - '+.")
		b.WriteString(s)
		b.WriteString("'\n")
	}
	for _, e := range rs.Exacts {
		b.WriteString("  - '")
		b.WriteString(e)
		b.WriteString("'\n")
	}
	return b.String()
}

func RenderMihomoIPYAML(rs model.Ruleset) string {
	var b strings.Builder
	iCount := len(rs.IPv4) + len(rs.IPv6)
	b.WriteString(formatRulesetHeader(rs.Name, formatMihomoIPCIDRYAML, 0, 0, iCount))
	b.WriteString("payload:\n")
	for _, p := range rs.IPv4 {
		b.WriteString("  - '")
		b.WriteString(p.String())
		b.WriteString("'\n")
	}
	for _, p := range rs.IPv6 {
		b.WriteString("  - '")
		b.WriteString(p.String())
		b.WriteString("'\n")
	}
	return b.String()
}

func ValidateMihomoYAML(path, wantName, wantFormat string) error {
	if wantFormat != formatMihomoDomainYAML && wantFormat != formatMihomoIPCIDRYAML {
		return fmt.Errorf("unsupported mihomo yaml format %q", wantFormat)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("open mihomo yaml %s: %w", path, err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) < 4 {
		return fmt.Errorf("%s: missing required 4-line header (got %d lines)", path, len(lines))
	}
	var header [4]string
	for i := 0; i < 4; i++ {
		header[i] = strings.TrimRight(lines[i], "\r")
	}
	wantSuffix, wantExact, wantIP, err := validateRulesetHeader(header, path, wantName, wantFormat)
	if err != nil {
		return err
	}

	var doc struct {
		Payload []string `yaml:"payload"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("%s: parse yaml: %w", path, err)
	}
	if len(doc.Payload) == 0 {
		return fmt.Errorf("%s: payload must not be empty", path)
	}

	var gotSuffix, gotExact, gotIP int
	for i, entry := range doc.Payload {
		switch wantFormat {
		case formatMihomoDomainYAML:
			if strings.HasPrefix(entry, "+.") {
				if _, err := normalize.NormalizeSuffix(entry[2:], false); err != nil {
					return fmt.Errorf("%s: payload[%d] invalid suffix %q: %w", path, i, entry, err)
				}
				gotSuffix++
			} else {
				if _, err := normalize.NormalizeDomain(entry, false); err != nil {
					return fmt.Errorf("%s: payload[%d] invalid exact domain %q: %w", path, i, entry, err)
				}
				gotExact++
			}
		case formatMihomoIPCIDRYAML:
			p, err := netip.ParsePrefix(entry)
			if err != nil || p != p.Masked() || p.Addr().Is4In6() {
				return fmt.Errorf("%s: payload[%d] invalid canonical CIDR %q", path, i, entry)
			}
			gotIP++
		}
	}
	if gotSuffix != wantSuffix || gotExact != wantExact || gotIP != wantIP {
		return fmt.Errorf("%s: header counts (suffix=%d, exact=%d, ip=%d) do not match payload (suffix=%d, exact=%d, ip=%d)",
			path, wantSuffix, wantExact, wantIP, gotSuffix, gotExact, gotIP)
	}
	return nil
}

type singBoxSource struct {
	Version int           `json:"version"`
	Rules   []singBoxRule `json:"rules"`
}

type singBoxRule struct {
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	IPCIDR       []string `json:"ip_cidr,omitempty"`
}

func RenderSingBoxJSON(rs model.Ruleset) ([]byte, error) {
	var cidrs []string
	for _, p := range rs.IPv4 {
		cidrs = append(cidrs, p.String())
	}
	for _, p := range rs.IPv6 {
		cidrs = append(cidrs, p.String())
	}
	rule := singBoxRule{
		Domain:       rs.Exacts,
		DomainSuffix: rs.Suffixes,
		IPCIDR:       cidrs,
	}
	doc := singBoxSource{
		Version: 2,
		Rules:   []singBoxRule{rule},
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func ValidateSingBoxJSON(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("open sing-box json %s: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%s: must be a standard JSON object (no comments)", path)
	}
	var doc singBoxSource
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("%s: invalid json: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%s: unexpected trailing JSON content", path)
	}
	if doc.Version != 2 {
		return fmt.Errorf("%s: expected version 2, got %d", path, doc.Version)
	}
	if len(doc.Rules) != 1 {
		return fmt.Errorf("%s: expected exactly 1 rule object, got %d", path, len(doc.Rules))
	}
	r := doc.Rules[0]
	if len(r.Domain)+len(r.DomainSuffix)+len(r.IPCIDR) == 0 {
		return fmt.Errorf("%s: rule object must not be empty", path)
	}
	for i, d := range r.Domain {
		if _, err := normalize.NormalizeDomain(d, false); err != nil {
			return fmt.Errorf("%s: domain[%d] invalid: %w", path, i, err)
		}
	}
	for i, s := range r.DomainSuffix {
		if _, err := normalize.NormalizeSuffix(s, false); err != nil {
			return fmt.Errorf("%s: domain_suffix[%d] invalid: %w", path, i, err)
		}
	}
	for i, c := range r.IPCIDR {
		p, err := netip.ParsePrefix(c)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("%s: ip_cidr[%d] invalid canonical CIDR %q", path, i, c)
		}
	}
	return nil
}

func RenderSurgeList(rs model.Ruleset) string {
	var b strings.Builder
	iCount := len(rs.IPv4) + len(rs.IPv6)
	b.WriteString(formatRulesetHeader(rs.Name, formatSurgeRuleset, len(rs.Suffixes), len(rs.Exacts), iCount))
	for _, s := range rs.Suffixes {
		b.WriteString("DOMAIN-SUFFIX,")
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, e := range rs.Exacts {
		b.WriteString("DOMAIN,")
		b.WriteString(e)
		b.WriteByte('\n')
	}
	for _, p := range rs.IPv4 {
		b.WriteString("IP-CIDR,")
		b.WriteString(p.String())
		b.WriteString(",no-resolve\n")
	}
	for _, p := range rs.IPv6 {
		b.WriteString("IP-CIDR6,")
		b.WriteString(p.String())
		b.WriteString(",no-resolve\n")
	}
	return b.String()
}

func ValidateSurgeList(path, wantName string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open surge list %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	var header [4]string
	var wantSuffix, wantExact, wantIP int
	var gotSuffix, gotExact, gotIP int

	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), "\r")
		if lineNo <= 4 {
			header[lineNo-1] = line
			if lineNo == 4 {
				var err error
				wantSuffix, wantExact, wantIP, err = validateRulesetHeader(header, path, wantName, formatSurgeRuleset)
				if err != nil {
					return err
				}
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		switch parts[0] {
		case "DOMAIN-SUFFIX":
			if len(parts) != 2 {
				return fmt.Errorf("%s:%d: %s expects 2 comma-separated fields, got %d", path, lineNo, parts[0], len(parts))
			}
			if _, err := normalize.NormalizeSuffix(parts[1], false); err != nil {
				return fmt.Errorf("%s:%d: invalid %s: %w", path, lineNo, parts[0], err)
			}
			gotSuffix++
		case "DOMAIN":
			if len(parts) != 2 {
				return fmt.Errorf("%s:%d: %s expects 2 comma-separated fields, got %d", path, lineNo, parts[0], len(parts))
			}
			if _, err := normalize.NormalizeDomain(parts[1], false); err != nil {
				return fmt.Errorf("%s:%d: invalid %s: %w", path, lineNo, parts[0], err)
			}
			gotExact++
		case "IP-CIDR", "IP-CIDR6":
			if len(parts) != 3 || parts[2] != "no-resolve" {
				return fmt.Errorf("%s:%d: %s expects value and trailing no-resolve", path, lineNo, parts[0])
			}
			p, err := netip.ParsePrefix(parts[1])
			if err != nil || p != p.Masked() || p.Addr().Is4In6() {
				return fmt.Errorf("%s:%d: invalid canonical CIDR %q", path, lineNo, parts[1])
			}
			if parts[0] == "IP-CIDR" && !p.Addr().Is4() {
				return fmt.Errorf("%s:%d: IP-CIDR requires IPv4 prefix, got %q", path, lineNo, parts[1])
			}
			if parts[0] == "IP-CIDR6" && !p.Addr().Is6() {
				return fmt.Errorf("%s:%d: IP-CIDR6 requires IPv6 prefix, got %q", path, lineNo, parts[1])
			}
			gotIP++
		default:
			return fmt.Errorf("%s:%d: unsupported Surge rule type %q", path, lineNo, parts[0])
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if lineNo < 4 {
		return fmt.Errorf("%s: missing required 4-line header (got %d lines)", path, lineNo)
	}
	if gotSuffix != wantSuffix || gotExact != wantExact || gotIP != wantIP {
		return fmt.Errorf("%s: header counts (suffix=%d, exact=%d, ip=%d) do not match body (suffix=%d, exact=%d, ip=%d)",
			path, wantSuffix, wantExact, wantIP, gotSuffix, gotExact, gotIP)
	}
	return nil
}

const rulesRawBase = "https://raw.githubusercontent.com/dodotop/route-rules/rules"

type exampleEntry struct {
	view     string
	policy   string
	optional bool
	comment  string
}

func exampleGroups() [][]exampleEntry {
	return [][]exampleEntry{
		{
			{view: "private", policy: "DIRECT"},
			{view: "unban", policy: "DIRECT"},
			{view: "apple-cn", policy: "DIRECT"},
			{view: "google-cn", policy: "DIRECT"},
			{view: "microsoft-cn", policy: "DIRECT"},
		},
		{
			{view: "openai", policy: "Openai", optional: true, comment: "# Optional atomic AI views (place before ai.list when assigning separate policies):"},
			{view: "anthropic", policy: "Anthropic", optional: true},
			{view: "gemini", policy: "Gemini", optional: true},
			{view: "ai", policy: "Ai"},
		},
		{
			{view: "youtube", policy: "Youtube"},
			{view: "netflix", policy: "Netflix", optional: true, comment: "# Optional atomic streaming views (place before streaming.list when assigning separate policies):"},
			{view: "spotify", policy: "Spotify", optional: true},
			{view: "twitch", policy: "Twitch", optional: true},
			{view: "disney", policy: "Disney", optional: true},
			{view: "streaming", policy: "Streaming"},
		},
		{
			{view: "facebook", policy: "Facebook", optional: true, comment: "# Optional atomic Meta views (place before meta.list when assigning separate policies):"},
			{view: "instagram", policy: "Instagram", optional: true},
			{view: "whatsapp", policy: "Whatsapp", optional: true},
			{view: "meta", policy: "Meta"},
		},
		{
			{view: "github", policy: "Github", optional: true, comment: "# Optional atomic GitHub view (place before dev.list and microsoft.list when assigning a separate policy):"},
			{view: "dev", policy: "Dev"},
			{view: "onedrive", policy: "Onedrive", optional: true, comment: "# Optional atomic Microsoft view (place before microsoft.list when assigning a separate policy):"},
			{view: "microsoft", policy: "Proxy"},
		},
		{
			{view: "telegram", policy: "Telegram"},
			{view: "google", policy: "Google"},
			{view: "proxy", policy: "Proxy"},
			{view: "gfw", policy: "Proxy"},
			{view: "regions", policy: "Proxy"},
			{view: "cn", policy: "DIRECT"},
		},
	}
}

func indexRulesets(snap *model.Snapshot) map[string]model.Ruleset {
	byName := make(map[string]model.Ruleset, len(snap.Rulesets))
	for _, rs := range snap.Rulesets {
		byName[rs.Name] = rs
	}
	return byName
}

func activeExampleEntries(snap *model.Snapshot) []exampleEntry {
	byName := indexRulesets(snap)
	var out []exampleEntry
	if rs, ok := byName["direct"]; ok && rs.TotalCount() > 0 {
		out = append(out, exampleEntry{view: "direct", policy: "DIRECT"})
	}
	for _, grp := range exampleGroups() {
		for _, item := range grp {
			if item.optional {
				continue
			}
			if rs, ok := byName[item.view]; ok && rs.TotalCount() > 0 {
				out = append(out, item)
			}
		}
	}
	return out
}

func RenderSurgeExample(snap *model.Snapshot) string {
	byName := indexRulesets(snap)
	nonEmpty := func(name string) bool {
		rs, ok := byName[name]
		return ok && rs.TotalCount() > 0
	}

	var b strings.Builder
	b.WriteString("# Illustrative Surge [Rule] snippet from https://github.com/dodotop/route-rules\n")
	b.WriteString("# Atomic service views appear before composed bundles so more specific matches take precedence.\n\n")
	b.WriteString("[Rule]\n")

	if nonEmpty("direct") {
		fmt.Fprintf(&b, "RULE-SET,%s/surge/direct.list,DIRECT\n\n", rulesRawBase)
	} else if _, ok := byName["direct"]; ok {
		b.WriteString("# Optional manual view (emitted once rules/direct.list is non-empty):\n")
		fmt.Fprintf(&b, "# RULE-SET,%s/surge/direct.list,DIRECT\n\n", rulesRawBase)
	}

	wroteGroup := false
	for _, grp := range exampleGroups() {
		var lines []string
		pendingComment := ""
		for _, item := range grp {
			if item.comment != "" {
				pendingComment = item.comment
			}
			if !nonEmpty(item.view) {
				continue
			}
			if pendingComment != "" {
				lines = append(lines, pendingComment)
				pendingComment = ""
			}
			prefix := ""
			if item.optional {
				prefix = "# "
			}
			lines = append(lines, fmt.Sprintf("%sRULE-SET,%s/surge/%s.list,%s", prefix, rulesRawBase, item.view, item.policy))
		}
		if len(lines) == 0 {
			continue
		}
		if wroteGroup {
			b.WriteByte('\n')
		}
		for _, line := range lines {
			b.WriteString(line)
			b.WriteByte('\n')
		}
		wroteGroup = true
	}
	b.WriteString("FINAL,Proxy,dns-failed\n")
	return b.String()
}

func RenderMihomoExample(snap *model.Snapshot) string {
	byName := indexRulesets(snap)
	entries := activeExampleEntries(snap)

	var b strings.Builder
	b.WriteString("# Illustrative Mihomo rule-providers + rules snippet from https://github.com/dodotop/route-rules\n")
	b.WriteString("# Atomic service views appear before composed bundles; ipcidr entries exist only for views with IP rules.\n\n")
	b.WriteString("rule-providers:\n")
	for _, item := range entries {
		rs := byName[item.view]
		if rs.HasDomain() {
			fmt.Fprintf(&b, "  %s-domain:\n", item.view)
			b.WriteString("    type: http\n")
			b.WriteString("    behavior: domain\n")
			b.WriteString("    format: mrs\n")
			fmt.Fprintf(&b, "    url: %s/mihomo/domain/%s.mrs\n", rulesRawBase, item.view)
			fmt.Fprintf(&b, "    path: ./ruleset/%s-domain.mrs\n", item.view)
			b.WriteString("    interval: 86400\n")
		}
		if rs.HasIP() {
			fmt.Fprintf(&b, "  %s-ipcidr:\n", item.view)
			b.WriteString("    type: http\n")
			b.WriteString("    behavior: ipcidr\n")
			b.WriteString("    format: mrs\n")
			fmt.Fprintf(&b, "    url: %s/mihomo/ipcidr/%s.mrs\n", rulesRawBase, item.view)
			fmt.Fprintf(&b, "    path: ./ruleset/%s-ipcidr.mrs\n", item.view)
			b.WriteString("    interval: 86400\n")
		}
	}
	b.WriteString("\nrules:\n")
	for _, item := range entries {
		rs := byName[item.view]
		if rs.HasDomain() {
			fmt.Fprintf(&b, "  - RULE-SET,%s-domain,%s\n", item.view, item.policy)
		}
		if rs.HasIP() {
			fmt.Fprintf(&b, "  - RULE-SET,%s-ipcidr,%s,no-resolve\n", item.view, item.policy)
		}
	}
	b.WriteString("  - MATCH,Proxy\n")
	return b.String()
}

type singBoxExampleRuleSet struct {
	Tag            string `json:"tag"`
	Type           string `json:"type"`
	Format         string `json:"format"`
	URL            string `json:"url"`
	UpdateInterval string `json:"update_interval"`
}

type singBoxExampleRule struct {
	RuleSet  string `json:"rule_set"`
	Outbound string `json:"outbound"`
}

type singBoxExampleConfig struct {
	Route struct {
		RuleSet []singBoxExampleRuleSet `json:"rule_set"`
		Rules   []singBoxExampleRule    `json:"rules"`
		Final   string                  `json:"final"`
	} `json:"route"`
}

func RenderSingBoxExample(snap *model.Snapshot) (string, error) {
	entries := activeExampleEntries(snap)
	var cfg singBoxExampleConfig
	cfg.Route.RuleSet = make([]singBoxExampleRuleSet, 0, len(entries))
	cfg.Route.Rules = make([]singBoxExampleRule, 0, len(entries))
	for _, item := range entries {
		cfg.Route.RuleSet = append(cfg.Route.RuleSet, singBoxExampleRuleSet{
			Tag:            item.view,
			Type:           "remote",
			Format:         "binary",
			URL:            fmt.Sprintf("%s/sing-box/%s.srs", rulesRawBase, item.view),
			UpdateInterval: "1d",
		})
		cfg.Route.Rules = append(cfg.Route.Rules, singBoxExampleRule{
			RuleSet:  item.view,
			Outbound: item.policy,
		})
	}
	cfg.Route.Final = "Proxy"
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out) + "\n", nil
}

func RenderRulesReadme(snap *model.Snapshot) string {
	_ = snap
	const blobBase = "https://github.com/dodotop/route-rules/blob/rules"

	var b strings.Builder
	b.WriteString("# route-rules (compiled rule-sets)\n\n")
	b.WriteString("Compiled artifacts published daily from [dodotop/route-rules (`main`)](https://github.com/dodotop/route-rules/tree/main).\n\n")

	b.WriteString("## Client Config Examples\n\n")
	b.WriteString("| Client | View | Raw URL |\n")
	b.WriteString("| --- | --- | --- |\n")
	fmt.Fprintf(&b, "| Surge | [`examples/surge.conf`](%s/examples/surge.conf) | `%s/examples/surge.conf` |\n", blobBase, rulesRawBase)
	fmt.Fprintf(&b, "| Mihomo / Clash | [`examples/mihomo.yaml`](%s/examples/mihomo.yaml) | `%s/examples/mihomo.yaml` |\n", blobBase, rulesRawBase)
	fmt.Fprintf(&b, "| sing-box | [`examples/sing-box.json`](%s/examples/sing-box.json) | `%s/examples/sing-box.json` |\n", blobBase, rulesRawBase)
	b.WriteString("\nExamples are illustrative routing snippets only: atomic views appear before composed bundles, with no built-in `LAN`, `GEOIP`, or `GEOSITE` rules.\n\n")

	b.WriteString("## Raw URL Patterns\n\n")
	b.WriteString("- Surge: `" + rulesRawBase + "/surge/<view>.list`\n")
	b.WriteString("- Mihomo: `" + rulesRawBase + "/mihomo/domain/<view>.mrs` (and `mihomo/ipcidr/<view>.mrs` only for views with IP rules)\n")
	b.WriteString("- sing-box: `" + rulesRawBase + "/sing-box/<view>.srs`\n\n")
	b.WriteString("Readable source companions sit alongside binaries at `mihomo/{domain,ipcidr}/<view>.yaml` and `sing-box/<view>.json`.\n\n")

	b.WriteString("## License & Credits\n\n")
	b.WriteString("Project code is licensed under [GNU GPL-3.0](https://github.com/dodotop/route-rules/blob/main/LICENSE). Upstream rule data comes from:\n\n")
	b.WriteString("- [gfwlist](https://github.com/gfwlist/gfwlist) — [LGPL-2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt)\n")
	b.WriteString("- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) — [GPL-3.0](https://www.gnu.org/licenses/gpl-3.0.txt)\n")
	b.WriteString("- [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) — MIT\n")
	b.WriteString("- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — MIT\n")
	b.WriteString("- [Telegram official CIDR list](https://core.telegram.org/resources/cidr.txt) — official IPv4/IPv6 CIDR dataset\n")
	return b.String()
}

func RenderParseLog(findings []model.Finding) string {
	var b strings.Builder
	for _, f := range findings {
		b.WriteString(f.Format())
		b.WriteByte('\n')
	}
	return b.String()
}

func FindSurgeCLI() string {
	if p, err := exec.LookPath("surge-cli"); err == nil {
		return p
	}
	macPath := "/Applications/Surge.app/Contents/Applications/surge-cli"
	if info, err := os.Stat(macPath); err == nil && !info.IsDir() {
		return macPath
	}
	return ""
}

func BuildArtifacts(snap *model.Snapshot, opts Options) (*Report, error) {
	cleanOut := filepath.Clean(opts.OutDir)
	absOut, absErr := filepath.Abs(cleanOut)
	if cleanOut == "" || cleanOut == "." || cleanOut == ".." || absErr != nil || absOut == filepath.Dir(absOut) {
		return nil, fmt.Errorf("unsafe output directory %q", opts.OutDir)
	}
	if err := os.MkdirAll(cleanOut, 0o755); err != nil {
		return nil, fmt.Errorf("create output dir %s: %w", cleanOut, err)
	}
	for _, sub := range []string{"mihomo", "sing-box", "surge"} {
		target := filepath.Join(cleanOut, sub)
		if err := os.RemoveAll(target); err != nil {
			return nil, fmt.Errorf("clean %s: %w", target, err)
		}
		if err := os.MkdirAll(target, 0o755); err != nil {
			return nil, fmt.Errorf("create %s: %w", target, err)
		}
	}
	for _, sub := range []string{filepath.Join("mihomo", "domain"), filepath.Join("mihomo", "ipcidr")} {
		target := filepath.Join(cleanOut, sub)
		if err := os.MkdirAll(target, 0o755); err != nil {
			return nil, fmt.Errorf("create %s: %w", target, err)
		}
	}

	tmpDir, err := os.MkdirTemp("", "route-rules-build-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	mihomoBin, _ := exec.LookPath("mihomo")
	singBoxBin, _ := exec.LookPath("sing-box")
	surgeCLI := FindSurgeCLI()

	if opts.RequireCompilers {
		if mihomoBin == "" {
			return nil, fmt.Errorf("required compiler 'mihomo' not found on PATH")
		}
		if singBoxBin == "" {
			return nil, fmt.Errorf("required compiler 'sing-box' not found on PATH")
		}
	}

	status := CompilerStatus{
		Mihomo:          "skipped_missing",
		SingBox:         "skipped_missing",
		SurgeValidator:  "verified",
		SurgeCLIProfile: "skipped_missing",
	}
	if mihomoBin != "" {
		status.Mihomo = "verified"
	}
	if singBoxBin != "" {
		status.SingBox = "verified"
	}

	var surgePaths []string
	summaries := make([]RulesetSummary, 0, len(snap.Rulesets))
	artifacts := make(map[string]string)

	recordSHA := func(relPath, absPath string) error {
		sum, err := sha256File(absPath)
		if err != nil {
			return err
		}
		artifacts[filepath.ToSlash(relPath)] = sum
		return nil
	}

	for _, rs := range snap.Rulesets {
		lics := rs.Licenses
		if lics == nil {
			lics = []model.LicenseInfo{}
		}
		summaries = append(summaries, RulesetSummary{
			Name:     rs.Name,
			Suffixes: len(rs.Suffixes),
			Exacts:   len(rs.Exacts),
			IPv4:     len(rs.IPv4),
			IPv6:     len(rs.IPv6),
			Total:    rs.TotalCount(),
			Sources:  rs.Sources,
			Licenses: lics,
		})
		if rs.TotalCount() == 0 {
			continue
		}

		if rs.HasDomain() {
			relYAML := filepath.Join("mihomo", "domain", rs.Name+".yaml")
			dstYAML := filepath.Join(cleanOut, relYAML)
			if err := os.WriteFile(dstYAML, []byte(RenderMihomoDomainYAML(rs)), 0o644); err != nil {
				return nil, err
			}
			if err := ValidateMihomoYAML(dstYAML, rs.Name, formatMihomoDomainYAML); err != nil {
				return nil, err
			}
			if err := recordSHA(relYAML, dstYAML); err != nil {
				return nil, err
			}
			if mihomoBin != "" {
				relMRS := filepath.Join("mihomo", "domain", rs.Name+".mrs")
				dstMRS := filepath.Join(cleanOut, relMRS)
				if err := runCmd(mihomoBin, "convert-ruleset", "domain", "yaml", dstYAML, dstMRS); err != nil {
					return nil, fmt.Errorf("mihomo compile %s: %w", relMRS, err)
				}
				if err := recordSHA(relMRS, dstMRS); err != nil {
					return nil, err
				}
			}
		}
		if rs.HasIP() {
			relYAML := filepath.Join("mihomo", "ipcidr", rs.Name+".yaml")
			dstYAML := filepath.Join(cleanOut, relYAML)
			if err := os.WriteFile(dstYAML, []byte(RenderMihomoIPYAML(rs)), 0o644); err != nil {
				return nil, err
			}
			if err := ValidateMihomoYAML(dstYAML, rs.Name, formatMihomoIPCIDRYAML); err != nil {
				return nil, err
			}
			if err := recordSHA(relYAML, dstYAML); err != nil {
				return nil, err
			}
			if mihomoBin != "" {
				relMRS := filepath.Join("mihomo", "ipcidr", rs.Name+".mrs")
				dstMRS := filepath.Join(cleanOut, relMRS)
				if err := runCmd(mihomoBin, "convert-ruleset", "ipcidr", "yaml", dstYAML, dstMRS); err != nil {
					return nil, fmt.Errorf("mihomo compile %s: %w", relMRS, err)
				}
				if err := recordSHA(relMRS, dstMRS); err != nil {
					return nil, err
				}
			}
		}

		payload, err := RenderSingBoxJSON(rs)
		if err != nil {
			return nil, fmt.Errorf("render sing-box %s: %w", rs.Name, err)
		}
		relJSON := filepath.Join("sing-box", rs.Name+".json")
		dstJSON := filepath.Join(cleanOut, relJSON)
		if err := os.WriteFile(dstJSON, payload, 0o644); err != nil {
			return nil, err
		}
		if err := ValidateSingBoxJSON(dstJSON); err != nil {
			return nil, err
		}
		if err := recordSHA(relJSON, dstJSON); err != nil {
			return nil, err
		}
		if singBoxBin != "" {
			relSRS := filepath.Join("sing-box", rs.Name+".srs")
			dstSRS := filepath.Join(cleanOut, relSRS)
			if err := runCmd(singBoxBin, "rule-set", "compile", dstJSON, "-o", dstSRS); err != nil {
				return nil, fmt.Errorf("sing-box compile %s: %w", relSRS, err)
			}
			if err := recordSHA(relSRS, dstSRS); err != nil {
				return nil, err
			}
		}

		relSurge := filepath.Join("surge", rs.Name+".list")
		dstSurge := filepath.Join(cleanOut, relSurge)
		if err := os.WriteFile(dstSurge, []byte(RenderSurgeList(rs)), 0o644); err != nil {
			return nil, err
		}
		if err := ValidateSurgeList(dstSurge, rs.Name); err != nil {
			return nil, err
		}
		if err := recordSHA(relSurge, dstSurge); err != nil {
			return nil, err
		}
		absSurge, err := filepath.Abs(dstSurge)
		if err != nil {
			return nil, err
		}
		surgePaths = append(surgePaths, absSurge)
	}

	if surgeCLI != "" && len(surgePaths) > 0 {
		var conf strings.Builder
		conf.WriteString("[Rule]\n")
		for _, sp := range surgePaths {
			conf.WriteString("RULE-SET,")
			conf.WriteString(sp)
			conf.WriteString(",DIRECT\n")
		}
		conf.WriteString("FINAL,DIRECT\n")
		confPath := filepath.Join(tmpDir, "surge-check.conf")
		if err := os.WriteFile(confPath, []byte(conf.String()), 0o644); err != nil {
			return nil, err
		}
		if err := runCmd(surgeCLI, "--check", confPath); err != nil {
			return nil, fmt.Errorf("surge-cli profile check failed: %w", err)
		}
		status.SurgeCLIProfile = "verified"
	}

	parseLogPath := filepath.Join(cleanOut, "parse.log")
	if err := os.WriteFile(parseLogPath, []byte(RenderParseLog(snap.Findings)), 0o644); err != nil {
		return nil, err
	}
	if err := recordSHA("parse.log", parseLogPath); err != nil {
		return nil, err
	}

	examplesDir := filepath.Join(cleanOut, "examples")
	if err := os.MkdirAll(examplesDir, 0o755); err != nil {
		return nil, err
	}
	surgeExPath := filepath.Join(examplesDir, "surge.conf")
	if err := os.WriteFile(surgeExPath, []byte(RenderSurgeExample(snap)), 0o644); err != nil {
		return nil, err
	}
	if err := recordSHA("examples/surge.conf", surgeExPath); err != nil {
		return nil, err
	}
	mihomoExPath := filepath.Join(examplesDir, "mihomo.yaml")
	if err := os.WriteFile(mihomoExPath, []byte(RenderMihomoExample(snap)), 0o644); err != nil {
		return nil, err
	}
	if err := recordSHA("examples/mihomo.yaml", mihomoExPath); err != nil {
		return nil, err
	}
	singBoxEx, err := RenderSingBoxExample(snap)
	if err != nil {
		return nil, err
	}
	singBoxExPath := filepath.Join(examplesDir, "sing-box.json")
	if err := os.WriteFile(singBoxExPath, []byte(singBoxEx), 0o644); err != nil {
		return nil, err
	}
	if err := recordSHA("examples/sing-box.json", singBoxExPath); err != nil {
		return nil, err
	}

	readmePath := filepath.Join(cleanOut, "README.md")
	if err := os.WriteFile(readmePath, []byte(RenderRulesReadme(snap)), 0o644); err != nil {
		return nil, err
	}
	if err := recordSHA("README.md", readmePath); err != nil {
		return nil, err
	}

	report := &Report{
		Stats:     snap.Stats,
		Compilers: status,
		Views:     summaries,
		Artifacts: artifacts,
	}
	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	reportJSON = append(reportJSON, '\n')
	if err := os.WriteFile(filepath.Join(cleanOut, "report.json"), reportJSON, 0o644); err != nil {
		return nil, err
	}
	return report, nil
}

func runCmd(bin string, args ...string) error {
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", filepath.Base(bin), strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sha256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
