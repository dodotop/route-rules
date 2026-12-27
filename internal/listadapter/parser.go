package listadapter

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
)

const (
	maxDLCIncludeDepth = 16
	maxDLCIncludeFiles = 1024
)

type Options struct {
	SourceName     string
	OriginName     string
	Format         string // ""/"list" | "cidr" | "dlc" | "domain"
	Mode           model.ListMode
	Strict         bool
	Tags           []model.Tag
	Exclude        []string
	IncludeAttrs   []string
	ExcludeAttrs   []string
	ExpandIncludes bool
}

type Result struct {
	MergeEntries   []model.RuleEntry
	TagOnlyEntries []model.RuleEntry
	Findings       []model.Finding
	Stats          model.Stats
}

func ParseFile(path string, opts Options) (Result, error) {
	if opts.OriginName == "" {
		opts.OriginName = path
	}
	if opts.Format == "dlc" && opts.ExpandIncludes {
		return parseDLCFileRecursive(path, opts)
	}
	f, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("open list %s: %w", path, err)
	}
	defer f.Close()
	return Parse(f, opts)
}

func attrSetKey(m map[string]struct{}) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func cloneAttrSet(src map[string]struct{}) map[string]struct{} {
	dst := make(map[string]struct{}, len(src))
	for k := range src {
		dst[k] = struct{}{}
	}
	return dst
}

func isSafeIncludeName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, "/\\: \t\r\n")
}

func parseDLCFileRecursive(entryPath string, opts Options) (Result, error) {
	if opts.Mode != model.ModeMerge && opts.Mode != model.ModeTagOnly {
		return Result{}, fmt.Errorf("invalid list mode %q", opts.Mode)
	}
	exclSet := make(map[string]struct{}, len(opts.Exclude))
	var exclPrefixes []netip.Prefix
	for _, e := range opts.Exclude {
		lower := strings.ToLower(e)
		exclSet[lower] = struct{}{}
		if p, err := normalize.NormalizeIP(lower); err == nil {
			exclPrefixes = append(exclPrefixes, p)
		}
	}
	rootInc := make(map[string]struct{}, len(opts.IncludeAttrs))
	for _, a := range opts.IncludeAttrs {
		rootInc[a] = struct{}{}
	}
	rootExc := make(map[string]struct{}, len(opts.ExcludeAttrs))
	for _, a := range opts.ExcludeAttrs {
		rootExc[a] = struct{}{}
	}

	baseDir := filepath.Dir(entryPath)
	originDir := path.Dir(filepath.ToSlash(opts.OriginName))
	visited := make(map[string]struct{})
	filesRead := 0
	var res Result

	var walk func(fileName, originName string, incAttrs, excAttrs map[string]struct{}, depth int) error
	walk = func(fileName, originName string, incAttrs, excAttrs map[string]struct{}, depth int) error {
		if depth > maxDLCIncludeDepth {
			return fmt.Errorf("%s: dlc include depth exceeds %d", originName, maxDLCIncludeDepth)
		}
		key := fileName + "\x00" + attrSetKey(incAttrs) + "\x00" + attrSetKey(excAttrs)
		if _, seen := visited[key]; seen {
			return nil
		}
		visited[key] = struct{}{}
		filesRead++
		if filesRead > maxDLCIncludeFiles {
			return fmt.Errorf("%s: dlc include traversal exceeds %d files", originName, maxDLCIncludeFiles)
		}

		fullPath := filepath.Join(baseDir, fileName)
		f, err := os.Open(fullPath)
		if err != nil {
			return fmt.Errorf("open dlc include %s: %w", originName, err)
		}
		defer f.Close()

		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			raw := strings.TrimRight(sc.Text(), "\r")
			if idx := strings.IndexByte(raw, '#'); idx >= 0 {
				raw = raw[:idx]
			}
			raw = strings.TrimSpace(raw)
			if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, ";") || strings.HasPrefix(raw, "//") {
				continue
			}
			origin := fmt.Sprintf("%s:%d", originName, lineNo)
			fields := strings.Fields(raw)
			if len(fields) == 0 {
				continue
			}
			if strings.HasPrefix(fields[0], "include:") {
				subName := strings.TrimPrefix(fields[0], "include:")
				if !isSafeIncludeName(subName) {
					return fmt.Errorf("%s: unsafe dlc include target %q", origin, subName)
				}
				childInc := cloneAttrSet(incAttrs)
				childExc := cloneAttrSet(excAttrs)
				skipInclude := false
				for _, attr := range fields[1:] {
					if attr == "@ads" || attr == "@telemetry" {
						skipInclude = true
						break
					}
					if strings.HasPrefix(attr, "@-") {
						neg := "@" + strings.TrimPrefix(attr, "@-")
						if len(neg) < 2 {
							return fmt.Errorf("%s: invalid dlc include attr %q", origin, attr)
						}
						childExc[neg] = struct{}{}
					} else if strings.HasPrefix(attr, "@") {
						if len(attr) < 2 {
							return fmt.Errorf("%s: invalid dlc include attr %q", origin, attr)
						}
						childInc[attr] = struct{}{}
					} else {
						return fmt.Errorf("%s: invalid dlc include token %q", origin, attr)
					}
				}
				if skipInclude {
					res.Stats.ListRulesSkipped++
					res.Findings = append(res.Findings, model.Finding{
						Severity: "info",
						Code:     "dlc_filtered_attr",
						Origin:   origin,
						Detail:   raw,
					})
					continue
				}
				subOrigin := subName
				if originDir != "." && originDir != "" {
					subOrigin = path.Join(originDir, subName)
				}
				if err := walk(subName, subOrigin, childInc, childExc, depth+1); err != nil {
					return err
				}
				continue
			}

			rt, normVal, ok, err := parseDLCLine(raw, origin, opts.Strict, incAttrs, excAttrs, &res)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if isExcluded(rt, normVal, exclSet, exclPrefixes) {
				res.Stats.ListRulesExcluded++
				res.Findings = append(res.Findings, model.Finding{
					Severity: "info",
					Code:     "list_excluded",
					Origin:   origin,
					Detail:   fmt.Sprintf("%s:%s excluded by source config", rt, normVal),
				})
				continue
			}
			entry := model.RuleEntry{
				Type:   rt,
				Value:  normVal,
				Tags:   append([]model.Tag(nil), opts.Tags...),
				Source: opts.SourceName,
				Origin: origin,
			}
			res.Stats.ListRulesAccepted++
			if opts.Mode == model.ModeMerge {
				res.MergeEntries = append(res.MergeEntries, entry)
			} else {
				res.TagOnlyEntries = append(res.TagOnlyEntries, entry)
			}
		}
		if err := sc.Err(); err != nil {
			return fmt.Errorf("read list %s: %w", originName, err)
		}
		return nil
	}

	if err := walk(filepath.Base(entryPath), filepath.ToSlash(opts.OriginName), rootInc, rootExc, 0); err != nil {
		return Result{}, err
	}
	return res, nil
}

func Parse(r io.Reader, opts Options) (Result, error) {
	if opts.Mode != model.ModeMerge && opts.Mode != model.ModeTagOnly {
		return Result{}, fmt.Errorf("invalid list mode %q", opts.Mode)
	}
	exclSet := make(map[string]struct{}, len(opts.Exclude))
	var exclPrefixes []netip.Prefix
	for _, e := range opts.Exclude {
		lower := strings.ToLower(e)
		exclSet[lower] = struct{}{}
		if p, err := normalize.NormalizeIP(lower); err == nil {
			exclPrefixes = append(exclPrefixes, p)
		}
	}

	format := opts.Format
	if format == "" {
		format = "list"
	}
	if format != "list" && format != "cidr" && format != "dlc" && format != "domain" {
		return Result{}, fmt.Errorf("unsupported list format %q (allowed: list, cidr, dlc, domain)", format)
	}
	incAttrs := make(map[string]struct{}, len(opts.IncludeAttrs))
	for _, a := range opts.IncludeAttrs {
		incAttrs[a] = struct{}{}
	}
	excAttrs := make(map[string]struct{}, len(opts.ExcludeAttrs))
	for _, a := range opts.ExcludeAttrs {
		excAttrs[a] = struct{}{}
	}

	var res Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimRight(sc.Text(), "\r")
		if format == "dlc" {
			if idx := strings.IndexByte(raw, '#'); idx >= 0 {
				raw = raw[:idx]
			}
		}
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, ";") || strings.HasPrefix(raw, "//") {
			continue
		}
		origin := fmt.Sprintf("%s:%d", opts.OriginName, lineNo)

		var rt model.RuleType
		var normVal string
		var ok bool
		var err error
		switch format {
		case "cidr":
			rt, normVal, ok, err = parseCIDRLine(raw, origin, opts.Strict, &res)
		case "dlc":
			rt, normVal, ok, err = parseDLCLine(raw, origin, opts.Strict, incAttrs, excAttrs, &res)
		case "domain":
			rt, normVal, ok, err = parseDomainLine(raw, origin, opts.Strict, &res)
		default:
			rt, normVal, ok, err = parseListLine(raw, origin, opts.Strict, &res)
		}
		if err != nil {
			return Result{}, err
		}
		if !ok {
			continue
		}
		if isExcluded(rt, normVal, exclSet, exclPrefixes) {
			res.Stats.ListRulesExcluded++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "info",
				Code:     "list_excluded",
				Origin:   origin,
				Detail:   fmt.Sprintf("%s:%s excluded by source config", rt, normVal),
			})
			continue
		}
		entry := model.RuleEntry{
			Type:   rt,
			Value:  normVal,
			Tags:   append([]model.Tag(nil), opts.Tags...),
			Source: opts.SourceName,
			Origin: origin,
		}
		res.Stats.ListRulesAccepted++
		if opts.Mode == model.ModeMerge {
			res.MergeEntries = append(res.MergeEntries, entry)
		} else {
			res.TagOnlyEntries = append(res.TagOnlyEntries, entry)
		}
	}
	if err := sc.Err(); err != nil {
		return Result{}, fmt.Errorf("read list %s: %w", opts.OriginName, err)
	}
	return res, nil
}

func parseListLine(raw, origin string, strict bool, res *Result) (model.RuleType, string, bool, error) {
	parts := strings.Split(raw, ",")
	if len(parts) < 2 {
		if strict {
			return "", "", false, fmt.Errorf("%s: invalid list rule %q", origin, raw)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "list_unsupported",
			Origin:   origin,
			Detail:   raw,
		})
		return "", "", false, nil
	}
	ruleTypeStr := strings.TrimSpace(parts[0])
	valRaw := strings.TrimSpace(parts[1])

	var rt model.RuleType
	var normVal string
	var err error
	switch ruleTypeStr {
	case "DOMAIN-SUFFIX":
		rt = model.TypeSuffix
		normVal, err = normalize.NormalizeSuffix(valRaw, !strict)
	case "DOMAIN":
		rt = model.TypeExact
		normVal, err = normalize.NormalizeDomain(valRaw, !strict)
	case "IP-CIDR", "IP-CIDR6":
		rt = model.TypeIP
		p, perr := normalize.NormalizeIP(valRaw)
		err = perr
		if err == nil {
			if ruleTypeStr == "IP-CIDR" && !p.Addr().Is4() {
				err = fmt.Errorf("IP-CIDR requires IPv4 prefix, got %q", valRaw)
			} else if ruleTypeStr == "IP-CIDR6" && !p.Addr().Is6() {
				err = fmt.Errorf("IP-CIDR6 requires IPv6 prefix, got %q", valRaw)
			} else {
				normVal = p.String()
			}
		}
	default:
		if strict {
			return "", "", false, fmt.Errorf("%s: unsupported rule directive %q (allowed: DOMAIN-SUFFIX, DOMAIN, IP-CIDR, IP-CIDR6)", origin, ruleTypeStr)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "list_unsupported",
			Origin:   origin,
			Detail:   raw,
		})
		return "", "", false, nil
	}
	if err != nil {
		if strict {
			return "", "", false, fmt.Errorf("%s: %w", origin, err)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "list_invalid",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", raw, err),
		})
		return "", "", false, nil
	}
	return rt, normVal, true, nil
}

func parseDomainLine(raw, origin string, strict bool, res *Result) (model.RuleType, string, bool, error) {
	if strings.ContainsAny(raw, "*?/:, \t") {
		if strict {
			return "", "", false, fmt.Errorf("%s: unsupported domain entry %q", origin, raw)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "domain_unsupported",
			Origin:   origin,
			Detail:   raw,
		})
		return "", "", false, nil
	}
	var rt model.RuleType
	var normVal string
	var err error
	if strings.HasPrefix(raw, "+.") {
		rt = model.TypeSuffix
		normVal, err = normalize.NormalizeSuffix(strings.TrimPrefix(raw, "+."), !strict)
	} else {
		rt = model.TypeExact
		normVal, err = normalize.NormalizeDomain(raw, !strict)
	}
	if err != nil {
		if strict {
			return "", "", false, fmt.Errorf("%s: %w", origin, err)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "domain_invalid",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", raw, err),
		})
		return "", "", false, nil
	}
	return rt, normVal, true, nil
}

func parseCIDRLine(raw, origin string, strict bool, res *Result) (model.RuleType, string, bool, error) {
	p, err := normalize.NormalizeIP(raw)
	if err != nil {
		if strict {
			return "", "", false, fmt.Errorf("%s: %w", origin, err)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "cidr_invalid",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", raw, err),
		})
		return "", "", false, nil
	}
	return model.TypeIP, p.String(), true, nil
}

func parseDLCLine(raw, origin string, strict bool, incAttrs, excAttrs map[string]struct{}, res *Result) (model.RuleType, string, bool, error) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", "", false, nil
	}
	spec := fields[0]
	attrs := fields[1:]
	hasIncluded := len(incAttrs) == 0
	for _, attr := range attrs {
		if attr == "@ads" || attr == "@telemetry" {
			res.Stats.ListRulesSkipped++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "info",
				Code:     "dlc_filtered_attr",
				Origin:   origin,
				Detail:   raw,
			})
			return "", "", false, nil
		}
		if _, excluded := excAttrs[attr]; excluded {
			res.Stats.ListRulesSkipped++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "info",
				Code:     "dlc_filtered_attr",
				Origin:   origin,
				Detail:   raw,
			})
			return "", "", false, nil
		}
		if !hasIncluded {
			if _, ok := incAttrs[attr]; ok {
				hasIncluded = true
			}
		}
	}
	if !hasIncluded {
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "dlc_filtered_attr",
			Origin:   origin,
			Detail:   raw,
		})
		return "", "", false, nil
	}

	var rt model.RuleType
	var normVal string
	var err error
	switch {
	case strings.HasPrefix(spec, "regexp:"), strings.HasPrefix(spec, "include:"), strings.HasPrefix(spec, "keyword:"):
		if strict {
			return "", "", false, fmt.Errorf("%s: unsupported dlc directive %q", origin, spec)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "dlc_unsupported",
			Origin:   origin,
			Detail:   raw,
		})
		return "", "", false, nil
	case strings.HasPrefix(spec, "full:"):
		rt = model.TypeExact
		normVal, err = normalize.NormalizeDomain(strings.TrimPrefix(spec, "full:"), !strict)
	case strings.HasPrefix(spec, "domain:"):
		rt = model.TypeSuffix
		normVal, err = normalize.NormalizeSuffix(strings.TrimPrefix(spec, "domain:"), !strict)
	case strings.Contains(spec, ":"):
		if strict {
			return "", "", false, fmt.Errorf("%s: unsupported dlc directive %q", origin, spec)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "dlc_unsupported",
			Origin:   origin,
			Detail:   raw,
		})
		return "", "", false, nil
	default:
		rt = model.TypeSuffix
		normVal, err = normalize.NormalizeSuffix(spec, !strict)
	}
	if err != nil {
		if strict {
			return "", "", false, fmt.Errorf("%s: %w", origin, err)
		}
		res.Stats.ListRulesSkipped++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "dlc_invalid",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", raw, err),
		})
		return "", "", false, nil
	}
	return rt, normVal, true, nil
}

func isExcluded(rt model.RuleType, val string, excl map[string]struct{}, exclPrefixes []netip.Prefix) bool {
	if len(excl) == 0 {
		return false
	}
	if _, ok := excl[val]; ok {
		return true
	}
	if rt == model.TypeIP {
		if p, err := netip.ParsePrefix(val); err == nil {
			for _, ep := range exclPrefixes {
				if ep.Bits() <= p.Bits() && ep.Contains(p.Addr()) {
					return true
				}
			}
		}
		return false
	}
	for _, parent := range normalize.ParentSuffixes(val) {
		if _, ok := excl[parent]; ok {
			return true
		}
	}
	return false
}
