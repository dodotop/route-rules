package normalize

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/dodotop/route-rules/internal/model"
)

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	regionRe = regexp.MustCompile(`^[a-z]{2}$`)
	labelRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	digitsRe = regexp.MustCompile(`^[0-9]+$`)
)

func ValidateName(s string) error {
	if !nameRe.MatchString(s) {
		return fmt.Errorf("invalid name %q: must match ^[a-z0-9]+(-[a-z0-9]+)*$", s)
	}
	return nil
}

func ParseRuleType(raw string) (model.RuleType, error) {
	switch model.RuleType(raw) {
	case model.TypeSuffix, model.TypeExact, model.TypeIP:
		return model.RuleType(raw), nil
	default:
		return "", fmt.Errorf("unsupported rule type %q: allowed values are suffix, exact, ip", raw)
	}
}

func NormalizeDomain(raw string, allowLowercase bool) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty domain")
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("domain %q contains leading or trailing whitespace", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] >= 0x80 {
			return "", fmt.Errorf("domain %q contains non-ASCII byte; use punycode", raw)
		}
	}
	d := raw
	if allowLowercase {
		d = strings.ToLower(d)
	} else if strings.ToLower(d) != d {
		return "", fmt.Errorf("domain %q must be lowercase ASCII", raw)
	}
	if strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") {
		return "", fmt.Errorf("domain %q must not have leading or trailing dot", raw)
	}
	if len(d) > 253 {
		return "", fmt.Errorf("domain %q exceeds maximum length 253", raw)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain %q must contain at least one dot", raw)
	}
	for _, lbl := range labels {
		if !labelRe.MatchString(lbl) {
			return "", fmt.Errorf("domain %q has invalid label %q", raw, lbl)
		}
	}
	if digitsRe.MatchString(labels[len(labels)-1]) {
		return "", fmt.Errorf("domain %q has all-numeric TLD %q", raw, labels[len(labels)-1])
	}
	return d, nil
}

func NormalizeIP(raw string) (netip.Prefix, error) {
	if raw == "" {
		return netip.Prefix{}, fmt.Errorf("empty ip/cidr")
	}
	if strings.TrimSpace(raw) != raw {
		return netip.Prefix{}, fmt.Errorf("ip/cidr %q contains leading or trailing whitespace", raw)
	}
	if strings.Contains(raw, "%") {
		return netip.Prefix{}, fmt.Errorf("ip/cidr %q must not contain zone identifier", raw)
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid cidr %q: %w", raw, err)
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("ipv4-mapped ipv6 cidr %q is not allowed", raw)
		}
		if p != p.Masked() {
			return netip.Prefix{}, fmt.Errorf("non-canonical cidr %q: host bits must be zero (expected %s)", raw, p.Masked())
		}
		return p, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid ip %q: %w", raw, err)
	}
	if addr.Is4In6() {
		return netip.Prefix{}, fmt.Errorf("ipv4-mapped ipv6 address %q is not allowed", raw)
	}
	bits := 32
	if addr.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(addr, bits), nil
}

func ParseTag(raw string) (model.Tag, error) {
	if raw == "" {
		return model.Tag{}, fmt.Errorf("empty tag")
	}
	if strings.TrimSpace(raw) != raw {
		return model.Tag{}, fmt.Errorf("tag %q contains leading or trailing whitespace", raw)
	}
	ns, val, ok := strings.Cut(raw, ":")
	if !ok || strings.Contains(val, ":") {
		return model.Tag{}, fmt.Errorf("invalid tag %q: expected <gfw|geo|svc|cat>:<value>", raw)
	}
	switch ns {
	case string(model.TagStatus):
		switch model.Status(val) {
		case model.StatusBlocked, model.StatusUnban:
			return model.Tag{Kind: model.TagStatus, Namespace: ns, Value: val}, nil
		default:
			return model.Tag{}, fmt.Errorf("invalid gfw status %q in %q: must be blocked or unban", val, raw)
		}
	case string(model.TagGeo):
		if !regionRe.MatchString(val) {
			return model.Tag{}, fmt.Errorf("invalid geo tag %q: value must be ISO 3166 two lowercase letters", raw)
		}
		return model.Tag{Kind: model.TagGeo, Namespace: ns, Value: val}, nil
	case string(model.TagService):
		if err := ValidateName(val); err != nil {
			return model.Tag{}, fmt.Errorf("invalid svc tag %q: %w", raw, err)
		}
		return model.Tag{Kind: model.TagService, Namespace: ns, Value: val}, nil
	case string(model.TagCategory):
		if err := ValidateName(val); err != nil {
			return model.Tag{}, fmt.Errorf("invalid cat tag %q: %w", raw, err)
		}
		return model.Tag{Kind: model.TagCategory, Namespace: ns, Value: val}, nil
	default:
		return model.Tag{}, fmt.Errorf("invalid tag namespace %q in %q: expected gfw, geo, svc, or cat", ns, raw)
	}
}

func ParseTags(raw string) ([]model.Tag, error) {
	if raw == "" {
		return nil, nil
	}
	if strings.TrimSpace(raw) != raw {
		return nil, fmt.Errorf("tags %q contains leading or trailing whitespace", raw)
	}
	return ParseTagSlice(strings.Split(raw, ","))
}

func ParseTagSlice(parts []string) ([]model.Tag, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	seenTag := make(map[model.Tag]struct{}, len(parts))
	seenExclusive := make(map[string]struct{})
	out := make([]model.Tag, 0, len(parts))
	for _, part := range parts {
		t, err := ParseTag(part)
		if err != nil {
			return nil, err
		}
		if _, dup := seenTag[t]; dup {
			return nil, fmt.Errorf("duplicate tag %q", part)
		}
		if t.IsExclusive() {
			if _, dup := seenExclusive[t.Namespace]; dup {
				return nil, fmt.Errorf("conflicting %s status tags", t.Namespace)
			}
			seenExclusive[t.Namespace] = struct{}{}
		}
		seenTag[t] = struct{}{}
		out = append(out, t)
	}
	SortTags(out)
	return out, nil
}

func ParseTagPattern(raw string) (model.TagPattern, error) {
	if raw == "" {
		return model.TagPattern{}, fmt.Errorf("empty tag pattern")
	}
	if strings.TrimSpace(raw) != raw {
		return model.TagPattern{}, fmt.Errorf("tag pattern %q contains leading or trailing whitespace", raw)
	}
	if strings.HasSuffix(raw, ":*") {
		ns := strings.TrimSuffix(raw, ":*")
		if ns != string(model.TagStatus) && ns != string(model.TagGeo) && ns != string(model.TagService) && ns != string(model.TagCategory) {
			return model.TagPattern{}, fmt.Errorf("invalid wildcard tag pattern %q: allowed prefixes are gfw:*, geo:*, svc:*, or cat:*", raw)
		}
		return model.TagPattern{Raw: raw, Wildcard: true, Prefix: ns + ":"}, nil
	}
	t, err := ParseTag(raw)
	if err != nil {
		return model.TagPattern{}, err
	}
	return model.TagPattern{Raw: raw, Exact: t}, nil
}

func SortTags(tags []model.Tag) {
	sort.Slice(tags, func(i, j int) bool {
		return tags[i].String() < tags[j].String()
	})
}

func DomainMatchesSuffix(domain, suffix string) bool {
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func ParentSuffixes(domain string) []string {
	var out []string
	rest := domain
	for {
		idx := strings.IndexByte(rest, '.')
		if idx < 0 {
			break
		}
		rest = rest[idx+1:]
		if strings.ContainsRune(rest, '.') {
			out = append(out, rest)
		}
	}
	return out
}

func NormalizeSuffix(raw string, allowLowercase bool) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty domain")
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("domain %q contains leading or trailing whitespace", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] >= 0x80 {
			return "", fmt.Errorf("domain %q contains non-ASCII byte; use punycode", raw)
		}
	}
	d := raw
	if allowLowercase {
		d = strings.ToLower(d)
	} else if strings.ToLower(d) != d {
		return "", fmt.Errorf("domain %q must be lowercase ASCII", raw)
	}
	if !strings.ContainsRune(d, '.') {
		// Allow 2-letter ccTLDs and RFC 6762 mDNS reserved "local" for suffix rules only.
		if regionRe.MatchString(d) || d == "local" {
			return d, nil
		}
		return "", fmt.Errorf("suffix %q must contain at least one dot, be a 2-letter lowercase ccTLD, or \"local\"", raw)
	}
	return NormalizeDomain(raw, allowLowercase)
}

func DeduplicateDomains(suffixes, exacts []string) ([]string, []string, []string) {
	sortedSuffix := make([]string, len(suffixes))
	copy(sortedSuffix, suffixes)
	sort.Slice(sortedSuffix, func(i, j int) bool {
		li := strings.Count(sortedSuffix[i], ".")
		lj := strings.Count(sortedSuffix[j], ".")
		if li != lj {
			return li < lj
		}
		return sortedSuffix[i] < sortedSuffix[j]
	})

	keptSuffixSet := make(map[string]struct{}, len(sortedSuffix))
	keptSuffix := make([]string, 0, len(sortedSuffix))
	var subsumed []string

	findParent := func(d string) string {
		for _, parent := range ParentSuffixes(d) {
			if _, ok := keptSuffixSet[parent]; ok {
				return parent
			}
		}
		if dot := strings.LastIndexByte(d, '.'); dot >= 0 {
			tld := d[dot+1:]
			if _, ok := keptSuffixSet[tld]; ok {
				return tld
			}
		}
		return ""
	}

	for _, s := range sortedSuffix {
		if _, dup := keptSuffixSet[s]; dup {
			continue
		}
		if coveredBy := findParent(s); coveredBy != "" {
			subsumed = append(subsumed, fmt.Sprintf("suffix:%s subsumed by suffix:%s", s, coveredBy))
			continue
		}
		keptSuffixSet[s] = struct{}{}
		keptSuffix = append(keptSuffix, s)
	}
	sort.Strings(keptSuffix)

	sortedExact := make([]string, len(exacts))
	copy(sortedExact, exacts)
	sort.Strings(sortedExact)

	keptExact := make([]string, 0, len(sortedExact))
	var prevExact string
	for _, e := range sortedExact {
		if e == prevExact {
			continue
		}
		prevExact = e
		if _, ok := keptSuffixSet[e]; ok {
			subsumed = append(subsumed, fmt.Sprintf("exact:%s subsumed by suffix:%s", e, e))
			continue
		}
		if coveredBy := findParent(e); coveredBy != "" {
			subsumed = append(subsumed, fmt.Sprintf("exact:%s subsumed by suffix:%s", e, coveredBy))
			continue
		}
		keptExact = append(keptExact, e)
	}
	sort.Strings(subsumed)
	return keptSuffix, keptExact, subsumed
}

func MergePrefixes(prefixes []netip.Prefix) ([]netip.Prefix, []netip.Prefix, int) {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		m := p.Masked()
		if m.Addr().Is4() {
			v4 = append(v4, m)
		} else {
			v6 = append(v6, m)
		}
	}
	m4, c4 := mergeFamily(v4)
	m6, c6 := mergeFamily(v6)
	return m4, m6, c4 + c6
}

func mergeFamily(in []netip.Prefix) ([]netip.Prefix, int) {
	if len(in) == 0 {
		return nil, 0
	}
	cp := make([]netip.Prefix, len(in))
	copy(cp, in)
	sort.Slice(cp, func(i, j int) bool {
		if cmp := cp[i].Addr().Compare(cp[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return cp[i].Bits() < cp[j].Bits()
	})

	stack := make([]netip.Prefix, 0, len(cp))
	for _, cur := range cp {
		if len(stack) > 0 && prefixContainsPrefix(stack[len(stack)-1], cur) {
			continue
		}
		stack = append(stack, cur)
		for len(stack) >= 2 {
			a := stack[len(stack)-2]
			b := stack[len(stack)-1]
			if a.Bits() != b.Bits() || a.Bits() == 0 {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			parentB := netip.PrefixFrom(b.Addr(), b.Bits()-1).Masked()
			if parent != parentB {
				break
			}
			stack[len(stack)-2] = parent
			stack = stack[:len(stack)-1]
		}
	}
	return stack, len(cp) - len(stack)
}

func prefixContainsPrefix(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}
