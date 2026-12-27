package model

import (
	"fmt"
	"net/netip"
	"strings"
)

type RuleType string

const (
	TypeSuffix RuleType = "suffix"
	TypeExact  RuleType = "exact"
	TypeIP     RuleType = "ip"
)

type TagKind string

const (
	TagStatus   TagKind = "gfw"
	TagGeo      TagKind = "geo"
	TagService  TagKind = "svc"
	TagCategory TagKind = "cat"
)

type Status string

const (
	StatusBlocked Status = "blocked"
	StatusUnban   Status = "unban"
)

// Tag represents one immutable fact dimension:
// - gfw: gfw:<blocked|unban> (mutually exclusive; never inherits)
// - geo: geo:<iso3166-lower-2> (non-exclusive; never inherits)
// - svc: svc:<kebab-name> (non-exclusive; inherits downward from multi-label suffixes)
// - cat: cat:<kebab-name> (non-exclusive; inherits downward from multi-label suffixes)
type Tag struct {
	Kind      TagKind
	Namespace string // "gfw", "geo", "svc", or "cat"
	Value     string // "blocked"|"unban" for TagStatus; iso2 for TagGeo; kebab-name otherwise
}

func (t Tag) String() string {
	return t.Namespace + ":" + t.Value
}

func (t Tag) IsExclusive() bool {
	return t.Kind == TagStatus
}

func (t Tag) IsInheritable() bool {
	return t.Kind == TagService || t.Kind == TagCategory
}

type TagPattern struct {
	Raw      string
	Wildcard bool
	Prefix   string // e.g. "svc:" when Wildcard is true
	Exact    Tag
}

func (p TagPattern) Matches(t Tag) bool {
	if p.Wildcard {
		return strings.HasPrefix(t.String(), p.Prefix)
	}
	return t == p.Exact
}

type RuleKey struct {
	Type  RuleType
	Value string
}

func (k RuleKey) String() string {
	return string(k.Type) + ":" + k.Value
}

// RuleEntry is an immutable input fact produced by local SSOT or an adapter.
type RuleEntry struct {
	Type   RuleType
	Value  string
	Tags   []Tag
	Source string
	Origin string
}

func (r RuleEntry) Key() RuleKey {
	return RuleKey{Type: r.Type, Value: r.Value}
}

// EffectiveRule is a merged pool entity keyed uniquely by (Type, Value).
type EffectiveRule struct {
	Type    RuleType
	Value   string
	Tags    []Tag
	Sources []string
}

func (r EffectiveRule) Key() RuleKey {
	return RuleKey{Type: r.Type, Value: r.Value}
}

func (r EffectiveRule) MatchesPattern(p TagPattern) bool {
	for _, t := range r.Tags {
		if p.Matches(t) {
			return true
		}
	}
	return false
}

type ListMode string

const (
	ModeMerge   ListMode = "merge"
	ModeTagOnly ListMode = "tag-only"
)

type ListConfig struct {
	Path         string   `yaml:"path,omitempty"`
	URL          string   `yaml:"url,omitempty"`
	Format       string   `yaml:"format,omitempty"` // list (default) | cidr | dlc | domain
	Mode         ListMode `yaml:"mode"`
	Strict       bool     `yaml:"strict,omitempty"`
	Tags         []string `yaml:"tags"`
	Exclude      []string `yaml:"exclude,omitempty"`
	IncludeAttrs   []string `yaml:"include_attrs,omitempty"`
	ExcludeAttrs   []string `yaml:"exclude_attrs,omitempty"`
	ExpandIncludes bool     `yaml:"expand_includes,omitempty"`
}

type Source struct {
	Name       string       `yaml:"name"`
	Priority   int          `yaml:"priority"`
	Local      bool         `yaml:"local,omitempty"`
	Adapter    string       `yaml:"adapter,omitempty"`
	URL        string       `yaml:"url,omitempty"`
	ArchiveURL string       `yaml:"archive_url,omitempty"`
	ArchiveDir string       `yaml:"archive_dir,omitempty"`
	License    string       `yaml:"license,omitempty"`
	LicenseURL string       `yaml:"license_url,omitempty"`
	Homepage   string       `yaml:"homepage,omitempty"`
	Lists      []ListConfig `yaml:"lists,omitempty"`
}

type View struct {
	Name string
	All  []TagPattern
	Any  []TagPattern
	Not  []TagPattern
}

func (v View) Matches(r EffectiveRule) bool {
	for _, p := range v.All {
		if !r.MatchesPattern(p) {
			return false
		}
	}
	if len(v.Any) > 0 {
		matched := false
		for _, p := range v.Any {
			if r.MatchesPattern(p) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, p := range v.Not {
		if r.MatchesPattern(p) {
			return false
		}
	}
	return true
}

type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Origin   string `json:"origin"`
	Detail   string `json:"detail"`
}

func (f Finding) Format() string {
	return fmt.Sprintf("[%s] %s (%s): %s", f.Severity, f.Code, f.Origin, f.Detail)
}

type LicenseInfo struct {
	License    string `json:"license"`
	LicenseURL string `json:"license_url,omitempty"`
	Homepage   string `json:"homepage,omitempty"`
	Source     string `json:"source"`
}

type Ruleset struct {
	Name     string
	Suffixes []string
	Exacts   []string
	IPv4     []netip.Prefix
	IPv6     []netip.Prefix
	Sources  []string
	Licenses []LicenseInfo
}

func (rs Ruleset) TotalCount() int {
	return len(rs.Suffixes) + len(rs.Exacts) + len(rs.IPv4) + len(rs.IPv6)
}

func (rs Ruleset) HasDomain() bool {
	return len(rs.Suffixes) > 0 || len(rs.Exacts) > 0
}

func (rs Ruleset) HasIP() bool {
	return len(rs.IPv4) > 0 || len(rs.IPv6) > 0
}

type Stats struct {
	LocalRules               int `json:"local_rules"`
	PoolRules                int `json:"pool_rules"`
	GFWListTotalLines        int `json:"gfwlist_total_lines"`
	GFWListAccepted          int `json:"gfwlist_accepted"`
	GFWListExceptionAccepted int `json:"gfwlist_exception_accepted"`
	GFWListSkippedRegex      int `json:"gfwlist_skipped_regex"`
	GFWListSkippedWild       int `json:"gfwlist_skipped_wildcard"`
	GFWListLoggedExcept      int `json:"gfwlist_logged_exception"`
	GFWListURLExtracted      int `json:"gfwlist_url_extracted"`
	GFWListSharedFlag        int `json:"gfwlist_shared_hosting_flagged"`
	GFWListSkippedOther      int `json:"gfwlist_skipped_other"`
	ListRulesAccepted        int `json:"list_rules_accepted"`
	ListRulesSkipped         int `json:"list_rules_skipped"`
	ListRulesExcluded        int `json:"list_rules_excluded"`
	TagOnlyStamped           int `json:"tag_only_stamped"`
	TagOnlyIgnored           int `json:"tag_only_ignored"`
	StatusConflicts          int `json:"status_conflicts"`
	InheritedTags            int `json:"inherited_tags"`
	Subsumed                 int `json:"subsumed"`
	CIDRMerged               int `json:"cidr_merged"`
}

type Snapshot struct {
	Rulesets []Ruleset
	ByName   map[string]Ruleset
	Findings []Finding
	Stats    Stats
}
