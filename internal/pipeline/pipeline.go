package pipeline

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
)

type Input struct {
	Sources        map[string]model.Source
	Views          []model.View
	LocalEntries   []model.RuleEntry
	MergeEntries   []model.RuleEntry
	TagOnlyEntries []model.RuleEntry
	Findings       []model.Finding
	Stats          model.Stats
}

type statusState struct {
	status   string
	priority int
	source   string
	origin   string
}

type poolItem struct {
	ruleType   model.RuleType
	value      string
	exclusive  map[string]statusState
	tags       map[model.Tag]struct{}
	tagSources map[model.Tag]map[string]struct{}
	sources    map[string]struct{}
}

func Build(in Input) (*model.Snapshot, error) {
	stats := in.Stats
	stats.LocalRules = len(in.LocalEntries)
	findings := append([]model.Finding(nil), in.Findings...)

	pool := make(map[model.RuleKey]*poolItem, len(in.LocalEntries)+len(in.MergeEntries))

	applyEntry := func(e model.RuleEntry, allowCreate bool) error {
		src, ok := in.Sources[e.Source]
		if !ok {
			return fmt.Errorf("%s: unknown source %q", e.Origin, e.Source)
		}
		key := e.Key()
		item, exists := pool[key]
		if !exists {
			if !allowCreate {
				stats.TagOnlyIgnored++
				findings = append(findings, model.Finding{
					Severity: "info",
					Code:     "tag_only_ignored",
					Origin:   e.Origin,
					Detail:   fmt.Sprintf("%s not in pool (mode=tag-only)", key),
				})
				return nil
			}
			item = &poolItem{
				ruleType:   e.Type,
				value:      e.Value,
				exclusive:  make(map[string]statusState),
				tags:       make(map[model.Tag]struct{}),
				tagSources: make(map[model.Tag]map[string]struct{}),
				sources:    make(map[string]struct{}),
			}
			pool[key] = item
		} else if !allowCreate {
			stats.TagOnlyStamped++
		}

		item.sources[e.Source] = struct{}{}
		for _, t := range e.Tags {
			if !t.IsExclusive() {
				item.tags[t] = struct{}{}
				if t.IsInheritable() {
					srcs, ok := item.tagSources[t]
					if !ok {
						srcs = make(map[string]struct{})
						item.tagSources[t] = srcs
					}
					srcs[e.Source] = struct{}{}
				}
				continue
			}
			cur, has := item.exclusive[t.Namespace]
			if !has {
				item.exclusive[t.Namespace] = statusState{
					status:   t.Value,
					priority: src.Priority,
					source:   e.Source,
					origin:   e.Origin,
				}
				continue
			}
			if cur.status == t.Value {
				if src.Priority > cur.priority {
					item.exclusive[t.Namespace] = statusState{
						status:   t.Value,
						priority: src.Priority,
						source:   e.Source,
						origin:   e.Origin,
					}
				}
				continue
			}
			// Mutually exclusive gfw:<blocked|unban> status conflict
			if src.Priority > cur.priority {
				stats.StatusConflicts++
				findings = append(findings, model.Finding{
					Severity: "info",
					Code:     "status_conflict",
					Origin:   e.Origin,
					Detail:   fmt.Sprintf("%s %s:%s (%s, prio %d) overrides %s:%s from %s (%s, prio %d)", key, t.Namespace, t.Value, e.Source, src.Priority, t.Namespace, cur.status, cur.origin, cur.source, cur.priority),
				})
				item.exclusive[t.Namespace] = statusState{
					status:   t.Value,
					priority: src.Priority,
					source:   e.Source,
					origin:   e.Origin,
				}
			} else if src.Priority < cur.priority {
				stats.StatusConflicts++
				findings = append(findings, model.Finding{
					Severity: "info",
					Code:     "status_conflict",
					Origin:   e.Origin,
					Detail:   fmt.Sprintf("%s %s:%s (%s, prio %d) ignored in favor of %s:%s from %s (%s, prio %d)", key, t.Namespace, t.Value, e.Source, src.Priority, t.Namespace, cur.status, cur.origin, cur.source, cur.priority),
				})
			} else {
				return fmt.Errorf("status conflict with equal priority %d on %s for %q: %s (%s) vs %s (%s)",
					src.Priority, key, t.Namespace, e.Origin, t.Value, cur.origin, cur.status)
			}
		}
		return nil
	}

	// Sort merge entries canonically so equal-source / finding order is fully deterministic.
	mergeAll := make([]model.RuleEntry, 0, len(in.LocalEntries)+len(in.MergeEntries))
	mergeAll = append(mergeAll, in.LocalEntries...)
	mergeAll = append(mergeAll, in.MergeEntries...)
	sort.Slice(mergeAll, func(i, j int) bool {
		pi := in.Sources[mergeAll[i].Source].Priority
		pj := in.Sources[mergeAll[j].Source].Priority
		if pi != pj {
			return pi > pj
		}
		if mergeAll[i].Type != mergeAll[j].Type {
			return mergeAll[i].Type < mergeAll[j].Type
		}
		if mergeAll[i].Value != mergeAll[j].Value {
			return mergeAll[i].Value < mergeAll[j].Value
		}
		return mergeAll[i].Origin < mergeAll[j].Origin
	})
	for _, e := range mergeAll {
		if err := applyEntry(e, true); err != nil {
			return nil, err
		}
	}

	tagOnly := append([]model.RuleEntry(nil), in.TagOnlyEntries...)
	sort.Slice(tagOnly, func(i, j int) bool {
		pi := in.Sources[tagOnly[i].Source].Priority
		pj := in.Sources[tagOnly[j].Source].Priority
		if pi != pj {
			return pi > pj
		}
		if tagOnly[i].Type != tagOnly[j].Type {
			return tagOnly[i].Type < tagOnly[j].Type
		}
		if tagOnly[i].Value != tagOnly[j].Value {
			return tagOnly[i].Value < tagOnly[j].Value
		}
		return tagOnly[i].Origin < tagOnly[j].Origin
	})
	for _, e := range tagOnly {
		if err := applyEntry(e, false); err != nil {
			return nil, err
		}
	}

	// Non-exclusive downward inheritance: svc:* and cat:* flow from parent suffix rules
	// to more specific suffix/exact rules already in the pool, carrying contributing tag
	// sources so downstream view license attribution stays complete. region:status never inherits.
	type inheritedTag struct {
		tag     model.Tag
		sources []string
	}
	suffixInheritable := make(map[string][]inheritedTag)
	for _, item := range pool {
		if item.ruleType != model.TypeSuffix || len(item.tagSources) == 0 {
			continue
		}
		var list []inheritedTag
		for t, srcSet := range item.tagSources {
			if !t.IsInheritable() {
				continue
			}
			srcs := make([]string, 0, len(srcSet))
			for s := range srcSet {
				srcs = append(srcs, s)
			}
			sort.Strings(srcs)
			list = append(list, inheritedTag{tag: t, sources: srcs})
		}
		if len(list) > 0 {
			sort.Slice(list, func(i, j int) bool {
				return list[i].tag.String() < list[j].tag.String()
			})
			suffixInheritable[item.value] = list
		}
	}
	for _, item := range pool {
		if item.ruleType != model.TypeSuffix && item.ruleType != model.TypeExact {
			continue
		}
		for _, parent := range normalize.ParentSuffixes(item.value) {
			parentTags, ok := suffixInheritable[parent]
			if !ok {
				continue
			}
			for _, it := range parentTags {
				if _, exists := item.tags[it.tag]; !exists {
					item.tags[it.tag] = struct{}{}
					stats.InheritedTags++
					for _, s := range it.sources {
						item.sources[s] = struct{}{}
					}
				}
			}
		}
	}

	// Materialize immutable effective pool sorted canonically.
	effective := make([]model.EffectiveRule, 0, len(pool))
	for _, item := range pool {
		tags := make([]model.Tag, 0, len(item.tags)+len(item.exclusive))
		for t := range item.tags {
			tags = append(tags, t)
		}
		for ns, st := range item.exclusive {
			tags = append(tags, model.Tag{
				Kind:      model.TagStatus,
				Namespace: ns,
				Value:     st.status,
			})
		}
		normalize.SortTags(tags)

		sources := make([]string, 0, len(item.sources))
		for s := range item.sources {
			sources = append(sources, s)
		}
		sort.Strings(sources)

		effective = append(effective, model.EffectiveRule{
			Type:    item.ruleType,
			Value:   item.value,
			Tags:    tags,
			Sources: sources,
		})
	}
	sort.Slice(effective, func(i, j int) bool {
		if effective[i].Type != effective[j].Type {
			return effective[i].Type < effective[j].Type
		}
		return effective[i].Value < effective[j].Value
	})
	stats.PoolRules = len(effective)

	views := append([]model.View(nil), in.Views...)
	sort.Slice(views, func(i, j int) bool {
		return views[i].Name < views[j].Name
	})

	rulesets := make([]model.Ruleset, 0, len(views))
	byName := make(map[string]model.Ruleset, len(views))
	for _, v := range views {
		var matched []model.EffectiveRule
		for _, r := range effective {
			if v.Matches(r) {
				matched = append(matched, r)
			}
		}
		rs, sub, cidrsMerged := buildRuleset(v.Name, matched, in.Sources)
		stats.Subsumed += len(sub)
		stats.CIDRMerged += cidrsMerged
		for _, s := range sub {
			findings = append(findings, model.Finding{
				Severity: "info",
				Code:     "subsumed",
				Origin:   "view:" + v.Name,
				Detail:   s,
			})
		}
		rulesets = append(rulesets, rs)
		byName[v.Name] = rs
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Code != findings[j].Code {
			return findings[i].Code < findings[j].Code
		}
		if findings[i].Origin != findings[j].Origin {
			return findings[i].Origin < findings[j].Origin
		}
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity < findings[j].Severity
		}
		return findings[i].Detail < findings[j].Detail
	})

	return &model.Snapshot{
		Rulesets: rulesets,
		ByName:   byName,
		Findings: findings,
		Stats:    stats,
	}, nil
}

func buildRuleset(name string, rules []model.EffectiveRule, sourceDefs map[string]model.Source) (model.Ruleset, []string, int) {
	var suffixes, exacts []string
	var prefixes []netip.Prefix
	srcSet := make(map[string]struct{})

	for _, r := range rules {
		for _, s := range r.Sources {
			srcSet[s] = struct{}{}
		}
		switch r.Type {
		case model.TypeSuffix:
			suffixes = append(suffixes, r.Value)
		case model.TypeExact:
			exacts = append(exacts, r.Value)
		case model.TypeIP:
			if p, err := netip.ParsePrefix(r.Value); err == nil {
				prefixes = append(prefixes, p)
			}
		}
	}

	outSuffix, outExact, subsumed := normalize.DeduplicateDomains(suffixes, exacts)
	v4, v6, mergedCount := normalize.MergePrefixes(prefixes)

	sources := make([]string, 0, len(srcSet))
	licSet := make(map[string]model.LicenseInfo)
	for s := range srcSet {
		sources = append(sources, s)
		if def, ok := sourceDefs[s]; ok && def.License != "" {
			key := def.License + "|" + def.Name
			licSet[key] = model.LicenseInfo{
				License:    def.License,
				LicenseURL: def.LicenseURL,
				Homepage:   def.Homepage,
				Source:     def.Name,
			}
		}
	}
	sort.Strings(sources)

	licenses := make([]model.LicenseInfo, 0, len(licSet))
	for _, li := range licSet {
		licenses = append(licenses, li)
	}
	sort.Slice(licenses, func(i, j int) bool {
		if licenses[i].License != licenses[j].License {
			return licenses[i].License < licenses[j].License
		}
		return licenses[i].Source < licenses[j].Source
	})

	return model.Ruleset{
		Name:     name,
		Suffixes: outSuffix,
		Exacts:   outExact,
		IPv4:     v4,
		IPv6:     v6,
		Sources:  sources,
		Licenses: licenses,
	}, subsumed, mergedCount
}
