package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
	"gopkg.in/yaml.v3"
)

type sourcesFile struct {
	Bundles map[string][]string `yaml:"bundles,omitempty"`
	Sources []model.Source      `yaml:"sources"`
}

func LoadSources(path string) (map[string]model.Source, []model.Source, []model.View, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read sources %s: %w", path, err)
	}
	var cfg sourcesFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, nil, nil, fmt.Errorf("parse sources %s: %w", path, err)
	}
	if err := dec.Decode(&yaml.Node{}); err != io.EOF {
		return nil, nil, nil, fmt.Errorf("parse sources %s: unexpected trailing YAML document", path)
	}
	list := cfg.Sources
	if len(list) == 0 {
		return nil, nil, nil, fmt.Errorf("sources %s must define at least one source", path)
	}
	byName := make(map[string]model.Source, len(list))
	priorities := make(map[int]string, len(list))
	for i, s := range list {
		if err := normalize.ValidateName(s.Name); err != nil {
			return nil, nil, nil, fmt.Errorf("sources %s entry %d: %w", path, i+1, err)
		}
		if s.Priority <= 0 {
			return nil, nil, nil, fmt.Errorf("sources %s entry %q: priority must be positive", path, s.Name)
		}
		if _, dup := byName[s.Name]; dup {
			return nil, nil, nil, fmt.Errorf("sources %s: duplicate source name %q", path, s.Name)
		}
		if prev, dup := priorities[s.Priority]; dup {
			return nil, nil, nil, fmt.Errorf("sources %s: duplicate priority %d shared by %q and %q", path, s.Priority, prev, s.Name)
		}
		if s.Adapter != "" && s.Adapter != "autoproxy" && s.Adapter != "list" {
			return nil, nil, nil, fmt.Errorf("sources %s entry %q: unsupported adapter %q (allowed: autoproxy, list)", path, s.Name, s.Adapter)
		}
		if (s.ArchiveURL != "") != (s.ArchiveDir != "") {
			return nil, nil, nil, fmt.Errorf("sources %s entry %q: archive_url and archive_dir must be set together", path, s.Name)
		}
		if s.ArchiveURL != "" {
			if s.Local {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q: local source must not set archive_url", path, s.Name)
			}
			cleanDir := filepath.Clean(s.ArchiveDir)
			if filepath.IsAbs(cleanDir) || cleanDir == "." || cleanDir == ".." || strings.HasPrefix(cleanDir, ".."+string(filepath.Separator)) {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q: unsafe archive_dir %q", path, s.Name, s.ArchiveDir)
			}
		}
		for j, lc := range s.Lists {
			if lc.Path == "" && lc.URL == "" {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: path or url is required", path, s.Name, j)
			}
			if lc.Format != "" && lc.Format != "list" && lc.Format != "cidr" && lc.Format != "dlc" && lc.Format != "domain" {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: invalid format %q (allowed: list, cidr, dlc, domain)", path, s.Name, j, lc.Format)
			}
			if lc.Mode != model.ModeMerge && lc.Mode != model.ModeTagOnly {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: invalid mode %q (allowed: merge, tag-only)", path, s.Name, j, lc.Mode)
			}
			if len(lc.Tags) == 0 {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: tags must not be empty", path, s.Name, j)
			}
			if _, err := normalize.ParseTagSlice(lc.Tags); err != nil {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: %w", path, s.Name, j, err)
			}
			for _, ex := range lc.Exclude {
				if _, err := normalize.NormalizeSuffix(ex, false); err != nil {
					if _, ipErr := normalize.NormalizeIP(ex); ipErr != nil {
						return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: invalid exclude %q", path, s.Name, j, ex)
					}
				}
			}
			if (len(lc.IncludeAttrs) > 0 || len(lc.ExcludeAttrs) > 0) && lc.Format != "dlc" {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: include_attrs/exclude_attrs require format \"dlc\"", path, s.Name, j)
			}
			if lc.ExpandIncludes && lc.Format != "dlc" {
				return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: expand_includes requires format \"dlc\"", path, s.Name, j)
			}
			for _, attr := range append(append([]string(nil), lc.IncludeAttrs...), lc.ExcludeAttrs...) {
				if len(attr) < 2 || attr[0] != '@' || strings.ContainsAny(attr, " \t\r\n") {
					return nil, nil, nil, fmt.Errorf("sources %s entry %q lists[%d]: invalid dlc attr filter %q", path, s.Name, j, attr)
				}
			}
		}
		byName[s.Name] = s
		priorities[s.Priority] = s.Name
	}
	views, err := deriveViews(path, list, cfg.Bundles)
	if err != nil {
		return nil, nil, nil, err
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Priority > list[j].Priority
	})
	return byName, list, views, nil
}

func tagViewName(t model.Tag) string {
	if t.Kind == model.TagStatus && t.Value == string(model.StatusBlocked) {
		return "gfw"
	}
	return t.Value
}

func deriveViews(path string, sources []model.Source, bundles map[string][]string) ([]model.View, error) {
	atomic := make(map[string]model.Tag)
	registerTag := func(t model.Tag) error {
		name := tagViewName(t)
		if prev, exists := atomic[name]; exists && prev != t {
			return fmt.Errorf("sources %s: view name %q collision between tags %q and %q", path, name, prev, t)
		}
		atomic[name] = t
		return nil
	}

	for _, s := range sources {
		if s.Adapter == "autoproxy" {
			if err := registerTag(model.Tag{Kind: model.TagStatus, Namespace: string(model.TagStatus), Value: string(model.StatusBlocked)}); err != nil {
				return nil, err
			}
			if err := registerTag(model.Tag{Kind: model.TagStatus, Namespace: string(model.TagStatus), Value: string(model.StatusUnban)}); err != nil {
				return nil, err
			}
		}
		for _, lc := range s.Lists {
			parsed, err := normalize.ParseTagSlice(lc.Tags)
			if err != nil {
				return nil, fmt.Errorf("sources %s source %q: %w", path, s.Name, err)
			}
			for _, t := range parsed {
				if err := registerTag(t); err != nil {
					return nil, err
				}
			}
		}
	}

	// Validate bundles: valid name, non-empty, no duplicates, no self-reference, known members, acyclic.
	bundleNames := make([]string, 0, len(bundles))
	for name, members := range bundles {
		if err := normalize.ValidateName(name); err != nil {
			return nil, fmt.Errorf("sources %s bundle %q: %w", path, name, err)
		}
		if len(members) == 0 {
			return nil, fmt.Errorf("sources %s bundle %q: members must not be empty", path, name)
		}
		seen := make(map[string]struct{}, len(members))
		for _, m := range members {
			if m == name {
				return nil, fmt.Errorf("sources %s bundle %q: self-reference is not allowed", path, name)
			}
			if _, dup := seen[m]; dup {
				return nil, fmt.Errorf("sources %s bundle %q: duplicate member %q", path, name, m)
			}
			_, isAtomic := atomic[m]
			_, isBundle := bundles[m]
			if !isAtomic && !isBundle {
				return nil, fmt.Errorf("sources %s bundle %q: unknown member %q", path, name, m)
			}
			seen[m] = struct{}{}
		}
		bundleNames = append(bundleNames, name)
	}
	sort.Strings(bundleNames)

	// Cycle check (0=unvisited, 1=visiting, 2=done).
	state := make(map[string]int, len(bundles))
	var visit func(name string) error
	visit = func(name string) error {
		switch state[name] {
		case 1:
			return fmt.Errorf("sources %s: bundle cycle involving %q", path, name)
		case 2:
			return nil
		}
		state[name] = 1
		for _, m := range bundles[name] {
			if _, isBundle := bundles[m]; isBundle {
				if err := visit(m); err != nil {
					return err
				}
			}
		}
		state[name] = 2
		return nil
	}
	for _, name := range bundleNames {
		if err := visit(name); err != nil {
			return nil, err
		}
	}

	var expand func(name string, out map[model.Tag]struct{})
	expand = func(name string, out map[model.Tag]struct{}) {
		if t, ok := atomic[name]; ok {
			out[t] = struct{}{}
		}
		if members, ok := bundles[name]; ok {
			for _, m := range members {
				expand(m, out)
			}
		}
	}

	allNames := make(map[string]struct{}, len(atomic)+len(bundles))
	for name := range atomic {
		allNames[name] = struct{}{}
	}
	for name := range bundles {
		allNames[name] = struct{}{}
	}
	names := make([]string, 0, len(allNames))
	for name := range allNames {
		names = append(names, name)
	}
	sort.Strings(names)

	views := make([]model.View, 0, len(names))
	for _, name := range names {
		if _, isBundle := bundles[name]; isBundle {
			tagSet := make(map[model.Tag]struct{})
			expand(name, tagSet)
			tags := make([]model.Tag, 0, len(tagSet))
			for t := range tagSet {
				tags = append(tags, t)
			}
			normalize.SortTags(tags)
			any := make([]model.TagPattern, 0, len(tags))
			for _, t := range tags {
				any = append(any, model.TagPattern{Raw: t.String(), Exact: t})
			}
			views = append(views, model.View{Name: name, Any: any})
			continue
		}
		t := atomic[name]
		views = append(views, model.View{
			Name: name,
			All:  []model.TagPattern{{Raw: t.String(), Exact: t}},
		})
	}
	return views, nil
}
