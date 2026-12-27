package pipeline

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dodotop/route-rules/internal/model"
)

func testSources() map[string]model.Source {
	return map[string]model.Source{
		"manual":  {Name: "manual", Priority: 100},
		"acl4ssr": {Name: "acl4ssr", Priority: 40, License: "CC-BY-SA-4.0", LicenseURL: "https://creativecommons.org/licenses/by-sa/4.0/"},
		"gfwlist": {Name: "gfwlist", Priority: 10, License: "LGPL-2.1", LicenseURL: "https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt"},
	}
}

func tag(kind model.TagKind, ns, val string) model.Tag {
	return model.Tag{Kind: kind, Namespace: ns, Value: val}
}

func TestMergeUnionConflictAndInheritance(t *testing.T) {
	views := []model.View{
		{Name: "gfw", All: []model.TagPattern{{Exact: tag(model.TagStatus, "gfw", "blocked")}}},
		{Name: "unban", All: []model.TagPattern{{Exact: tag(model.TagStatus, "gfw", "unban")}}},
		{Name: "cn", All: []model.TagPattern{{Exact: tag(model.TagGeo, "geo", "cn")}}},
		{Name: "google", All: []model.TagPattern{{Exact: tag(model.TagService, "svc", "google")}}},
		{Name: "telegram", All: []model.TagPattern{{Exact: tag(model.TagService, "svc", "telegram")}}},
		{Name: "ai", Any: []model.TagPattern{{Exact: tag(model.TagService, "svc", "openai")}, {Exact: tag(model.TagCategory, "cat", "ai")}}},
		{Name: "uncategorized", All: []model.TagPattern{{Exact: tag(model.TagStatus, "gfw", "blocked")}}, Not: []model.TagPattern{{Wildcard: true, Prefix: "svc:"}}},
	}

	local := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "google.com", Tags: []model.Tag{tag(model.TagStatus, "gfw", "blocked"), tag(model.TagService, "svc", "google")}, Source: "manual", Origin: "local:1"},
		{Type: model.TypeSuffix, Value: "cn", Tags: []model.Tag{tag(model.TagGeo, "geo", "cn")}, Source: "manual", Origin: "local:2"},
	}
	merge := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "google.com", Tags: []model.Tag{tag(model.TagStatus, "gfw", "unban")}, Source: "gfwlist", Origin: "gfwlist:1"},
		{Type: model.TypeSuffix, Value: "fonts.google.com", Tags: []model.Tag{tag(model.TagStatus, "gfw", "unban")}, Source: "gfwlist", Origin: "gfwlist:2"},
		{Type: model.TypeSuffix, Value: "t.me", Tags: []model.Tag{tag(model.TagStatus, "gfw", "blocked")}, Source: "gfwlist", Origin: "gfwlist:3"},
		{Type: model.TypeSuffix, Value: "t.me", Tags: []model.Tag{tag(model.TagService, "svc", "telegram")}, Source: "acl4ssr", Origin: "Telegram.list:1"},
		{Type: model.TypeSuffix, Value: "tail.example", Tags: []model.Tag{tag(model.TagStatus, "gfw", "blocked")}, Source: "gfwlist", Origin: "gfwlist:4"},
	}
	tagOnly := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "tail.example", Tags: []model.Tag{tag(model.TagCategory, "cat", "ai")}, Source: "acl4ssr", Origin: "tag.list:1"},
		{Type: model.TypeSuffix, Value: "ghost.example", Tags: []model.Tag{tag(model.TagService, "svc", "ghost")}, Source: "acl4ssr", Origin: "tag.list:2"},
	}

	snap, err := Build(Input{
		Sources:        testSources(),
		Views:          views,
		LocalEntries:   local,
		MergeEntries:   merge,
		TagOnlyEntries: tagOnly,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	// Exclusive conflict resolved by priority: manual gfw:blocked beats gfwlist gfw:unban on google.com
	if snap.Stats.StatusConflicts != 1 {
		t.Fatalf("expected 1 status conflict, got %d", snap.Stats.StatusConflicts)
	}
	// Non-exclusive downward inheritance: fonts.google.com inherits svc:google, NOT gfw:blocked
	if !reflect.DeepEqual(snap.ByName["unban"].Suffixes, []string{"fonts.google.com"}) {
		t.Fatalf("unexpected unban suffixes: %v", snap.ByName["unban"].Suffixes)
	}
	if !reflect.DeepEqual(snap.ByName["google"].Suffixes, []string{"google.com"}) {
		t.Fatalf("expected fonts.google.com subsumed under google.com inside google view, got %v", snap.ByName["google"].Suffixes)
	}
	if !reflect.DeepEqual(snap.ByName["cn"].Suffixes, []string{"cn"}) || len(snap.ByName["cn"].Licenses) != 0 {
		t.Fatalf("unexpected cn view: %+v", snap.ByName["cn"])
	}
	// Multi-source union + dual license attribution on telegram (gfwlist + acl4ssr)
	tg := snap.ByName["telegram"]
	if !reflect.DeepEqual(tg.Sources, []string{"acl4ssr", "gfwlist"}) {
		t.Fatalf("expected telegram sources [acl4ssr gfwlist], got %v", tg.Sources)
	}
	if len(tg.Licenses) != 2 {
		t.Fatalf("expected 2 licenses (CC-BY-SA-4.0 + LGPL-2.1) on telegram, got %+v", tg.Licenses)
	}
	// tag-only stamped cat:ai onto existing tail.example and did NOT insert ghost.example
	if !reflect.DeepEqual(snap.ByName["ai"].Suffixes, []string{"tail.example"}) {
		t.Fatalf("unexpected ai suffixes: %v", snap.ByName["ai"].Suffixes)
	}
	if snap.Stats.TagOnlyStamped != 1 || snap.Stats.TagOnlyIgnored != 1 {
		t.Fatalf("expected tagOnly stamped=1 ignored=1, got %+v", snap.Stats)
	}
	if snap.Stats.PoolRules != 5 {
		t.Fatalf("tag-only inserted unexpected rule; pool=%d, want 5", snap.Stats.PoolRules)
	}
	if !reflect.DeepEqual(snap.ByName["uncategorized"].Suffixes, []string{"tail.example"}) {
		t.Fatalf("unexpected uncategorized suffixes: %v", snap.ByName["uncategorized"].Suffixes)
	}
}

func TestEqualPriorityStatusConflictFailsFast(t *testing.T) {
	sources := map[string]model.Source{
		"manual": {Name: "manual", Priority: 100},
	}
	entries := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "example.com", Tags: []model.Tag{tag(model.TagStatus, "gfw", "blocked")}, Source: "manual", Origin: "a:1"},
		{Type: model.TypeSuffix, Value: "example.com", Tags: []model.Tag{tag(model.TagStatus, "gfw", "unban")}, Source: "manual", Origin: "b:1"},
	}
	_, err := Build(Input{
		Sources:      sources,
		LocalEntries: entries,
	})
	if err == nil || !strings.Contains(err.Error(), "equal priority") {
		t.Fatalf("expected equal priority conflict error, got %v", err)
	}
}

func TestInheritedTagPropagatesLicenseAttribution(t *testing.T) {
	views := []model.View{
		{
			Name: "unban-foo",
			All: []model.TagPattern{
				{Exact: tag(model.TagStatus, "gfw", "unban")},
				{Exact: tag(model.TagService, "svc", "foo")},
			},
		},
	}
	local := []model.RuleEntry{
		{Type: model.TypeExact, Value: "sub.foo.example", Tags: []model.Tag{tag(model.TagStatus, "gfw", "unban")}, Source: "manual", Origin: "local:1"},
	}
	merge := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "foo.example", Tags: []model.Tag{tag(model.TagService, "svc", "foo")}, Source: "acl4ssr", Origin: "acl4ssr:1"},
	}
	snap, err := Build(Input{
		Sources:      testSources(),
		Views:        views,
		LocalEntries: local,
		MergeEntries: merge,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	rs := snap.ByName["unban-foo"]
	if !reflect.DeepEqual(rs.Exacts, []string{"sub.foo.example"}) {
		t.Fatalf("expected child rule only in unban-foo, got %+v", rs)
	}
	if !reflect.DeepEqual(rs.Sources, []string{"acl4ssr", "manual"}) {
		t.Fatalf("expected inherited source acl4ssr propagated to unban-foo, got %v", rs.Sources)
	}
	if len(rs.Licenses) != 1 || rs.Licenses[0].License != "CC-BY-SA-4.0" {
		t.Fatalf("expected CC-BY-SA-4.0 attribution on unban-foo, got %+v", rs.Licenses)
	}
}

func TestGeoTagDoesNotInheritDownward(t *testing.T) {
	views := []model.View{
		{Name: "cn", All: []model.TagPattern{{Exact: tag(model.TagGeo, "geo", "cn")}}},
		{Name: "gfw", All: []model.TagPattern{{Exact: tag(model.TagStatus, "gfw", "blocked")}}},
	}
	local := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "example.cn", Tags: []model.Tag{tag(model.TagGeo, "geo", "cn")}, Source: "manual", Origin: "local:1"},
		{Type: model.TypeExact, Value: "sub.example.cn", Tags: []model.Tag{tag(model.TagStatus, "gfw", "blocked")}, Source: "gfwlist", Origin: "gfwlist:1"},
	}
	snap, err := Build(Input{
		Sources:      testSources(),
		Views:        views,
		LocalEntries: local,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if !reflect.DeepEqual(snap.ByName["cn"].Suffixes, []string{"example.cn"}) || len(snap.ByName["cn"].Exacts) != 0 {
		t.Fatalf("geo:cn must not inherit onto child rule: %+v", snap.ByName["cn"])
	}
	if !reflect.DeepEqual(snap.ByName["gfw"].Exacts, []string{"sub.example.cn"}) {
		t.Fatalf("unexpected gfw view: %+v", snap.ByName["gfw"])
	}
}

func TestRegionCCTLDDoesNotInheritToSubdomains(t *testing.T) {
	views := []model.View{
		{Name: "regions", All: []model.TagPattern{{Exact: tag(model.TagCategory, "cat", "regions")}}},
		{Name: "gfw", All: []model.TagPattern{{Exact: tag(model.TagStatus, "gfw", "blocked")}}},
	}
	local := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "jp", Tags: []model.Tag{tag(model.TagCategory, "cat", "regions")}, Source: "manual", Origin: "local:1"},
	}
	merge := []model.RuleEntry{
		{Type: model.TypeSuffix, Value: "amazon.co.jp", Tags: []model.Tag{tag(model.TagStatus, "gfw", "blocked")}, Source: "gfwlist", Origin: "gfwlist:1"},
	}
	snap, err := Build(Input{
		Sources:      testSources(),
		Views:        views,
		LocalEntries: local,
		MergeEntries: merge,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	reg := snap.ByName["regions"]
	if !reflect.DeepEqual(reg.Suffixes, []string{"jp"}) || !reflect.DeepEqual(reg.Sources, []string{"manual"}) || len(reg.Licenses) != 0 {
		t.Fatalf("regions view polluted or tainted: %+v", reg)
	}
	if !reflect.DeepEqual(snap.ByName["gfw"].Suffixes, []string{"amazon.co.jp"}) {
		t.Fatalf("gfw unexpectedly altered: %+v", snap.ByName["gfw"])
	}
}
