package autoproxy

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dodotop/route-rules/internal/model"
)

func TestParseFixture(t *testing.T) {
	res, err := ParseFile(filepath.Join("..", "..", "tests", "testdata", "gfwlist-sample.txt"), "gfwlist")
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	got := make(map[model.RuleKey]model.RuleEntry, len(res.Entries))
	for _, r := range res.Entries {
		got[r.Key()] = r
		if r.Value == "allow.example.com" {
			if len(r.Tags) != 1 || r.Tags[0].Kind != model.TagStatus || r.Tags[0].Value != string(model.StatusUnban) {
				t.Fatalf("expected [gfw:unban] for @@||allow.example.com, got %v", r.Tags)
			}
		} else if len(r.Tags) != 1 || r.Tags[0].Kind != model.TagStatus || r.Tags[0].Namespace != "gfw" || r.Tags[0].Value != string(model.StatusBlocked) {
			t.Fatalf("expected [gfw:blocked] on %v, got %v", r, r.Tags)
		}
	}

	wantPresent := []model.RuleKey{
		{Type: model.TypeSuffix, Value: "example.com"},
		{Type: model.TypeSuffix, Value: "example.org"},
		{Type: model.TypeSuffix, Value: "sub.azurewebsites.net"},
		{Type: model.TypeSuffix, Value: "allow.example.com"},
		{Type: model.TypeExact, Value: "addons.example.org"},
		{Type: model.TypeIP, Value: "198.51.100.7/32"},
		{Type: model.TypeIP, Value: "203.0.113.10/32"},
		{Type: model.TypeIP, Value: "2001:db8::42/128"},
		{Type: model.TypeExact, Value: "app.example.net"},
		{Type: model.TypeExact, Value: "tenant.github.io"},
		{Type: model.TypeExact, Value: "bare.example.net"},
		{Type: model.TypeIP, Value: "192.0.2.9/32"},
	}
	for _, k := range wantPresent {
		if _, ok := got[k]; !ok {
			t.Fatalf("missing expected rule %v (all: %v)", k, res.Entries)
		}
	}

	wantAbsent := []model.RuleKey{
		{Type: model.TypeSuffix, Value: "github.io"},
		{Type: model.TypeSuffix, Value: "wordpress.com"},
		{Type: model.TypeSuffix, Value: "blogspot.com"},
	}
	for _, k := range wantAbsent {
		if _, ok := got[k]; ok {
			t.Fatalf("unexpected rule %v present in parsed output", k)
		}
	}

	if res.Stats.GFWListSkippedRegex != 2 {
		t.Fatalf("expected 2 regex skipped (including @@ regex), got %d", res.Stats.GFWListSkippedRegex)
	}
	if res.Stats.GFWListExceptionAccepted != 1 {
		t.Fatalf("expected 1 exception accepted (@@||allow.example.com), got %d", res.Stats.GFWListExceptionAccepted)
	}
	if res.Stats.GFWListLoggedExcept != 0 {
		t.Fatalf("expected 0 unparsed exceptions logged, got %d", res.Stats.GFWListLoggedExcept)
	}
	if res.Stats.GFWListSkippedWild != 3 {
		t.Fatalf("expected 3 wildcards skipped, got %d", res.Stats.GFWListSkippedWild)
	}
	if res.Stats.GFWListSharedFlag != 3 {
		t.Fatalf("expected 3 shared hosting flags, got %d", res.Stats.GFWListSharedFlag)
	}
	if res.Stats.GFWListSkippedOther != 2 {
		t.Fatalf("expected 2 unsupported lines skipped, got %d", res.Stats.GFWListSkippedOther)
	}
}

func TestDomainAnchorSharedHostingAndIPMasks(t *testing.T) {
	input := strings.Join([]string{
		"||github.io",
		"||foo.github.io*",
		"||198.51.100.0/24",
		"||198.51.100.5/24",
		"||198.51.100.7/index.html",
		"||2001:db8::/32",
	}, "\n")
	res, err := Parse(strings.NewReader(input), "gfwlist")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	got := make(map[model.RuleKey]bool, len(res.Entries))
	for _, r := range res.Entries {
		got[r.Key()] = true
	}
	for _, want := range []model.RuleKey{
		{Type: model.TypeSuffix, Value: "github.io"},
		{Type: model.TypeIP, Value: "198.51.100.0/24"},
		{Type: model.TypeIP, Value: "198.51.100.7/32"},
		{Type: model.TypeIP, Value: "2001:db8::/32"},
	} {
		if !got[want] {
			t.Fatalf("missing expected rule %v (got %v)", want, res.Entries)
		}
	}
	if got[model.RuleKey{Type: model.TypeIP, Value: "198.51.100.5/32"}] || got[model.RuleKey{Type: model.TypeIP, Value: "198.51.100.0/32"}] {
		t.Fatalf("CIDR mask was silently truncated: %v", res.Entries)
	}
	if res.Stats.GFWListSharedFlag != 2 {
		t.Fatalf("expected 2 shared hosting flags, got %d: %v", res.Stats.GFWListSharedFlag, res.Findings)
	}
	if res.Stats.GFWListSkippedWild != 1 || res.Stats.GFWListSkippedOther != 1 || res.Stats.GFWListURLExtracted != 1 {
		t.Fatalf("unexpected stats: %+v", res.Stats)
	}
}
