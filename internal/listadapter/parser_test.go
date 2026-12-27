package listadapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dodotop/route-rules/internal/model"
)

func TestParseMergeAndExcludeAndUnsupported(t *testing.T) {
	src := strings.Join([]string{
		"# comment",
		"; semicolon comment",
		"DOMAIN-KEYWORD,telegram",
		"USER-AGENT,Telegram*",
		"URL-REGEX,^https://example\\.com",
		"DOMAIN-SUFFIX,acl4.ssr",
		"DOMAIN-SUFFIX,sub.acl4.ssr",
		"DOMAIN-SUFFIX,t.me",
		"DOMAIN,api.example.org",
		"IP-CIDR,192.0.2.0/24,no-resolve",
		"IP-CIDR6,2001:db8::/32,no-resolve",
		"IP-CIDR,192.0.2.5/24,no-resolve",
		"IP-CIDR,2001:db8::/32,no-resolve",
	}, "\n")

	tags := []model.Tag{{Kind: model.TagService, Namespace: "svc", Value: "telegram"}}
	res, err := Parse(strings.NewReader(src), Options{
		SourceName: "acl4ssr",
		OriginName: "test.list",
		Mode:       model.ModeMerge,
		Tags:       tags,
		Exclude:    []string{"acl4.ssr"},
	})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.MergeEntries) != 4 || len(res.TagOnlyEntries) != 0 {
		t.Fatalf("expected 4 merge entries and 0 tag-only, got %d / %d", len(res.MergeEntries), len(res.TagOnlyEntries))
	}
	if res.Stats.ListRulesExcluded != 2 {
		t.Fatalf("expected 2 excluded (acl4.ssr + sub.acl4.ssr), got %d", res.Stats.ListRulesExcluded)
	}
	if res.Stats.ListRulesSkipped != 5 {
		t.Fatalf("expected 5 skipped (3 unsupported + 2 invalid CIDR), got %d", res.Stats.ListRulesSkipped)
	}
}

func TestParseTagOnlyMode(t *testing.T) {
	res, err := Parse(strings.NewReader("DOMAIN-SUFFIX,example.com\n"), Options{
		SourceName: "curated",
		OriginName: "tag.list",
		Mode:       model.ModeTagOnly,
		Tags:       []model.Tag{{Kind: model.TagCategory, Namespace: "cat", Value: "news"}},
	})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.MergeEntries) != 0 || len(res.TagOnlyEntries) != 1 {
		t.Fatalf("expected 0 merge and 1 tag-only entry, got %d / %d", len(res.MergeEntries), len(res.TagOnlyEntries))
	}
}

func TestExcludeExactCCTLDOnly(t *testing.T) {
	src := "DOMAIN-SUFFIX,eu\nDOMAIN-SUFFIX,blogspot.eu\nDOMAIN-SUFFIX,jp\nDOMAIN-SUFFIX,amazon.co.jp\n"
	res, err := Parse(strings.NewReader(src), Options{
		SourceName: "acl4ssr",
		OriginName: "cctld.list",
		Mode:       model.ModeMerge,
		Tags:       []model.Tag{{Kind: model.TagCategory, Namespace: "cat", Value: "proxy"}},
		Exclude:    []string{"eu", "jp"},
	})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if res.Stats.ListRulesExcluded != 2 || len(res.MergeEntries) != 2 {
		t.Fatalf("expected 2 excluded and 2 kept, got excluded=%d kept=%v", res.Stats.ListRulesExcluded, res.MergeEntries)
	}
	if res.MergeEntries[0].Value != "blogspot.eu" || res.MergeEntries[1].Value != "amazon.co.jp" {
		t.Fatalf("unexpected kept entries: %v", res.MergeEntries)
	}
}

func TestExcludeCIDRContainment(t *testing.T) {
	src := "IP-CIDR,192.0.2.10/32,no-resolve\nIP-CIDR,192.0.2.128/25,no-resolve\nIP-CIDR,198.51.100.1/32,no-resolve\n"
	res, err := Parse(strings.NewReader(src), Options{
		SourceName: "curated",
		OriginName: "cidr.list",
		Mode:       model.ModeMerge,
		Tags:       []model.Tag{{Kind: model.TagService, Namespace: "svc", Value: "net"}},
		Exclude:    []string{"192.0.2.0/24"},
	})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if res.Stats.ListRulesExcluded != 2 || len(res.MergeEntries) != 1 || res.MergeEntries[0].Value != "198.51.100.1/32" {
		t.Fatalf("unexpected CIDR exclude result: excluded=%d kept=%v", res.Stats.ListRulesExcluded, res.MergeEntries)
	}
}

func TestParseStrictModeFailsFast(t *testing.T) {
	tags := []model.Tag{{Kind: model.TagService, Namespace: "svc", Value: "local"}}
	bads := []struct {
		name string
		line string
		want string
	}{
		{"keyword", "DOMAIN-KEYWORD,google\n", "unsupported rule directive"},
		{"user-agent", "USER-AGENT,Foo*\n", "unsupported rule directive"},
		{"url-regex", "URL-REGEX,^https://example\\.com\n", "unsupported rule directive"},
		{"uppercase domain", "DOMAIN-SUFFIX,Example.com\n", "lowercase ASCII"},
		{"brand tld goog", "DOMAIN-SUFFIX,goog\n", "2-letter lowercase ccTLD"},
		{"brand tld gle", "DOMAIN-SUFFIX,gle\n", "2-letter lowercase ccTLD"},
		{"brand tld google", "DOMAIN-SUFFIX,google\n", "2-letter lowercase ccTLD"},
		{"single-label exact", "DOMAIN,cn\n", "at least one dot"},
		{"non-canonical cidr", "IP-CIDR,192.0.2.5/24,no-resolve\n", "non-canonical"},
		{"wrong family", "IP-CIDR,2001:db8::/32,no-resolve\n", "requires IPv4"},
		{"bad syntax", "GARBAGE\n", "invalid list rule"},
	}
	for _, tc := range bads {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.line), Options{
				SourceName: "manual",
				OriginName: "local.list",
				Mode:       model.ModeMerge,
				Strict:     true,
				Tags:       tags,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %q: expected error containing %q, got %v", tc.name, tc.want, err)
			}
		})
	}
}

func TestParseCIDRFormat(t *testing.T) {
	src := "# china ipv4 & ipv6\n\n1.1.8.0/24\n2001:250::/30\n192.0.2.1\nbad-line\n192.0.2.5/24\n"
	res, err := Parse(strings.NewReader(src), Options{
		SourceName: "china-operator-ip",
		OriginName: "china.txt",
		Format:     "cidr",
		Mode:       model.ModeMerge,
		Tags:       []model.Tag{{Kind: model.TagGeo, Namespace: "geo", Value: "cn"}},
	})
	if err != nil {
		t.Fatalf("Parse cidr failed: %v", err)
	}
	if len(res.MergeEntries) != 3 || res.Stats.ListRulesSkipped != 2 {
		t.Fatalf("expected 3 accepted and 2 skipped, got %d / %d", len(res.MergeEntries), res.Stats.ListRulesSkipped)
	}

	if _, err := Parse(strings.NewReader("192.0.2.5/24\n"), Options{
		SourceName: "local",
		OriginName: "local.txt",
		Format:     "cidr",
		Mode:       model.ModeMerge,
		Strict:     true,
		Tags:       []model.Tag{{Kind: model.TagGeo, Namespace: "geo", Value: "cn"}},
	}); err == nil {
		t.Fatalf("expected strict cidr error on non-canonical CIDR")
	}
}

func TestParseDLCFormat(t *testing.T) {
	src := strings.Join([]string{
		"# comment",
		"openai.com # inline comment",
		"full:openaiapi-site.azureedge.net",
		"domain:chat.com",
		"regexp:^chatgpt-.*\\.azure\\.com$",
		"include:other-list",
		"full:o207216.ingest.sentry.io @ads @telemetry",
		"full:http-intake.logs.us5.datadoghq.com @telemetry",
		"chatgpt.livekit.cloud",
		"host.livekit.cloud",
		"turn.livekit.cloud",
	}, "\n")
	res, err := Parse(strings.NewReader(src), Options{
		SourceName: "v2fly-dlc",
		OriginName: "openai",
		Format:     "dlc",
		Mode:       model.ModeMerge,
		Tags: []model.Tag{
			{Kind: model.TagService, Namespace: "svc", Value: "openai"},
			{Kind: model.TagCategory, Namespace: "cat", Value: "ai"},
		},
		Exclude: []string{"livekit.cloud"},
	})
	if err != nil {
		t.Fatalf("Parse dlc failed: %v", err)
	}
	if len(res.MergeEntries) != 3 {
		t.Fatalf("expected 3 accepted DLC entries, got %d: %+v", len(res.MergeEntries), res.MergeEntries)
	}
	if res.MergeEntries[0].Type != model.TypeSuffix || res.MergeEntries[0].Value != "openai.com" {
		t.Fatalf("unexpected entry[0]: %+v", res.MergeEntries[0])
	}
	if res.MergeEntries[1].Type != model.TypeExact || res.MergeEntries[1].Value != "openaiapi-site.azureedge.net" {
		t.Fatalf("unexpected entry[1]: %+v", res.MergeEntries[1])
	}
	if res.MergeEntries[2].Type != model.TypeSuffix || res.MergeEntries[2].Value != "chat.com" {
		t.Fatalf("unexpected entry[2]: %+v", res.MergeEntries[2])
	}
	if res.Stats.ListRulesSkipped != 4 {
		t.Fatalf("expected 4 skipped (regexp, include, 2 attr-filtered), got %d", res.Stats.ListRulesSkipped)
	}
	if res.Stats.ListRulesExcluded != 3 {
		t.Fatalf("expected 3 excluded livekit entries, got %d", res.Stats.ListRulesExcluded)
	}
}

func TestParseDLCAttrFilters(t *testing.T) {
	src := strings.Join([]string{
		"google.com",
		"google.cn @cn",
		"full:adservice.google.com @cn",
		"full:ads.google.cn @ads @cn",
		"include:other",
	}, "\n")
	tags := []model.Tag{{Kind: model.TagService, Namespace: "svc", Value: "google"}}

	incRes, err := Parse(strings.NewReader(src), Options{
		SourceName:   "v2fly-dlc",
		OriginName:   "google",
		Format:       "dlc",
		Mode:         model.ModeMerge,
		Tags:         tags,
		IncludeAttrs: []string{"@cn"},
	})
	if err != nil {
		t.Fatalf("Parse include_attrs failed: %v", err)
	}
	if len(incRes.MergeEntries) != 2 || incRes.MergeEntries[0].Value != "google.cn" || incRes.MergeEntries[1].Value != "adservice.google.com" {
		t.Fatalf("unexpected include_attrs result: %+v", incRes.MergeEntries)
	}
	if incRes.Stats.ListRulesSkipped != 3 {
		t.Fatalf("expected 3 skipped (plain, @ads+@cn, include:), got %d", incRes.Stats.ListRulesSkipped)
	}

	excRes, err := Parse(strings.NewReader(src), Options{
		SourceName:   "v2fly-dlc",
		OriginName:   "google",
		Format:       "dlc",
		Mode:         model.ModeMerge,
		Tags:         tags,
		ExcludeAttrs: []string{"@cn"},
	})
	if err != nil {
		t.Fatalf("Parse exclude_attrs failed: %v", err)
	}
	if len(excRes.MergeEntries) != 1 || excRes.MergeEntries[0].Value != "google.com" {
		t.Fatalf("unexpected exclude_attrs result: %+v", excRes.MergeEntries)
	}
	if excRes.Stats.ListRulesSkipped != 4 {
		t.Fatalf("expected 4 skipped, got %d", excRes.Stats.ListRulesSkipped)
	}
}

func TestParseDomainFormat(t *testing.T) {
	src := strings.Join([]string{
		"# comment",
		"+.openai.com",
		"api.anthropic.com",
		"+.chatgpt.livekit.cloud",
		"*.example.com",
		"badlabel",
		"+.goog",
	}, "\n")
	res, err := Parse(strings.NewReader(src), Options{
		SourceName: "metacubex",
		OriginName: "ai.list",
		Format:     "domain",
		Mode:       model.ModeMerge,
		Tags:       []model.Tag{{Kind: model.TagCategory, Namespace: "cat", Value: "ai"}},
		Exclude:    []string{"livekit.cloud"},
	})
	if err != nil {
		t.Fatalf("Parse domain failed: %v", err)
	}
	if len(res.MergeEntries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(res.MergeEntries), res.MergeEntries)
	}
	if res.MergeEntries[0].Type != model.TypeSuffix || res.MergeEntries[0].Value != "openai.com" {
		t.Fatalf("unexpected entry[0]: %+v", res.MergeEntries[0])
	}
	if res.MergeEntries[1].Type != model.TypeExact || res.MergeEntries[1].Value != "api.anthropic.com" {
		t.Fatalf("unexpected entry[1]: %+v", res.MergeEntries[1])
	}
	if res.Stats.ListRulesExcluded != 1 || res.Stats.ListRulesSkipped != 3 {
		t.Fatalf("expected excluded=1 skipped=3, got excluded=%d skipped=%d", res.Stats.ListRulesExcluded, res.Stats.ListRulesSkipped)
	}
	if _, err := Parse(strings.NewReader("*.example.com\n"), Options{
		SourceName: "local",
		OriginName: "local.domain",
		Format:     "domain",
		Mode:       model.ModeMerge,
		Strict:     true,
		Tags:       []model.Tag{{Kind: model.TagCategory, Namespace: "cat", Value: "ai"}},
	}); err == nil {
		t.Fatalf("expected strict domain error on wildcard")
	}
}

func TestParseDLCExpandIncludes(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"root": strings.Join([]string{
			"direct.example.com",
			"include:tencent @-!cn",
			"include:google @cn",
			"include:ads-only @ads",
			"include:cycle-a",
		}, "\n"),
		"tencent": strings.Join([]string{
			"qq.com",
			"wechat.com",
			"wetv.vip @!cn",
			"full:wetv.qq.com @!cn",
			"ad.qq.com @ads",
			"include:tencent-sub",
		}, "\n"),
		"tencent-sub": "weixin.com\ntencent.com.hk @!cn\n",
		"google":      "google.com\ngoogle.cn @cn\n",
		"ads-only":    "bad.example.com\n",
		"cycle-a":     "a.example.com\ninclude:cycle-b\n",
		"cycle-b":     "b.example.com\ninclude:cycle-a\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	tags := []model.Tag{{Kind: model.TagGeo, Namespace: "geo", Value: "cn"}}
	res, err := ParseFile(filepath.Join(dir, "root"), Options{
		SourceName:     "v2fly-dlc",
		OriginName:     "tests/testdata/v2fly-dlc/root",
		Format:         "dlc",
		Mode:           model.ModeMerge,
		Tags:           tags,
		ExpandIncludes: true,
	})
	if err != nil {
		t.Fatalf("ParseFile ExpandIncludes failed: %v", err)
	}
	got := make(map[string]bool, len(res.MergeEntries))
	for _, e := range res.MergeEntries {
		got[e.Value] = true
	}
	for _, want := range []string{"direct.example.com", "qq.com", "wechat.com", "weixin.com", "google.cn", "a.example.com", "b.example.com"} {
		if !got[want] {
			t.Fatalf("missing expected domain %q in %+v", want, got)
		}
	}
	for _, drop := range []string{"wetv.vip", "wetv.qq.com", "tencent.com.hk", "ad.qq.com", "google.com", "bad.example.com"} {
		if got[drop] {
			t.Fatalf("unexpected domain %q leaked through attr filter: %+v", drop, got)
		}
	}

	// Default (ExpandIncludes: false) keeps include: skipped.
	flat, err := ParseFile(filepath.Join(dir, "root"), Options{
		SourceName: "v2fly-dlc",
		OriginName: "tests/testdata/v2fly-dlc/root",
		Format:     "dlc",
		Mode:       model.ModeMerge,
		Tags:       tags,
	})
	if err != nil || len(flat.MergeEntries) != 1 || flat.MergeEntries[0].Value != "direct.example.com" {
		t.Fatalf("expected single-layer result without ExpandIncludes, got %+v err=%v", flat.MergeEntries, err)
	}

	// Missing include fails fast.
	if err := os.WriteFile(filepath.Join(dir, "missing"), []byte("include:does-not-exist\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFile(filepath.Join(dir, "missing"), Options{
		SourceName:     "v2fly-dlc",
		OriginName:     "missing",
		Format:         "dlc",
		Mode:           model.ModeMerge,
		Tags:           tags,
		ExpandIncludes: true,
	}); err == nil || !strings.Contains(err.Error(), "does-not-exist") {
		t.Fatalf("expected missing include error, got %v", err)
	}

	// Traversal include fails fast.
	if err := os.WriteFile(filepath.Join(dir, "traversal"), []byte("include:../escape\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFile(filepath.Join(dir, "traversal"), Options{
		SourceName:     "v2fly-dlc",
		OriginName:     "traversal",
		Format:         "dlc",
		Mode:           model.ModeMerge,
		Tags:           tags,
		ExpandIncludes: true,
	}); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe include error, got %v", err)
	}
}
