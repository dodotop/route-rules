package compiler

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dodotop/route-rules/internal/model"
	"gopkg.in/yaml.v3"
)

func TestValidateSurgeList(t *testing.T) {
	dir := t.TempDir()
	validHeader := "# name: sample\n# format: surge-ruleset\n# rules: 4 (suffix=1, exact=1, ip=2)\n# repo: https://github.com/dodotop/route-rules\n"
	goodBody := "# body comment should be skipped\n\nDOMAIN-SUFFIX,example.com\nDOMAIN,www.foo.com\nIP-CIDR,192.0.2.0/24,no-resolve\nIP-CIDR6,2001:db8::/32,no-resolve\n"
	good := filepath.Join(dir, "good.list")
	if err := os.WriteFile(good, []byte(validHeader+goodBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSurgeList(good, "sample"); err != nil {
		t.Fatalf("expected valid surge list, got %v", err)
	}
	if err := ValidateSurgeList(good, "other"); err == nil {
		t.Fatalf("expected error on mismatched header name")
	}

	headerBads := []struct {
		name    string
		content string
	}{
		{"missing header", "DOMAIN-SUFFIX,example.com\n"},
		{"short header", "# name: sample\n# format: surge-ruleset\n"},
		{"bad name line", "# name: Sample\n# format: surge-ruleset\n# rules: 1 (suffix=1, exact=0, ip=0)\n# repo: https://github.com/dodotop/route-rules\nDOMAIN-SUFFIX,example.com\n"},
		{"bad format line", "# name: sample\n# format: clash\n# rules: 1 (suffix=1, exact=0, ip=0)\n# repo: https://github.com/dodotop/route-rules\nDOMAIN-SUFFIX,example.com\n"},
		{"bad rules sum", "# name: sample\n# format: surge-ruleset\n# rules: 9 (suffix=1, exact=0, ip=0)\n# repo: https://github.com/dodotop/route-rules\nDOMAIN-SUFFIX,example.com\n"},
		{"body count mismatch", "# name: sample\n# format: surge-ruleset\n# rules: 2 (suffix=2, exact=0, ip=0)\n# repo: https://github.com/dodotop/route-rules\nDOMAIN-SUFFIX,example.com\n"},
		{"bad repo line", "# name: sample\n# format: surge-ruleset\n# rules: 1 (suffix=1, exact=0, ip=0)\n# repo: https://example.com/other\nDOMAIN-SUFFIX,example.com\n"},
		{"extra timestamp header", "# name: sample\n# format: surge-ruleset\n# generated_at: 2026-12-27\n# repo: https://github.com/dodotop/route-rules\nDOMAIN-SUFFIX,example.com\n"},
	}
	for _, tc := range headerBads {
		p := filepath.Join(dir, "bad-header.list")
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateSurgeList(p, "sample"); err == nil {
			t.Fatalf("header case %q: expected validation error", tc.name)
		}
	}

	bodyBads := []string{
		"DOMAIN-KEYWORD,foo\n",
		"IP-CIDR,192.0.2.0/24\n",
		"IP-CIDR,2001:db8::/32,no-resolve\n",
		"IP-CIDR6,192.0.2.0/24,no-resolve\n",
		"IP-CIDR6,::ffff:192.0.2.0/120,no-resolve\n",
		"IP-CIDR,192.0.2.1/24,no-resolve\n",
		"DOMAIN-SUFFIX,Example.com\n",
		"DOMAIN,www.foo.com,extra\n",
	}
	for i, line := range bodyBads {
		hdr := "# name: sample\n# format: surge-ruleset\n# rules: 1 (suffix=1, exact=0, ip=0)\n# repo: https://github.com/dodotop/route-rules\n"
		if strings.HasPrefix(line, "DOMAIN,") {
			hdr = "# name: sample\n# format: surge-ruleset\n# rules: 1 (suffix=0, exact=1, ip=0)\n# repo: https://github.com/dodotop/route-rules\n"
		} else if strings.HasPrefix(line, "IP-CIDR") {
			hdr = "# name: sample\n# format: surge-ruleset\n# rules: 1 (suffix=0, exact=0, ip=1)\n# repo: https://github.com/dodotop/route-rules\n"
		}
		p := filepath.Join(dir, "bad.list")
		if err := os.WriteFile(p, []byte(hdr+line), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateSurgeList(p, "sample"); err == nil {
			t.Fatalf("body case %d: expected validation error for %q", i, line)
		}
	}
}

func TestRenderSurgeListHeader(t *testing.T) {
	rs := model.Ruleset{
		Name:     "alpha",
		Suffixes: []string{"example.com", "example.org"},
		Exacts:   []string{"only.example.net"},
		IPv4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		IPv6:     []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
	}
	got := RenderSurgeList(rs)
	want := strings.Join([]string{
		"# name: alpha",
		"# format: surge-ruleset",
		"# rules: 5 (suffix=2, exact=1, ip=2)",
		"# repo: https://github.com/dodotop/route-rules",
		"DOMAIN-SUFFIX,example.com",
		"DOMAIN-SUFFIX,example.org",
		"DOMAIN,only.example.net",
		"IP-CIDR,192.0.2.0/24,no-resolve",
		"IP-CIDR6,2001:db8::/32,no-resolve",
	}, "\n") + "\n"
	if got != want {
		t.Fatalf("RenderSurgeList mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderAndValidateMihomoYAML(t *testing.T) {
	dir := t.TempDir()
	rs := model.Ruleset{
		Name:     "alpha",
		Suffixes: []string{"example.com", "example.org"},
		Exacts:   []string{"only.example.net"},
		IPv4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		IPv6:     []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
	}

	domYAML := RenderMihomoDomainYAML(rs)
	wantDom := strings.Join([]string{
		"# name: alpha",
		"# format: mihomo-domain-yaml",
		"# rules: 3 (suffix=2, exact=1, ip=0)",
		"# repo: https://github.com/dodotop/route-rules",
		"payload:",
		"  - '+.example.com'",
		"  - '+.example.org'",
		"  - 'only.example.net'",
	}, "\n") + "\n"
	if domYAML != wantDom {
		t.Fatalf("RenderMihomoDomainYAML mismatch:\ngot:\n%s\nwant:\n%s", domYAML, wantDom)
	}
	domPath := filepath.Join(dir, "alpha-domain.yaml")
	if err := os.WriteFile(domPath, []byte(domYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMihomoYAML(domPath, "alpha", formatMihomoDomainYAML); err != nil {
		t.Fatalf("ValidateMihomoYAML domain failed: %v", err)
	}

	ipYAML := RenderMihomoIPYAML(rs)
	wantIP := strings.Join([]string{
		"# name: alpha",
		"# format: mihomo-ipcidr-yaml",
		"# rules: 2 (suffix=0, exact=0, ip=2)",
		"# repo: https://github.com/dodotop/route-rules",
		"payload:",
		"  - '192.0.2.0/24'",
		"  - '2001:db8::/32'",
	}, "\n") + "\n"
	if ipYAML != wantIP {
		t.Fatalf("RenderMihomoIPYAML mismatch:\ngot:\n%s\nwant:\n%s", ipYAML, wantIP)
	}
	ipPath := filepath.Join(dir, "alpha-ipcidr.yaml")
	if err := os.WriteFile(ipPath, []byte(ipYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMihomoYAML(ipPath, "alpha", formatMihomoIPCIDRYAML); err != nil {
		t.Fatalf("ValidateMihomoYAML ipcidr failed: %v", err)
	}

	badYAML := []struct {
		name    string
		format  string
		content string
	}{
		{"wrong format", formatMihomoDomainYAML, strings.Replace(domYAML, "mihomo-domain-yaml", "surge-ruleset", 1)},
		{"count mismatch", formatMihomoDomainYAML, strings.Replace(domYAML, "suffix=2", "suffix=1", 1)},
		{"overflow count", formatMihomoDomainYAML, "# name: alpha\n# format: mihomo-domain-yaml\n# rules: 99999999999999999999999 (suffix=99999999999999999999999, exact=0, ip=0)\n# repo: https://github.com/dodotop/route-rules\npayload:\n  - '+.example.com'\n"},
		{"ip in domain", formatMihomoDomainYAML, "# name: alpha\n# format: mihomo-domain-yaml\n# rules: 1 (suffix=0, exact=1, ip=0)\n# repo: https://github.com/dodotop/route-rules\npayload:\n  - '192.0.2.0/24'\n"},
		{"non-canonical cidr", formatMihomoIPCIDRYAML, "# name: alpha\n# format: mihomo-ipcidr-yaml\n# rules: 1 (suffix=0, exact=0, ip=1)\n# repo: https://github.com/dodotop/route-rules\npayload:\n  - '192.0.2.1/24'\n"},
		{"unknown yaml key", formatMihomoIPCIDRYAML, ipYAML + "extra: true\n"},
	}
	for _, tc := range badYAML {
		p := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateMihomoYAML(p, "alpha", tc.format); err == nil {
			t.Fatalf("yaml case %q: expected error", tc.name)
		}
	}
}

func TestValidateSingBoxJSON(t *testing.T) {
	dir := t.TempDir()
	rs := model.Ruleset{
		Name:     "alpha",
		Suffixes: []string{"example.com"},
		Exacts:   []string{"only.example.org"},
		IPv4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	data, err := RenderSingBoxJSON(rs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "#") {
		t.Fatalf("sing-box JSON must not contain # comment header")
	}
	good := filepath.Join(dir, "alpha.json")
	if err := os.WriteFile(good, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSingBoxJSON(good); err != nil {
		t.Fatalf("ValidateSingBoxJSON failed: %v", err)
	}

	bads := []struct {
		name    string
		content string
	}{
		{"comment header", "# name: alpha\n" + string(data)},
		{"bad version", `{"version": 1, "rules": [{"domain": ["a.example"]}]}`},
		{"unknown field", `{"version": 2, "extra": true, "rules": [{"domain": ["a.example"]}]}`},
		{"empty rules", `{"version": 2, "rules": [{}]}`},
		{"trailing garbage", string(data) + ` {}`},
	}
	for _, tc := range bads {
		p := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateSingBoxJSON(p); err == nil {
			t.Fatalf("json case %q: expected error", tc.name)
		}
	}
}

func TestBuildArtifactsDeterminismAndNotice(t *testing.T) {
	snap := &model.Snapshot{
		Rulesets: []model.Ruleset{
			{
				Name:     "alpha",
				Suffixes: []string{"example.com"},
				Exacts:   []string{"only.example.org"},
				IPv4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				IPv6:     []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
				Sources:  []string{"manual"},
			},
			{
				Name:     "telegram",
				Suffixes: []string{"t.me"},
				Sources:  []string{"acl4ssr", "gfwlist"},
				Licenses: []model.LicenseInfo{
					{License: "CC-BY-SA-4.0", LicenseURL: "https://creativecommons.org/licenses/by-sa/4.0/", Source: "acl4ssr"},
					{License: "LGPL-2.1", LicenseURL: "https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt", Source: "gfwlist"},
				},
			},
		},
		ByName: map[string]model.Ruleset{},
	}
	for _, rs := range snap.Rulesets {
		snap.ByName[rs.Name] = rs
	}

	out1 := filepath.Join(t.TempDir(), "dist1")
	out2 := filepath.Join(t.TempDir(), "dist2")
	r1, err := BuildArtifacts(snap, Options{OutDir: out1})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := BuildArtifacts(snap, Options{OutDir: out2})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r1.Artifacts, r2.Artifacts) {
		t.Fatalf("artifact digests differ between runs:\n%v\nvs\n%v", r1.Artifacts, r2.Artifacts)
	}
	for _, rel := range []string{
		"mihomo/domain/alpha.yaml",
		"mihomo/ipcidr/alpha.yaml",
		"sing-box/alpha.json",
		"mihomo/domain/telegram.yaml",
		"sing-box/telegram.json",
	} {
		if _, ok := r1.Artifacts[rel]; !ok {
			t.Fatalf("missing readable companion artifact %q in report.json", rel)
		}
	}
	if _, ok := r1.Artifacts["mihomo/ipcidr/telegram.yaml"]; ok {
		t.Fatalf("unexpected empty ipcidr yaml artifact for domain-only view")
	}
	if _, ok := r1.Artifacts["README.md"]; !ok {
		t.Fatalf("missing generated README.md digest in report.json")
	}
	for _, ex := range []string{"examples/surge.conf", "examples/mihomo.yaml", "examples/sing-box.json"} {
		if _, ok := r1.Artifacts[ex]; !ok {
			t.Fatalf("missing generated example %q digest in report.json", ex)
		}
	}
	if _, ok := r1.Artifacts["NOTICE"]; ok {
		t.Fatalf("unexpected NOTICE artifact in report.json")
	}
	if _, err := os.Stat(filepath.Join(out1, "NOTICE")); !os.IsNotExist(err) {
		t.Fatalf("expected no NOTICE file in output dir, got err=%v", err)
	}

	for _, unsafe := range []string{"", ".", "..", "/"} {
		if _, err := BuildArtifacts(snap, Options{OutDir: unsafe}); err == nil {
			t.Fatalf("expected error for unsafe OutDir %q", unsafe)
		}
	}
}

func TestRenderExamplesAndRulesReadme(t *testing.T) {
	snap := &model.Snapshot{
		Rulesets: []model.Ruleset{
			{Name: "direct"},
			{Name: "private", Suffixes: []string{"home.arpa"}, IPv4: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
			{Name: "openai", Suffixes: []string{"openai.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "anthropic", Suffixes: []string{"anthropic.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "gemini", Suffixes: []string{"gemini.google.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "ai", Suffixes: []string{"openai.com", "claude.ai"}, Exacts: []string{"api.example.com"}, Licenses: []model.LicenseInfo{{Source: "metacubex", License: "GPL-3.0"}, {Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "youtube", Suffixes: []string{"youtube.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "netflix", Suffixes: []string{"netflix.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "spotify", Suffixes: []string{"spotify.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "twitch", Suffixes: []string{"twitch.tv"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "disney", Suffixes: []string{"disneyplus.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "streaming", Suffixes: []string{"youtube.com", "netflix.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "facebook", Suffixes: []string{"facebook.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "instagram", Suffixes: []string{"instagram.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "whatsapp", Suffixes: []string{"whatsapp.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "meta", Suffixes: []string{"meta.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "github", Suffixes: []string{"github.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "onedrive", Suffixes: []string{"onedrive.live.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "microsoft", Suffixes: []string{"microsoft.com", "github.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "dev", Suffixes: []string{"github.com", "docker.com"}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "telegram", Suffixes: []string{"t.me"}, IPv4: []netip.Prefix{netip.MustParsePrefix("91.108.4.0/22")}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "google", Suffixes: []string{"google.com"}, IPv4: []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}, Licenses: []model.LicenseInfo{{Source: "v2fly-dlc", License: "MIT"}}},
			{Name: "cn", Suffixes: []string{"qq.com"}, IPv4: []netip.Prefix{netip.MustParsePrefix("1.1.8.0/24")}},
		},
	}

	// Surge example
	s1 := RenderSurgeExample(snap)
	s2 := RenderSurgeExample(snap)
	if s1 != s2 {
		t.Fatalf("RenderSurgeExample is not deterministic")
	}
	for _, forbidden := range []string{"generated_at", "timestamp", "LAN", "GEOIP", "GEOSITE"} {
		if strings.Contains(s1, forbidden) {
			t.Fatalf("unexpected token %q in surge.conf:\n%s", forbidden, s1)
		}
	}
	for _, want := range []string{
		"[Rule]",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/direct.list,DIRECT",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/private.list,DIRECT",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/openai.list,Openai",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/anthropic.list,Anthropic",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/gemini.list,Gemini",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/ai.list,Ai",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/youtube.list,Youtube\n# Optional atomic streaming views",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/netflix.list,Netflix",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/spotify.list,Spotify",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/twitch.list,Twitch",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/disney.list,Disney",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/streaming.list,Streaming",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/facebook.list,Facebook",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/instagram.list,Instagram",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/whatsapp.list,Whatsapp",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/meta.list,Meta",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/github.list,Github",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/dev.list,Dev",
		"# RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/onedrive.list,Onedrive",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/microsoft.list,Proxy",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/telegram.list,Telegram",
		"RULE-SET,https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/google.list,Google",
		"FINAL,Proxy,dns-failed",
	} {
		if !strings.Contains(s1, want) {
			t.Fatalf("missing %q in surge.conf:\n%s", want, s1)
		}
	}
	for _, line := range strings.Split(s1, "\n") {
		trim := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "# "))
		if strings.HasPrefix(trim, "RULE-SET,") || strings.HasPrefix(trim, "FINAL,") {
			parts := strings.Split(trim, ",")
			if len(parts) >= 2 {
				pol := parts[len(parts)-1]
				if pol == "dns-failed" && len(parts) >= 3 {
					pol = parts[len(parts)-2]
				}
				if pol == "PROXY" || pol == "AI" || pol == "DEV" {
					t.Fatalf("unexpected all-caps custom policy %q in surge.conf line %q", pol, line)
				}
			}
		}
	}
	if strings.Index(s1, "/surge/openai.list") >= strings.Index(s1, "/surge/ai.list") {
		t.Fatalf("expected openai before ai in surge.conf")
	}
	if strings.Index(s1, "/surge/youtube.list") >= strings.Index(s1, "/surge/netflix.list") || strings.Index(s1, "/surge/netflix.list") >= strings.Index(s1, "/surge/streaming.list") {
		t.Fatalf("expected youtube before netflix before streaming in surge.conf")
	}
	if strings.Index(s1, "/surge/github.list") >= strings.Index(s1, "/surge/dev.list") || strings.Index(s1, "/surge/dev.list") >= strings.Index(s1, "/surge/onedrive.list") || strings.Index(s1, "/surge/onedrive.list") >= strings.Index(s1, "/surge/microsoft.list") {
		t.Fatalf("expected github before dev before onedrive before microsoft in surge.conf")
	}

	// Mihomo example: parses as YAML, only real ipcidr providers, ,no-resolve on ipcidr rules.
	m1 := RenderMihomoExample(snap)
	m2 := RenderMihomoExample(snap)
	if m1 != m2 {
		t.Fatalf("RenderMihomoExample is not deterministic")
	}
	var parsedMihomo struct {
		RuleProviders map[string]struct {
			Type     string `yaml:"type"`
			Behavior string `yaml:"behavior"`
			Format   string `yaml:"format"`
			URL      string `yaml:"url"`
			Path     string `yaml:"path"`
			Interval int    `yaml:"interval"`
		} `yaml:"rule-providers"`
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(m1), &parsedMihomo); err != nil {
		t.Fatalf("invalid mihomo.yaml: %v\n%s", err, m1)
	}
	if _, ok := parsedMihomo.RuleProviders["direct-domain"]; ok {
		t.Fatalf("empty direct view must not appear in mihomo.yaml")
	}
	if _, ok := parsedMihomo.RuleProviders["ai-ipcidr"]; ok {
		t.Fatalf("domain-only ai view must not emit ai-ipcidr provider")
	}
	if p, ok := parsedMihomo.RuleProviders["private-ipcidr"]; !ok || p.Behavior != "ipcidr" || p.Format != "mrs" || p.Interval != 86400 {
		t.Fatalf("unexpected private-ipcidr provider: %+v", p)
	}
	if _, ok := parsedMihomo.RuleProviders["cn-ipcidr"]; !ok {
		t.Fatalf("expected cn-ipcidr provider")
	}
	for _, r := range parsedMihomo.Rules {
		if strings.Contains(r, "-ipcidr,") && !strings.HasSuffix(r, ",no-resolve") {
			t.Fatalf("ipcidr rule missing ,no-resolve: %q", r)
		}
		parts := strings.Split(r, ",")
		pol := parts[len(parts)-1]
		if pol == "no-resolve" && len(parts) >= 2 {
			pol = parts[len(parts)-2]
		}
		if pol == "PROXY" || pol == "AI" || pol == "DEV" {
			t.Fatalf("unexpected all-caps custom policy %q in mihomo.yaml rule %q", pol, r)
		}
	}
	if len(parsedMihomo.Rules) == 0 || parsedMihomo.Rules[len(parsedMihomo.Rules)-1] != "MATCH,Proxy" {
		t.Fatalf("expected final MATCH,Proxy rule, got %v", parsedMihomo.Rules)
	}
	if strings.Index(m1, "youtube-domain,Youtube") >= strings.Index(m1, "streaming-domain,Streaming") {
		t.Fatalf("expected youtube->Youtube before streaming->Streaming in mihomo.yaml")
	}
	if strings.Index(m1, "dev-domain,Dev") >= strings.Index(m1, "microsoft-domain,Proxy") {
		t.Fatalf("expected dev->Dev before microsoft->Proxy in mihomo.yaml")
	}
	for _, want := range []string{
		"- RULE-SET,telegram-domain,Telegram",
		"- RULE-SET,telegram-ipcidr,Telegram,no-resolve",
		"- RULE-SET,google-domain,Google",
		"- RULE-SET,google-ipcidr,Google,no-resolve",
	} {
		if !strings.Contains(m1, want) {
			t.Fatalf("missing %q in mihomo.yaml:\n%s", want, m1)
		}
	}

	// sing-box example: strict valid JSON, no comments, valid route object.
	sb1, err := RenderSingBoxExample(snap)
	if err != nil {
		t.Fatal(err)
	}
	sb2, err := RenderSingBoxExample(snap)
	if err != nil {
		t.Fatal(err)
	}
	if sb1 != sb2 {
		t.Fatalf("RenderSingBoxExample is not deterministic")
	}
	var parsedSB singBoxExampleConfig
	if err := json.Unmarshal([]byte(sb1), &parsedSB); err != nil {
		t.Fatalf("invalid sing-box.json: %v\n%s", err, sb1)
	}
	if parsedSB.Route.Final != "Proxy" {
		t.Fatalf("expected route.final=Proxy, got %q", parsedSB.Route.Final)
	}
	if len(parsedSB.Route.RuleSet) != len(parsedSB.Route.Rules) || len(parsedSB.Route.RuleSet) == 0 {
		t.Fatalf("mismatched rule_set/rules lengths: %d vs %d", len(parsedSB.Route.RuleSet), len(parsedSB.Route.Rules))
	}
	for _, rs := range parsedSB.Route.RuleSet {
		if rs.Tag == "direct" || rs.Tag == "openai" {
			t.Fatalf("unexpected tag %q in sing-box.json active defaults", rs.Tag)
		}
		if rs.Type != "remote" || rs.Format != "binary" || !strings.HasSuffix(rs.URL, ".srs") {
			t.Fatalf("unexpected sing-box rule_set entry: %+v", rs)
		}
	}
	if strings.Index(sb1, `"youtube"`) >= strings.Index(sb1, `"streaming"`) {
		t.Fatalf("expected youtube before streaming in sing-box.json")
	}
	if strings.Index(sb1, `"rule_set": "dev"`) >= strings.Index(sb1, `"rule_set": "microsoft"`) {
		t.Fatalf("expected dev before microsoft in sing-box.json")
	}
	ruleOutbounds := make(map[string]string, len(parsedSB.Route.Rules))
	for _, r := range parsedSB.Route.Rules {
		if r.Outbound == "PROXY" || r.Outbound == "AI" || r.Outbound == "DEV" {
			t.Fatalf("unexpected all-caps custom outbound %q in sing-box.json rule %+v", r.Outbound, r)
		}
		ruleOutbounds[r.RuleSet] = r.Outbound
	}
	for rs, want := range map[string]string{
		"ai":        "Ai",
		"youtube":   "Youtube",
		"streaming": "Streaming",
		"meta":      "Meta",
		"dev":       "Dev",
		"microsoft": "Proxy",
		"telegram":  "Telegram",
		"google":    "Google",
		"cn":        "DIRECT",
	} {
		if got := ruleOutbounds[rs]; got != want {
			t.Fatalf("sing-box rule %q outbound = %q, want %q", rs, got, want)
		}
	}

	// Slim README.md
	r1 := RenderRulesReadme(snap)
	r2 := RenderRulesReadme(snap)
	if r1 != r2 {
		t.Fatalf("RenderRulesReadme is not deterministic")
	}
	for _, forbidden := range []string{"generated_at", "timestamp", "Ruleset Summary", "report.json", "parse.log", "NOTICE", "```ini", "FINAL,PROXY"} {
		if strings.Contains(r1, forbidden) {
			t.Fatalf("unexpected token %q in README:\n%s", forbidden, r1)
		}
	}
	for _, want := range []string{
		"https://github.com/dodotop/route-rules/tree/main",
		"## Client Config Examples",
		"examples/surge.conf",
		"examples/mihomo.yaml",
		"examples/sing-box.json",
		"## Raw URL Patterns",
		"## License & Credits",
		"https://github.com/dodotop/route-rules/blob/main/LICENSE",
		"https://github.com/gfwlist/gfwlist",
		"https://github.com/MetaCubeX/meta-rules-dat",
		"https://github.com/gaoyifan/china-operator-ip",
		"https://github.com/v2fly/domain-list-community",
		"https://core.telegram.org/resources/cidr.txt",
	} {
		if !strings.Contains(r1, want) {
			t.Fatalf("missing %q in README:\n%s", want, r1)
		}
	}
}
