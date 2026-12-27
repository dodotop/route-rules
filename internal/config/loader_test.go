package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSourcesAndBundlesValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sources.yaml")
	good := `bundles:
  ai: [openai, anthropic]
sources:
  - name: manual
    priority: 100
    local: true
    lists:
      - path: rules/google.list
        mode: merge
        strict: true
        tags: [svc:google]
        exclude: [eu, example.com, 192.0.2.0/24]
      - path: rules/ai.list
        mode: merge
        tags: [cat:ai]
  - name: v2fly-dlc
    priority: 50
    lists:
      - path: tests/testdata/v2fly-dlc/openai
        format: dlc
        mode: merge
        tags: [svc:openai, cat:ai]
      - path: tests/testdata/v2fly-dlc/anthropic
        format: dlc
        mode: merge
        tags: [svc:anthropic, cat:ai]
  - name: gfwlist
    priority: 10
    adapter: autoproxy
`
	if err := os.WriteFile(path, []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	byName, _, views, err := LoadSources(path)
	if err != nil || !byName["manual"].Local || !byName["manual"].Lists[0].Strict {
		t.Fatalf("expected valid local strict source, got %+v err=%v", byName["manual"], err)
	}
	// Expected derived views: ai (bundle), anthropic, gfw, google, openai, unban = 6
	if len(views) != 6 {
		t.Fatalf("expected 6 derived views, got %d: %+v", len(views), views)
	}
	viewNames := make(map[string]bool, len(views))
	var aiViewFound bool
	for _, v := range views {
		viewNames[v.Name] = true
		if v.Name == "ai" {
			aiViewFound = true
			if len(v.Any) != 3 {
				t.Fatalf("expected ai bundle to expand to [cat:ai, svc:anthropic, svc:openai], got %+v", v.Any)
			}
		}
	}
	if !aiViewFound || !viewNames["gfw"] || !viewNames["unban"] || viewNames["blocked"] {
		t.Fatalf("unexpected derived view names: %+v", viewNames)
	}

	bads := []string{
		"sources:\n  - name: a\n    priority: 10\n  - name: b\n    priority: 10\n",
		"sources:\n  - name: a\n    priority: 10\n    adapter: magic\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: bad\n        tags: [svc:x]\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: []\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        format: unknown\n        mode: merge\n        tags: [svc:x]\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x]\n        exclude: [goog]\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        format: list\n        mode: merge\n        tags: [svc:x]\n        include_attrs: ['@cn']\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        format: dlc\n        mode: merge\n        tags: [svc:x]\n        exclude_attrs: ['cn']\n",
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        format: list\n        mode: merge\n        tags: [svc:x]\n        expand_includes: true\n",
		"sources:\n  - name: a\n    priority: 10\n    archive_url: https://example.com/a.tar.gz\n",
		"sources:\n  - name: a\n    priority: 10\n    archive_dir: tests/testdata/a\n",
		"sources:\n  - name: a\n    priority: 10\n    local: true\n    archive_url: https://example.com/a.tar.gz\n    archive_dir: tests/testdata/a\n",
		"sources:\n  - name: a\n    priority: 10\n    archive_url: https://example.com/a.tar.gz\n    archive_dir: ../escape\n",
		// Bundle errors: empty, duplicate, self-ref, unknown, cycle
		"bundles:\n  empty: []\nsources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x]\n",
		"bundles:\n  b: [x, x]\nsources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x]\n",
		"bundles:\n  x: [x]\nsources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x]\n",
		"bundles:\n  b: [missing]\nsources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x]\n",
		"bundles:\n  b1: [b2]\n  b2: [b1]\nsources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x]\n",
		// Atomic view name collision between svc:x and cat:x
		"sources:\n  - name: a\n    priority: 10\n    lists:\n      - path: x.list\n        mode: merge\n        tags: [svc:x, cat:x]\n",
	}
	for _, content := range bads {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := LoadSources(path); err == nil {
			t.Fatalf("expected error for sources:\n%s", content)
		}
	}
}
