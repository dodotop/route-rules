package assert

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/dodotop/route-rules/internal/model"
)

func TestAssertions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "assertions.tsv")
	content := "# comment\nwww.example.com\trs\tmatch\nonly.org\trs\tmatch\nsub.only.org\trs\tno-match\n192.0.2.5\trs\tmatch\n198.51.100.1\trs\tno-match\n2001:db8::9\trs\tmatch\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	list, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	rs := model.Ruleset{
		Name:     "rs",
		Suffixes: []string{"example.com"},
		Exacts:   []string{"only.org"},
		IPv4:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		IPv6:     []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
	}
	snap := &model.Snapshot{
		Rulesets: []model.Ruleset{rs},
		ByName:   map[string]model.Ruleset{"rs": rs},
	}
	if _, err := Verify(list, snap, "", false); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Negative case: invalid expect
	badPath := filepath.Join(dir, "bad.tsv")
	_ = os.WriteFile(badPath, []byte("example.com\trs\tmaybe\n"), 0o644)
	if _, err := Load(badPath); err == nil {
		t.Fatalf("expected error for invalid expect value")
	}
}
