package normalize

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/dodotop/route-rules/internal/model"
)

func TestParseRuleType(t *testing.T) {
	for _, valid := range []string{"suffix", "exact", "ip"} {
		if _, err := ParseRuleType(valid); err != nil {
			t.Fatalf("expected valid type %q, got error: %v", valid, err)
		}
	}
	for _, bad := range []string{"", "keyword", "regex", "asn", "url", "url-regex", "process", "port", "geoip", "geosite", "SUFFIX"} {
		if _, err := ParseRuleType(bad); err == nil {
			t.Fatalf("expected error for unsupported type %q", bad)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	good := []struct {
		in    string
		lower bool
		want  string
	}{
		{"example.com", false, "example.com"},
		{"xn--ngstr-lra8j.com", false, "xn--ngstr-lra8j.com"},
		{"EXAMPLE.COM", true, "example.com"},
		{"a-b.c1.example.co.uk", false, "a-b.c1.example.co.uk"},
	}
	for _, tc := range good {
		got, err := NormalizeDomain(tc.in, tc.lower)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeDomain(%q, %v) = (%q, %v), want (%q, nil)", tc.in, tc.lower, got, err, tc.want)
		}
	}
	bad := []string{
		"", "Example.com", "例子.com", ".example.com", "example.com.",
		"a..example.com", "localhost", "1.2.3.4", "-bad.example.com", "bad-.example.com",
		" example.com", "example.com ",
	}
	for _, in := range bad {
		if _, err := NormalizeDomain(in, false); err == nil {
			t.Fatalf("expected error for invalid domain %q", in)
		}
	}
	for _, s := range []string{"cn", "jp", "tw", "local", "example.com"} {
		if got, err := NormalizeSuffix(s, false); err != nil || got != s {
			t.Fatalf("NormalizeSuffix(%q) = (%q, %v), want (%q, nil)", s, got, err, s)
		}
	}
	for _, badSuf := range []string{"goog", "gle", "google", "localhost", "com", "a", "CN", "LOCAL", "cn.", ".cn", "12"} {
		if _, err := NormalizeSuffix(badSuf, false); err == nil {
			t.Fatalf("expected error for invalid suffix %q", badSuf)
		}
	}
	if _, err := NormalizeDomain("cn", false); err == nil {
		t.Fatalf("exact domain must still reject single-label ccTLD cn")
	}
	if _, err := NormalizeDomain("local", false); err == nil {
		t.Fatalf("exact domain must still reject single-label local")
	}
	if got := ParentSuffixes("printer.local"); len(got) != 0 {
		t.Fatalf("ParentSuffixes(printer.local) must be empty so local does not inherit, got %v", got)
	}
}

func TestNormalizeIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"192.0.2.1", "192.0.2.1/32"},
		{"203.0.113.0/24", "203.0.113.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8::/32", "2001:db8::/32"},
		{"0.0.0.0/0", "0.0.0.0/0"},
	}
	for _, tc := range cases {
		p, err := NormalizeIP(tc.in)
		if err != nil || p.String() != tc.want {
			t.Fatalf("NormalizeIP(%q) = (%v, %v), want %q", tc.in, p, err, tc.want)
		}
	}
	bad := []string{
		"", "203.0.113.5/24", "2001:db8::1/32", "fe80::1%eth0",
		"::ffff:192.0.2.1", "::ffff:192.0.2.0/120", "not-an-ip", " 192.0.2.1",
	}
	for _, in := range bad {
		if _, err := NormalizeIP(in); err == nil {
			t.Fatalf("expected error for invalid IP/CIDR %q", in)
		}
	}
}

func TestParseTagsAndPatterns(t *testing.T) {
	got, err := ParseTags("svc:youtube,cat:streaming,geo:cn,gfw:unban")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []model.Tag{
		{Kind: model.TagCategory, Namespace: "cat", Value: "streaming"},
		{Kind: model.TagGeo, Namespace: "geo", Value: "cn"},
		{Kind: model.TagStatus, Namespace: "gfw", Value: "unban"},
		{Kind: model.TagService, Namespace: "svc", Value: "youtube"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if (model.Tag{Kind: model.TagGeo, Namespace: "geo", Value: "cn"}).IsInheritable() {
		t.Fatalf("geo:cn must not be inheritable")
	}
	if (model.Tag{Kind: model.TagStatus, Namespace: "gfw", Value: "blocked"}).IsInheritable() {
		t.Fatalf("gfw:blocked must not be inheritable")
	}
	if tags, err := ParseTags(""); err != nil || len(tags) != 0 {
		t.Fatalf("empty tags failed: %v, %v", tags, err)
	}
	for _, bad := range []string{
		"gfw:blocked,gfw:unban", "gfw:blocked,gfw:blocked", "geo:cn,geo:cn", "svc:foo,svc:foo",
		"cn:blocked", "cn:open", "cn:direct", "geo:CN", "geo:chn", "gfw:allow", "svc:Bad", "cat:", "foo:bar",
		"gfw:blocked,", " gfw:blocked",
	} {
		if _, err := ParseTags(bad); err == nil {
			t.Fatalf("expected error for tags %q", bad)
		}
	}
	wp, err := ParseTagPattern("svc:*")
	if err != nil || !wp.Wildcard || !wp.Matches(model.Tag{Kind: model.TagService, Namespace: "svc", Value: "google"}) {
		t.Fatalf("unexpected wildcard pattern result: %+v err=%v", wp, err)
	}
	for _, badPat := range []string{"*", "foo:*", "cn:*", "gfw:maybe", ""} {
		if _, err := ParseTagPattern(badPat); err == nil {
			t.Fatalf("expected error for tag pattern %q", badPat)
		}
	}
}

func TestDeduplicateDomains(t *testing.T) {
	suf, exact, sub := DeduplicateDomains(
		[]string{"sub.example.com", "example.com", "example.com", "other.org"},
		[]string{"example.com", "www.example.com", "api.sub.example.com", "only.net", "only.net"},
	)
	wantSuf := []string{"example.com", "other.org"}
	wantExact := []string{"only.net"}
	if !reflect.DeepEqual(suf, wantSuf) {
		t.Fatalf("suffixes got %v, want %v", suf, wantSuf)
	}
	if !reflect.DeepEqual(exact, wantExact) {
		t.Fatalf("exacts got %v, want %v", exact, wantExact)
	}
	if len(sub) != 4 {
		t.Fatalf("expected 4 subsumed entries, got %d: %v", len(sub), sub)
	}

	s2, e2, sub2 := DeduplicateDomains(
		[]string{"cn", "g.cn", "example.com"},
		[]string{"foo.cn", "bar.example.com"},
	)
	if !reflect.DeepEqual(s2, []string{"cn", "example.com"}) || len(e2) != 0 || len(sub2) != 3 {
		t.Fatalf("ccTLD intra-view subsumption failed: suf=%v ex=%v sub=%v", s2, e2, sub2)
	}
}

func TestMergePrefixes(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/26"),
		netip.MustParsePrefix("192.0.2.64/26"),
		netip.MustParsePrefix("192.0.2.128/25"),
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("2001:db8:0:0::/64"),
		netip.MustParsePrefix("2001:db8:0:1::/64"),
	}
	v4, v6, merged := MergePrefixes(in)
	if len(v4) != 1 || v4[0].String() != "192.0.2.0/24" {
		t.Fatalf("unexpected v4 merge: %v", v4)
	}
	if len(v6) != 1 || v6[0].String() != "2001:db8::/63" {
		t.Fatalf("unexpected v6 merge: %v", v6)
	}
	if merged != 4 {
		t.Fatalf("expected merged count 4, got %d", merged)
	}
}
