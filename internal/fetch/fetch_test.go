package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dodotop/route-rules/internal/model"
)

func TestAllDeduplicatesAndWritesSafely(t *testing.T) {
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/list.txt":
			_, _ = w.Write([]byte("||example.com\n"))
		case "/google":
			_, _ = w.Write([]byte("google.com\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	sources := []model.Source{
		{Name: "manual", Local: true, Lists: []model.ListConfig{{Path: "rules/cn.list", URL: srv.URL + "/google"}}},
		{Name: "gfwlist", Adapter: "autoproxy", URL: srv.URL + "/list.txt"},
		{Name: "v2fly-dlc", Lists: []model.ListConfig{
			{Path: "tests/testdata/v2fly-dlc/google", URL: srv.URL + "/google"},
			{Path: "./tests/testdata/v2fly-dlc/google", URL: srv.URL + "/google"},
		}},
	}
	n, err := All(sources, dir, srv.Client())
	if err != nil {
		t.Fatalf("All failed: %v", err)
	}
	if n != 2 || hits != 2 {
		t.Fatalf("expected 2 unique fetches (hits=2), got n=%d hits=%d", n, hits)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "gfwlist", "list.txt")); err != nil || !strings.Contains(string(b), "example.com") {
		t.Fatalf("unexpected gfwlist file: %q err=%v", string(b), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "rules", "cn.list")); err == nil {
		t.Fatalf("local source must not be fetched")
	}

	// Conflicting URLs for the same cleaned target path must fail.
	conflict := []model.Source{
		{Name: "v2fly-dlc", Lists: []model.ListConfig{
			{Path: "dup/file", URL: srv.URL + "/google"},
			{Path: "./dup/file", URL: srv.URL + "/list.txt"},
		}},
	}
	if _, err := All(conflict, t.TempDir(), srv.Client()); err == nil || !strings.Contains(err.Error(), "conflicting URLs") {
		t.Fatalf("expected conflicting URLs error, got %v", err)
	}
}

func TestAllRejectsHTTPAndTraversal(t *testing.T) {
	dir := t.TempDir()
	if _, err := All([]model.Source{{Name: "bad", Lists: []model.ListConfig{{Path: "x", URL: "http://example.com/a"}}}}, dir, nil); err == nil {
		t.Fatalf("expected error on non-HTTPS URL")
	}
	if _, err := All([]model.Source{{Name: "bad", Lists: []model.ListConfig{{Path: "../escape", URL: "https://example.com/a"}}}}, dir, nil); err == nil {
		t.Fatalf("expected error on path traversal")
	}
}

func TestRetryTransient5xxAnd429(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("ok.example.com\n"))
		}
	}))
	defer srv.Close()

	var sleeps []time.Duration
	src := []model.Source{{Name: "s", Lists: []model.ListConfig{{Path: "a", URL: srv.URL + "/a"}}}}
	n, err := allWithRetry(src, t.TempDir(), srv.Client(), 4, 10*time.Millisecond, func(d time.Duration) {
		sleeps = append(sleeps, d)
	})
	if err != nil || n != 1 {
		t.Fatalf("expected retry success, got n=%d err=%v", n, err)
	}
	if attempts.Load() != 3 || len(sleeps) != 2 || sleeps[0] != 10*time.Millisecond || sleeps[1] != 20*time.Millisecond {
		t.Fatalf("unexpected retry sequence: attempts=%d sleeps=%v", attempts.Load(), sleeps)
	}
}

func TestRetryExhaustedReturnsError(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	src := []model.Source{{Name: "s", Lists: []model.ListConfig{{Path: "a", URL: srv.URL + "/a"}}}}
	_, err := allWithRetry(src, t.TempDir(), srv.Client(), 4, time.Millisecond, func(time.Duration) {})
	if err == nil || !strings.Contains(err.Error(), "failed after 4 attempts") {
		t.Fatalf("expected exhausted retry error, got %v", err)
	}
	if attempts.Load() != 4 {
		t.Fatalf("expected 4 attempts, got %d", attempts.Load())
	}
}

func TestNonRetryableErrorsFailImmediately(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"404", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, "HTTP status 404"},
		{"403", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }, "HTTP status 403"},
		{"empty", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("  \n\t ")) }, "empty response"},
		{"oversize", func(w http.ResponseWriter, r *http.Request) {
			buf := make([]byte, MaxFileBytes+1)
			for i := range buf {
				buf[i] = 'a'
			}
			_, _ = w.Write(buf)
		}, "exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				tc.handler(w, r)
			}))
			defer srv.Close()

			src := []model.Source{{Name: "s", Lists: []model.ListConfig{{Path: "a", URL: srv.URL + "/a"}}}}
			_, err := allWithRetry(src, t.TempDir(), srv.Client(), 4, time.Millisecond, func(time.Duration) {})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %s: expected error containing %q, got %v", tc.name, tc.want, err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("case %s: expected 1 attempt (no retry), got %d", tc.name, attempts.Load())
			}
		})
	}
}

func TestCheckRedirectRejectsDowngradeAndTooMany(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/downgrade":
			http.Redirect(w, r, "http://example.com/plain", http.StatusFound)
		default:
			http.Redirect(w, r, fmt.Sprintf("/loop?n=%d", hits.Load()), http.StatusFound)
		}
	}))
	defer srv.Close()

	client := srv.Client()
	client.CheckRedirect = newSecureClient().CheckRedirect

	srcDowngrade := []model.Source{{Name: "s", Lists: []model.ListConfig{{Path: "a", URL: srv.URL + "/downgrade"}}}}
	if _, err := allWithRetry(srcDowngrade, t.TempDir(), client, 4, time.Millisecond, func(time.Duration) {}); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("expected non-HTTPS redirect rejection, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 attempt on downgrade redirect, got %d", hits.Load())
	}

	hits.Store(0)
	srcLoop := []model.Source{{Name: "s", Lists: []model.ListConfig{{Path: "b", URL: srv.URL + "/loop"}}}}
	if _, err := allWithRetry(srcLoop, t.TempDir(), client, 4, time.Millisecond, func(time.Duration) {}); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("expected too many redirects rejection, got %v", err)
	}
	if hits.Load() != 5 {
		t.Fatalf("expected 5 redirect hops without retry, got %d", hits.Load())
	}
}

func makeTarGz(t *testing.T, entries []struct {
	name     string
	body     string
	typeflag byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     0o644,
			Size:     int64(len(e.body)),
		}
		if tf == tar.TypeSymlink {
			hdr.Linkname = "/etc/passwd"
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetchArchiveExtractsDataSafely(t *testing.T) {
	tgz := makeTarGz(t, []struct {
		name     string
		body     string
		typeflag byte
	}{
		{name: "repo-sha/README.md", body: "ignore"},
		{name: "repo-sha/data/geolocation-cn", body: "include:tencent @-!cn\n"},
		{name: "repo-sha/data/tencent", body: "qq.com\n"},
		{name: "repo-sha/data/sub/nested", body: "ignore-nested"},
	})
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(tgz)
	}))
	defer srv.Close()

	dir := t.TempDir()
	sources := []model.Source{{
		Name:       "v2fly-dlc",
		ArchiveURL: srv.URL + "/archive.tar.gz",
		ArchiveDir: "tests/testdata/v2fly-dlc",
		Lists: []model.ListConfig{
			{Path: "tests/testdata/v2fly-dlc/geolocation-cn", URL: srv.URL + "/should-not-hit"},
			{Path: "tests/testdata/v2fly-dlc/tencent", URL: srv.URL + "/should-not-hit-2"},
		},
	}}
	n, err := All(sources, dir, srv.Client())
	if err != nil {
		t.Fatalf("archive fetch failed: %v", err)
	}
	if n != 2 || hits.Load() != 1 {
		t.Fatalf("expected 2 extracted files from 1 HTTP hit, got n=%d hits=%d", n, hits.Load())
	}
	if b, err := os.ReadFile(filepath.Join(dir, "tests/testdata/v2fly-dlc/tencent")); err != nil || string(b) != "qq.com\n" {
		t.Fatalf("unexpected extracted tencent: %q err=%v", string(b), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tests/testdata/v2fly-dlc/sub/nested")); err == nil {
		t.Fatalf("nested data/sub/nested must not be extracted")
	}

	// Security rejections: symlink, traversal, empty data/.
	for _, tc := range []struct {
		name    string
		entries []struct {
			name     string
			body     string
			typeflag byte
		}
		want string
	}{
		{"symlink", []struct {
			name     string
			body     string
			typeflag byte
		}{{name: "r/data/evil", typeflag: tar.TypeSymlink}}, "non-regular"},
		{"traversal", []struct {
			name     string
			body     string
			typeflag byte
		}{{name: "r/../escape", body: "x"}}, "unsafe"},
		{"empty-data", []struct {
			name     string
			body     string
			typeflag byte
		}{{name: "r/README.md", body: "hi"}}, "no files found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := makeTarGz(t, tc.entries)
			if _, err := extractDLCTarGz(data, t.TempDir()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.want, err)
			}
		})
	}
}
