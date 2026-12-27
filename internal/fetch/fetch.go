package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/dodotop/route-rules/internal/model"
)

const (
	MaxFileBytes                = 10 * 1024 * 1024
	MaxArchiveUncompressedBytes = 20 * 1024 * 1024
	MaxArchiveFiles             = 4096
	httpTimeout                 = 30 * time.Second
	defaultMaxAttempts          = 4
	defaultBaseBackoff          = 500 * time.Millisecond
)

var errNonRetryable = errors.New("non-retryable fetch error")

type nonRetryableError struct {
	err error
}

func (e nonRetryableError) Error() string { return e.err.Error() }
func (e nonRetryableError) Unwrap() error { return e.err }

// All fetches every unique external source URL declared in sources into outDir,
// preserving each list's relative path under outDir without modifying the repo.
func All(sources []model.Source, outDir string, client *http.Client) (int, error) {
	return allWithRetry(sources, outDir, client, defaultMaxAttempts, defaultBaseBackoff, time.Sleep)
}

func allWithRetry(
	sources []model.Source,
	outDir string,
	client *http.Client,
	maxAttempts int,
	baseBackoff time.Duration,
	sleep func(time.Duration),
) (int, error) {
	if outDir == "" {
		return 0, fmt.Errorf("fetch output dir is required")
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if client == nil {
		client = newSecureClient()
	}
	seen := make(map[string]string)
	fetched := 0

	fetchOne := func(rawURL, relPath string) error {
		if err := validateHTTPSURL(rawURL); err != nil {
			return fmt.Errorf("%s: %w", relPath, err)
		}
		cleanRel := filepath.Clean(relPath)
		if filepath.IsAbs(cleanRel) || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe target path %q", relPath)
		}
		if prevURL, dup := seen[cleanRel]; dup {
			if prevURL != rawURL {
				return fmt.Errorf("conflicting URLs for target %q: %s vs %s", cleanRel, prevURL, rawURL)
			}
			return nil
		}
		dst := filepath.Join(outDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", filepath.Dir(dst), err)
		}
		data, err := downloadWithRetry(client, rawURL, maxAttempts, baseBackoff, sleep)
		if err != nil {
			return fmt.Errorf("fetch %s (%s): %w", cleanRel, rawURL, err)
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
		seen[cleanRel] = rawURL
		fetched++
		return nil
	}

	for _, src := range sources {
		if src.Local {
			continue
		}
		if src.Adapter == "autoproxy" && src.URL != "" {
			if err := fetchOne(src.URL, filepath.Join(src.Name, "list.txt")); err != nil {
				return fetched, err
			}
		}
		if src.ArchiveURL != "" {
			if err := validateHTTPSURL(src.ArchiveURL); err != nil {
				return fetched, fmt.Errorf("%s archive: %w", src.Name, err)
			}
			cleanDir := filepath.Clean(src.ArchiveDir)
			if filepath.IsAbs(cleanDir) || cleanDir == "." || cleanDir == ".." || strings.HasPrefix(cleanDir, ".."+string(filepath.Separator)) {
				return fetched, fmt.Errorf("unsafe archive target dir %q", src.ArchiveDir)
			}
			data, err := downloadWithRetry(client, src.ArchiveURL, maxAttempts, baseBackoff, sleep)
			if err != nil {
				return fetched, fmt.Errorf("fetch %s archive (%s): %w", src.Name, src.ArchiveURL, err)
			}
			n, err := extractDLCTarGz(data, filepath.Join(outDir, cleanDir))
			if err != nil {
				return fetched, fmt.Errorf("extract %s archive (%s): %w", src.Name, src.ArchiveURL, err)
			}
			fetched += n
			continue
		}
		for _, lc := range src.Lists {
			if lc.URL == "" || lc.Path == "" {
				continue
			}
			if err := fetchOne(lc.URL, lc.Path); err != nil {
				return fetched, err
			}
		}
	}
	return fetched, nil
}

func newSecureClient() *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return nonRetryableError{err: fmt.Errorf("too many redirects")}
			}
			if err := validateHTTPSURL(req.URL.String()); err != nil {
				return nonRetryableError{err: err}
			}
			return nil
		},
	}
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("refusing non-HTTPS URL %q", raw)
	}
	return nil
}

func downloadWithRetry(
	client *http.Client,
	rawURL string,
	maxAttempts int,
	baseBackoff time.Duration,
	sleep func(time.Duration),
) ([]byte, error) {
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		data, retryable, err := downloadOnce(client, rawURL)
		if err == nil {
			return data, nil
		}
		lastErr = err
		if !retryable || attempt == maxAttempts {
			if !retryable {
				return nil, err
			}
			break
		}
		if sleep != nil && baseBackoff > 0 {
			sleep(baseBackoff << (attempt - 1))
		}
	}
	return nil, fmt.Errorf("failed after %d attempts: %w", maxAttempts, lastErr)
}

func downloadOnce(client *http.Client, rawURL string) ([]byte, bool, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "route-rules-fetch/1.0")
	resp, err := client.Do(req)
	if err != nil {
		var nr nonRetryableError
		if errors.As(err, &nr) || errors.Is(err, errNonRetryable) {
			return nil, false, err
		}
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
		return nil, true, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, MaxFileBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, true, err
	}
	if len(data) > MaxFileBytes {
		return nil, false, fmt.Errorf("response exceeds %d bytes", MaxFileBytes)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, false, fmt.Errorf("empty response body")
	}
	return data, false, nil
}

// extractDLCTarGz extracts regular top-level files from "<root>/data/<name>" in a
// gzip-compressed tar archive into dstDir, rejecting traversal, links, and oversize payloads.
func extractDLCTarGz(data []byte, dstDir string) (int, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0, fmt.Errorf("open gzip: %w", err)
	}
	defer gzr.Close()

	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return 0, fmt.Errorf("mkdir %s: %w", dstDir, err)
	}

	lr := &io.LimitedReader{R: gzr, N: MaxArchiveUncompressedBytes + 1}
	tr := tar.NewReader(lr)
	var totalBytes int64
	extracted := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return extracted, fmt.Errorf("read tar entry: %w", err)
		}
		rawName := strings.TrimPrefix(hdr.Name, "./")
		if strings.HasPrefix(hdr.Name, "/") || strings.Contains(rawName, "\\") {
			return extracted, fmt.Errorf("unsafe archive entry path %q", hdr.Name)
		}
		for _, seg := range strings.Split(rawName, "/") {
			if seg == ".." {
				return extracted, fmt.Errorf("unsafe archive entry path %q", hdr.Name)
			}
		}
		clean := path.Clean(rawName)
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return extracted, fmt.Errorf("unsafe archive entry path %q", hdr.Name)
		}
		parts := strings.Split(clean, "/")
		// Match strictly "<top-dir>/data/<file>" (single level under data/).
		if len(parts) != 3 || parts[1] != "data" {
			continue
		}
		fileName := parts[2]
		if fileName == "" || fileName == "." || fileName == ".." {
			return extracted, fmt.Errorf("unsafe archive data entry %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return extracted, fmt.Errorf("refusing non-regular archive entry %q (type=%q)", hdr.Name, string(hdr.Typeflag))
		}
		if hdr.Size > MaxFileBytes {
			return extracted, fmt.Errorf("archive entry %q exceeds %d bytes", hdr.Name, MaxFileBytes)
		}
		extracted++
		if extracted > MaxArchiveFiles {
			return extracted, fmt.Errorf("archive exceeds max file count %d", MaxArchiveFiles)
		}

		body, err := io.ReadAll(io.LimitReader(tr, MaxFileBytes+1))
		if err != nil {
			return extracted, fmt.Errorf("read archive entry %q: %w", hdr.Name, err)
		}
		if len(body) > MaxFileBytes {
			return extracted, fmt.Errorf("archive entry %q exceeds %d bytes", hdr.Name, MaxFileBytes)
		}
		totalBytes += int64(len(body))
		if totalBytes > MaxArchiveUncompressedBytes {
			return extracted, fmt.Errorf("archive uncompressed size exceeds %d bytes", MaxArchiveUncompressedBytes)
		}

		dstPath := filepath.Join(dstDir, fileName)
		if err := os.WriteFile(dstPath, body, 0o644); err != nil {
			return extracted, fmt.Errorf("write %s: %w", dstPath, err)
		}
	}

	// Drain trailing tar padding and verify the full gzip stream stays within the uncompressed cap.
	if _, err := io.Copy(io.Discard, lr); err != nil {
		return extracted, fmt.Errorf("drain archive stream: %w", err)
	}
	if lr.N == 0 {
		return extracted, fmt.Errorf("archive uncompressed size exceeds %d bytes", MaxArchiveUncompressedBytes)
	}
	if extracted == 0 {
		return 0, fmt.Errorf("no files found under data/ in archive")
	}
	return extracted, nil
}
