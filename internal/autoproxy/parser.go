package autoproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
)

var sharedHostingSuffixes = []string{
	"4sqi.net",
	"akamaihd.net",
	"akamaized.net",
	"amazonaws.com",
	"appspot.com",
	"azureedge.net",
	"azurewebsites.net",
	"bitbucket.io",
	"blogspot.com",
	"cloudfront.net",
	"fastly.net",
	"firebaseapp.com",
	"github.io",
	"gitlab.io",
	"googleusercontent.com",
	"googlevideo.com",
	"gstatic.com",
	"herokuapp.com",
	"medium.com",
	"netlify.app",
	"no-ip.com",
	"pages.dev",
	"pimg.tw",
	"sf.net",
	"sourceforge.net",
	"substack.com",
	"substackcdn.com",
	"tumblr.com",
	"typepad.com",
	"vercel.app",
	"web.app",
	"wordpress.com",
	"workers.dev",
}

var (
	blockedGFW = []model.Tag{{Kind: model.TagStatus, Namespace: "gfw", Value: string(model.StatusBlocked)}}
	unbanGFW   = []model.Tag{{Kind: model.TagStatus, Namespace: "gfw", Value: string(model.StatusUnban)}}
)

type Result struct {
	Entries  []model.RuleEntry
	Findings []model.Finding
	Stats    model.Stats
}

func ParseFile(path, sourceName string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("open gfwlist %s: %w", path, err)
	}
	defer f.Close()
	return Parse(f, sourceName)
}

func Parse(r io.Reader, sourceName string) (Result, error) {
	var res Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		res.Stats.GFWListTotalLines++
		origin := fmt.Sprintf("%s:%d", sourceName, lineNo)
		s := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if s == "" || strings.HasPrefix(s, "!") || strings.HasPrefix(s, "[AutoProxy") {
			continue
		}
		if strings.HasPrefix(s, "@@") {
			body := s[2:]
			if strings.HasPrefix(body, "/") && (strings.HasSuffix(body, "/") || strings.HasPrefix(body, "/^")) {
				res.Stats.GFWListSkippedRegex++
				res.Findings = append(res.Findings, model.Finding{
					Severity: "info",
					Code:     "regex_skipped",
					Origin:   origin,
					Detail:   s,
				})
				continue
			}
			if strings.HasPrefix(body, "||") {
				before := res.Stats.GFWListAccepted
				handleDomainAnchor(body[2:], s, origin, sourceName, unbanGFW, &res)
				if res.Stats.GFWListAccepted > before {
					res.Stats.GFWListExceptionAccepted++
				}
				continue
			}
			res.Stats.GFWListLoggedExcept++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "info",
				Code:     "exception_logged",
				Origin:   origin,
				Detail:   s,
			})
			continue
		}
		if strings.HasPrefix(s, "/") && (strings.HasSuffix(s, "/") || strings.HasPrefix(s, "/^")) {
			res.Stats.GFWListSkippedRegex++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "info",
				Code:     "regex_skipped",
				Origin:   origin,
				Detail:   s,
			})
			continue
		}
		if strings.HasPrefix(s, "||") {
			handleDomainAnchor(s[2:], s, origin, sourceName, blockedGFW, &res)
			continue
		}
		if strings.HasPrefix(s, "|http://") || strings.HasPrefix(s, "|https://") {
			handleURLPrefix(s[1:], s, origin, sourceName, &res)
			continue
		}
		if strings.HasPrefix(s, "|") || strings.HasPrefix(s, ".") || strings.ContainsAny(s, "*/?") {
			res.Stats.GFWListSkippedOther++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "warn",
				Code:     "unsupported_syntax",
				Origin:   origin,
				Detail:   s,
			})
			continue
		}
		handleBare(s, origin, sourceName, &res)
	}
	if err := sc.Err(); err != nil {
		return Result{}, fmt.Errorf("read %s: %w", sourceName, err)
	}
	return res, nil
}

func handleDomainAnchor(body, raw, origin, sourceName string, tags []model.Tag, res *Result) {
	if p, err := normalize.NormalizeIP(body); err == nil {
		res.Stats.GFWListAccepted++
		res.Entries = append(res.Entries, model.RuleEntry{
			Type:   model.TypeIP,
			Value:  p.String(),
			Tags:   tags,
			Source: sourceName,
			Origin: origin,
		})
		return
	}
	host, path := splitAuthorityAndPath(body)
	host = stripPortAndBrackets(host)
	if strings.Contains(host, "*") {
		res.Stats.GFWListSkippedWild++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "wildcard_host",
			Origin:   origin,
			Detail:   raw,
		})
		if sh := matchSharedHostingWildcard(host); sh != "" {
			res.Stats.GFWListSharedFlag++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "warn",
				Code:     "shared_hosting_flagged",
				Origin:   origin,
				Detail:   fmt.Sprintf("%s (wildcard under shared platform %s; skipped, not widened)", raw, sh),
			})
		}
		return
	}
	if p, err := normalize.NormalizeIP(host); err == nil {
		if path != "" && path != "/" {
			if looksLikeCIDRMask(path) {
				res.Stats.GFWListSkippedOther++
				res.Findings = append(res.Findings, model.Finding{
					Severity: "warn",
					Code:     "invalid_cidr",
					Origin:   origin,
					Detail:   fmt.Sprintf("%s (invalid or non-canonical CIDR; skipped)", raw),
				})
				return
			}
			res.Stats.GFWListURLExtracted++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "info",
				Code:     "url_prefix_extracted",
				Origin:   origin,
				Detail:   fmt.Sprintf("%s -> ip:%s (path dropped)", raw, p.String()),
			})
		}
		res.Stats.GFWListAccepted++
		res.Entries = append(res.Entries, model.RuleEntry{
			Type:   model.TypeIP,
			Value:  p.String(),
			Tags:   tags,
			Source: sourceName,
			Origin: origin,
		})
		return
	}
	domain, err := normalize.NormalizeDomain(host, true)
	if err != nil {
		res.Stats.GFWListSkippedOther++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "invalid_domain",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", raw, err),
		})
		return
	}
	if path != "" && path != "/" {
		res.Stats.GFWListAccepted++
		res.Stats.GFWListURLExtracted++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "url_prefix_extracted",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s -> exact:%s (path dropped, not widened to suffix)", raw, domain),
		})
		if sh := matchSharedHosting(domain); sh != "" {
			res.Stats.GFWListSharedFlag++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "warn",
				Code:     "shared_hosting_flagged",
				Origin:   origin,
				Detail:   fmt.Sprintf("%s -> exact:%s (shared platform %s; kept exact)", raw, domain, sh),
			})
		}
		res.Entries = append(res.Entries, model.RuleEntry{
			Type:   model.TypeExact,
			Value:  domain,
			Tags:   tags,
			Source: sourceName,
			Origin: origin,
		})
		return
	}
	if sh := matchSharedHosting(domain); sh != "" {
		res.Stats.GFWListSharedFlag++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "shared_hosting_flagged",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s -> suffix:%s (shared platform %s; review scope)", raw, domain, sh),
		})
	}
	res.Stats.GFWListAccepted++
	res.Entries = append(res.Entries, model.RuleEntry{
		Type:   model.TypeSuffix,
		Value:  domain,
		Tags:   tags,
		Source: sourceName,
		Origin: origin,
	})
}

func handleURLPrefix(u, raw, origin, sourceName string, res *Result) {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		res.Stats.GFWListSkippedOther++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "unsupported_syntax",
			Origin:   origin,
			Detail:   raw,
		})
		return
	}
	host, path := splitAuthorityAndPath(rest)
	if idx := strings.LastIndexByte(host, '@'); idx >= 0 {
		host = host[idx+1:]
	}
	host = stripPortAndBrackets(host)
	if strings.Contains(host, "*") {
		res.Stats.GFWListSkippedWild++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "wildcard_host",
			Origin:   origin,
			Detail:   raw,
		})
		if sh := matchSharedHostingWildcard(host); sh != "" {
			res.Stats.GFWListSharedFlag++
			res.Findings = append(res.Findings, model.Finding{
				Severity: "warn",
				Code:     "shared_hosting_flagged",
				Origin:   origin,
				Detail:   fmt.Sprintf("%s (wildcard under shared platform %s; skipped, not widened)", raw, sh),
			})
		}
		return
	}
	if p, err := normalize.NormalizeIP(host); err == nil {
		res.Stats.GFWListAccepted++
		res.Stats.GFWListURLExtracted++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "info",
			Code:     "url_prefix_extracted",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s -> ip:%s", raw, p.String()),
		})
		res.Entries = append(res.Entries, model.RuleEntry{
			Type:   model.TypeIP,
			Value:  p.String(),
			Tags:   blockedGFW,
			Source: sourceName,
			Origin: origin,
		})
		return
	}
	domain, err := normalize.NormalizeDomain(host, true)
	if err != nil {
		res.Stats.GFWListSkippedOther++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "invalid_domain",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", raw, err),
		})
		return
	}
	res.Stats.GFWListAccepted++
	res.Stats.GFWListURLExtracted++
	detail := fmt.Sprintf("%s -> exact:%s", raw, domain)
	if path != "" && path != "/" {
		detail += " (path dropped)"
	}
	res.Findings = append(res.Findings, model.Finding{
		Severity: "info",
		Code:     "url_prefix_extracted",
		Origin:   origin,
		Detail:   detail,
	})
	if sh := matchSharedHosting(domain); sh != "" {
		res.Stats.GFWListSharedFlag++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "shared_hosting_flagged",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s -> exact:%s (shared platform %s; kept exact, not widened)", raw, domain, sh),
		})
	}
	res.Entries = append(res.Entries, model.RuleEntry{
		Type:   model.TypeExact,
		Value:  domain,
		Tags:   blockedGFW,
		Source: sourceName,
		Origin: origin,
	})
}

func handleBare(s, origin, sourceName string, res *Result) {
	if p, err := normalize.NormalizeIP(s); err == nil {
		res.Stats.GFWListAccepted++
		res.Entries = append(res.Entries, model.RuleEntry{
			Type:   model.TypeIP,
			Value:  p.String(),
			Tags:   blockedGFW,
			Source: sourceName,
			Origin: origin,
		})
		return
	}
	domain, err := normalize.NormalizeDomain(s, true)
	if err != nil {
		res.Stats.GFWListSkippedOther++
		res.Findings = append(res.Findings, model.Finding{
			Severity: "warn",
			Code:     "unsupported_syntax",
			Origin:   origin,
			Detail:   fmt.Sprintf("%s (%v)", s, err),
		})
		return
	}
	res.Stats.GFWListAccepted++
	res.Entries = append(res.Entries, model.RuleEntry{
		Type:   model.TypeExact,
		Value:  domain,
		Tags:   blockedGFW,
		Source: sourceName,
		Origin: origin,
	})
}

func splitAuthorityAndPath(s string) (string, string) {
	idx := strings.IndexAny(s, "/?#")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], s[idx:]
}

func stripPortAndBrackets(host string) string {
	if strings.HasPrefix(host, "[") {
		if h, _, err := net.SplitHostPort(host); err == nil {
			return h
		}
		return strings.Trim(host, "[]")
	}
	if strings.Count(host, ":") == 1 {
		if h, _, err := net.SplitHostPort(host); err == nil {
			return h
		}
	}
	return host
}

func matchSharedHosting(domain string) string {
	for _, s := range sharedHostingSuffixes {
		if normalize.DomainMatchesSuffix(domain, s) {
			return s
		}
	}
	return ""
}

func looksLikeCIDRMask(path string) bool {
	if len(path) < 2 || path[0] != '/' {
		return false
	}
	for i := 1; i < len(path); i++ {
		if path[i] < '0' || path[i] > '9' {
			return false
		}
	}
	return true
}

func matchSharedHostingWildcard(host string) string {
	lower := strings.ToLower(host)
	idx := strings.LastIndexByte(lower, '*')
	if idx < 0 {
		return matchSharedHosting(lower)
	}
	tail := lower[idx+1:]
	if tail == "" {
		head := strings.TrimRight(lower[:idx], ".")
		if prev := strings.LastIndexByte(head, '*'); prev >= 0 {
			rest := head[prev+1:]
			if dot := strings.IndexByte(rest, '.'); dot >= 0 {
				return matchSharedHosting(rest[dot+1:])
			}
			return ""
		}
		return matchSharedHosting(head)
	}
	dot := strings.IndexByte(tail, '.')
	if dot < 0 {
		return ""
	}
	base := tail[dot+1:]
	if base == "" {
		return ""
	}
	return matchSharedHosting(base)
}
