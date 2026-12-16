// Package crawler implements Leefast Crawl's core Web-to-Markdown Scrape,
// Sitemap/Link Map, Bounded BFS Crawl, and Deterministic Extract engine.
// All HTTP fetching, SSRF protection, DNS pinning, robots.txt parsing, HTML
// extraction, and Markdown conversion delegate directly to fetchkit.
package crawler

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/leefast-ai/leefast-crawl/fetchkit"
)

const (
	DefaultUserAgent      = "LeefastCrawl/1.0 (+https://crawl.leefast.com)"
	DefaultTimeout        = 15 * time.Second
	DefaultMaxBodyBytes   = 4 << 20 // 4 MiB per page
	DefaultMaxSitemapSize = 2 << 20 // 2 MiB per sitemap XML
	DefaultMapLimit       = 100
	HardMaxMapURLs        = 500
	DefaultCrawlMaxPages  = 20
	HardMaxCrawlPages     = 100
	DefaultCrawlMaxDepth  = 2
	HardMaxCrawlDepth     = 3
	HardMaxConcurrency    = 3
	MaxSitemapDepth       = 2
	MaxChildSitemaps      = 10
	MaxRobotsCacheEntries = 256
	RobotsCacheTTL        = 10 * time.Minute
	MaxCrawlDelay         = 2 * time.Second
	DefaultPoliteDelay    = 80 * time.Millisecond
	MaxExtractFields      = 32
	MaxStoredMarkdown     = 128 << 10 // 128 KiB cap
	MaxStoredTitle        = 512
	MaxStoredDescription  = 1024
	MaxStoredCanonical    = 2048
	MaxStoredLinks        = 100
	MaxStoredJSONLD       = 16 << 10
	MaxJobStoredBytes     = 8 << 20
	MaxSitemapEntries     = 5000
	MaxSitemapNesting     = 32
	MaxMapDuration        = 20 * time.Second
	MaxSyncOutputBytes    = 256 << 10
	MaxSyncResponseBytes  = 2 << 20
	MaxStoredLang         = 32
	MaxStoredURL          = 2048
	MaxSitemapIndexDepth  = 2
)

var (
	// ErrRobotsDisallowed is returned when robots.txt disallows crawling a path.
	ErrRobotsDisallowed = errors.New("crawler: disallowed by robots.txt")
	// ErrInvalidRequest indicates invalid user parameters.
	ErrInvalidRequest      = errors.New("crawler: invalid request")
	ErrOutputBudget        = errors.New("crawler: output byte budget exceeded")
	ErrCrossOriginRedirect = errors.New("crawler: cross-origin redirect blocked")
)

// Options configures a Crawler Engine.
type Options struct {
	Timeout                     time.Duration
	MaxBodyBytes                int64
	UserAgent                   string
	PoliteDelay                 time.Duration
	DisablePoliteDelay          bool
	AllowPrivateNetworksForTest bool
}

// Engine is a concurrency-safe Web-to-Markdown engine backed by fetchkit.
type Engine struct {
	client       *fetchkit.Client
	userAgent    string
	politeDelay  time.Duration
	timeout      time.Duration
	allowPrivate bool

	robotsMu    sync.Mutex
	robotsCache map[string]robotsEntry
}

type robotsEntry struct {
	doc       *fetchkit.RobotsTxt
	fetchedAt time.Time
}

// New creates a new SSRF-safe Crawler Engine using fetchkit.
func New(opts Options) *Engine {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}
	delay := opts.PoliteDelay
	if delay == 0 && !opts.DisablePoliteDelay {
		delay = DefaultPoliteDelay
	}
	client := fetchkit.NewClient(fetchkit.FetchOptions{
		Timeout:                     timeout,
		MaxBytes:                    maxBytes,
		MaxRedirects:                5,
		UserAgent:                   ua,
		BlockSchemeDowngrade:        true,
		AllowPrivateNetworksForTest: opts.AllowPrivateNetworksForTest,
	})
	return &Engine{
		client:       client,
		userAgent:    ua,
		politeDelay:  delay,
		timeout:      timeout,
		allowPrivate: opts.AllowPrivateNetworksForTest,
		robotsCache:  make(map[string]robotsEntry),
	}
}

// Close releases idle HTTP connections held by fetchkit.Client.
func (e *Engine) Close() {
	if e != nil && e.client != nil {
		e.client.CloseIdleConnections()
	}
}

// NormalizeTargetURL normalizes a user-supplied URL and validates it via fetchkit.ValidateURL.
func NormalizeTargetURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: url is required", ErrInvalidRequest)
	}
	if !strings.Contains(raw, "://") && !strings.HasPrefix(strings.ToLower(raw), "javascript:") && !strings.HasPrefix(strings.ToLower(raw), "data:") && !strings.HasPrefix(strings.ToLower(raw), "file:") {
		raw = "https://" + raw
	}
	return fetchkit.ValidateURL(raw)
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func originOf(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func canonicalPageURL(u *url.URL) string {
	cp := *u
	cp.Fragment = ""
	if cp.Path == "" {
		cp.Path = "/"
	}
	return cp.String()
}

func computeTokenSavingsPct(rawBytes, mdBytes int) int {
	if rawBytes <= 0 || mdBytes >= rawBytes {
		return 0
	}
	pct := ((rawBytes - mdBytes) * 100) / rawBytes
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func truncateUTF8(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// --- Robots.txt (bounded cache, delegated to fetchkit.ParseRobots) ---

func (e *Engine) getRobots(ctx context.Context, u *url.URL) *fetchkit.RobotsTxt {
	origin := originOf(u)
	now := time.Now()

	e.robotsMu.Lock()
	if ent, ok := e.robotsCache[origin]; ok && now.Sub(ent.fetchedAt) < RobotsCacheTTL {
		e.robotsMu.Unlock()
		return ent.doc
	}
	e.robotsMu.Unlock()

	robotsURL := origin + "/robots.txt"
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var doc *fetchkit.RobotsTxt
	res, err := e.client.FetchWithPolicy(rctx, robotsURL, func(next *url.URL, via []*http.Request) error {
		if next == nil || !sameOrigin(u, next) {
			return ErrCrossOriginRedirect
		}
		return nil
	})
	if err == nil && res != nil && res.StatusCode >= 200 && res.StatusCode < 300 {
		doc = fetchkit.ParseRobots(string(res.Body))
	}

	e.robotsMu.Lock()
	if len(e.robotsCache) >= MaxRobotsCacheEntries {
		for k, v := range e.robotsCache {
			if now.Sub(v.fetchedAt) >= RobotsCacheTTL || len(e.robotsCache) >= MaxRobotsCacheEntries {
				delete(e.robotsCache, k)
				if len(e.robotsCache) < MaxRobotsCacheEntries {
					break
				}
			}
		}
	}
	e.robotsCache[origin] = robotsEntry{doc: doc, fetchedAt: now}
	e.robotsMu.Unlock()
	return doc
}

func (e *Engine) checkRobots(ctx context.Context, u *url.URL) (*fetchkit.RobotsTxt, error) {
	doc := e.getRobots(ctx, u)
	if doc == nil {
		return nil, nil
	}
	targetPath := u.EscapedPath()
	if targetPath == "" {
		targetPath = "/"
	}
	if u.RawQuery != "" {
		targetPath += "?" + u.RawQuery
	}
	if !doc.Allowed(e.userAgent, targetPath) {
		return doc, fmt.Errorf("%w: %s", ErrRobotsDisallowed, targetPath)
	}
	return doc, nil
}

// --- 1. Scrape ---

// ScrapeRequest configures a single-URL scrape.
type ScrapeRequest struct {
	URL              string `json:"url"`
	RespectRobots    *bool  `json:"respect_robots,omitempty"`
	MaxMarkdownBytes int    `json:"max_markdown_bytes,omitempty"`
	SameOrigin       bool   `json:"-"`
}

func respectRobotsOrDefault(v *bool) bool {
	if v == nil {
		return true
	}
	return *v
}

// ScrapeResult is the clean LLM-ready Markdown and structured metadata result.
type ScrapeResult struct {
	URL             string                 `json:"url"`
	FinalURL        string                 `json:"final_url"`
	StatusCode      int                    `json:"status_code"`
	ContentType     string                 `json:"content_type"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Canonical       string                 `json:"canonical,omitempty"`
	Lang            string                 `json:"lang,omitempty"`
	OpenGraph       map[string]string      `json:"open_graph,omitempty"`
	JSONLD          []fetchkit.JSONLDBlock `json:"json_ld,omitempty"`
	Headings        []fetchkit.Heading     `json:"headings,omitempty"`
	Links           []fetchkit.Link        `json:"links,omitempty"`
	InternalLinks   int                    `json:"internal_links"`
	ExternalLinks   int                    `json:"external_links"`
	Markdown        string                 `json:"markdown"`
	Truncated       bool                   `json:"truncated,omitempty"`
	WordCount       int                    `json:"word_count"`
	RawHTMLBytes    int                    `json:"raw_html_bytes"`
	MarkdownBytes   int                    `json:"markdown_bytes"`
	TokenSavingsPct int                    `json:"token_savings_pct"`
	LikelyCSRBlank  bool                   `json:"likely_csr_blank"`
	DurationMs      int64                  `json:"duration_ms"`
}

// Scrape fetches a single URL via fetchkit.Client and converts it to clean LLM-ready Markdown.
func (e *Engine) Scrape(ctx context.Context, req ScrapeRequest) (*ScrapeResult, error) {
	u, err := NormalizeTargetURL(req.URL)
	if err != nil {
		return nil, err
	}
	if respectRobotsOrDefault(req.RespectRobots) {
		if _, err := e.checkRobots(ctx, u); err != nil {
			return nil, err
		}
	}

	if req.MaxMarkdownBytes <= 0 || req.MaxMarkdownBytes > MaxSyncOutputBytes {
		req.MaxMarkdownBytes = MaxStoredMarkdown
	}
	start := time.Now()
	fetched, err := e.fetchURL(ctx, u, respectRobotsOrDefault(req.RespectRobots), req.SameOrigin)
	if err != nil {
		return nil, err
	}
	durMs := time.Since(start).Milliseconds()

	rawBytes := len(fetched.Body)
	ctLower := strings.ToLower(strings.TrimSpace(fetched.ContentType))

	var res *ScrapeResult
	if strings.HasPrefix(ctLower, "text/plain") || strings.HasPrefix(ctLower, "text/markdown") {
		md := strings.TrimSpace(string(fetched.Body))
		truncated := fetched.Truncated
		if req.MaxMarkdownBytes > 0 {
			var t bool
			md, t = truncateUTF8(md, req.MaxMarkdownBytes)
			truncated = truncated || t
		}
		res = &ScrapeResult{
			URL:             truncateRunes(u.String(), MaxStoredURL),
			FinalURL:        truncateRunes(fetched.FinalURL, MaxStoredURL),
			StatusCode:      fetched.StatusCode,
			ContentType:     fetched.ContentType,
			Markdown:        md,
			Truncated:       truncated,
			WordCount:       len(strings.Fields(md)),
			RawHTMLBytes:    rawBytes,
			MarkdownBytes:   len(md),
			TokenSavingsPct: computeTokenSavingsPct(rawBytes, len(md)),
			DurationMs:      durMs,
		}
		return shrinkScrape(res), nil
	}

	page := fetchkit.ExtractPage(fetched.FinalURL, fetched.Body)
	md := page.Markdown
	truncated := fetched.Truncated
	if req.MaxMarkdownBytes > 0 {
		var t bool
		md, t = truncateUTF8(md, req.MaxMarkdownBytes)
		truncated = truncated || t
	}

	internalCnt, externalCnt := 0, 0
	for _, ln := range page.Links {
		if ln.Internal {
			internalCnt++
		} else {
			externalCnt++
		}
	}

	out := &ScrapeResult{
		URL:             truncateRunes(u.String(), MaxStoredURL),
		FinalURL:        truncateRunes(fetched.FinalURL, MaxStoredURL),
		StatusCode:      fetched.StatusCode,
		ContentType:     fetched.ContentType,
		Title:           truncateRunes(page.Title, MaxStoredTitle),
		Description:     truncateRunes(page.MetaDescription, MaxStoredDescription),
		Canonical:       truncateRunes(page.Canonical, MaxStoredCanonical),
		Lang:            truncateRunes(page.Lang, MaxStoredLang),
		OpenGraph:       page.OpenGraph,
		JSONLD:          boundJSONLD(page.JSONLD),
		Headings:        page.Headings,
		Links:           capLinks(page.Links),
		InternalLinks:   internalCnt,
		ExternalLinks:   externalCnt,
		Markdown:        md,
		Truncated:       truncated,
		WordCount:       page.WordCount,
		RawHTMLBytes:    rawBytes,
		MarkdownBytes:   len(md),
		TokenSavingsPct: computeTokenSavingsPct(rawBytes, len(md)),
		LikelyCSRBlank:  page.LikelyCSRBlank,
		DurationMs:      durMs,
	}
	return shrinkScrape(out), nil
}

// --- 2. Map (robots.txt Sitemaps + /sitemap.xml + homepage links) ---

// MapRequest configures same-origin URL discovery.
type MapRequest struct {
	URL           string `json:"url"`
	MaxURLs       int    `json:"max_urls,omitempty"`
	RespectRobots *bool  `json:"respect_robots,omitempty"`
}

// MapResult lists discovered same-origin URLs and their sources.
type MapResult struct {
	URL            string   `json:"url"`
	Origin         string   `json:"origin"`
	TotalFound     int      `json:"total_found"`
	Truncated      bool     `json:"truncated"`
	SitemapsParsed []string `json:"sitemaps_parsed,omitempty"`
	URLs           []string `json:"urls"`
	DurationMs     int64    `json:"duration_ms"`
}

type sitemapURLSet struct {
	URLs []struct {
		Loc string `xml:"loc"`
	} `xml:"url"`
}

type sitemapIndex struct {
	Sitemaps []struct {
		Loc string `xml:"loc"`
	} `xml:"sitemap"`
}

// Map discovers up to max_urls (capped <= 500) same-origin URLs from robots.txt Sitemaps,
// /sitemap.xml, and homepage links.
func (e *Engine) Map(ctx context.Context, req MapRequest) (*MapResult, error) {
	mapCtx, mapCancel := context.WithTimeout(ctx, MaxMapDuration)
	defer mapCancel()
	ctx = mapCtx
	u, err := NormalizeTargetURL(req.URL)
	if err != nil {
		return nil, err
	}
	respectRobots := respectRobotsOrDefault(req.RespectRobots)
	mapBytes := 0
	limit := req.MaxURLs
	if limit <= 0 {
		limit = DefaultMapLimit
	}
	if limit > HardMaxMapURLs {
		limit = HardMaxMapURLs
	}

	start := time.Now()
	origin := originOf(u)

	seen := make(map[string]struct{}, limit)
	urls := make([]string, 0, min(limit, 64))
	truncated := false
	var doc *fetchkit.RobotsTxt
	if respectRobots {
		doc = e.getRobots(ctx, u)
	}

	addURL := func(raw string) {
		parsed, err := fetchkit.ValidateURL(strings.TrimSpace(raw))
		if err != nil || !sameOrigin(u, parsed) {
			return
		}
		if respectRobots && doc != nil {
			p := parsed.EscapedPath()
			if p == "" {
				p = "/"
			}
			if !doc.Allowed(e.userAgent, p) {
				return
			}
		}
		norm := canonicalPageURL(parsed)
		if _, dup := seen[norm]; dup {
			return
		}
		if len(urls) >= limit {
			truncated = true
			return
		}
		seen[norm] = struct{}{}
		urls = append(urls, norm)
	}

	// 1. Collect candidate sitemaps from robots.txt + /sitemap.xml
	sitemapQueue := make([]string, 0, 8)
	seenSitemaps := map[string]struct{}{}
	enqueueSitemap := func(sm string) {
		parsed, err := fetchkit.ValidateURL(strings.TrimSpace(sm))
		if err != nil || !sameOrigin(u, parsed) {
			return
		}
		norm := canonicalPageURL(parsed)
		if _, ok := seenSitemaps[norm]; ok {
			return
		}
		seenSitemaps[norm] = struct{}{}
		sitemapQueue = append(sitemapQueue, norm)
	}

	robotsDoc := doc
	if robotsDoc == nil {
		robotsDoc = e.getRobots(ctx, u)
	}
	if robotsDoc != nil {
		for _, sm := range robotsDoc.Sitemaps {
			enqueueSitemap(sm)
		}
	}
	enqueueSitemap(origin + "/sitemap.xml")

	var parsedSitemaps []string
	var attempts int
	var parseSitemap func(smURL string, depth int)
	parseSitemap = func(smURL string, depth int) {
		if depth > MaxSitemapIndexDepth || attempts >= MaxChildSitemaps || len(urls) >= limit || ctx.Err() != nil {
			return
		}
		if mapBytes >= MaxJobStoredBytes {
			return
		}
		attempts++
		smU := mustURL(smURL)
		if !sameOrigin(u, smU) {
			return
		}
		if respectRobots {
			if _, err := e.checkRobots(ctx, smU); err != nil {
				return
			}
		}
		remaining := MaxJobStoredBytes - mapBytes
		if remaining <= 0 {
			return
		}
		perFetch := remaining
		if perFetch > DefaultMaxSitemapSize {
			perFetch = DefaultMaxSitemapSize
		}
		fctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		res, err := e.fetchCapped(fctx, smU, respectRobots, true, int64(perFetch))
		got := 0
		if res != nil {
			got = len(res.Body)
		}
		if got > remaining {
			got = remaining
		}
		mapBytes += got
		if err != nil || res == nil || res.StatusCode < 200 || res.StatusCode >= 300 || got == 0 {
			return
		}
		body := res.Body
		if len(body) > got {
			body = body[:got]
		}
		if len(body) > DefaultMaxSitemapSize {
			body = body[:DefaultMaxSitemapSize]
		}
		// Quick XML check
		trimmed := bytes.TrimSpace(body)
		if !bytes.HasPrefix(trimmed, []byte("<")) {
			return
		}

		var idx sitemapIndex
		if decodeSitemapIndex(trimmed, &idx) && len(idx.Sitemaps) > 0 {
			parsedSitemaps = append(parsedSitemaps, smURL)
			for _, child := range idx.Sitemaps {
				if len(parsedSitemaps) >= MaxChildSitemaps || len(urls) >= limit {
					break
				}
				childURL, err := fetchkit.ValidateURL(strings.TrimSpace(child.Loc))
				if err != nil || !sameOrigin(u, childURL) {
					continue
				}
				normChild := canonicalPageURL(childURL)
				if _, ok := seenSitemaps[normChild]; ok {
					continue
				}
				seenSitemaps[normChild] = struct{}{}
				parseSitemap(normChild, depth+1)
			}
			return
		}

		var set sitemapURLSet
		if decodeSitemapSet(trimmed, &set) && len(set.URLs) > 0 {
			parsedSitemaps = append(parsedSitemaps, smURL)
			for _, item := range set.URLs {
				addURL(item.Loc)
			}
		}
	}

	for _, sm := range sitemapQueue {
		if len(urls) >= limit || len(parsedSitemaps) >= MaxChildSitemaps {
			break
		}
		parseSitemap(sm, 0)
	}

	// 2. Always include start URL (if allowed) and homepage internal links
	addURL(u.String())
	if len(urls) < limit && ctx.Err() == nil {
		pageRes, err := e.Scrape(ctx, ScrapeRequest{
			URL:           u.String(),
			RespectRobots: req.RespectRobots,
			SameOrigin:    true,
		})
		if err == nil && pageRes != nil {
			for _, ln := range pageRes.Links {
				if ln.Internal {
					addURL(ln.Href)
				}
			}
		}
	}

	out := &MapResult{
		URL:            u.String(),
		Origin:         origin,
		TotalFound:     len(urls),
		Truncated:      truncated,
		SitemapsParsed: parsedSitemaps,
		URLs:           urls,
		DurationMs:     time.Since(start).Milliseconds(),
	}
	return shrinkMap(out), nil
}

// --- 3. Crawl (Bounded BFS, <= 3 goroutines, same-origin, robots.txt, clean ctx shutdown) ---

// CrawlRequest configures a bounded multi-page BFS crawl.
type CrawlRequest struct {
	URL           string `json:"url"`
	MaxPages      int    `json:"max_pages,omitempty"`
	MaxDepth      *int   `json:"max_depth,omitempty"`
	Concurrency   int    `json:"concurrency,omitempty"`
	RespectRobots *bool  `json:"respect_robots,omitempty"`
}

// CrawledPage represents a single crawled page in a BFS job.
type CrawledPage struct {
	URL             string `json:"url"`
	FinalURL        string `json:"final_url"`
	Depth           int    `json:"depth"`
	StatusCode      int    `json:"status_code"`
	Title           string `json:"title"`
	Description     string `json:"description"`
	Canonical       string `json:"canonical,omitempty"`
	Lang            string `json:"lang,omitempty"`
	Markdown        string `json:"markdown"`
	RawHTMLBytes    int    `json:"raw_html_bytes"`
	MarkdownBytes   int    `json:"markdown_bytes"`
	WordCount       int    `json:"word_count"`
	TokenSavingsPct int    `json:"token_savings_pct"`
	LikelyCSRBlank  bool   `json:"likely_csr_blank"`
	DurationMs      int64  `json:"duration_ms"`
	Error           string `json:"error,omitempty"`
}

// CrawlSummary summarizes a finished BFS crawl run.
type CrawlSummary struct {
	StartURL           string        `json:"start_url"`
	Origin             string        `json:"origin"`
	MaxPages           int           `json:"max_pages"`
	MaxDepth           int           `json:"max_depth"`
	PagesCompleted     int           `json:"pages_completed"`
	PagesFailed        int           `json:"pages_failed"`
	TotalRawBytes      int64         `json:"total_raw_bytes"`
	TotalMarkdownBytes int64         `json:"total_markdown_bytes"`
	Canceled           bool          `json:"canceled"`
	DurationMs         int64         `json:"duration_ms"`
	Pages              []CrawledPage `json:"pages,omitempty"`
}

// NormalizeCrawlParams clamps max_pages (1..100), max_depth (0..3), and concurrency (1..3).
func NormalizeCrawlParams(req CrawlRequest) (maxPages, maxDepth, concurrency int) {
	maxPages = req.MaxPages
	if maxPages <= 0 {
		maxPages = DefaultCrawlMaxPages
	}
	if maxPages > HardMaxCrawlPages {
		maxPages = HardMaxCrawlPages
	}
	if req.MaxDepth == nil {
		maxDepth = DefaultCrawlMaxDepth
	} else {
		maxDepth = *req.MaxDepth
	}
	if maxDepth < 0 {
		maxDepth = 0
	}
	if maxDepth > HardMaxCrawlDepth {
		maxDepth = HardMaxCrawlDepth
	}
	concurrency = req.Concurrency
	if concurrency <= 0 {
		concurrency = HardMaxConcurrency
	}
	if concurrency > HardMaxConcurrency {
		concurrency = HardMaxConcurrency
	}
	return maxPages, maxDepth, concurrency
}

var nonHTMLAssetExts = map[string]struct{}{
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".svg": {}, ".ico": {},
	".pdf": {}, ".zip": {}, ".tar": {}, ".gz": {}, ".tgz": {}, ".dmg": {}, ".exe": {},
	".mp4": {}, ".webm": {}, ".mp3": {}, ".wav": {}, ".ogg": {}, ".mov": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {}, ".css": {}, ".js": {}, ".mjs": {},
	".map": {}, ".wasm": {},
}

func isLikelyAssetURL(u *url.URL) bool {
	ext := strings.ToLower(path.Ext(u.Path))
	_, ok := nonHTMLAssetExts[ext]
	return ok
}

type crawlTask struct {
	rawURL string
	depth  int
}

// Crawl runs a bounded BFS same-origin crawl with a capped worker pool (<= 3),
// robots.txt enforcement, polite per-host throttling, and immediate context cancellation.
func (e *Engine) Crawl(ctx context.Context, req CrawlRequest, onPage func(*CrawledPage)) (*CrawlSummary, error) {
	startU, err := NormalizeTargetURL(req.URL)
	if err != nil {
		return nil, err
	}
	maxPages, maxDepth, concurrency := NormalizeCrawlParams(req)
	respectRobots := respectRobotsOrDefault(req.RespectRobots)

	var robotsDoc *fetchkit.RobotsTxt
	if respectRobots {
		var rErr error
		robotsDoc, rErr = e.checkRobots(ctx, startU)
		if rErr != nil {
			return nil, rErr
		}
	}

	delay := e.politeDelay
	if robotsDoc != nil {
		if cd := robotsDoc.CrawlDelay(e.userAgent); cd > 0 {
			d := time.Duration(cd * float64(time.Second))
			if d > MaxCrawlDelay {
				d = MaxCrawlDelay
			}
			if d > delay {
				delay = d
			}
		}
	}

	start := time.Now()
	summary := &CrawlSummary{
		StartURL: startU.String(),
		Origin:   originOf(startU),
		MaxPages: maxPages,
		MaxDepth: maxDepth,
	}

	var (
		mu           sync.Mutex
		cond         = sync.NewCond(&mu)
		queue        = []crawlTask{{rawURL: canonicalPageURL(startU), depth: 0}}
		seen         = map[string]struct{}{canonicalPageURL(startU): {}}
		inFlight     = 0
		dispatched   = 0
		closed       = false
		flyingDepths []int
	)

	// Wake waiting workers immediately when ctx is canceled.
	doneWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			mu.Lock()
			closed = true
			cond.Broadcast()
			mu.Unlock()
		case <-doneWatch:
		}
	}()
	defer close(doneWatch)

	var throttleMu sync.Mutex
	var lastFetch time.Time
	waitPolite := func() error {
		if delay <= 0 {
			return ctx.Err()
		}
		throttleMu.Lock()
		wait := time.Until(lastFetch.Add(delay))
		if wait <= 0 {
			lastFetch = time.Now()
			throttleMu.Unlock()
			return ctx.Err()
		}
		nextSlot := lastFetch.Add(delay)
		lastFetch = nextSlot
		throttleMu.Unlock()

		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				for {
					for len(queue) == 0 && inFlight > 0 && !closed && dispatched < maxPages {
						cond.Wait()
					}
					if closed || ctx.Err() != nil || dispatched >= maxPages || len(queue) == 0 {
						mu.Unlock()
						return
					}
					minDepth := queue[0].depth
					for _, qt := range queue {
						if qt.depth < minDepth {
							minDepth = qt.depth
						}
					}
					if inFlight > 0 {
						deepest := -1
						for _, d := range flyingDepths {
							if d > deepest {
								deepest = d
							}
						}
						if deepest >= 0 && minDepth > deepest {
							cond.Wait()
							continue
						}
					}
					break
				}
				minDepth := queue[0].depth
				for _, qt := range queue {
					if qt.depth < minDepth {
						minDepth = qt.depth
					}
				}
				pick := 0
				for pi, qt := range queue {
					if qt.depth == minDepth {
						pick = pi
						break
					}
				}
				task := queue[pick]
				queue = append(queue[:pick], queue[pick+1:]...)
				dispatched++
				inFlight++
				flyingDepths = append(flyingDepths, task.depth)
				mu.Unlock()

				if err := waitPolite(); err != nil {
					mu.Lock()
					inFlight--
					flyingDepths = dropOneDepth(flyingDepths, task.depth)
					closed = true
					cond.Broadcast()
					mu.Unlock()
					return
				}

				pageRes, fetchErr := e.Scrape(ctx, ScrapeRequest{
					URL:              task.rawURL,
					RespectRobots:    req.RespectRobots,
					MaxMarkdownBytes: MaxStoredMarkdown,
					SameOrigin:       true,
				})

				var cp CrawledPage
				if fetchErr != nil {
					cp = CrawledPage{
						URL:      task.rawURL,
						FinalURL: task.rawURL,
						Depth:    task.depth,
						Error:    publicCrawlMessage(fetchErr),
					}
				} else {
					cp = CrawledPage{
						URL:             task.rawURL,
						FinalURL:        pageRes.FinalURL,
						Depth:           task.depth,
						StatusCode:      pageRes.StatusCode,
						Title:           pageRes.Title,
						Description:     pageRes.Description,
						Canonical:       pageRes.Canonical,
						Lang:            pageRes.Lang,
						Markdown:        pageRes.Markdown,
						RawHTMLBytes:    pageRes.RawHTMLBytes,
						MarkdownBytes:   pageRes.MarkdownBytes,
						WordCount:       pageRes.WordCount,
						TokenSavingsPct: pageRes.TokenSavingsPct,
						LikelyCSRBlank:  pageRes.LikelyCSRBlank,
						DurationMs:      pageRes.DurationMs,
					}
				}

				if onPage != nil && ctx.Err() == nil {
					onPage(&cp)
				}

				mu.Lock()
				if fetchErr != nil {
					summary.PagesFailed++
				} else {
					summary.PagesCompleted++
					summary.TotalRawBytes += int64(cp.RawHTMLBytes)
					summary.TotalMarkdownBytes += int64(cp.MarkdownBytes)
					if onPage == nil {
						summary.Pages = append(summary.Pages, cp)
					}
					if task.depth < maxDepth && !closed && dispatched < maxPages {
						for _, ln := range pageRes.Links {
							if !ln.Internal {
								continue
							}
							candU, err := fetchkit.ValidateURL(ln.Href)
							if err != nil || !sameOrigin(startU, candU) || isLikelyAssetURL(candU) {
								continue
							}
							if respectRobots && robotsDoc != nil {
								p := candU.EscapedPath()
								if p == "" {
									p = "/"
								}
								if !robotsDoc.Allowed(e.userAgent, p) {
									continue
								}
							}
							norm := canonicalPageURL(candU)
							if _, exists := seen[norm]; exists {
								continue
							}
							if len(seen) >= maxPages*4 {
								break
							}
							seen[norm] = struct{}{}
							queue = append(queue, crawlTask{rawURL: norm, depth: task.depth + 1})
						}
					}
				}
				inFlight--
				if len(queue) == 0 && inFlight == 0 {
					closed = true
				}
				cond.Broadcast()
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	summary.Canceled = ctx.Err() != nil
	summary.DurationMs = time.Since(start).Milliseconds()
	return shrinkCrawl(summary), nil
}

// --- 4. Extract (Deterministic Structured Extraction — Zero LLM Needed) ---

// ExtractFieldSpec specifies one deterministic extraction target.
// Supported selectors:
//   - "meta:title" | "meta:description" | "meta:canonical" | "meta:lang"
//   - "og:<property>" (or "og:*" for full map)
//   - "jsonld" | "jsonld:<type>" | "jsonld:<field>"
//   - "headings" | "heading:h1".."heading:h6"
//   - "links:internal" | "links:external" | "links:contains:<substr>"
//   - "markdown:section:<heading_substr>"
//   - "text:contains:<substr>"
type ExtractFieldSpec struct {
	Name     string `json:"name"`
	Selector string `json:"selector"`
}

// ExtractRequest configures deterministic structured extraction.
type ExtractRequest struct {
	URL           string             `json:"url"`
	Fields        []ExtractFieldSpec `json:"fields,omitempty"`
	RespectRobots *bool              `json:"respect_robots,omitempty"`
}

// ExtractResult holds deterministic typed fields extracted from a page.
type ExtractResult struct {
	URL        string         `json:"url"`
	FinalURL   string         `json:"final_url"`
	StatusCode int            `json:"status_code"`
	Data       map[string]any `json:"data"`
	DurationMs int64          `json:"duration_ms"`
}

// Extract fetches a page via Scrape and extracts typed structured fields deterministically.
func (e *Engine) Extract(ctx context.Context, req ExtractRequest) (*ExtractResult, error) {
	if len(req.Fields) > MaxExtractFields {
		return nil, fmt.Errorf("%w: at most %d extract fields allowed", ErrInvalidRequest, MaxExtractFields)
	}
	scraped, err := e.Scrape(ctx, ScrapeRequest{
		URL:           req.URL,
		RespectRobots: req.RespectRobots,
	})
	if err != nil {
		return nil, err
	}

	data := make(map[string]any)
	if len(req.Fields) == 0 {
		data["title"] = scraped.Title
		data["description"] = scraped.Description
		data["canonical"] = scraped.Canonical
		data["lang"] = scraped.Lang
		data["open_graph"] = scraped.OpenGraph
		data["json_ld"] = parseJSONLDObjects(scraped.JSONLD)
		data["headings"] = scraped.Headings
		data["internal_links_count"] = scraped.InternalLinks
		data["external_links_count"] = scraped.ExternalLinks
		data["word_count"] = scraped.WordCount
		data["token_savings_pct"] = scraped.TokenSavingsPct
	} else {
		parsedLD := parseJSONLDObjects(scraped.JSONLD)
		for _, f := range req.Fields {
			name := strings.TrimSpace(f.Name)
			sel := strings.TrimSpace(f.Selector)
			if name == "" || sel == "" {
				continue
			}
			data[name] = evalSelector(scraped, parsedLD, sel)
		}
	}

	out := &ExtractResult{
		URL:        scraped.URL,
		FinalURL:   scraped.FinalURL,
		StatusCode: scraped.StatusCode,
		Data:       data,
		DurationMs: scraped.DurationMs,
	}
	return shrinkExtract(out), nil
}

func parseJSONLDObjects(blocks []fetchkit.JSONLDBlock) []any {
	out := make([]any, 0, len(blocks))
	for _, b := range blocks {
		if !b.Valid || strings.TrimSpace(b.Raw) == "" {
			continue
		}
		var v any
		if json.Unmarshal([]byte(b.Raw), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func evalSelector(s *ScrapeResult, parsedLD []any, selector string) any {
	lower := strings.ToLower(selector)
	switch {
	case lower == "meta:title" || lower == "title":
		return s.Title
	case lower == "meta:description" || lower == "description":
		return s.Description
	case lower == "meta:canonical" || lower == "canonical":
		return s.Canonical
	case lower == "meta:lang" || lower == "lang":
		return s.Lang
	case lower == "og:*" || lower == "open_graph":
		return s.OpenGraph
	case strings.HasPrefix(lower, "og:"):
		prop := strings.TrimSpace(selector[3:])
		if v, ok := s.OpenGraph[prop]; ok {
			return v
		}
		if v, ok := s.OpenGraph["og:"+prop]; ok {
			return v
		}
		return ""
	case lower == "jsonld":
		return parsedLD
	case strings.HasPrefix(lower, "jsonld:"):
		key := strings.TrimSpace(selector[7:])
		return lookupJSONLD(parsedLD, key)
	case lower == "headings":
		return s.Headings
	case strings.HasPrefix(lower, "heading:h") && len(lower) == len("heading:h1"):
		lvl := int(lower[len(lower)-1] - '0')
		var out []string
		for _, h := range s.Headings {
			if h.Level == lvl {
				out = append(out, h.Text)
			}
		}
		return out
	case lower == "links" || lower == "links:all":
		return s.Links
	case lower == "links:internal":
		var out []fetchkit.Link
		for _, l := range s.Links {
			if l.Internal {
				out = append(out, l)
			}
		}
		return out
	case lower == "links:external":
		var out []fetchkit.Link
		for _, l := range s.Links {
			if !l.Internal {
				out = append(out, l)
			}
		}
		return out
	case strings.HasPrefix(lower, "links:contains:"):
		needle := strings.ToLower(strings.TrimSpace(selector[len("links:contains:"):]))
		var out []fetchkit.Link
		for _, l := range s.Links {
			if needle == "" || strings.Contains(strings.ToLower(l.Href), needle) || strings.Contains(strings.ToLower(l.Text), needle) {
				out = append(out, l)
			}
		}
		return out
	case strings.HasPrefix(lower, "markdown:section:"):
		needle := strings.ToLower(strings.TrimSpace(selector[len("markdown:section:"):]))
		return extractMarkdownSection(s.Markdown, needle)
	case strings.HasPrefix(lower, "text:contains:"):
		needle := strings.ToLower(strings.TrimSpace(selector[len("text:contains:"):]))
		var matches []string
		for _, line := range strings.Split(s.Markdown, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if strings.Contains(strings.ToLower(trimmed), needle) {
				matches = append(matches, trimmed)
				if len(matches) >= 20 {
					break
				}
			}
		}
		return matches
	default:
		return nil
	}
}

func lookupJSONLD(items []any, key string) any {
	parts := strings.Split(key, ".")
	var found []any
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 || len(found) >= 32 {
			return
		}
		switch node := v.(type) {
		case map[string]any:
			if len(parts) == 2 {
				if t, ok := node["@type"]; ok && strings.EqualFold(fmt.Sprint(t), parts[0]) {
					if val, ok := node[parts[1]]; ok {
						found = append(found, val)
					}
				}
			} else if len(parts) == 1 {
				if val, ok := node[parts[0]]; ok {
					found = append(found, val)
				}
			}
			for _, child := range node {
				walk(child, depth+1)
			}
		case []any:
			for _, child := range node {
				walk(child, depth+1)
			}
		}
	}
	for _, it := range items {
		walk(it, 0)
	}
	if len(found) == 1 {
		return found[0]
	}
	return found
}

func extractMarkdownSection(md, headingNeedle string) string {
	if headingNeedle == "" {
		return ""
	}
	lines := strings.Split(md, "\n")
	inSection := false
	sectionLevel := 0
	var out []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			lvl := 0
			for lvl < len(trimmed) && trimmed[lvl] == '#' {
				lvl++
			}
			title := strings.TrimSpace(trimmed[lvl:])
			if inSection && lvl <= sectionLevel {
				break
			}
			if !inSection && strings.Contains(strings.ToLower(title), headingNeedle) {
				inSection = true
				sectionLevel = lvl
				out = append(out, line)
				continue
			}
		}
		if inSection {
			out = append(out, line)
			if len(out) >= 200 {
				break
			}
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// Helper for reading bounded XML/HTTP bodies cleanly if needed.

func PublicError(err error) (code, message string) {
	switch {
	case err == nil:
		return "", ""
	case errors.Is(err, ErrRobotsDisallowed):
		return "robots_disallowed", "target is disallowed by robots.txt"
	case errors.Is(err, ErrCrossOriginRedirect):
		return "cross_origin_redirect", "redirect left the start origin"
	case errors.Is(err, ErrOutputBudget):
		return "output_budget", "response exceeded the output byte budget"
	case errors.Is(err, fetchkit.ErrBlockedAddress):
		return "blocked_address", "target address is blocked by SSRF policy"
	case errors.Is(err, fetchkit.ErrInvalidURL), errors.Is(err, ErrInvalidRequest):
		return "invalid_target", "invalid target url"
	default:
		return "fetch_failed", "the target could not be fetched"
	}
}

func Depth(n int) *int { return &n }

func publicCrawlMessage(err error) string {
	_, msg := PublicError(err)
	return msg
}

func (e *Engine) fetchURL(ctx context.Context, u *url.URL, respectRobots, sameOriginOnly bool) (*fetchkit.FetchResult, error) {
	if u == nil || u.Host == "" {
		return nil, fmt.Errorf("%w: url is required", ErrInvalidRequest)
	}
	policy := func(next *url.URL, via []*http.Request) error {
		if next == nil {
			return fmt.Errorf("%w: empty redirect", ErrInvalidRequest)
		}
		if sameOriginOnly && !sameOrigin(u, next) {
			return ErrCrossOriginRedirect
		}
		if respectRobots {
			if _, err := e.checkRobots(ctx, next); err != nil {
				return err
			}
		}
		return nil
	}
	return e.client.FetchWithPolicy(ctx, u.String(), policy)
}

func mustURL(raw string) *url.URL {
	u, err := fetchkit.ValidateURL(raw)
	if err != nil {
		return &url.URL{Scheme: "https", Host: "invalid.invalid"}
	}
	return u
}

func capLinks(in []fetchkit.Link) []fetchkit.Link {
	n := len(in)
	if n > MaxStoredLinks {
		n = MaxStoredLinks
	}
	out := make([]fetchkit.Link, 0, n)
	for _, ln := range in[:n] {
		ln.Href = truncateRunes(ln.Href, MaxStoredURL)
		ln.Text = truncateRunes(ln.Text, MaxStoredTitle)
		out = append(out, ln)
	}
	return out
}

func boundJSONLD(in []fetchkit.JSONLDBlock) []fetchkit.JSONLDBlock {
	var total int
	out := make([]fetchkit.JSONLDBlock, 0, len(in))
	for _, b := range in {
		if total+len(b.Raw) > MaxStoredJSONLD {
			break
		}
		total += len(b.Raw)
		out = append(out, b)
	}
	return out
}

func truncateRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	out, _ := truncateUTF8(s, max)
	return out
}

func dropOneDepth(depths []int, depth int) []int {
	for i, d := range depths {
		if d == depth {
			return append(append([]int{}, depths[:i]...), depths[i+1:]...)
		}
	}
	return depths
}

func decodeSitemapIndex(body []byte, idx *sitemapIndex) bool { return decodeLimitedXML(body, idx) }
func decodeSitemapSet(body []byte, set *sitemapURLSet) bool  { return decodeLimitedXML(body, set) }

func decodeLimitedXML(body []byte, dst any) bool {
	dec := xml.NewDecoder(bytes.NewReader(body))
	var depth, entries int
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			entries++
			if depth > MaxSitemapNesting || entries > MaxSitemapEntries {
				return false
			}
		case xml.EndElement:
			if depth > 0 {
				depth--
			}
		}
	}
	return xml.Unmarshal(body, dst) == nil
}

func (e *Engine) fetchCapped(ctx context.Context, u *url.URL, respectRobots, sameOriginOnly bool, maxBytes int64) (*fetchkit.FetchResult, error) {
	if maxBytes <= 0 {
		return nil, ErrOutputBudget
	}
	if e.client != nil {
		// Dedicated client so this sitemap read cannot exceed the remaining map budget.
		c := fetchkit.NewClient(fetchkit.FetchOptions{
			Timeout:                     e.timeout,
			MaxBytes:                    maxBytes,
			MaxRedirects:                5,
			UserAgent:                   e.userAgent,
			BlockSchemeDowngrade:        true,
			AllowPrivateNetworksForTest: e.allowPrivate,
		})
		defer c.CloseIdleConnections()
		policy := func(next *url.URL, via []*http.Request) error {
			if next == nil {
				return fmt.Errorf("%w: empty redirect", ErrInvalidRequest)
			}
			if sameOriginOnly && !sameOrigin(u, next) {
				return ErrCrossOriginRedirect
			}
			if respectRobots {
				if _, err := e.checkRobots(ctx, next); err != nil {
					return err
				}
			}
			return nil
		}
		return c.FetchWithPolicy(ctx, u.String(), policy)
	}
	return e.fetchURL(ctx, u, respectRobots, sameOriginOnly)
}

func shrinkScrape(res *ScrapeResult) *ScrapeResult {
	if res == nil {
		return nil
	}
	for {
		b, err := json.Marshal(res)
		if err != nil || len(b)+1 <= MaxSyncResponseBytes {
			return res
		}
		switch {
		case len(res.Markdown) > 1024:
			res.Markdown = res.Markdown[:len(res.Markdown)/2]
			res.MarkdownBytes = len(res.Markdown)
			res.Truncated = true
		case len(res.Links) > 0:
			res.Links = res.Links[:len(res.Links)/2]
		case len(res.Headings) > 0:
			res.Headings = res.Headings[:len(res.Headings)/2]
		case len(res.OpenGraph) > 0:
			res.OpenGraph = nil
		case len(res.JSONLD) > 0:
			res.JSONLD = nil
		default:
			res.Markdown = ""
			return res
		}
	}
}

func shrinkExtract(res *ExtractResult) *ExtractResult {
	if res == nil {
		return nil
	}
	for {
		b, err := json.Marshal(res)
		if err != nil || len(b)+1 <= MaxSyncResponseBytes {
			return res
		}
		if len(res.Data) == 0 {
			return res
		}
		for k, v := range res.Data {
			if s, ok := v.(string); ok && len(s) > 256 {
				res.Data[k] = s[:len(s)/2]
				break
			}
			delete(res.Data, k)
			break
		}
	}
}

func shrinkCrawl(sum *CrawlSummary) *CrawlSummary {
	if sum == nil {
		return nil
	}
	for {
		b, err := json.Marshal(sum)
		if err != nil || len(b)+1 <= MaxSyncResponseBytes {
			return sum
		}
		if len(sum.Pages) == 0 {
			return sum
		}
		last := &sum.Pages[len(sum.Pages)-1]
		if len(last.Markdown) > 256 {
			last.Markdown = last.Markdown[:len(last.Markdown)/2]
			continue
		}
		sum.Pages = sum.Pages[:len(sum.Pages)-1]
	}
}

func shrinkMap(res *MapResult) *MapResult {
	if res == nil {
		return nil
	}
	for {
		b, err := json.Marshal(res)
		if err != nil || len(b)+1 <= MaxSyncResponseBytes {
			return res
		}
		if len(res.URLs) == 0 {
			res.SitemapsParsed = nil
			return res
		}
		res.URLs = res.URLs[:len(res.URLs)/2]
		res.TotalFound = len(res.URLs)
		res.Truncated = true
	}
}
