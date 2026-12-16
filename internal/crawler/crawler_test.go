package crawler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leefast-ai/leefast-crawl/fetchkit"
)

func newTestSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "User-agent: *\nDisallow: /private/\nSitemap: http://%s/sitemap.xml\n", r.Host)
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://%s/</loc></url>
  <url><loc>http://%s/docs</loc></url>
  <url><loc>http://%s/pricing</loc></url>
  <url><loc>http://%s/private/secret</loc></url>
</urlset>`, r.Host, r.Host, r.Host, r.Host)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
  <title>Acme Docs</title>
  <meta name="description" content="Fast web to markdown docs">
  <meta property="og:title" content="Acme OG Title">
  <link rel="canonical" href="http://%s/">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"SoftwareApplication","name":"Acme","offers":{"price":"19"}}</script>
</head>
<body>
  <nav><a href="/docs">Docs</a><a href="/pricing">Pricing</a><a href="/private/secret">Private</a><a href="https://example.org/ext">External</a></nav>
  <main>
    <h1>Welcome to Acme</h1>
    <p>Build reliable RAG pipelines with single-binary markdown extraction.</p>
    <h2>Quickstart</h2>
    <p>Run crawl scrape to get clean markdown.</p>
  </main>
</body>
</html>`, r.Host)
	})
	mux.HandleFunc("/docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>Docs Guide</title></head><body><h1>Docs Guide</h1><p>Detailed guide content.</p><a href="/docs/api">API Ref</a></body></html>`)
	})
	mux.HandleFunc("/docs/api", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>API Ref</title></head><body><h1>API Reference</h1><p>Endpoints and examples.</p></body></html>`)
	})
	mux.HandleFunc("/pricing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>Pricing</title></head><body><h1>Pricing</h1><p>Starts at $19 one-time.</p></body></html>`)
	})
	mux.HandleFunc("/private/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><h1>Top Secret</h1></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDefaultClientRejectsSSRF(t *testing.T) {
	srv := newTestSite(t)
	eng := New(Options{DisablePoliteDelay: true})
	defer eng.Close()

	_, err := eng.Scrape(context.Background(), ScrapeRequest{URL: srv.URL})
	if err == nil {
		t.Fatal("expected default SSRF-safe engine to reject loopback httptest server")
	}
	if !errors.Is(err, fetchkit.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress, got: %v", err)
	}
}

func TestScrapeMapCrawlAndExtract(t *testing.T) {
	srv := newTestSite(t)
	eng := New(Options{AllowPrivateNetworksForTest: true, DisablePoliteDelay: true})
	defer eng.Close()

	ctx := context.Background()

	// 1. Scrape
	scraped, err := eng.Scrape(ctx, ScrapeRequest{URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("Scrape failed: %v", err)
	}
	if scraped.Title != "Acme Docs" {
		t.Fatalf("unexpected title: %q", scraped.Title)
	}
	if !strings.Contains(scraped.Markdown, "Welcome to Acme") {
		t.Fatalf("markdown missing heading: %q", scraped.Markdown)
	}
	if scraped.RawHTMLBytes <= scraped.MarkdownBytes || scraped.TokenSavingsPct <= 0 {
		t.Fatalf("expected positive token savings, got raw=%d md=%d pct=%d", scraped.RawHTMLBytes, scraped.MarkdownBytes, scraped.TokenSavingsPct)
	}
	if scraped.InternalLinks < 2 || scraped.ExternalLinks < 1 {
		t.Fatalf("unexpected link counts internal=%d external=%d", scraped.InternalLinks, scraped.ExternalLinks)
	}

	// 2. Robots enforcement
	_, err = eng.Scrape(ctx, ScrapeRequest{URL: srv.URL + "/private/secret"})
	if !errors.Is(err, ErrRobotsDisallowed) {
		t.Fatalf("expected ErrRobotsDisallowed on /private/secret, got: %v", err)
	}

	// 3. Map (sitemap + homepage links, excludes /private/secret)
	mapped, err := eng.Map(ctx, MapRequest{URL: srv.URL + "/", MaxURLs: 50})
	if err != nil {
		t.Fatalf("Map failed: %v", err)
	}
	if mapped.TotalFound < 3 {
		t.Fatalf("expected >= 3 mapped urls, got %d (%v)", mapped.TotalFound, mapped.URLs)
	}
	for _, u := range mapped.URLs {
		if strings.Contains(u, "/private/secret") {
			t.Fatalf("robots-disallowed URL leaked into map: %s", u)
		}
	}

	// 4. Bounded BFS Crawl
	var callbackPages atomic.Int32
	sum, err := eng.Crawl(ctx, CrawlRequest{
		URL:         srv.URL + "/",
		MaxPages:    10,
		MaxDepth:    Depth(2),
		Concurrency: 3,
	}, func(p *CrawledPage) {
		callbackPages.Add(1)
		if strings.Contains(p.URL, "/private/secret") {
			t.Errorf("crawler visited robots-disallowed page: %s", p.URL)
		}
	})
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}
	if sum.PagesCompleted != 4 {
		t.Fatalf("expected 4 crawled pages (/, /docs, /pricing, /docs/api), got %d (failed=%d)", sum.PagesCompleted, sum.PagesFailed)
	}
	if int(callbackPages.Load()) != 4 {
		t.Fatalf("expected 4 callback invocations, got %d", callbackPages.Load())
	}

	// 5. Extract
	ext, err := eng.Extract(ctx, ExtractRequest{
		URL: srv.URL + "/",
		Fields: []ExtractFieldSpec{
			{Name: "title", Selector: "meta:title"},
			{Name: "og_title", Selector: "og:title"},
			{Name: "app_name", Selector: "jsonld:SoftwareApplication.name"},
			{Name: "h1", Selector: "heading:h1"},
			{Name: "quickstart", Selector: "markdown:section:quickstart"},
		},
	})
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if ext.Data["title"] != "Acme Docs" {
		t.Fatalf("unexpected extracted title: %v", ext.Data["title"])
	}
	if ext.Data["og_title"] != "Acme OG Title" {
		t.Fatalf("unexpected extracted og_title: %v", ext.Data["og_title"])
	}
	if ext.Data["app_name"] != "Acme" {
		t.Fatalf("unexpected extracted jsonld app_name: %v", ext.Data["app_name"])
	}
	if !strings.Contains(fmt.Sprint(ext.Data["quickstart"]), "Run crawl scrape") {
		t.Fatalf("unexpected quickstart section: %v", ext.Data["quickstart"])
	}
}

func TestCrawlContextCancellationCleanShutdown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			http.NotFound(w, r)
			return
		}
		select {
		case <-time.After(150 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><h1>Slow</h1><a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a></body></html>`)
	}))
	defer srv.Close()

	eng := New(Options{AllowPrivateNetworksForTest: true, DisablePoliteDelay: true})
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	sum, err := eng.Crawl(ctx, CrawlRequest{URL: srv.URL + "/", MaxPages: 20, MaxDepth: Depth(2)}, nil)
	if err != nil {
		t.Fatalf("Crawl error: %v", err)
	}
	if !sum.Canceled {
		t.Fatalf("expected crawl summary Canceled=true")
	}
}

func TestSitemapDisallowedNeverFetched(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /secret.xml\nAllow: /\n"))
			return
		}
		if r.URL.Path == "/secret.xml" {
			hits.Add(1)
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/sitemap.xml" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset><url><loc>` + "http://" + r.Host + `/</loc></url></urlset>`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><title>ok</title></html>"))
	}))
	defer srv.Close()
	eng := New(Options{AllowPrivateNetworksForTest: true, DisablePoliteDelay: true, Timeout: 2 * time.Second})
	defer eng.Close()
	// robots lists the disallowed sitemap; Map must not fetch it
	res, err := eng.Map(context.Background(), MapRequest{URL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("disallowed sitemap fetched %d times", hits.Load())
	}
	if res == nil {
		t.Fatal("nil map")
	}
}
