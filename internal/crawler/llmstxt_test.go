package crawler

import (
	"strings"
	"testing"
)

func TestRenderLLMsTxtSections(t *testing.T) {
	sum := &CrawlSummary{
		Pages: []CrawledPage{
			{URL: "https://example.com/", Title: "Home", Description: "Welcome", FinalURL: "https://example.com/"},
			{URL: "https://example.com/docs/start", Title: "Start", Description: "Docs entry", FinalURL: "https://example.com/docs/start"},
			{URL: "https://example.com/api/v1", Title: "API", Description: "HTTP API", FinalURL: "https://example.com/api/v1"},
		},
	}
	out := RenderLLMsTxt(sum)
	for _, want := range []string{"## Docs", "## API", "## Pages", "- [Start]", "- [API]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}
