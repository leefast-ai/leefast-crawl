// Package mcpschema holds transport-independent MCP tool schemas and input clamps
// shared by the remote /mcp server and the leefast-crawl mcp stdio command.
package mcpschema

// localDefinitions returns the four on-machine tools shared by every build.
func localDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "crawl_scrape",
			"description": "Scrape a single URL into clean, LLM-ready Markdown with metadata, OpenGraph, JSON-LD, links, and raw HTML vs Markdown token savings.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"url"},
				"properties": map[string]any{
					"url":            map[string]any{"type": "string", "description": "Target HTTP/HTTPS URL to scrape"},
					"respect_robots": map[string]any{"type": "boolean", "description": "Respect robots.txt rules (default true)"},
				},
			},
		},
		{
			"name":        "crawl_map",
			"description": "Discover up to 500 same-origin URLs for a website via robots.txt Sitemaps, /sitemap.xml, and homepage links.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"url"},
				"properties": map[string]any{
					"url":            map[string]any{"type": "string", "description": "Site root or page URL"},
					"max_urls":       map[string]any{"type": "integer", "description": "Maximum URLs to return (1..500, default 100)"},
					"respect_robots": map[string]any{"type": "boolean", "description": "Respect robots.txt rules (default true)"},
				},
			},
		},
		{
			"name":        "crawl_site",
			"description": "Run a bounded same-origin BFS crawl across multiple pages and return clean Markdown for each crawled page.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"url"},
				"properties": map[string]any{
					"url":            map[string]any{"type": "string", "description": "Start URL for BFS crawl"},
					"max_pages":      map[string]any{"type": "integer", "description": "Maximum pages to crawl (1..20 for synchronous MCP calls, default 10)"},
					"max_depth":      map[string]any{"type": "integer", "description": "Maximum link depth (0..3, default 2). Explicit 0 stays 0."},
					"respect_robots": map[string]any{"type": "boolean", "description": "Respect robots.txt rules (default true)"},
				},
			},
		},
		{
			"name":        "crawl_extract",
			"description": "Deterministically extract structured fields (meta, OpenGraph, JSON-LD, headings, links, Markdown sections) from a URL without external LLM calls.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"url"},
				"properties": map[string]any{
					"url": map[string]any{"type": "string", "description": "Target URL to extract structured data from"},
					"fields": map[string]any{
						"type":        "array",
						"description": "Optional list of {name, selector} extraction rules (e.g. meta:title, og:image, jsonld:Product.price, heading:h1, links:internal, markdown:section:pricing)",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"name":     map[string]any{"type": "string"},
								"selector": map[string]any{"type": "string"},
							},
						},
					},
					"respect_robots": map[string]any{"type": "boolean", "description": "Respect robots.txt rules (default true)"},
				},
			},
		},
	}
}

// ClampSitePages applies the shared synchronous crawl_site page clamp.
// limit is 5 for anonymous cloud callers and 20 for authenticated or local CLI callers.
// A non-positive maxPages becomes 10 before the ceiling is applied.
func ClampSitePages(maxPages, limit int) int {
	if limit <= 0 {
		limit = 20
	}
	if maxPages <= 0 {
		maxPages = 10
	}
	if maxPages > limit {
		return limit
	}
	return maxPages
}

// ClampDepth returns the shared max_depth. A nil pointer means the default 2.
// An explicit 0 is preserved. Values are clamped to 0..3.
func ClampDepth(depth *int) int {
	if depth == nil {
		return 2
	}
	d := *depth
	if d < 0 {
		return 0
	}
	if d > 3 {
		return 3
	}
	return d
}
