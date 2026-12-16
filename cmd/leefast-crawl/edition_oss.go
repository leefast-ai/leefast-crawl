package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/leefast-ai/leefast-crawl/internal/crawler"
	"github.com/leefast-ai/leefast-crawl/internal/mcpschema"
)

func (rt *cliRuntime) dispatchEdition(ctx context.Context, args []string) (int, bool) {
	switch args[0] {
	case "fetch":
		return rt.cmdFetch(ctx, args[1:]), true
	case "llms":
		return rt.cmdLLMs(ctx, args[1:]), true
	default:
		return 0, false
	}
}

func (rt *cliRuntime) mcpTools() []map[string]any {
	return mcpschema.Definitions()
}

func registerCloudFlags(_ *flag.FlagSet) (*string, *string) {
	server := ""
	key := ""
	return &server, &key
}

func (rt *cliRuntime) execEditionTool(_ context.Context, _, _, name string) (any, error) {
	return nil, fmt.Errorf("unknown tool: %s", name)
}

func (rt *cliRuntime) printUsage() {
	fmt.Fprintf(rt.stderr, `leefast-crawl %s
Local Web-to-Markdown CLI and stdio MCP server.

Usage:
  leefast-crawl fetch <url> [--format markdown|json] [--ignore-robots]
  leefast-crawl scrape <url> [--format markdown|json] [--ignore-robots]
  leefast-crawl map <url> [--limit 100] [--format json|text]
  leefast-crawl crawl <url> [--max-pages 20] [--max-depth 2] [--out ./out]
  leefast-crawl llms <url> [--max-pages 20] [--max-depth 2] [--out llms.txt]
  leefast-crawl extract <url> [--fields name=selector,...]
  leefast-crawl mcp
  leefast-crawl version

Commands fetch, scrape, map, crawl, llms, and extract run on this machine.
mcp speaks MCP on stdin and stdout.
`, version)
}

func (rt *cliRuntime) cmdServe(context.Context, []string) int {
	fmt.Fprintf(rt.stderr, "unknown command: serve\n\n")
	rt.printUsage()
	return 2
}

func (rt *cliRuntime) cmdAuth(context.Context, []string) int {
	fmt.Fprintf(rt.stderr, "unknown command: auth\n\n")
	rt.printUsage()
	return 2
}

func (rt *cliRuntime) tryCloudScrape(context.Context, bool, string, string, string, bool) (*crawler.ScrapeResult, bool, error) {
	return nil, false, nil
}

func (rt *cliRuntime) tryCloudMap(context.Context, bool, string, string, string, int) (*crawler.MapResult, bool, error) {
	return nil, false, nil
}

func (rt *cliRuntime) cmdFetch(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	format := fs.String("format", "markdown", "output format: markdown or json")
	ignoreRobots := fs.Bool("ignore-robots", false, "ignore robots.txt")
	if code, stop := flagCode(fs.Parse(reorderFlags(args))); stop {
		return code
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(rt.stderr, "usage: leefast-crawl fetch <url> [--format markdown|json]")
		return 2
	}
	respect := !*ignoreRobots
	eng := rt.newEngine()
	defer eng.Close()
	res, err := eng.Scrape(ctx, crawler.ScrapeRequest{URL: fs.Arg(0), RespectRobots: &respect})
	if err != nil {
		fmt.Fprintf(rt.stderr, "fetch error: %v\n", err)
		return 1
	}
	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(rt.stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Fprintln(rt.stdout, res.Markdown)
	return 0
}

func (rt *cliRuntime) cmdLLMs(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("llms", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	maxPages := fs.Int("max-pages", 20, "maximum pages to crawl (1..100)")
	maxDepth := fs.Int("max-depth", 2, "maximum BFS link depth (0..3)")
	outPath := fs.String("out", "llms.txt", "path to write llms.txt")
	ignoreRobots := fs.Bool("ignore-robots", false, "ignore robots.txt")
	if code, stop := flagCode(fs.Parse(reorderFlags(args))); stop {
		return code
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(rt.stderr, "usage: leefast-crawl llms <url> [--max-pages 20] [--out llms.txt]")
		return 2
	}
	respect := !*ignoreRobots
	eng := rt.newEngine()
	defer eng.Close()
	sum, err := eng.Crawl(ctx, crawler.CrawlRequest{
		URL:           fs.Arg(0),
		MaxPages:      *maxPages,
		MaxDepth:      crawler.Depth(*maxDepth),
		RespectRobots: &respect,
	}, nil)
	if err != nil {
		fmt.Fprintf(rt.stderr, "llms error: %v\n", err)
		return 1
	}
	if dir := filepath.Dir(*outPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(rt.stderr, "mkdir %s: %v\n", dir, err)
			return 1
		}
	}
	if err := os.WriteFile(*outPath, []byte(renderLLMsTxt(sum)), 0o644); err != nil {
		fmt.Fprintf(rt.stderr, "write %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Fprintf(rt.stdout, "Wrote %s (%d pages)\n", *outPath, sum.PagesCompleted)
	return 0
}

func renderLLMsTxt(sum *crawler.CrawlSummary) string {
	title := "Documentation"
	desc := ""
	if len(sum.Pages) > 0 {
		if t := oneLine(sum.Pages[0].Title, 120); t != "" {
			title = t
		}
		desc = oneLine(sum.Pages[0].Description, 200)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	if desc != "" {
		fmt.Fprintf(&b, "> %s\n\n", desc)
	}
	b.WriteString("## Docs\n\n")
	for _, pg := range sum.Pages {
		if pg.Error != "" {
			continue
		}
		link := pg.FinalURL
		if link == "" {
			link = pg.URL
		}
		if link == "" {
			continue
		}
		label := oneLine(pg.Title, 120)
		if label == "" {
			label = link
		}
		label = strings.NewReplacer("[", "", "]", "").Replace(label)
		blurb := oneLine(pg.Description, 180)
		if blurb == "" {
			blurb = fmt.Sprintf("%d words", pg.WordCount)
		}
		fmt.Fprintf(&b, "- [%s](%s): %s\n", label, link, blurb)
	}
	return b.String()
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max])
}
