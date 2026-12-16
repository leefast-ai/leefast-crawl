// Command leefast-crawl is the single-binary Web-to-Markdown CLI and stdio MCP
// server for Leefast Crawl (https://crawl.leefast.com).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/leefast-ai/leefast-crawl/internal/crawler"
)

const maxMCPMessage = 8 << 20

var version = "0.1.0"

type cliRuntime struct {
	stdin                       io.Reader
	stdout                      io.Writer
	stderr                      io.Writer
	httpClient                  *http.Client
	allowPrivateNetworksForTest bool
	disablePoliteDelayForTest   bool
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	rt := &cliRuntime{
		stdin:      os.Stdin,
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
	os.Exit(rt.run(ctx, os.Args[1:]))
}

func (rt *cliRuntime) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		rt.printUsage()
		return 2
	}
	if code, ok := rt.dispatchEdition(ctx, args); ok {
		return code
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(rt.stdout, "leefast-crawl %s\n", version)
		return 0
	case "help", "--help", "-h":
		rt.printUsage()
		return 0
	case "auth":
		return rt.cmdAuth(ctx, args[1:])
	case "scrape":
		return rt.cmdScrape(ctx, args[1:])
	case "map":
		return rt.cmdMap(ctx, args[1:])
	case "crawl":
		return rt.cmdCrawl(ctx, args[1:])
	case "extract":
		return rt.cmdExtract(ctx, args[1:])
	case "serve":
		return rt.cmdServe(ctx, args[1:])
	case "mcp":
		return rt.cmdMCP(ctx, args[1:])
	default:
		fmt.Fprintf(rt.stderr, "unknown command: %s\n\n", args[0])
		rt.printUsage()
		return 2
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func (rt *cliRuntime) newEngine() *crawler.Engine {
	return crawler.New(crawler.Options{
		AllowPrivateNetworksForTest: rt.allowPrivateNetworksForTest,
		DisablePoliteDelay:          rt.disablePoliteDelayForTest,
	})
}

// --- scrape ---

func (rt *cliRuntime) cmdScrape(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("scrape", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	local := fs.Bool("local", false, "scrape locally via embedded SSRF-safe engine")
	format := fs.String("format", "markdown", "output format: markdown or json")
	ignoreRobots := fs.Bool("ignore-robots", false, "ignore robots.txt")
	serverURL, apiKey := registerCloudFlags(fs)
	if code, stop := flagCode(fs.Parse(reorderFlags(args))); stop {
		return code
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(rt.stderr, "usage: leefast-crawl scrape <url> [--local] [--format markdown|json]")
		return 2
	}
	targetURL := fs.Arg(0)
	respect := !*ignoreRobots

	res, usedCloud, err := rt.tryCloudScrape(ctx, *local, *serverURL, *apiKey, targetURL, respect)
	if err != nil {
		fmt.Fprintf(rt.stderr, "cloud scrape error: %v\n", err)
		return 1
	}
	if !usedCloud {
		eng := rt.newEngine()
		defer eng.Close()
		out, err := eng.Scrape(ctx, crawler.ScrapeRequest{URL: targetURL, RespectRobots: &respect})
		if err != nil {
			fmt.Fprintf(rt.stderr, "scrape error: %v\n", err)
			return 1
		}
		res = out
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

// --- map ---

func (rt *cliRuntime) cmdMap(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("map", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	limit := fs.Int("limit", 100, "maximum URLs to discover (<= 500)")
	local := fs.Bool("local", false, "discover URLs locally")
	format := fs.String("format", "json", "output format: json or text")
	serverURL, apiKey := registerCloudFlags(fs)
	if code, stop := flagCode(fs.Parse(reorderFlags(args))); stop {
		return code
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(rt.stderr, "usage: leefast-crawl map <url> [--limit 100]")
		return 2
	}
	targetURL := fs.Arg(0)

	res, usedCloud, err := rt.tryCloudMap(ctx, *local, *serverURL, *apiKey, targetURL, *limit)
	if err != nil {
		fmt.Fprintf(rt.stderr, "cloud map error: %v\n", err)
		return 1
	}
	if !usedCloud {
		eng := rt.newEngine()
		defer eng.Close()
		out, err := eng.Map(ctx, crawler.MapRequest{URL: targetURL, MaxURLs: *limit})
		if err != nil {
			fmt.Fprintf(rt.stderr, "map error: %v\n", err)
			return 1
		}
		res = out
	}

	if strings.EqualFold(*format, "text") {
		for _, u := range res.URLs {
			fmt.Fprintln(rt.stdout, u)
		}
		return 0
	}
	enc := json.NewEncoder(rt.stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	return 0
}

// --- crawl ---

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeFilename(rawURL string, idx int) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Sprintf("%03d-page.md", idx+1)
	}
	p := strings.Trim(u.Path, "/")
	if p == "" {
		p = "index"
	}
	p = strings.ReplaceAll(p, "/", "__")
	p = slugRe.ReplaceAllString(p, "-")
	p = strings.Trim(p, "-._")
	if p == "" {
		p = "page"
	}
	if len(p) > 80 {
		p = p[:80]
	}
	return fmt.Sprintf("%03d-%s.md", idx+1, p)
}

func (rt *cliRuntime) cmdCrawl(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("crawl", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	maxPages := fs.Int("max-pages", 20, "maximum pages to crawl (1..100)")
	maxDepth := fs.Int("max-depth", 2, "maximum BFS link depth (0..3)")
	outDir := fs.String("out", "", "optional directory to write Markdown files")
	ignoreRobots := fs.Bool("ignore-robots", false, "ignore robots.txt")
	if code, stop := flagCode(fs.Parse(reorderFlags(args))); stop {
		return code
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(rt.stderr, "usage: leefast-crawl crawl <url> --max-pages 20 [--out ./out]")
		return 2
	}
	targetURL := fs.Arg(0)
	respect := !*ignoreRobots

	eng := rt.newEngine()
	defer eng.Close()
	sum, err := eng.Crawl(ctx, crawler.CrawlRequest{
		URL:           targetURL,
		MaxPages:      *maxPages,
		MaxDepth:      crawler.Depth(*maxDepth),
		RespectRobots: &respect,
	}, nil)
	if err != nil {
		fmt.Fprintf(rt.stderr, "crawl error: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*outDir) != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			fmt.Fprintf(rt.stderr, "mkdir %s: %v\n", *outDir, err)
			return 1
		}
		for i, pg := range sum.Pages {
			name := safeFilename(pg.FinalURL, i)
			content := fmt.Sprintf("---\nurl: %s\ntitle: %q\nword_count: %d\ntoken_savings_pct: %d\n---\n\n%s\n",
				pg.FinalURL, pg.Title, pg.WordCount, pg.TokenSavingsPct, pg.Markdown)
			if err := os.WriteFile(filepath.Join(*outDir, name), []byte(content), 0o644); err != nil {
				fmt.Fprintf(rt.stderr, "write %s: %v\n", name, err)
				return 1
			}
		}
		manifest, _ := json.MarshalIndent(map[string]any{
			"start_url":       sum.StartURL,
			"pages_completed": sum.PagesCompleted,
			"pages_failed":    sum.PagesFailed,
			"duration_ms":     sum.DurationMs,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(*outDir, "manifest.json"), manifest, 0o644)
		fmt.Fprintf(rt.stdout, "Crawled %d pages -> %s (%dms)\n", sum.PagesCompleted, *outDir, sum.DurationMs)
		return 0
	}

	enc := json.NewEncoder(rt.stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(sum)
	return 0
}

// --- extract ---

func (rt *cliRuntime) cmdExtract(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	fieldsFlag := fs.String("fields", "", "comma-separated name=selector pairs (e.g. title=meta:title,h1=heading:h1)")
	if code, stop := flagCode(fs.Parse(reorderFlags(args))); stop {
		return code
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(rt.stderr, "usage: leefast-crawl extract <url> [--fields name=selector,...]")
		return 2
	}
	var specs []crawler.ExtractFieldSpec
	if strings.TrimSpace(*fieldsFlag) != "" {
		for _, part := range strings.Split(*fieldsFlag, ",") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) == 2 {
				specs = append(specs, crawler.ExtractFieldSpec{
					Name:     strings.TrimSpace(kv[0]),
					Selector: strings.TrimSpace(kv[1]),
				})
			}
		}
	}
	eng := rt.newEngine()
	defer eng.Close()
	res, err := eng.Extract(ctx, crawler.ExtractRequest{URL: fs.Arg(0), Fields: specs})
	if err != nil {
		fmt.Fprintf(rt.stderr, "extract error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(rt.stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	return 0
}

// --- mcp (stdio JSON-RPC 2.0 server; the edition selects the tool list) ---

func (rt *cliRuntime) cmdMCP(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(rt.stderr)
	serverURL, apiKey := registerCloudFlags(fs)
	if code, stop := flagCode(fs.Parse(args)); stop {
		return code
	}

	eng := rt.newEngine()
	defer eng.Close()

	tools := rt.mcpTools()

	writeResp := func(id json.RawMessage, result any, rpcErr map[string]any) {
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		env := map[string]any{"jsonrpc": "2.0", "id": id}
		if rpcErr != nil {
			env["error"] = rpcErr
		} else {
			env["result"] = result
		}
		b, _ := json.Marshal(env)
		_, _ = rt.stdout.Write(append(b, '\n'))
	}

	scanner := bufio.NewScanner(rt.stdin)
	scanner.Buffer(make([]byte, 64*1024), maxMCPMessage)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil || req.JSONRPC != "2.0" {
			writeResp(nil, nil, map[string]any{"code": -32600, "message": "invalid JSON-RPC 2.0 request"})
			continue
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		switch req.Method {
		case "initialize":
			writeResp(req.ID, map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]string{"name": "leefast-crawl", "version": version},
			}, nil)
		case "tools/list":
			writeResp(req.ID, map[string]any{"tools": tools}, nil)
		case "tools/call":
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &params); err != nil {
				writeResp(req.ID, nil, map[string]any{"code": -32602, "message": "invalid params"})
				continue
			}
			out, callErr := rt.execStdioMCPTool(ctx, eng, *serverURL, *apiKey, params.Name, params.Arguments)
			if callErr != nil {
				writeResp(req.ID, nil, map[string]any{"code": -32603, "message": callErr.Error()})
				continue
			}
			txt, _ := json.MarshalIndent(out, "", "  ")
			writeResp(req.ID, map[string]any{
				"content":           []map[string]any{{"type": "text", "text": string(txt)}},
				"structuredContent": out,
			}, nil)
		default:
			writeResp(req.ID, nil, map[string]any{"code": -32601, "message": "method not found"})
		}
	}
	return 0
}

func (rt *cliRuntime) execStdioMCPTool(ctx context.Context, eng *crawler.Engine, serverURL, apiKey, name string, rawArgs json.RawMessage) (any, error) {
	switch name {
	case "crawl_scrape":
		var a crawler.ScrapeRequest
		_ = json.Unmarshal(rawArgs, &a)
		return eng.Scrape(ctx, a)
	case "crawl_map":
		var a crawler.MapRequest
		_ = json.Unmarshal(rawArgs, &a)
		return eng.Map(ctx, a)
	case "crawl_site":
		var a crawler.CrawlRequest
		_ = json.Unmarshal(rawArgs, &a)
		if a.MaxPages <= 0 || a.MaxPages > 20 {
			a.MaxPages = 10
		}
		return eng.Crawl(ctx, a, nil)
	case "crawl_extract":
		var a crawler.ExtractRequest
		_ = json.Unmarshal(rawArgs, &a)
		return eng.Extract(ctx, a)
	default:
		return rt.execEditionTool(ctx, serverURL, apiKey, name)
	}
}

// reorderFlags allows positional URL arguments before flags (e.g. `scrape https://... --local --format json`).
func reorderFlags(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !isBoolFlag(a) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func flagCode(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0, true
	}
	return 2, true
}

func isBoolFlag(name string) bool {
	switch strings.TrimLeft(name, "-") {
	case "local", "ignore-robots", "json", "help", "h":
		return true
	default:
		return false
	}
}
