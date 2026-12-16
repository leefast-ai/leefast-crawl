package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newMockTarget(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "User-agent: *\nAllow: /\nSitemap: http://%s/sitemap.xml\n", r.Host)
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>http://%s/</loc></url><url><loc>http://%s/guide</loc></url></urlset>`, r.Host, r.Host)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>CLI Test</title><meta name="description" content="Clean markdown output."></head><body><h1>Hello CLI</h1><p>Clean markdown output.</p><a href="/guide">Guide</a></body></html>`)
	})
	mux.HandleFunc("/guide", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Guide</title></head><body><h1>Guide Page</h1><p>Step by step.</p></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestOSSLocalCommandsAndHelp(t *testing.T) {
	target := newMockTarget(t)
	t.Setenv("LEEFAST_CRAWL_API_KEY", "crl_local_only_key")
	t.Setenv("LEEFAST_CRAWL_SERVER", "http://127.0.0.1:1")

	runCLI := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		rt := &cliRuntime{
			stdin:                       strings.NewReader(stdin),
			stdout:                      &out,
			stderr:                      &errBuf,
			httpClient:                  http.DefaultClient,
			allowPrivateNetworksForTest: true,
			disablePoliteDelayForTest:   true,
		}
		code := rt.run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	code, _, errOut := runCLI("", "--help")
	if code != 0 {
		t.Fatalf("help exited %d: %s", code, errOut)
	}
	for _, cmd := range []string{"fetch", "scrape", "map", "crawl", "llms", "extract", "mcp", "version"} {
		if !strings.Contains(errOut, "leefast-crawl "+cmd) {
			t.Fatalf("help missing %s:\n%s", cmd, errOut)
		}
	}

	code, out, errOut := runCLI("", "version")
	if code != 0 || !strings.Contains(out, "leefast-crawl") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLI("", "fetch", target.URL)
	if code != 0 || !strings.Contains(out, "Hello CLI") {
		t.Fatalf("fetch failed: code=%d out=%q err=%q", code, out, errOut)
	}

	outFile := filepath.Join(t.TempDir(), "nested", "llms.txt")
	code, out, errOut = runCLI("", "llms", target.URL, "--max-pages", "5", "--out", outFile)
	if code != 0 {
		t.Fatalf("llms failed: code=%d out=%q err=%q", code, out, errOut)
	}
	body, err := os.ReadFile(outFile)
	if err != nil || !strings.Contains(string(body), "CLI Test") || !strings.Contains(string(body), "/guide") {
		t.Fatalf("llms.txt = %q err=%v", body, err)
	}

	if code, _, errOut = runCLI("", "serve"); code == 0 {
		t.Fatalf("serve exited 0: %s", errOut)
	}
	if code, _, errOut = runCLI("", "auth", "status"); code == 0 {
		t.Fatalf("auth exited 0: %s", errOut)
	}

	scrapeHelpCode, _, scrapeHelp := runCLI("", "scrape", "--help")
	if scrapeHelpCode != 0 {
		t.Fatalf("scrape help exited %d: %s", scrapeHelpCode, scrapeHelp)
	}
	if strings.Contains(scrapeHelp, "-server") || strings.Contains(scrapeHelp, "-api-key") {
		t.Fatalf("scrape help still lists cloud flags:\n%s", scrapeHelp)
	}

	mcpIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crawl_scrape","arguments":{"url":%q}}}`, target.URL),
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"not_a_tool","arguments":{}}}`,
	}, "\n") + "\n"
	code, out, errOut = runCLI(mcpIn, "mcp")
	if code != 0 {
		t.Fatalf("mcp failed: code=%d err=%q", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("mcp output:\n%s", out)
	}
	if !strings.Contains(lines[2], "Hello CLI") {
		t.Fatalf("scrape result:\n%s", lines[2])
	}

	var listed struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listed); err != nil {
		t.Fatalf("tools/list: %v\n%s", err, lines[1])
	}
	want := []string{"crawl_scrape", "crawl_map", "crawl_site", "crawl_extract"}
	if len(listed.Result.Tools) != len(want) {
		t.Fatalf("tools = %+v", listed.Result.Tools)
	}
	for i, name := range want {
		if listed.Result.Tools[i].Name != name {
			t.Fatalf("tools = %+v", listed.Result.Tools)
		}
	}

	var failed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &failed); err != nil {
		t.Fatalf("unknown tool response: %v\n%s", err, lines[3])
	}
	if failed.Error.Message != "unknown tool: not_a_tool" {
		t.Fatalf("unknown tool message = %q", failed.Error.Message)
	}
}
