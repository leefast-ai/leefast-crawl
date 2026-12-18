# leefast-crawl

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-leefast-ai-leefast-crawl-c159085d/badge.svg)](https://www.tensorblock.co/mcp/servers/github-leefast-ai-leefast-crawl-c159085d)

[![CI](https://github.com/leefast-ai/leefast-crawl/actions/workflows/ci.yml/badge.svg)](https://github.com/leefast-ai/leefast-crawl/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/leefast-ai/leefast-crawl)](https://github.com/leefast-ai/leefast-crawl/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/leefast-ai/leefast-crawl/fetchkit.svg)](https://pkg.go.dev/github.com/leefast-ai/leefast-crawl/fetchkit)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Looking for AI-native social publishing?** Check out **[Leefast Post](https://post.leefast.com)** — AI-native multi-platform social publishing MCP & scheduler by [Leefast](https://leefast.com).

Pure Go stdlib. Zero external dependencies. HTML to clean Markdown and `llms.txt`. Built-in SSRF protection and secret redaction. Local stdio MCP server. Reusable `fetchkit` Go library.

`leefast-crawl` fetches a page, crawls a small site, and writes Markdown on your machine. It does not phone home, and the module graph has no third-party requirements.

## Install

```bash
go install github.com/leefast-ai/leefast-crawl/cmd/leefast-crawl@latest
```

```bash
brew install leefast-ai/tap/leefast-crawl
```

Prebuilt binaries for darwin/amd64, darwin/arm64, linux/amd64, linux/arm64, windows/amd64, and windows/arm64 are attached to each [GitHub Release](https://github.com/leefast-ai/leefast-crawl/releases), with `SHA256SUMS.txt`.

```bash
# macOS Apple silicon example
curl -fsSL -o leefast-crawl \
  https://github.com/leefast-ai/leefast-crawl/releases/latest/download/leefast-crawl-darwin-arm64
chmod +x leefast-crawl
./leefast-crawl version
```

## CLI

Fetch one page as Markdown:

```bash
leefast-crawl fetch https://example.com
leefast-crawl fetch https://example.com --format json
```

Crawl a site into Markdown files:

```bash
leefast-crawl crawl https://example.com --max-pages 20 --max-depth 2 --out ./out
```

Write an `llms.txt` from the same bounded crawl:

```bash
leefast-crawl llms https://example.com --max-pages 20 --out ./llms.txt
```

Other local commands: `scrape`, `map`, `extract`. `leefast-crawl --help` lists them.

### Local stdio MCP

Claude Desktop and Cursor can launch the binary and speak MCP on stdin and stdout. No API key is required.

```json
{
  "mcpServers": {
    "leefast-crawl": {
      "command": "leefast-crawl",
      "args": ["mcp"]
    }
  }
}
```

The server exposes `crawl_scrape`, `crawl_map`, `crawl_site`, and `crawl_extract`.

## Go library

`fetchkit` is a normal Go package. Import it and call it. SSRF checks run before the dial.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/leefast-ai/leefast-crawl/fetchkit"
)

func main() {
	client := fetchkit.NewClient(fetchkit.FetchOptions{})
	res, err := client.Fetch(context.Background(), "https://example.com")
	if err != nil {
		log.Fatal(err)
	}
	defer client.CloseIdleConnections()
	fmt.Println(fetchkit.HTMLToMarkdown(res.FinalURL, res.Body))
}
```

```bash
go get github.com/leefast-ai/leefast-crawl/fetchkit
```

## Ecosystem & license

`leefast-crawl` is 100% MIT open-source software designed to run locally with zero external dependencies and zero cloud limits.

Explore Leefast flagship products at [leefast.com](https://leefast.com):

- **[Leefast Post](https://post.leefast.com)** — AI-native multi-platform social publishing MCP & scheduler by Leefast.
- **[Vela](https://vela.leefast.com)** — Leefast's product suite & UI ecosystem.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug fixes for dirty HTML, Markdown cleanup, `llms.txt`, `robots.txt`, SSRF, and secret redaction are welcome when they ship with a `go test` and add no external module.

## License

[MIT](LICENSE) © 2026 Leefast
