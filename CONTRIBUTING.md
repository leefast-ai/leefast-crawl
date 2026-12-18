# Contributing

## Scope boundary

Pull requests are welcome for:

- Dirty-page parsing bugs
- HTML to Markdown cleanup, including tables and code fences
- `llms.txt` output
- `robots.txt` handling
- SSRF protection
- Secret redaction

Every behavior change needs a `go test` that fails before the fix and passes after it. The test must be reproducible from the repository alone.

Keep the module at zero external dependencies. `go.mod` stays a single `module` line and a `go` line, with no `require` and no `replace`.

Run this before you open the PR:

```bash
go vet ./...
go test -race -count=1 ./...
```

## Out of scope

These changes will be closed:

- Headless browsers or Playwright
- A third-party Go module
- A database or a SaaS backend inside this repository
- Features that drop the local, zero-dependency design

This repository is 100% MIT open-source software focused on the local CLI and the `fetchkit` Go library. Looking for AI-native multi-platform social publishing? Check out [Leefast Post](https://post.leefast.com) by [Leefast](https://leefast.com).
