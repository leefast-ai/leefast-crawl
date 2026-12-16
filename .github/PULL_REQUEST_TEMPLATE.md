## Summary

## Test plan

- [ ] `go vet ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] `go build ./...`
- [ ] `go.mod` still has zero `require` directives and zero `replace` directives
- [ ] New behavior has a `go test` in this PR
