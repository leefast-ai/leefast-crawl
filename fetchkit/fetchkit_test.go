package fetchkit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestBlocksPrivateNetworks(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.1.2.3",
		"172.16.5.5",
		"192.168.1.10",
		"169.254.169.254",
		"::1",
	}
	for _, raw := range blocked {
		if !IsBlockedIP(netip.MustParseAddr(raw)) {
			t.Fatalf("%s should be blocked", raw)
		}
	}
	if IsBlockedIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public address blocked")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Fetch(ctx, "http://127.0.0.1/", FetchOptions{Timeout: time.Second}); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("fetch loopback: %v", err)
	}
	if _, err := Fetch(ctx, "http://localhost/", FetchOptions{Timeout: time.Second}); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("fetch localhost: %v", err)
	}
}

func TestHTMLToMarkdown(t *testing.T) {
	raw := []byte(`<html><head><title>Ignored</title></head><body><h1>Hello</h1><p>World</p></body></html>`)
	got := HTMLToMarkdown("https://docs.example.org/page", raw)
	if !strings.Contains(got, "Hello") || !strings.Contains(got, "World") {
		t.Fatalf("markdown = %q", got)
	}
}

func TestRobotsTxt(t *testing.T) {
	robots := ParseRobots("User-agent: *\nDisallow: /private\nAllow: /\n")
	if !robots.Allowed("LeefastCrawl", "/docs") {
		t.Fatal("expected /docs allowed")
	}
	if robots.Allowed("LeefastCrawl", "/private") {
		t.Fatal("expected /private blocked")
	}
}

func TestLLMsTxt(t *testing.T) {
	body := []byte("# Project Title\n\n> A concise summary of the local documentation.\n\n## Docs\n\n- [Guide](/guide): how to start\n")
	report := AuditLLMsTxt(200, "text/markdown", body)
	if !report.Valid || !report.HasH1 || !report.HasBlockquote || report.LinkCount == 0 || report.SectionCount == 0 {
		t.Fatalf("llms report = %+v", report)
	}
}

func TestSecretRedaction(t *testing.T) {
	secret := strings.Join([]string{"sk", "live", "AbCdEfGhIjKlMnOp"}, "_")
	findings := ScanExposedSecrets("token="+secret, "page")
	if len(findings) == 0 {
		t.Fatal("expected a finding")
	}
	for _, finding := range findings {
		if strings.Contains(finding.RedactedMatch, secret) || strings.Contains(finding.RedactedMatch, "AbCdEfGhIjKlMnOp") {
			t.Fatalf("raw secret surfaced: %+v", finding)
		}
		if !strings.Contains(finding.RedactedMatch, "...") {
			t.Fatalf("finding not redacted: %+v", finding)
		}
	}
}
