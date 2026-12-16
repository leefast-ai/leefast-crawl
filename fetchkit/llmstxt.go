package fetchkit

import (
	"mime"
	"regexp"
	"strings"
)

const (
	llmsMinRecommendedBytes = 40
	llmsMaxRecommendedBytes = 512 << 10 // 512 KiB
)

// LLMsTxtReport summarizes compliance of a site's /llms.txt endpoint with the
// llms.txt specification.
type LLMsTxtReport struct {
	Present           bool     `json:"present"`
	Valid             bool     `json:"valid"`
	StatusCode        int      `json:"status_code"`
	ContentType       string   `json:"content_type"`
	ValidContentType  bool     `json:"valid_content_type"`
	Title             string   `json:"title,omitempty"`
	Summary           string   `json:"summary,omitempty"`
	HasH1             bool     `json:"has_h1"`
	HasBlockquote     bool     `json:"has_blockquote"`
	SectionCount      int      `json:"section_count"`
	LinkCount         int      `json:"link_count"`
	ByteSize          int      `json:"byte_size"`
	SizeOK            bool     `json:"size_ok"`
	PlaceholdersFound []string `json:"placeholders_found,omitempty"`
	Issues            []string `json:"issues,omitempty"`
}

var (
	mdLinkRe = regexp.MustCompile(`\[[^\]\n]+\]\((https?://[^\s)]+|/[^\s)]+)\)`)

	llmsPlaceholderPatterns = []struct {
		label string
		re    *regexp.Regexp
	}{
		{label: "TODO", re: regexp.MustCompile(`(?i)\bTODO\b`)},
		{label: "TBD", re: regexp.MustCompile(`(?i)\bTBD\b`)},
		{label: "example.com", re: regexp.MustCompile(`(?i)\bexample\.com\b`)},
		{label: "Lorem ipsum", re: regexp.MustCompile(`(?i)\blorem\s+ipsum\b`)},
	}
)

// AuditLLMsTxt validates an HTTP response from /llms.txt for HTTP 200 status,
// text/markdown or text/plain Content-Type, H1 title, blockquote summary,
// markdown link sections, reasonable size, and absence of placeholder strings.
func AuditLLMsTxt(statusCode int, contentType string, body []byte) LLMsTxtReport {
	report := LLMsTxtReport{
		Present:     statusCode == 200 && len(body) > 0,
		StatusCode:  statusCode,
		ContentType: strings.TrimSpace(contentType),
		ByteSize:    len(body),
	}

	if statusCode != 200 {
		report.Issues = append(report.Issues, "Expected HTTP 200 status code for /llms.txt.")
		return report
	}

	// Validate Content-Type (text/markdown or text/plain, tolerating charset params).
	mediaType := ""
	if report.ContentType != "" {
		if mt, _, err := mime.ParseMediaType(report.ContentType); err == nil {
			mediaType = strings.ToLower(mt)
		}
	}
	if mediaType == "text/markdown" || mediaType == "text/plain" || mediaType == "text/x-markdown" {
		report.ValidContentType = true
	} else {
		report.Issues = append(report.Issues, "Content-Type should be text/markdown or text/plain.")
	}

	text := strings.TrimPrefix(string(body), "\uFEFF")
	text = strings.ReplaceAll(text, "\r\n", "\n")

	// Guard against HTML SPA fallbacks masquerading as 200 OK.
	trimmedLower := strings.ToLower(strings.TrimSpace(text))
	if strings.HasPrefix(trimmedLower, "<!doctype html") || strings.HasPrefix(trimmedLower, "<html") {
		report.Present = false
		report.Issues = append(report.Issues, "Response body looks like HTML instead of Markdown.")
		return report
	}

	// Check size bounds
	if len(body) < llmsMinRecommendedBytes {
		report.Issues = append(report.Issues, "llms.txt body is too short to be informative.")
	} else if len(body) > llmsMaxRecommendedBytes {
		report.Issues = append(report.Issues, "llms.txt body exceeds recommended 512 KiB size limit.")
	} else {
		report.SizeOK = true
	}

	// Parse Markdown structure: H1, blockquote summary, H2 sections, and markdown links.
	var quoteLines []string
	inCodeBlock := false
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") {
			inCodeBlock = !inCodeBlock
			continue
		}
		if inCodeBlock {
			continue
		}
		if !report.HasH1 && strings.HasPrefix(line, "# ") {
			title := strings.TrimSpace(strings.TrimPrefix(line, "# "))
			if title != "" {
				report.HasH1 = true
				report.Title = title
			}
			continue
		}
		if strings.HasPrefix(line, "## ") {
			sec := strings.TrimSpace(strings.TrimPrefix(line, "## "))
			if sec != "" {
				report.SectionCount++
			}
			continue
		}
		if strings.HasPrefix(line, ">") {
			q := strings.TrimSpace(strings.TrimPrefix(line, ">"))
			if q != "" {
				quoteLines = append(quoteLines, q)
			}
		}
		matches := mdLinkRe.FindAllString(line, -1)
		report.LinkCount += len(matches)
	}

	if len(quoteLines) > 0 {
		report.HasBlockquote = true
		report.Summary = strings.Join(quoteLines, " ")
	}

	if !report.HasH1 {
		report.Issues = append(report.Issues, "Missing top-level H1 title (# Project Name).")
	}
	if !report.HasBlockquote {
		report.Issues = append(report.Issues, "Missing blockquote summary (> concise description).")
	}
	if report.SectionCount == 0 {
		report.Issues = append(report.Issues, "Missing H2 sections (## Docs, ## API, etc.).")
	}
	if report.LinkCount == 0 {
		report.Issues = append(report.Issues, "No valid Markdown links found.")
	}

	// Detect placeholder text
	for _, p := range llmsPlaceholderPatterns {
		if p.re.MatchString(text) {
			report.PlaceholdersFound = append(report.PlaceholdersFound, p.label)
		}
	}
	if len(report.PlaceholdersFound) > 0 {
		report.Issues = append(report.Issues, "Contains placeholder text: "+strings.Join(report.PlaceholdersFound, ", ")+".")
	}

	report.Valid = report.StatusCode == 200 &&
		report.ValidContentType &&
		report.SizeOK &&
		report.HasH1 &&
		report.HasBlockquote &&
		report.SectionCount > 0 &&
		report.LinkCount > 0 &&
		len(report.PlaceholdersFound) == 0

	return report
}
