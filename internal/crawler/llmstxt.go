package crawler

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// RenderLLMsTxt builds a compact llms.txt link index from a crawl summary.
func RenderLLMsTxt(sum *CrawlSummary) string {
	if sum == nil {
		return ""
	}
	title, desc := llmsHeaderFromSummary(sum)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	if desc != "" {
		fmt.Fprintf(&b, "> %s\n\n", desc)
	}
	sections := groupLLMsPages(sum.Pages)
	sectionOrder := []string{"Docs", "API", "Guides", "Pages"}
	for _, name := range sectionOrder {
		items := sections[name]
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", name)
		for _, pg := range items {
			writeLLMsLink(&b, pg)
		}
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// RenderLLMsFullTxt builds an expanded llms-full style document with page bodies.
func RenderLLMsFullTxt(sum *CrawlSummary) string {
	if sum == nil {
		return ""
	}
	title, desc := llmsHeaderFromSummary(sum)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	if desc != "" {
		fmt.Fprintf(&b, "> %s\n\n", desc)
	}
	sections := groupLLMsPages(sum.Pages)
	sectionOrder := []string{"Docs", "API", "Guides", "Pages"}
	for _, name := range sectionOrder {
		items := sections[name]
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", name)
		for _, pg := range items {
			link := pageLink(pg)
			if link == "" {
				continue
			}
			label := oneLine(pg.Title, 120)
			if label == "" {
				label = link
			}
			label = strings.NewReplacer("[", "", "]", "").Replace(label)
			fmt.Fprintf(&b, "### %s\n\n", label)
			fmt.Fprintf(&b, "Source: <%s>\n\n", link)
			body := strings.TrimSpace(pg.Markdown)
			if body == "" {
				body = oneLine(pg.Description, 400)
			}
			if body == "" {
				body = fmt.Sprintf("%d words", pg.WordCount)
			}
			b.WriteString(body)
			if !strings.HasSuffix(body, "\n") {
				b.WriteByte('\n')
			}
			b.WriteString("\n---\n\n")
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func llmsHeaderFromSummary(sum *CrawlSummary) (title, desc string) {
	title = "Documentation"
	desc = ""
	if len(sum.Pages) > 0 {
		if t := oneLine(sum.Pages[0].Title, 120); t != "" {
			title = t
		}
		desc = oneLine(sum.Pages[0].Description, 200)
	}
	return title, desc
}

func groupLLMsPages(pages []CrawledPage) map[string][]CrawledPage {
	out := map[string][]CrawledPage{}
	for _, pg := range pages {
		if pg.Error != "" {
			continue
		}
		if pageLink(pg) == "" {
			continue
		}
		sec := llmsSectionPath(pageLink(pg))
		out[sec] = append(out[sec], pg)
	}
	for sec := range out {
		sort.Slice(out[sec], func(i, j int) bool {
			return strings.ToLower(pageLink(out[sec][i])) < strings.ToLower(pageLink(out[sec][j]))
		})
	}
	return out
}

func llmsSectionPath(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return "Pages"
	}
	path := strings.ToLower(u.Path)
	switch {
	case strings.Contains(path, "/api"):
		return "API"
	case strings.Contains(path, "/doc"):
		return "Docs"
	case strings.Contains(path, "/guide"), strings.Contains(path, "/tutorial"), strings.Contains(path, "/how-to"):
		return "Guides"
	default:
		return "Pages"
	}
}

func pageLink(pg CrawledPage) string {
	link := strings.TrimSpace(pg.FinalURL)
	if link == "" {
		link = strings.TrimSpace(pg.URL)
	}
	return link
}

func writeLLMsLink(b *strings.Builder, pg CrawledPage) {
	link := pageLink(pg)
	if link == "" {
		return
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
	fmt.Fprintf(b, "- [%s](%s): %s\n", label, link, blurb)
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max])
}
