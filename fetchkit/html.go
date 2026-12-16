package fetchkit

import (
	"bytes"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"unicode"
)

const (
	maxExtractedLinks     = 500
	maxJSONLDBlocks       = 64
	maxHeadings           = 500
	maxExtractedTextBytes = 2 << 20
)

// Heading represents an HTML heading element (h1..h6).
type Heading struct {
	Level int    `json:"level"`
	Text  string `json:"text"`
}

// JSONLDBlock represents a <script type="application/ld+json"> block.
type JSONLDBlock struct {
	Raw   string   `json:"raw"`
	Types []string `json:"types,omitempty"`
	Valid bool     `json:"valid"`
}

// Link represents an extracted hyperlink resolved relative to the page URL.
type Link struct {
	Href     string `json:"href"`
	Text     string `json:"text"`
	Internal bool   `json:"internal"`
}

// PageData holds structured metadata, links, headings, JSON-LD, Markdown, and
// rendering heuristics extracted from an HTML document.
type PageData struct {
	Title            string            `json:"title"`
	MetaDescription  string            `json:"meta_description"`
	Canonical        string            `json:"canonical"`
	Lang             string            `json:"lang"`
	RobotsMeta       string            `json:"robots_meta"`
	Viewport         string            `json:"viewport"`
	OpenGraph        map[string]string `json:"open_graph"`
	Twitter          map[string]string `json:"twitter"`
	Headings         []Heading         `json:"headings,omitempty"`
	JSONLD           []JSONLDBlock     `json:"json_ld,omitempty"`
	Links            []Link            `json:"links,omitempty"`
	ImagesTotal      int               `json:"images_total"`
	ImagesMissingAlt int               `json:"images_missing_alt"`
	Markdown         string            `json:"markdown"`
	WordCount        int               `json:"word_count"`
	TextToHTMLRatio  float64           `json:"text_to_html_ratio"`
	LikelyCSRBlank   bool              `json:"likely_csr_blank"`
}

// --- Pure-stdlib streaming HTML tokenizer ---

type htmlTokenKind int

const (
	tokText htmlTokenKind = iota
	tokStartTag
	tokEndTag
	tokComment
	tokDoctype
	tokCDATA
)

type htmlAttr struct {
	Name  string
	Value string
}

type htmlToken struct {
	Kind        htmlTokenKind
	Tag         string // lowercased tag name for start/end tags
	Text        string // raw text for text/comment/cdata
	Attrs       []htmlAttr
	SelfClosing bool
}

func (t htmlToken) attr(name string) (string, bool) {
	for _, a := range t.Attrs {
		if a.Name == name {
			return a.Value, true
		}
	}
	return "", false
}

func isVoidElement(tag string) bool {
	switch tag {
	case "area", "base", "br", "col", "embed", "hr", "img", "input",
		"link", "meta", "param", "source", "track", "wbr":
		return true
	default:
		return false
	}
}

func isRawTextElement(tag string) bool {
	switch tag {
	case "script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes", "noscript":
		return true
	default:
		return false
	}
}

type htmlTokenizer struct {
	src        []byte
	pos        int
	rawTextTag string // non-empty when scanning raw text until </rawTextTag>
}

func newHTMLTokenizer(src []byte) *htmlTokenizer {
	// Strip UTF-8 BOM if present.
	if len(src) >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF {
		src = src[3:]
	}
	return &htmlTokenizer{src: src}
}

func (t *htmlTokenizer) next() (htmlToken, bool) {
	if t.pos >= len(t.src) {
		return htmlToken{}, false
	}

	// If we are inside a raw-text element (<script>, <style>, <title>, etc.),
	// scan verbatim until the matching closing tag.
	if t.rawTextTag != "" {
		tag := t.rawTextTag
		t.rawTextTag = ""
		endIdx := findRawTextEnd(t.src, t.pos, tag)
		if endIdx < 0 {
			text := string(t.src[t.pos:])
			t.pos = len(t.src)
			return htmlToken{Kind: tokText, Text: text}, true
		}
		if endIdx > t.pos {
			text := string(t.src[t.pos:endIdx])
			t.pos = endIdx
			return htmlToken{Kind: tokText, Text: text}, true
		}
		// Immediately at closing tag; fall through to parse </tag>.
	}

	if t.src[t.pos] != '<' {
		nextLT := bytes.IndexByte(t.src[t.pos:], '<')
		if nextLT < 0 {
			text := string(t.src[t.pos:])
			t.pos = len(t.src)
			return htmlToken{Kind: tokText, Text: text}, true
		}
		text := string(t.src[t.pos : t.pos+nextLT])
		t.pos += nextLT
		return htmlToken{Kind: tokText, Text: text}, true
	}

	// Starts with '<'
	rem := t.src[t.pos:]
	if len(rem) == 1 {
		t.pos++
		return htmlToken{Kind: tokText, Text: "<"}, true
	}

	// Comment: <!-- ... -->
	if bytes.HasPrefix(rem, []byte("<!--")) {
		start := t.pos + 4
		if start > len(t.src) {
			t.pos = len(t.src)
			return htmlToken{Kind: tokComment}, true
		}
		endRel := bytes.Index(t.src[start:], []byte("-->"))
		if endRel < 0 {
			text := string(t.src[start:])
			t.pos = len(t.src)
			return htmlToken{Kind: tokComment, Text: text}, true
		}
		text := string(t.src[start : start+endRel])
		t.pos = start + endRel + 3
		return htmlToken{Kind: tokComment, Text: text}, true
	}

	// CDATA: <![CDATA[ ... ]]>
	if len(rem) >= 9 && asciiEqualFold(rem[:9], "<![cdata[") {
		start := t.pos + 9
		endRel := bytes.Index(t.src[start:], []byte("]]>"))
		if endRel < 0 {
			text := string(t.src[start:])
			t.pos = len(t.src)
			return htmlToken{Kind: tokCDATA, Text: text}, true
		}
		text := string(t.src[start : start+endRel])
		t.pos = start + endRel + 3
		return htmlToken{Kind: tokCDATA, Text: text}, true
	}

	// DOCTYPE or other declaration: <! ... > or <? ... >
	if rem[1] == '!' || rem[1] == '?' {
		gt := bytes.IndexByte(rem, '>')
		if gt < 0 {
			text := string(rem)
			t.pos = len(t.src)
			return htmlToken{Kind: tokDoctype, Text: text}, true
		}
		text := string(rem[:gt+1])
		t.pos += gt + 1
		return htmlToken{Kind: tokDoctype, Text: text}, true
	}

	// End tag: </tagname ... >
	if rem[1] == '/' {
		i := 2
		for i < len(rem) && isASCIIWhitespace(rem[i]) {
			i++
		}
		nameStart := i
		for i < len(rem) && isTagNameChar(rem[i]) {
			i++
		}
		if i == nameStart {
			// Malformed "</" with no tag name: consume until '>' or advance past '<'.
			gt := bytes.IndexByte(rem, '>')
			if gt < 0 {
				t.pos++
				return htmlToken{Kind: tokText, Text: "<"}, true
			}
			t.pos += gt + 1
			return htmlToken{Kind: tokComment}, true
		}
		tag := strings.ToLower(string(rem[nameStart:i]))
		gt := bytes.IndexByte(rem[i:], '>')
		if gt < 0 {
			t.pos = len(t.src)
		} else {
			t.pos += i + gt + 1
		}
		return htmlToken{Kind: tokEndTag, Tag: tag}, true
	}

	// Start tag: <tagname attrs... [/]>
	if !isASCIIAlpha(rem[1]) {
		// Stray '<' followed by non-alpha (e.g. "1 < 2"). Emit as literal text.
		t.pos++
		return htmlToken{Kind: tokText, Text: "<"}, true
	}

	i := 1
	for i < len(rem) && isTagNameChar(rem[i]) {
		i++
	}
	tag := strings.ToLower(string(rem[1:i]))

	var attrs []htmlAttr
	selfClosing := false

	for i < len(rem) {
		for i < len(rem) && isASCIIWhitespace(rem[i]) {
			i++
		}
		if i >= len(rem) {
			break
		}
		if rem[i] == '>' {
			i++
			break
		}
		if rem[i] == '/' {
			if i+1 < len(rem) && rem[i+1] == '>' {
				selfClosing = true
				i += 2
				break
			}
			i++
			continue
		}

		// Parse attribute name
		attrStart := i
		for i < len(rem) && !isASCIIWhitespace(rem[i]) && rem[i] != '=' && rem[i] != '>' && rem[i] != '/' {
			i++
		}
		if i == attrStart {
			// Avoid stalling on unexpected byte.
			i++
			continue
		}
		attrName := strings.ToLower(string(rem[attrStart:i]))

		for i < len(rem) && isASCIIWhitespace(rem[i]) {
			i++
		}
		attrVal := ""
		if i < len(rem) && rem[i] == '=' {
			i++ // consume '='
			for i < len(rem) && isASCIIWhitespace(rem[i]) {
				i++
			}
			if i < len(rem) && (rem[i] == '"' || rem[i] == '\'') {
				quote := rem[i]
				i++
				valStart := i
				for i < len(rem) && rem[i] != quote {
					i++
				}
				attrVal = html.UnescapeString(string(rem[valStart:i]))
				if i < len(rem) && rem[i] == quote {
					i++
				}
			} else {
				valStart := i
				for i < len(rem) && !isASCIIWhitespace(rem[i]) && rem[i] != '>' {
					i++
				}
				attrVal = html.UnescapeString(string(rem[valStart:i]))
			}
		}

		if len(attrs) < 128 {
			attrs = append(attrs, htmlAttr{Name: attrName, Value: attrVal})
		}
	}

	t.pos += i
	if isVoidElement(tag) {
		selfClosing = true
	}
	if !selfClosing && isRawTextElement(tag) {
		t.rawTextTag = tag
	}

	return htmlToken{
		Kind:        tokStartTag,
		Tag:         tag,
		Attrs:       attrs,
		SelfClosing: selfClosing,
	}, true
}

func findRawTextEnd(src []byte, pos int, tag string) int {
	n := len(src)
	tagLen := len(tag)
	for i := pos; i < n; i++ {
		if src[i] != '<' || i+2+tagLen > n || src[i+1] != '/' {
			continue
		}
		if !asciiEqualFold(src[i+2:i+2+tagLen], tag) {
			continue
		}
		nextPos := i + 2 + tagLen
		if nextPos == n || src[nextPos] == '>' || src[nextPos] == '/' || isASCIIWhitespace(src[nextPos]) {
			return i
		}
	}
	return -1
}

func asciiEqualFold(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isTagNameChar(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9') || b == '-' || b == ':' || b == '_'
}

// --- Page extraction ---

// ExtractPage parses rawHTML using a pure-stdlib streaming tokenizer and extracts
// metadata, OpenGraph/Twitter tags, headings, JSON-LD blocks, resolved links,
// image alt counts, clean LLM-ready Markdown, word count, text-to-HTML ratio,
// and CSR blank-shell detection.
func ExtractPage(baseURL string, rawHTML []byte) PageData {
	data := PageData{
		OpenGraph: make(map[string]string),
		Twitter:   make(map[string]string),
	}
	if len(rawHTML) == 0 {
		return data
	}

	var parsedBase *url.URL
	if baseURL != "" {
		if u, err := url.Parse(baseURL); err == nil && u.Scheme != "" && u.Host != "" {
			parsedBase = u
		}
	}
	baseHost := ""
	if parsedBase != nil {
		baseHost = strings.ToLower(parsedBase.Hostname())
	}

	tok := newHTMLTokenizer(rawHTML)
	md := newMarkdownBuilder(parsedBase)

	var (
		inTitle       bool
		titleBuf      strings.Builder
		inJSONLD      bool
		jsonLDBuf     strings.Builder
		inNoscript    bool
		noscriptBuf   strings.Builder
		inRawIgnored  string // script, style, iframe
		ignoreDepth   int    // svg, template
		boilerDepth   int    // nav, footer, aside
		headingLevel  int
		headingBuf    strings.Builder
		inAnchor      bool
		anchorHref    string
		anchorTextBuf strings.Builder
		visibleText   strings.Builder
		mainText      strings.Builder
		hasSPAMount   bool
		jsScriptCount int
		noscriptHasJS bool
	)

	seenLinks := make(map[string]int) // resolved href -> index in data.Links

	flushHeading := func() {
		if headingLevel > 0 {
			text := collapseWhitespace(headingBuf.String())
			if text != "" && len(data.Headings) < maxHeadings {
				data.Headings = append(data.Headings, Heading{Level: headingLevel, Text: text})
			}
			headingLevel = 0
			headingBuf.Reset()
		}
	}

	flushAnchor := func() {
		if !inAnchor {
			return
		}
		resolved, ok := resolvePageLink(parsedBase, anchorHref)
		text := collapseWhitespace(anchorTextBuf.String())
		if ok {
			if idx, exists := seenLinks[resolved]; exists {
				if data.Links[idx].Text == "" && text != "" {
					data.Links[idx].Text = text
				}
			} else if len(data.Links) < maxExtractedLinks {
				internal := false
				if baseHost != "" {
					if ru, err := url.Parse(resolved); err == nil {
						internal = strings.EqualFold(ru.Hostname(), baseHost)
					}
				}
				seenLinks[resolved] = len(data.Links)
				data.Links = append(data.Links, Link{
					Href:     resolved,
					Text:     text,
					Internal: internal,
				})
			}
		}
		inAnchor = false
		anchorHref = ""
		anchorTextBuf.Reset()
	}

	for {
		t, ok := tok.next()
		if !ok {
			break
		}

		switch t.Kind {
		case tokComment, tokDoctype:
			continue

		case tokCDATA:
			// Ignore CDATA outside content.
			continue

		case tokText:
			if inTitle {
				titleBuf.WriteString(t.Text)
				continue
			}
			if inJSONLD {
				jsonLDBuf.WriteString(t.Text)
				continue
			}
			if inNoscript {
				noscriptBuf.WriteString(t.Text)
				continue
			}
			if inRawIgnored != "" || ignoreDepth > 0 {
				continue
			}

			unescaped := html.UnescapeString(t.Text)
			if headingLevel > 0 && headingBuf.Len() < maxHeadingBytes {
				headingBuf.WriteString(unescaped)
				headingBuf.WriteByte(' ')
			}
			if inAnchor && anchorTextBuf.Len() < maxLinkTextBytes {
				anchorTextBuf.WriteString(unescaped)
				anchorTextBuf.WriteByte(' ')
			}
			if visibleText.Len() < maxExtractedTextBytes {
				visibleText.WriteString(unescaped)
				visibleText.WriteByte(' ')
			}
			if boilerDepth == 0 {
				if mainText.Len() < maxExtractedTextBytes {
					mainText.WriteString(unescaped)
					mainText.WriteByte(' ')
				}
				md.handleText(unescaped)
			}

		case tokStartTag:
			switch t.Tag {
			case "html":
				if data.Lang == "" {
					if lang, ok := t.attr("lang"); ok {
						data.Lang = strings.TrimSpace(lang)
					}
				}

			case "title":
				if !t.SelfClosing && inRawIgnored == "" && ignoreDepth == 0 {
					inTitle = true
					titleBuf.Reset()
				}
				continue

			case "script":
				if ignoreDepth > 0 {
					if !t.SelfClosing {
						inRawIgnored = "script"
					}
					continue
				}
				if !t.SelfClosing {
					typeVal, _ := t.attr("type")
					mediaType := strings.ToLower(strings.TrimSpace(strings.Split(typeVal, ";")[0]))
					srcVal, _ := t.attr("src")
					idVal, _ := t.attr("id")
					if mediaType == "application/ld+json" {
						inJSONLD = true
						jsonLDBuf.Reset()
					} else {
						inRawIgnored = "script"
						if srcVal != "" || mediaType == "module" || idVal == "__NEXT_DATA__" || strings.Contains(strings.ToLower(srcVal), ".js") {
							jsScriptCount++
						}
					}
				} else {
					if srcVal, ok := t.attr("src"); ok && srcVal != "" {
						jsScriptCount++
					}
				}
				continue

			case "style", "iframe":
				if !t.SelfClosing {
					inRawIgnored = t.Tag
				}
				continue

			case "noscript":
				if ignoreDepth > 0 {
					if !t.SelfClosing {
						inRawIgnored = "noscript"
					}
					continue
				}
				if !t.SelfClosing {
					inNoscript = true
					noscriptBuf.Reset()
				}
				continue

			case "svg", "template":
				if !t.SelfClosing {
					ignoreDepth++
				}
				continue

			case "meta":
				if ignoreDepth == 0 && inRawIgnored == "" {
					extractMetaTag(t, &data)
				}
				continue

			case "link":
				if ignoreDepth == 0 && inRawIgnored == "" {
					if rel, ok := t.attr("rel"); ok && hasSpaceToken(rel, "canonical") {
						if href, ok := t.attr("href"); ok && strings.TrimSpace(href) != "" && data.Canonical == "" {
							if resolved, valid := resolveCanonicalURL(parsedBase, strings.TrimSpace(href)); valid {
								data.Canonical = resolved
							}
						}
					}
				}
				continue
			}

			if ignoreDepth > 0 || inRawIgnored != "" || inNoscript || inTitle || inJSONLD {
				continue
			}

			// Detect SPA mount roots
			if !hasSPAMount {
				if idVal, ok := t.attr("id"); ok {
					switch strings.ToLower(strings.TrimSpace(idVal)) {
					case "root", "app", "__next", "__nuxt", "svelte", "___gatsby":
						hasSPAMount = true
					}
				}
				if _, ok := t.attr("data-reactroot"); ok {
					hasSPAMount = true
				}
				if _, ok := t.attr("ng-app"); ok {
					hasSPAMount = true
				}
			}

			// Boilerplate tracking for main Markdown mode
			if t.Tag == "nav" || t.Tag == "footer" || t.Tag == "aside" {
				if !t.SelfClosing {
					boilerDepth++
				}
			}

			switch t.Tag {
			case "img":
				data.ImagesTotal++
				altVal, hasAlt := t.attr("alt")
				ariaHidden, _ := t.attr("aria-hidden")
				roleVal, _ := t.attr("role")
				decorative := strings.EqualFold(strings.TrimSpace(ariaHidden), "true") ||
					strings.EqualFold(strings.TrimSpace(roleVal), "presentation") ||
					strings.EqualFold(strings.TrimSpace(roleVal), "none")
				if !decorative && (!hasAlt || strings.TrimSpace(altVal) == "") {
					data.ImagesMissingAlt++
				}

			case "h1", "h2", "h3", "h4", "h5", "h6":
				flushHeading()
				headingLevel = int(t.Tag[1] - '0')

			case "a":
				flushAnchor()
				if href, ok := t.attr("href"); ok {
					inAnchor = true
					anchorHref = strings.TrimSpace(href)
				}
			}

			if boilerDepth == 0 {
				md.handleStartTag(t)
			}

		case tokEndTag:
			switch t.Tag {
			case "title":
				if inTitle {
					inTitle = false
					if data.Title == "" {
						data.Title = collapseWhitespace(html.UnescapeString(titleBuf.String()))
					}
					titleBuf.Reset()
				}
				continue

			case "script":
				if inJSONLD {
					inJSONLD = false
					if len(data.JSONLD) < maxJSONLDBlocks {
						data.JSONLD = append(data.JSONLD, parseJSONLD(jsonLDBuf.String()))
					}
					jsonLDBuf.Reset()
				}
				if inRawIgnored == "script" {
					inRawIgnored = ""
				}
				continue

			case "style", "iframe":
				if inRawIgnored == t.Tag {
					inRawIgnored = ""
				}
				continue

			case "noscript":
				if inRawIgnored == "noscript" {
					inRawIgnored = ""
					continue
				}
				if inNoscript {
					inNoscript = false
					lower := strings.ToLower(noscriptBuf.String())
					if strings.Contains(lower, "javascript") || strings.Contains(lower, "enable js") {
						noscriptHasJS = true
					}
					noscriptBuf.Reset()
				}
				continue

			case "svg", "template":
				if ignoreDepth > 0 {
					ignoreDepth--
				}
				continue
			}

			if ignoreDepth > 0 || inRawIgnored != "" || inNoscript || inTitle || inJSONLD {
				continue
			}

			switch t.Tag {
			case "h1", "h2", "h3", "h4", "h5", "h6":
				if headingLevel == int(t.Tag[1]-'0') {
					flushHeading()
				}
			case "a":
				flushAnchor()
			}

			if t.Tag == "nav" || t.Tag == "footer" || t.Tag == "aside" {
				if boilerDepth > 0 {
					boilerDepth--
				}
				continue
			}

			if boilerDepth == 0 {
				md.handleEndTag(t.Tag)
			}
		}
	}

	// Flush any unclosed heading/anchor/title/jsonld at EOF gracefully.
	if inTitle && data.Title == "" {
		data.Title = collapseWhitespace(html.UnescapeString(titleBuf.String()))
	}
	if inJSONLD && len(data.JSONLD) < maxJSONLDBlocks {
		data.JSONLD = append(data.JSONLD, parseJSONLD(jsonLDBuf.String()))
	}
	flushHeading()
	flushAnchor()

	data.Markdown = md.String()

	normVisible := collapseWhitespace(visibleText.String())
	normMain := collapseWhitespace(mainText.String())
	wordSource := normMain
	if wordSource == "" {
		wordSource = normVisible
	}
	data.WordCount = countWords(wordSource)

	if len(rawHTML) > 0 {
		ratio := float64(len(normVisible)) / float64(len(rawHTML))
		if ratio > 1 {
			ratio = 1
		}
		data.TextToHTMLRatio = ratio
	}

	// Flag likely client-side rendered blank SPA shell: minimal rendered main
	// text combined with SPA mount / JS bundle signals.
	mainWords := countWords(normMain)
	if mainWords < 30 && len(normMain) < 180 {
		if (hasSPAMount && (jsScriptCount > 0 || noscriptHasJS || mainWords <= 5)) ||
			(noscriptHasJS && jsScriptCount > 0) ||
			(jsScriptCount >= 2 && mainWords <= 10) {
			data.LikelyCSRBlank = true
		}
	}

	return data
}

func extractMetaTag(t htmlToken, data *PageData) {
	content, hasContent := t.attr("content")
	if !hasContent {
		return
	}
	content = strings.TrimSpace(content)
	name, _ := t.attr("name")
	prop, _ := t.attr("property")
	nameLower := strings.ToLower(strings.TrimSpace(name))
	propLower := strings.ToLower(strings.TrimSpace(prop))

	switch nameLower {
	case "description":
		if data.MetaDescription == "" && content != "" {
			data.MetaDescription = content
		}
	case "robots":
		if data.RobotsMeta == "" && content != "" {
			data.RobotsMeta = content
		}
	case "viewport":
		if data.Viewport == "" && content != "" {
			data.Viewport = content
		}
	}

	if strings.HasPrefix(propLower, "og:") {
		if _, exists := data.OpenGraph[propLower]; !exists {
			data.OpenGraph[propLower] = content
		}
	} else if strings.HasPrefix(nameLower, "og:") {
		if _, exists := data.OpenGraph[nameLower]; !exists {
			data.OpenGraph[nameLower] = content
		}
	}

	if strings.HasPrefix(nameLower, "twitter:") {
		if _, exists := data.Twitter[nameLower]; !exists {
			data.Twitter[nameLower] = content
		}
	} else if strings.HasPrefix(propLower, "twitter:") {
		if _, exists := data.Twitter[propLower]; !exists {
			data.Twitter[propLower] = content
		}
	}
}

func parseJSONLD(raw string) JSONLDBlock {
	trimmed := strings.TrimSpace(raw)
	block := JSONLDBlock{Raw: trimmed}
	if trimmed == "" {
		return block
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return block
	}
	block.Valid = true
	seen := make(map[string]struct{})
	collectJSONLDTypes(parsed, seen, &block.Types, 0)
	return block
}

func collectJSONLDTypes(v any, seen map[string]struct{}, out *[]string, depth int) {
	if depth > 16 || len(*out) >= 64 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		if typ, ok := x["@type"]; ok {
			switch tv := typ.(type) {
			case string:
				addUniqueType(tv, seen, out)
			case []any:
				for _, item := range tv {
					if s, ok := item.(string); ok {
						addUniqueType(s, seen, out)
					}
				}
			}
		}
		if graph, ok := x["@graph"]; ok {
			collectJSONLDTypes(graph, seen, out, depth+1)
		}
		for k, val := range x {
			if k == "@type" || k == "@graph" {
				continue
			}
			collectJSONLDTypes(val, seen, out, depth+1)
		}
	case []any:
		for _, item := range x {
			collectJSONLDTypes(item, seen, out, depth+1)
		}
	}
}

func addUniqueType(s string, seen map[string]struct{}, out *[]string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	if _, exists := seen[s]; !exists {
		seen[s] = struct{}{}
		*out = append(*out, s)
	}
}

func hasSpaceToken(attrVal, want string) bool {
	for _, field := range strings.Fields(attrVal) {
		if strings.EqualFold(field, want) {
			return true
		}
	}
	return false
}

func resolveCanonicalURL(base *url.URL, rawHref string) (string, bool) {
	href := strings.TrimSpace(rawHref)
	if href == "" {
		return "", false
	}
	lower := strings.ToLower(href)
	if strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "vbscript:") {
		return "", false
	}
	u, err := url.Parse(href)
	if err != nil {
		return "", false
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "" && scheme != "http" && scheme != "https" {
		return "", false
	}
	return u.String(), true
}

func resolvePageLink(base *url.URL, rawHref string) (string, bool) {
	href := strings.TrimSpace(rawHref)
	if href == "" || strings.HasPrefix(href, "#") {
		return "", false
	}
	lower := strings.ToLower(href)
	if strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "vbscript:") ||
		strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") {
		return "", false
	}
	u, err := url.Parse(href)
	if err != nil {
		return "", false
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "" && scheme != "http" && scheme != "https" {
		return "", false
	}
	u.Fragment = ""
	if u.String() == "" {
		return "", false
	}
	return u.String(), true
}

func collapseWhitespace(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		inSpace = false
	}
	return strings.TrimSpace(b.String())
}

func countWords(s string) int {
	if s == "" {
		return 0
	}
	count := 0
	for _, f := range strings.Fields(s) {
		hasAlphaNum := false
		for _, r := range f {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasAlphaNum = true
				break
			}
		}
		if hasAlphaNum {
			count++
		}
	}
	return count
}
