package fetchkit

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	// maxMarkdownBytes is the hard ceiling on Markdown output emitted by markdownBuilder.
	maxMarkdownBytes = 1 << 20 // 1 MiB
	// maxListIndentDepth caps emitted Markdown list indentation levels to prevent O(N^2) blowup.
	maxListIndentDepth = 8
	// maxListStackDepth caps stored list frames while listOverflowDepth tracks deeper nesting.
	maxListStackDepth = 32
	// Table caps prevent O(N^2) GFM padding OOM DoS on adversarial HTML tables.
	maxTableCols      = 64
	maxTableRows      = 500
	maxTableCellBytes = 4096
	// Internal scratch buffer caps.
	maxPreBytes      = 256 << 10
	maxHeadingBytes  = 4096
	maxLinkTextBytes = 4096
	maxInlineBytes   = 8192
)

type mdListFrame struct {
	ordered bool
	index   int
}

type mdLinkState struct {
	href string
	buf  strings.Builder
}

type mdInlineBuf struct {
	marker string // "**", "*", "`"
	buf    strings.Builder
}

type mdTableState struct {
	depth   int
	rows    [][]string
	curRow  []string
	inCell  bool
	cellBuf strings.Builder
}

type markdownBuilder struct {
	base              *url.URL
	out               strings.Builder
	truncated         bool
	listStack         []mdListFrame
	listOverflowDepth int
	quoteDepth        int
	inPre             bool
	preLang           string
	preBuf            strings.Builder
	inHeading         int
	headingBuf        strings.Builder
	link              *mdLinkState
	inline            *mdInlineBuf
	table             mdTableState
}

func newMarkdownBuilder(base *url.URL) *markdownBuilder {
	return &markdownBuilder{base: base}
}

func (m *markdownBuilder) appendOut(s string) {
	if m.truncated || s == "" {
		return
	}
	rem := maxMarkdownBytes - m.out.Len()
	if rem <= 0 {
		m.truncated = true
		return
	}
	if len(s) > rem {
		// Trim cleanly on a UTF-8 rune boundary.
		cut := rem
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		m.out.WriteString(s[:cut])
		m.truncated = true
		return
	}
	m.out.WriteString(s)
}

func (m *markdownBuilder) appendOutByte(b byte) {
	if m.truncated {
		return
	}
	if m.out.Len() >= maxMarkdownBytes {
		m.truncated = true
		return
	}
	m.out.WriteByte(b)
}

func appendBounded(buf *strings.Builder, s string, limit int) {
	if s == "" || buf.Len() >= limit {
		return
	}
	rem := limit - buf.Len()
	if len(s) > rem {
		cut := rem
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		buf.WriteString(s[:cut])
		return
	}
	buf.WriteString(s)
}

func (m *markdownBuilder) writeTextTarget(s string) {
	if m.truncated || s == "" {
		return
	}
	if m.inPre {
		appendBounded(&m.preBuf, s, maxPreBytes)
		return
	}
	if m.table.depth > 0 {
		if m.table.inCell && len(m.table.rows) < maxTableRows && len(m.table.curRow) < maxTableCols {
			appendBounded(&m.table.cellBuf, s, maxTableCellBytes)
		}
		return
	}
	if m.inline != nil {
		appendBounded(&m.inline.buf, s, maxInlineBytes)
		return
	}
	if m.link != nil {
		appendBounded(&m.link.buf, s, maxLinkTextBytes)
		return
	}
	if m.inHeading > 0 {
		appendBounded(&m.headingBuf, s, maxHeadingBytes)
		return
	}
	m.writeBodyText(s)
}

func (m *markdownBuilder) writeBodyText(s string) {
	if m.truncated || s == "" {
		return
	}
	// Normalize whitespace runs to single spaces and strip NUL/control bytes.
	var norm strings.Builder
	norm.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' {
			if !lastSpace {
				norm.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		norm.WriteRune(r)
		lastSpace = false
	}
	str := norm.String()
	if str == "" {
		return
	}
	if str == " " {
		cur := m.out.String()
		if len(cur) == 0 || cur[len(cur)-1] == '\n' || cur[len(cur)-1] == ' ' {
			return
		}
		m.appendOutByte(' ')
		return
	}
	// At the start of a fresh line, drop leading space and apply blockquote prefix.
	cur := m.out.String()
	atLineStart := len(cur) == 0 || cur[len(cur)-1] == '\n'
	if atLineStart {
		str = strings.TrimLeft(str, " ")
		if str == "" {
			return
		}
		if m.quoteDepth > 0 && len(m.listStack) == 0 {
			m.writeQuotePrefix()
		}
	} else if cur[len(cur)-1] == ' ' && strings.HasPrefix(str, " ") {
		str = strings.TrimLeft(str, " ")
	}
	m.appendOut(str)
}

func (m *markdownBuilder) writeQuotePrefix() {
	depth := m.quoteDepth
	if depth > 4 {
		depth = 4
	}
	for i := 0; i < depth; i++ {
		m.appendOut("> ")
	}
}

func (m *markdownBuilder) ensureBlankLine() {
	if m.truncated {
		return
	}
	cur := m.out.String()
	if len(cur) == 0 {
		return
	}
	if strings.HasSuffix(cur, "\n\n") {
		return
	}
	if strings.HasSuffix(cur, "\n") {
		m.appendOutByte('\n')
		return
	}
	m.appendOut("\n\n")
}

func (m *markdownBuilder) ensureNewline() {
	if m.truncated {
		return
	}
	cur := m.out.String()
	if len(cur) == 0 || strings.HasSuffix(cur, "\n") {
		return
	}
	m.appendOutByte('\n')
}

func (m *markdownBuilder) handleText(text string) {
	if m.truncated {
		return
	}
	if m.inPre {
		appendBounded(&m.preBuf, text, maxPreBytes)
		return
	}
	m.writeTextTarget(text)
}

func (m *markdownBuilder) handleStartTag(t htmlToken) {
	if m.truncated {
		return
	}
	if m.inPre {
		if t.Tag == "code" && m.preLang == "" {
			if cls, ok := t.attr("class"); ok {
				m.preLang = extractCodeLanguage(cls)
			}
		}
		return
	}

	if m.table.depth > 0 {
		switch t.Tag {
		case "table":
			m.table.depth++
		case "tr":
			if m.table.depth == 1 {
				m.flushCell()
				m.flushRow()
			}
		case "th", "td":
			if m.table.depth == 1 {
				m.flushCell()
				if len(m.table.rows) < maxTableRows && len(m.table.curRow) < maxTableCols {
					m.table.inCell = true
				}
			}
		case "br":
			if m.table.inCell && m.table.cellBuf.Len() < maxTableCellBytes {
				m.table.cellBuf.WriteByte(' ')
			}
		}
		return
	}

	switch t.Tag {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		m.inHeading = int(t.Tag[1] - '0')

	case "p", "article", "section", "main", "header", "figure", "figcaption":
		m.flushInline()
		m.flushLink()
		if m.inHeading == 0 && len(m.listStack) == 0 {
			m.ensureBlankLine()
		}

	case "div":
		m.flushInline()
		if m.inHeading == 0 && len(m.listStack) == 0 {
			m.ensureNewline()
		}

	case "br":
		if m.inHeading > 0 {
			appendBounded(&m.headingBuf, " ", maxHeadingBytes)
		} else if m.link != nil {
			appendBounded(&m.link.buf, " ", maxLinkTextBytes)
		} else if m.inline != nil {
			appendBounded(&m.inline.buf, " ", maxInlineBytes)
		} else {
			m.appendOutByte('\n')
			if m.quoteDepth > 0 && len(m.listStack) == 0 {
				m.writeQuotePrefix()
			}
		}

	case "hr":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		m.ensureBlankLine()
		m.appendOut("---\n\n")

	case "blockquote":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		m.ensureBlankLine()
		m.quoteDepth++

	case "ul":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		if len(m.listStack) == 0 {
			m.ensureBlankLine()
		} else {
			m.ensureNewline()
		}
		if len(m.listStack) < maxListStackDepth {
			m.listStack = append(m.listStack, mdListFrame{ordered: false})
		} else {
			m.listOverflowDepth++
		}

	case "ol":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		if len(m.listStack) == 0 {
			m.ensureBlankLine()
		} else {
			m.ensureNewline()
		}
		if len(m.listStack) < maxListStackDepth {
			m.listStack = append(m.listStack, mdListFrame{ordered: true, index: 0})
		} else {
			m.listOverflowDepth++
		}

	case "li":
		m.flushInline()
		m.flushLink()
		m.ensureNewline()
		if m.quoteDepth > 0 {
			m.writeQuotePrefix()
		}
		depth := len(m.listStack)
		indentLevels := depth - 1
		if m.listOverflowDepth > 0 || indentLevels > maxListIndentDepth {
			indentLevels = maxListIndentDepth
		}
		if indentLevels > 0 {
			m.appendOut(strings.Repeat("  ", indentLevels))
		}
		if depth > 0 && m.listOverflowDepth == 0 {
			top := &m.listStack[depth-1]
			if top.ordered {
				top.index++
				m.appendOut(fmt.Sprintf("%d. ", top.index))
			} else {
				m.appendOut("- ")
			}
		} else {
			m.appendOut("- ")
		}

	case "pre":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		m.inPre = true
		m.preLang = ""
		m.preBuf.Reset()
		if cls, ok := t.attr("class"); ok {
			m.preLang = extractCodeLanguage(cls)
		}

	case "code":
		if m.inline == nil {
			m.inline = &mdInlineBuf{marker: "`"}
		}

	case "strong", "b":
		if m.inline == nil {
			m.inline = &mdInlineBuf{marker: "**"}
		}

	case "em", "i":
		if m.inline == nil {
			m.inline = &mdInlineBuf{marker: "*"}
		}

	case "a":
		m.flushInline()
		m.flushLink()
		href, _ := t.attr("href")
		resolved, ok := resolvePageLink(m.base, href)
		if !ok {
			resolved = ""
		}
		m.link = &mdLinkState{href: resolved}

	case "table":
		m.flushInline()
		m.flushLink()
		m.flushHeading()
		m.ensureBlankLine()
		m.table = mdTableState{depth: 1}
	}
}

func (m *markdownBuilder) handleEndTag(tag string) {
	if m.truncated {
		return
	}
	if m.inPre {
		if tag == "pre" {
			m.flushPre()
		}
		return
	}

	if m.table.depth > 0 {
		switch tag {
		case "th", "td":
			if m.table.depth == 1 {
				m.flushCell()
			}
		case "tr":
			if m.table.depth == 1 {
				m.flushCell()
				m.flushRow()
			}
		case "table":
			m.table.depth--
			if m.table.depth == 0 {
				m.flushTable()
			}
		}
		return
	}

	switch tag {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		if m.inHeading == int(tag[1]-'0') {
			m.flushInline()
			m.flushLink()
			m.flushHeading()
		}

	case "p", "article", "section", "main", "header", "figure", "figcaption":
		m.flushInline()
		m.flushLink()
		if m.inHeading == 0 && len(m.listStack) == 0 {
			m.ensureBlankLine()
		}

	case "div":
		m.flushInline()
		if m.inHeading == 0 && len(m.listStack) == 0 {
			m.ensureNewline()
		}

	case "blockquote":
		m.flushInline()
		m.flushLink()
		if m.quoteDepth > 0 {
			m.quoteDepth--
		}
		m.ensureBlankLine()

	case "ul", "ol":
		m.flushInline()
		m.flushLink()
		if m.listOverflowDepth > 0 {
			m.listOverflowDepth--
		} else if len(m.listStack) > 0 {
			m.listStack = m.listStack[:len(m.listStack)-1]
		}
		if len(m.listStack) == 0 && m.listOverflowDepth == 0 {
			m.ensureBlankLine()
		} else {
			m.ensureNewline()
		}

	case "li":
		m.flushInline()
		m.flushLink()
		m.ensureNewline()

	case "code":
		if m.inline != nil && m.inline.marker == "`" {
			m.flushInline()
		}

	case "strong", "b":
		if m.inline != nil && m.inline.marker == "**" {
			m.flushInline()
		}

	case "em", "i":
		if m.inline != nil && m.inline.marker == "*" {
			m.flushInline()
		}

	case "a":
		m.flushInline()
		m.flushLink()
	}
}

func (m *markdownBuilder) flushHeading() {
	if m.inHeading == 0 {
		return
	}
	level := m.inHeading
	text := collapseWhitespace(m.headingBuf.String())
	m.inHeading = 0
	m.headingBuf.Reset()
	if text == "" || m.truncated {
		return
	}
	m.ensureBlankLine()
	if m.quoteDepth > 0 {
		m.writeQuotePrefix()
	}
	m.appendOut(strings.Repeat("#", level))
	m.appendOutByte(' ')
	m.appendOut(text)
	m.appendOut("\n\n")
}

func (m *markdownBuilder) flushPre() {
	m.inPre = false
	raw := sanitizePreContent(m.preBuf.String())
	raw = strings.Trim(raw, "\n")
	lang := m.preLang
	m.preLang = ""
	m.preBuf.Reset()
	if strings.TrimSpace(raw) == "" || m.truncated {
		return
	}
	m.ensureBlankLine()
	fenceLen := longestBacktickRun(raw) + 1
	if fenceLen < 3 {
		fenceLen = 3
	}
	fence := strings.Repeat("`", fenceLen)
	m.appendOut(fence)
	m.appendOut(lang)
	m.appendOutByte('\n')
	m.appendOut(raw)
	m.appendOutByte('\n')
	m.appendOut(fence)
	m.appendOut("\n\n")
}

func sanitizePreContent(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func longestBacktickRun(s string) int {
	best, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

func (m *markdownBuilder) flushInline() {
	if m.inline == nil {
		return
	}
	marker := m.inline.marker
	raw := m.inline.buf.String()
	m.inline = nil

	text := collapseWhitespace(raw)
	if text == "" || m.truncated {
		return
	}

	var formatted string
	if marker == "`" {
		if strings.Contains(text, "`") {
			formatted = "`` " + text + " ``"
		} else {
			formatted = "`" + text + "`"
		}
	} else {
		formatted = marker + text + marker
	}

	hasLeadingSpace := len(raw) > 0 && isASCIIWhitespace(raw[0])
	hasTrailingSpace := len(raw) > 0 && isASCIIWhitespace(raw[len(raw)-1])
	if hasLeadingSpace {
		formatted = " " + formatted
	}
	if hasTrailingSpace {
		formatted = formatted + " "
	}

	if m.link != nil {
		appendBounded(&m.link.buf, formatted, maxLinkTextBytes)
	} else if m.inHeading > 0 {
		appendBounded(&m.headingBuf, formatted, maxHeadingBytes)
	} else {
		m.writeBodyText(formatted)
	}
}

func escapeMarkdownHref(href string) string {
	r := strings.NewReplacer(
		" ", "%20",
		"(", "%28",
		")", "%29",
		"<", "%3C",
		">", "%3E",
	)
	return r.Replace(href)
}

func (m *markdownBuilder) flushLink() {
	if m.link == nil {
		return
	}
	href := m.link.href
	text := collapseWhitespace(m.link.buf.String())
	m.link = nil
	if text == "" || m.truncated {
		return
	}
	var formatted string
	if href != "" {
		safeText := strings.ReplaceAll(text, "]", `\]`)
		safeHref := escapeMarkdownHref(href)
		formatted = "[" + safeText + "](" + safeHref + ")"
	} else {
		formatted = text
	}
	if m.inHeading > 0 {
		appendBounded(&m.headingBuf, formatted, maxHeadingBytes)
	} else {
		m.writeBodyText(formatted)
	}
}

func (m *markdownBuilder) flushCell() {
	if !m.table.inCell {
		return
	}
	cell := collapseWhitespace(m.table.cellBuf.String())
	cell = strings.ReplaceAll(cell, "|", `\|`)
	if len(m.table.curRow) < maxTableCols {
		m.table.curRow = append(m.table.curRow, cell)
	}
	m.table.cellBuf.Reset()
	m.table.inCell = false
}

func (m *markdownBuilder) flushRow() {
	if len(m.table.curRow) == 0 {
		return
	}
	if len(m.table.rows) < maxTableRows {
		m.table.rows = append(m.table.rows, m.table.curRow)
	}
	m.table.curRow = nil
}

func (m *markdownBuilder) flushTable() {
	m.flushCell()
	m.flushRow()
	rows := m.table.rows
	m.table = mdTableState{}
	if len(rows) == 0 || m.truncated {
		return
	}

	cols := 0
	for _, r := range rows {
		if len(r) > cols {
			cols = len(r)
		}
	}
	if cols == 0 {
		return
	}
	if cols > maxTableCols {
		cols = maxTableCols
	}

	m.ensureBlankLine()
	writeRow := func(r []string) {
		if m.truncated {
			return
		}
		m.appendOut("|")
		for i := 0; i < cols && !m.truncated; i++ {
			cell := ""
			if i < len(r) {
				cell = r[i]
			}
			m.appendOutByte(' ')
			m.appendOut(cell)
			m.appendOut(" |")
		}
		m.appendOutByte('\n')
	}

	writeRow(rows[0])
	if !m.truncated {
		m.appendOut("|")
		for i := 0; i < cols && !m.truncated; i++ {
			m.appendOut(" --- |")
		}
		m.appendOutByte('\n')
	}
	for _, r := range rows[1:] {
		if m.truncated {
			break
		}
		writeRow(r)
	}
	m.appendOutByte('\n')
}

func (m *markdownBuilder) String() string {
	// Flush any unclosed structures at EOF cleanly (unless output is already capped).
	if !m.truncated {
		if m.inPre {
			m.flushPre()
		}
		if m.table.depth > 0 {
			m.flushTable()
		}
		m.flushInline()
		m.flushLink()
		m.flushHeading()
	}

	raw := strings.ReplaceAll(m.out.String(), "\r\n", "\n")
	lines := strings.Split(raw, "\n")

	var cleaned []string
	var activeFenceChar byte
	activeFenceLen := 0
	blankRun := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if fChar, fLen := parseFenceLine(trimmed); fLen >= 3 {
			if activeFenceLen == 0 {
				activeFenceChar = fChar
				activeFenceLen = fLen
			} else if fChar == activeFenceChar && fLen >= activeFenceLen && trimmed == strings.Repeat(string(fChar), fLen) {
				activeFenceChar = 0
				activeFenceLen = 0
			}
			blankRun = 0
			cleaned = append(cleaned, strings.TrimRight(line, " \t"))
			continue
		}
		if activeFenceLen > 0 {
			cleaned = append(cleaned, line)
			continue
		}
		line = strings.TrimRight(line, " \t")
		if line == "" {
			blankRun++
			if blankRun <= 1 && len(cleaned) > 0 {
				cleaned = append(cleaned, "")
			}
			continue
		}
		blankRun = 0
		cleaned = append(cleaned, line)
	}

	return strings.TrimSpace(strings.Join(cleaned, "\n"))
}

func parseFenceLine(trimmed string) (byte, int) {
	if len(trimmed) < 3 {
		return 0, 0
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0
	}
	return ch, n
}

func extractCodeLanguage(classAttr string) string {
	for _, cls := range strings.Fields(classAttr) {
		lower := strings.ToLower(cls)
		if strings.HasPrefix(lower, "language-") {
			return sanitizeCodeLang(lower[len("language-"):])
		}
		if strings.HasPrefix(lower, "lang-") {
			return sanitizeCodeLang(lower[len("lang-"):])
		}
	}
	return ""
}

func sanitizeCodeLang(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && i < 32; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '+' || c == '#' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// HTMLToMarkdown converts rawHTML to clean LLM-ready Markdown, resolving links
// against baseURL and stripping scripts, styles, and navigation boilerplate.
func HTMLToMarkdown(baseURL string, rawHTML []byte) string {
	return ExtractPage(baseURL, rawHTML).Markdown
}
