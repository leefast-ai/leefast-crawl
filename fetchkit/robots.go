package fetchkit

import (
	"math"
	"strconv"
	"strings"
)

const (
	// maxRobotsBytes enforces the RFC 9309 section 2.5 500 KiB parsing ceiling.
	maxRobotsBytes        = 500 * 1024
	maxRobotsGroups       = 1000
	maxRobotsRules        = 10000
	maxRobotsSitemaps     = 1000
	maxRobotsPatternBytes = 2048
	maxRobotsCrawlDelay   = 86400.0
)

// AICrawlers is the canonical list of AI crawlers audited by AuditAICrawlers.
var AICrawlers = []string{
	"GPTBot",
	"OAI-SearchBot",
	"ChatGPT-User",
	"ClaudeBot",
	"Claude-Web",
	"PerplexityBot",
	"Google-Extended",
	"CCBot",
	"Bytespider",
}

// RobotsRule represents a single Allow or Disallow directive.
type RobotsRule struct {
	Allow   bool   `json:"allow"`
	Pattern string `json:"pattern"`
}

// RobotsGroup holds directives belonging to one or more User-agent tokens.
type RobotsGroup struct {
	UserAgents []string     `json:"user_agents"`
	Rules      []RobotsRule `json:"rules,omitempty"`
	CrawlDelay float64      `json:"crawl_delay,omitempty"`
}

// RobotsTxt is a parsed RFC 9309 robots.txt document.
type RobotsTxt struct {
	Groups   []RobotsGroup `json:"groups,omitempty"`
	Sitemaps []string      `json:"sitemaps,omitempty"`
}

// CrawlerStatus reports whether a specific AI crawler is permitted on a path.
type CrawlerStatus struct {
	Name        string `json:"name"`
	Allowed     bool   `json:"allowed"`
	MatchedUA   string `json:"matched_ua,omitempty"`
	MatchedRule string `json:"matched_rule,omitempty"`
}

// ParseRobots parses an RFC 9309 robots.txt document, enforcing the 500 KiB
// RFC 9309 §2.5 byte ceiling, normalizing CR/CRLF/LF line endings, bounding
// groups/rules/sitemaps/pattern length, and validating Crawl-delay bounds.
func ParseRobots(content string) *RobotsTxt {
	rt := &RobotsTxt{}
	if len(content) > maxRobotsBytes {
		content = content[:maxRobotsBytes]
		if idx := strings.LastIndexAny(content, "\r\n"); idx >= 0 {
			content = content[:idx]
		} else {
			// Single unbroken >500 KiB line has no valid directive.
			return rt
		}
	}
	content = strings.TrimPrefix(content, "\uFEFF")
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")

	var current *RobotsGroup
	sawNonUA := false
	totalRules := 0
	seenSitemaps := make(map[string]struct{})

	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		field := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])

		switch field {
		case "user-agent":
			if val == "" {
				continue
			}
			if current == nil || sawNonUA {
				if len(rt.Groups) >= maxRobotsGroups {
					current = nil
					continue
				}
				rt.Groups = append(rt.Groups, RobotsGroup{})
				current = &rt.Groups[len(rt.Groups)-1]
				sawNonUA = false
			}
			if len(current.UserAgents) < 256 {
				current.UserAgents = append(current.UserAgents, val)
			}

		case "disallow":
			if current == nil {
				continue
			}
			sawNonUA = true
			if val == "" || len(val) > maxRobotsPatternBytes || totalRules >= maxRobotsRules {
				// Empty Disallow explicitly allows everything; oversized/excess rules are ignored.
				continue
			}
			current.Rules = append(current.Rules, RobotsRule{Allow: false, Pattern: val})
			totalRules++

		case "allow":
			if current == nil {
				continue
			}
			sawNonUA = true
			if val == "" || len(val) > maxRobotsPatternBytes || totalRules >= maxRobotsRules {
				continue
			}
			current.Rules = append(current.Rules, RobotsRule{Allow: true, Pattern: val})
			totalRules++

		case "crawl-delay":
			if current == nil {
				continue
			}
			sawNonUA = true
			if d, err := strconv.ParseFloat(val, 64); err == nil && !math.IsNaN(d) && !math.IsInf(d, 0) && d >= 0 && d <= maxRobotsCrawlDelay {
				current.CrawlDelay = d
			}

		case "sitemap":
			if val == "" || len(val) > maxRobotsPatternBytes || len(rt.Sitemaps) >= maxRobotsSitemaps {
				continue
			}
			if _, ok := seenSitemaps[val]; !ok {
				seenSitemaps[val] = struct{}{}
				rt.Sitemaps = append(rt.Sitemaps, val)
			}
		}
	}

	return rt
}

// Allowed reports whether userAgent is permitted to fetch path according to r.
// A nil RobotsTxt allows all paths. Longest pattern wins; Allow wins equal-length ties.
func (r *RobotsTxt) Allowed(userAgent, path string) bool {
	allowed, _, _ := r.evaluate(userAgent, path)
	return allowed
}

// CrawlDelay returns the configured Crawl-delay in seconds for userAgent (0 if unset).
func (r *RobotsTxt) CrawlDelay(userAgent string) float64 {
	if r == nil {
		return 0
	}
	groups, _ := r.matchingGroups(userAgent)
	for _, g := range groups {
		if g.CrawlDelay > 0 {
			return g.CrawlDelay
		}
	}
	return 0
}

// AuditAICrawlers evaluates all standard AI crawlers against r at path (default "/").
func AuditAICrawlers(r *RobotsTxt, path string) []CrawlerStatus {
	if path == "" {
		path = "/"
	}
	out := make([]CrawlerStatus, 0, len(AICrawlers))
	for _, crawler := range AICrawlers {
		allowed, matchedUA, matchedRule := r.evaluate(crawler, path)
		out = append(out, CrawlerStatus{
			Name:        crawler,
			Allowed:     allowed,
			MatchedUA:   matchedUA,
			MatchedRule: matchedRule,
		})
	}
	return out
}

func (r *RobotsTxt) evaluate(userAgent, path string) (allowed bool, matchedUA string, matchedRule string) {
	if r == nil {
		return true, "", ""
	}
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	groups, ua := r.matchingGroups(userAgent)
	if len(groups) == 0 {
		return true, "", ""
	}

	bestLen := -1
	bestAllow := true
	bestPattern := ""

	for _, g := range groups {
		for _, rule := range g.Rules {
			if !matchRobotsPattern(rule.Pattern, path) {
				continue
			}
			ruleLen := len(rule.Pattern)
			if ruleLen > bestLen || (ruleLen == bestLen && rule.Allow && !bestAllow) {
				bestLen = ruleLen
				bestAllow = rule.Allow
				bestPattern = rule.Pattern
			}
		}
	}

	if bestLen < 0 {
		return true, ua, ""
	}
	directive := "Disallow: " + bestPattern
	if bestAllow {
		directive = "Allow: " + bestPattern
	}
	return bestAllow, ua, directive
}

func (r *RobotsTxt) matchingGroups(userAgent string) ([]RobotsGroup, string) {
	if r == nil || len(r.Groups) == 0 {
		return nil, ""
	}
	uaLower := strings.ToLower(strings.TrimSpace(userAgent))
	token := extractProductToken(uaLower)

	bestScore := -1
	bestUA := ""
	var matched []RobotsGroup

	for _, g := range r.Groups {
		groupBest := -1
		groupUA := ""
		for _, rawRuleUA := range g.UserAgents {
			ruleUA := strings.ToLower(strings.TrimSpace(rawRuleUA))
			score := matchUserAgent(uaLower, token, ruleUA)
			if score > groupBest {
				groupBest = score
				groupUA = rawRuleUA
			}
		}
		if groupBest < 0 {
			continue
		}
		if groupBest > bestScore {
			bestScore = groupBest
			bestUA = groupUA
			matched = []RobotsGroup{g}
		} else if groupBest == bestScore {
			matched = append(matched, g)
		}
	}

	return matched, bestUA
}

func extractProductToken(uaLower string) string {
	if uaLower == "" {
		return ""
	}
	end := len(uaLower)
	for i := 0; i < len(uaLower); i++ {
		if uaLower[i] == '/' || uaLower[i] == ' ' || uaLower[i] == '\t' || uaLower[i] == ';' {
			end = i
			break
		}
	}
	return uaLower[:end]
}

// matchUserAgent returns -1 if no match, 0 for wildcard "*", or >0 specificity
// score (length of matched agent token) for specific matches.
func matchUserAgent(uaLower, productToken, ruleUA string) int {
	if ruleUA == "" {
		return -1
	}
	if ruleUA == "*" {
		return 0
	}
	if uaLower == "" {
		return -1
	}
	if productToken == ruleUA || uaLower == ruleUA {
		return len(ruleUA)
	}
	// Support full browser-style UA strings containing the bot token, e.g.
	// "Mozilla/5.0 (compatible; GPTBot/1.0)" matching rule "GPTBot", while
	// ensuring token boundaries so "Claude" doesn't match "ClaudeBot" accidentally
	// unless delimited, and "GPT" doesn't match "GPTBot".
	idx := strings.Index(uaLower, ruleUA)
	for idx >= 0 {
		beforeOK := idx == 0 || !isUATokenChar(uaLower[idx-1])
		afterPos := idx + len(ruleUA)
		afterOK := afterPos == len(uaLower) || !isUATokenChar(uaLower[afterPos])
		if beforeOK && afterOK {
			return len(ruleUA)
		}
		next := strings.Index(uaLower[idx+1:], ruleUA)
		if next < 0 {
			break
		}
		idx = idx + 1 + next
	}
	return -1
}

func isUATokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

func matchRobotsPattern(pattern, path string) bool {
	if pattern == "" {
		return false
	}
	anchored := strings.HasSuffix(pattern, "$")
	pat := pattern
	if anchored {
		pat = pat[:len(pat)-1]
	} else {
		pat = pat + "*"
	}
	return matchGlob(pat, path)
}

// matchGlob matches pattern (supporting '*' wildcards) against s in O(len(p)*len(s))
// worst-case without recursion or exponential backtracking.
func matchGlob(pattern, s string) bool {
	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0

	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
