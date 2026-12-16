package fetchkit

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
	SeverityPass   = "pass"

	maxSecretFindings       = 200
	maxSecretScanCandidates = 50000
)

// HeaderFinding describes the audit result for a single HTTP security header.
type HeaderFinding struct {
	Header      string `json:"header"`
	Severity    string `json:"severity"` // "high", "medium", "low", "pass"
	Value       string `json:"value,omitempty"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// SecurityHeaderReport summarizes the HTTP security header posture of a response.
type SecurityHeaderReport struct {
	Score    int             `json:"score"` // 0..100
	Grade    string          `json:"grade"` // A, B, C, D, F
	Findings []HeaderFinding `json:"findings"`
}

// SecretFinding describes a redacted high-confidence secret detected in response content.
// Raw secret values are NEVER stored in this struct.
type SecretFinding struct {
	Kind          string `json:"kind"`
	Severity      string `json:"severity"`
	Source        string `json:"source"`
	RedactedMatch string `json:"redacted_match"`
	Line          int    `json:"line,omitempty"`
	Remediation   string `json:"remediation"`
}

// AuditSecurityHeaders evaluates standard HTTP security headers and leaky
// server fingerprinting headers.
func AuditSecurityHeaders(headers http.Header, isHTTPS bool) SecurityHeaderReport {
	if headers == nil {
		headers = make(http.Header)
	}

	var findings []HeaderFinding

	// 1. Strict-Transport-Security
	hsts := strings.TrimSpace(headers.Get("Strict-Transport-Security"))
	if !isHTTPS {
		findings = append(findings, HeaderFinding{
			Header:      "Strict-Transport-Security",
			Severity:    SeverityHigh,
			Value:       hsts,
			Message:     "Endpoint is not served over HTTPS; HSTS cannot protect plaintext traffic.",
			Remediation: "Serve exclusively over HTTPS and set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
		})
	} else if hsts == "" {
		findings = append(findings, HeaderFinding{
			Header:      "Strict-Transport-Security",
			Severity:    SeverityHigh,
			Message:     "Missing Strict-Transport-Security header on HTTPS response.",
			Remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
		})
	} else {
		maxAge, ok := parseHSTSMaxAge(hsts)
		switch {
		case !ok:
			findings = append(findings, HeaderFinding{
				Header:      "Strict-Transport-Security",
				Severity:    SeverityHigh,
				Value:       hsts,
				Message:     "HSTS header is missing a valid max-age directive.",
				Remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
			})
		case maxAge <= 0:
			findings = append(findings, HeaderFinding{
				Header:      "Strict-Transport-Security",
				Severity:    SeverityHigh,
				Value:       hsts,
				Message:     "HSTS max-age=0 explicitly disables HSTS protection.",
				Remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
			})
		case maxAge < 15768000:
			findings = append(findings, HeaderFinding{
				Header:      "Strict-Transport-Security",
				Severity:    SeverityMedium,
				Value:       hsts,
				Message:     "HSTS max-age is shorter than 6 months (15768000s).",
				Remediation: "Increase Strict-Transport-Security max-age to at least 31536000 (1 year).",
			})
		default:
			findings = append(findings, HeaderFinding{
				Header:   "Strict-Transport-Security",
				Severity: SeverityPass,
				Value:    hsts,
				Message:  "HSTS header is properly configured.",
			})
		}
	}

	// 2. Content-Security-Policy (supports both repeated headers and comma-joined policies)
	cspPolicies := splitCSPPolicies(headers.Values("Content-Security-Policy"))
	cspJoined := strings.Join(cspPolicies, ", ")
	if len(cspPolicies) == 0 {
		findings = append(findings, HeaderFinding{
			Header:      "Content-Security-Policy",
			Severity:    SeverityHigh,
			Message:     "Missing Content-Security-Policy header.",
			Remediation: "Define a strict Content-Security-Policy restricting script-src, object-src, and frame-ancestors.",
		})
	} else {
		hasScriptDir, hasSafeScript := evaluateCSPScriptPolicies(cspPolicies)
		switch {
		case !hasScriptDir:
			findings = append(findings, HeaderFinding{
				Header:      "Content-Security-Policy",
				Severity:    SeverityMedium,
				Value:       cspJoined,
				Message:     "Content-Security-Policy lacks both script-src and default-src directives.",
				Remediation: "Add an explicit default-src or script-src directive restricting script origins.",
			})
		case !hasSafeScript:
			findings = append(findings, HeaderFinding{
				Header:      "Content-Security-Policy",
				Severity:    SeverityMedium,
				Value:       cspJoined,
				Message:     "Content-Security-Policy allows unsafe or wildcard script sources ('unsafe-inline', 'unsafe-eval', '*', or http:/https:/data:).",
				Remediation: "Replace 'unsafe-inline'/'unsafe-eval' and wildcard/scheme sources in script-src/default-src with nonces or hashes.",
			})
		default:
			findings = append(findings, HeaderFinding{
				Header:   "Content-Security-Policy",
				Severity: SeverityPass,
				Value:    cspJoined,
				Message:  "Content-Security-Policy restricts script sources without unsafe directives.",
			})
		}
	}

	// 3. X-Content-Type-Options
	xcto := strings.TrimSpace(headers.Get("X-Content-Type-Options"))
	if !strings.EqualFold(xcto, "nosniff") {
		findings = append(findings, HeaderFinding{
			Header:      "X-Content-Type-Options",
			Severity:    SeverityMedium,
			Value:       xcto,
			Message:     "Missing or invalid X-Content-Type-Options header.",
			Remediation: "Set X-Content-Type-Options: nosniff.",
		})
	} else {
		findings = append(findings, HeaderFinding{
			Header:   "X-Content-Type-Options",
			Severity: SeverityPass,
			Value:    xcto,
			Message:  "X-Content-Type-Options is set to nosniff.",
		})
	}

	// 4. X-Frame-Options / CSP frame-ancestors
	frameAncestors, hasRestrictiveFA := findRestrictiveFrameAncestors(cspPolicies)
	xfo := strings.TrimSpace(headers.Get("X-Frame-Options"))
	xfoUpper := strings.ToUpper(xfo)
	switch {
	case hasRestrictiveFA:
		findings = append(findings, HeaderFinding{
			Header:   "X-Frame-Options",
			Severity: SeverityPass,
			Value:    "frame-ancestors " + frameAncestors,
			Message:  "Clickjacking protection is enforced via CSP frame-ancestors.",
		})
	case xfoUpper == "DENY" || xfoUpper == "SAMEORIGIN":
		findings = append(findings, HeaderFinding{
			Header:   "X-Frame-Options",
			Severity: SeverityPass,
			Value:    xfo,
			Message:  "Clickjacking protection is enforced via X-Frame-Options.",
		})
	default:
		findings = append(findings, HeaderFinding{
			Header:      "X-Frame-Options",
			Severity:    SeverityMedium,
			Value:       xfo,
			Message:     "Missing clickjacking protection (no X-Frame-Options DENY/SAMEORIGIN or restrictive CSP frame-ancestors).",
			Remediation: "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none' (or 'self').",
		})
	}

	// 5. Referrer-Policy
	refPol := strings.TrimSpace(headers.Get("Referrer-Policy"))
	if refPol == "" {
		findings = append(findings, HeaderFinding{
			Header:      "Referrer-Policy",
			Severity:    SeverityLow,
			Message:     "Missing Referrer-Policy header.",
			Remediation: "Set Referrer-Policy: strict-origin-when-cross-origin.",
		})
	} else if strings.EqualFold(refPol, "unsafe-url") {
		findings = append(findings, HeaderFinding{
			Header:      "Referrer-Policy",
			Severity:    SeverityMedium,
			Value:       refPol,
			Message:     "Referrer-Policy is set to unsafe-url, leaking full URLs across origins.",
			Remediation: "Change Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
		})
	} else {
		findings = append(findings, HeaderFinding{
			Header:   "Referrer-Policy",
			Severity: SeverityPass,
			Value:    refPol,
			Message:  "Referrer-Policy is configured.",
		})
	}

	// 6. Permissions-Policy
	permPol := strings.TrimSpace(headers.Get("Permissions-Policy"))
	if permPol == "" {
		findings = append(findings, HeaderFinding{
			Header:      "Permissions-Policy",
			Severity:    SeverityLow,
			Message:     "Missing Permissions-Policy header.",
			Remediation: "Set Permissions-Policy to restrict unused browser APIs (e.g. camera=(), microphone=(), geolocation=()).",
		})
	} else {
		findings = append(findings, HeaderFinding{
			Header:   "Permissions-Policy",
			Severity: SeverityPass,
			Value:    permPol,
			Message:  "Permissions-Policy is configured.",
		})
	}

	// 7. Leaky Server header
	serverHdr := strings.TrimSpace(headers.Get("Server"))
	if serverHdr != "" && looksLikeVersionedBanner(serverHdr) {
		findings = append(findings, HeaderFinding{
			Header:      "Server",
			Severity:    SeverityLow,
			Value:       serverHdr,
			Message:     "Server header exposes software version or stack details.",
			Remediation: "Strip version numbers from the Server header (e.g. server_tokens off).",
		})
	}

	// 8. Leaky X-Powered-By header
	poweredBy := strings.TrimSpace(headers.Get("X-Powered-By"))
	if poweredBy != "" {
		findings = append(findings, HeaderFinding{
			Header:      "X-Powered-By",
			Severity:    SeverityLow,
			Value:       poweredBy,
			Message:     "X-Powered-By header leaks backend runtime or framework information.",
			Remediation: "Remove the X-Powered-By response header.",
		})
	}

	score := 100
	for _, f := range findings {
		switch f.Severity {
		case SeverityHigh:
			score -= 20
		case SeverityMedium:
			score -= 10
		case SeverityLow:
			score -= 5
		}
	}
	if score < 0 {
		score = 0
	}

	return SecurityHeaderReport{
		Score:    score,
		Grade:    scoreToGrade(score),
		Findings: findings,
	}
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func parseHSTSMaxAge(val string) (int64, bool) {
	for _, part := range strings.Split(val, ";") {
		p := strings.TrimSpace(part)
		if len(p) >= 8 && strings.EqualFold(p[:8], "max-age=") {
			numStr := strings.Trim(strings.TrimSpace(p[8:]), `"`)
			n, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

// splitCSPPolicies splits one or more Content-Security-Policy header values on
// commas into distinct policies per the Fetch/CSP specification.
func splitCSPPolicies(headerValues []string) []string {
	var policies []string
	for _, hdr := range headerValues {
		for _, part := range strings.Split(hdr, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				policies = append(policies, p)
			}
		}
	}
	return policies
}

func extractPolicyDirective(policy, name string) (string, bool) {
	for _, dir := range strings.Split(policy, ";") {
		fields := strings.Fields(dir)
		if len(fields) >= 1 && strings.EqualFold(fields[0], name) {
			return strings.Join(fields[1:], " "), true
		}
	}
	return "", false
}

func evaluateCSPScriptPolicies(policies []string) (hasScriptDir bool, hasSafeScript bool) {
	for _, pol := range policies {
		val, ok := extractPolicyDirective(pol, "script-src")
		if !ok {
			val, ok = extractPolicyDirective(pol, "default-src")
		}
		if !ok {
			continue
		}
		hasScriptDir = true
		if isSafeScriptSourceList(val) {
			hasSafeScript = true
		}
	}
	return hasScriptDir, hasSafeScript
}

func isSafeScriptSourceList(val string) bool {
	tokens := strings.Fields(val)
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		switch strings.ToLower(tok) {
		case "'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:":
			return false
		}
	}
	return true
}

func findRestrictiveFrameAncestors(policies []string) (string, bool) {
	for _, pol := range policies {
		val, ok := extractPolicyDirective(pol, "frame-ancestors")
		if !ok {
			continue
		}
		tokens := strings.Fields(val)
		if len(tokens) == 0 {
			continue
		}
		restrictive := true
		for _, tok := range tokens {
			switch strings.ToLower(tok) {
			case "*", "http:", "https:", "data:":
				restrictive = false
			}
		}
		if restrictive {
			return val, true
		}
	}
	return "", false
}

func looksLikeVersionedBanner(val string) bool {
	if strings.Contains(val, "/") {
		return true
	}
	for i := 0; i < len(val); i++ {
		if val[i] >= '0' && val[i] <= '9' {
			return true
		}
	}
	return false
}

// --- Secret Leak Scanner ---

type secretPattern struct {
	kind        string
	re          *regexp.Regexp
	remediation string
	isPEM       bool
	filter      func(match string) bool
}

// Note: token patterns intentionally avoid trailing \b so tokens ending in '-'
// (e.g. Google API keys or OpenAI keys before quotes/punctuation) match cleanly;
// left and right token boundaries are enforced programmatically via
// hasValidTokenBoundaries.
var secretPatterns = []secretPattern{
	{
		kind:        "aws_access_key",
		re:          regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
		remediation: "Revoke the exposed AWS access key in IAM immediately and move credentials to server-side environment variables.",
	},
	{
		kind:        "anthropic_api_key",
		re:          regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`),
		remediation: "Rotate the Anthropic API key in console.anthropic.com and proxy LLM calls through a backend service.",
	},
	{
		kind:        "openai_api_key",
		re:          regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`),
		remediation: "Revoke the OpenAI API key immediately and keep API keys strictly server-side.",
		filter: func(match string) bool {
			return !strings.HasPrefix(match, "sk-ant-")
		},
	},
	{
		kind:        "stripe_live_key",
		re:          regexp.MustCompile(`(?:sk|rk)_live_[A-Za-z0-9]{16,}`),
		remediation: "Roll the Stripe live secret/restricted key immediately in the Stripe Dashboard; only publishable keys (pk_*) belong in client code.",
	},
	{
		kind:        "creem_api_key",
		re:          regexp.MustCompile(`creem_(?:test_)?[A-Za-z0-9_-]{16,}`),
		remediation: "Rotate the Creem API key in your Creem dashboard and store it exclusively on the server.",
	},
	{
		kind:        "github_token",
		re:          regexp.MustCompile(`(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})`),
		remediation: "Revoke the GitHub personal access token immediately in GitHub Settings -> Developer settings.",
	},
	{
		kind:        "google_api_key",
		re:          regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
		remediation: "Restrict or rotate the Google API key in Google Cloud Console and enforce HTTP referrer / API restrictions.",
	},
	{
		kind:        "slack_token",
		re:          regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),
		remediation: "Revoke the exposed Slack token in your Slack App settings immediately.",
	},
	{
		kind:        "private_key_pem",
		re:          regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
		remediation: "Remove the private key from public assets immediately and rotate the corresponding key pair/certificate.",
		isPEM:       true,
	},
}

// jwtPattern matches standard unpadded or '='-padded base64url JWTs.
var jwtPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}={0,2}\.eyJ[A-Za-z0-9_-]{10,}={0,2}\.[A-Za-z0-9_-]{10,}={0,2}`)

// ScanExposedSecrets scans content (HTML, JS bundles, JSON, config) for
// high-confidence leaked credentials and private keys.
// Returned findings ALWAYS redact matched secrets so raw credentials are never
// retained or surfaced.
func ScanExposedSecrets(content string, source string) []SecretFinding {
	if content == "" {
		return nil
	}

	var (
		findings  []SecretFinding
		nlOffsets []int
		nlBuilt   bool
	)
	seen := make(map[string]struct{})

	lineForOffset := func(offset int) int {
		if !nlBuilt {
			nlBuilt = true
			for i := 0; i < len(content); i++ {
				if content[i] == '\n' {
					nlOffsets = append(nlOffsets, i)
				}
			}
		}
		return sort.SearchInts(nlOffsets, offset) + 1
	}

	addFinding := func(kind, redacted, remediation string, byteOffset int) {
		if len(findings) >= maxSecretFindings {
			return
		}
		line := lineForOffset(byteOffset)
		dedupKey := kind + "|" + redacted + "|" + strconv.Itoa(line)
		if _, exists := seen[dedupKey]; exists {
			return
		}
		seen[dedupKey] = struct{}{}
		findings = append(findings, SecretFinding{
			Kind:          kind,
			Severity:      SeverityHigh,
			Source:        source,
			RedactedMatch: redacted,
			Line:          line,
			Remediation:   remediation,
		})
	}

	for _, pat := range secretPatterns {
		if len(findings) >= maxSecretFindings {
			break
		}
		indices := pat.re.FindAllStringIndex(content, maxSecretScanCandidates)
		for _, loc := range indices {
			if len(findings) >= maxSecretFindings {
				break
			}
			if !pat.isPEM && !hasValidTokenBoundaries(content, loc[0], loc[1]) {
				continue
			}
			raw := content[loc[0]:loc[1]]
			if pat.filter != nil && !pat.filter(raw) {
				continue
			}
			if !pat.isPEM && isTrivialRepeatedSuffix(raw) {
				continue
			}
			var redacted string
			if pat.isPEM {
				redacted = "-----BEGIN PRIVATE KEY-----...REDACTED"
			} else {
				redacted = redactSecret(raw)
			}
			addFinding(pat.kind, redacted, pat.remediation, loc[0])
		}
	}

	// Scan for Supabase service_role JWTs by decoding the JWT payload claims.
	// Uses a high candidate scan ceiling so >200 benign/anon JWTs cannot hide a
	// real service_role token later in the document.
	if len(findings) < maxSecretFindings {
		jwtLocs := jwtPattern.FindAllStringIndex(content, maxSecretScanCandidates)
		for _, loc := range jwtLocs {
			if len(findings) >= maxSecretFindings {
				break
			}
			if !hasValidTokenBoundaries(content, loc[0], loc[1]) {
				continue
			}
			rawJWT := content[loc[0]:loc[1]]
			if isSupabaseServiceRoleJWT(rawJWT) {
				addFinding(
					"supabase_service_role_jwt",
					redactSecret(rawJWT),
					"Rotate the Supabase service_role key immediately; only the anon key may be exposed to browsers.",
					loc[0],
				)
			}
		}
	}

	return findings
}

func isTokenBoundaryChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func hasValidTokenBoundaries(content string, start, end int) bool {
	if start > 0 && isTokenBoundaryChar(content[start-1]) {
		return false
	}
	if end < len(content) && (isTokenBoundaryChar(content[end]) || content[end] == '-') {
		return false
	}
	return true
}

func redactSecret(raw string) string {
	if len(raw) < 12 {
		return "***"
	}
	return raw[:4] + "..." + raw[len(raw)-2:]
}

func isTrivialRepeatedSuffix(raw string) bool {
	if len(raw) < 12 {
		return false
	}
	tail := raw[len(raw)-10:]
	first := tail[0]
	for i := 1; i < len(tail); i++ {
		if tail[i] != first {
			return false
		}
	}
	return true
}

func isSupabaseServiceRoleJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return false
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return false
	}
	role, _ := claims["role"].(string)
	return strings.EqualFold(strings.TrimSpace(role), "service_role")
}
