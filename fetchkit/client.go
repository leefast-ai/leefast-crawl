package fetchkit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

const (
	// DefaultTimeout is the default end-to-end request timeout.
	DefaultTimeout = 15 * time.Second
	// DefaultMaxBytes is the default response body cap (5 MiB).
	DefaultMaxBytes int64 = 5 << 20
	// DefaultMaxRedirects is the default maximum number of HTTP redirects followed.
	DefaultMaxRedirects = 5
	// DefaultUserAgent is the default User-Agent header sent by Client.
	DefaultUserAgent = "LeefastBot/1.0 (+https://leefast.com)"
	// DefaultAccept is the default Accept header sent by Client.
	DefaultAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.7"
)

// FetchOptions configures an SSRF-safe Client.
type FetchOptions struct {
	// Timeout caps the total fetch duration (default 15s).
	Timeout time.Duration
	// MaxBytes caps the response body bytes read (default 5 MiB).
	MaxBytes int64
	// MaxRedirects caps redirects followed. Zero uses DefaultMaxRedirects (5);
	// a negative value disables redirects completely.
	MaxRedirects int
	// UserAgent overrides DefaultUserAgent when non-empty.
	UserAgent string
	// Accept overrides DefaultAccept when non-empty.
	Accept string
	// BlockSchemeDowngrade rejects redirects from https to http when true.
	BlockSchemeDowngrade bool
	// AllowPrivateNetworksForTest permits loopback/private/link-local targets.
	// Defaults to false and MUST NEVER be enabled in production defaults.
	AllowPrivateNetworksForTest bool
	// LookupNetIP optionally overrides net.DefaultResolver.LookupNetIP (for tests).
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// TLSClientConfig optionally overrides the transport TLS configuration (defaults to TLS 1.2+).
	TLSClientConfig *tls.Config
	// RedirectPolicy, when non-nil, is invoked on every redirect hop after
	// fetchkit's own checks. It can only further restrict redirects.
	RedirectPolicy RedirectPolicy
}

// RedirectPolicy decides whether a redirect hop may proceed.
// nextURL is the validated destination; via holds the requests already issued,
// oldest first. A non-nil error aborts the redirect. A policy cannot relax
// scheme, SSRF, or MaxRedirects checks, which always run first.
type RedirectPolicy func(nextURL *url.URL, via []*http.Request) error

type callRedirectPolicyKey struct{}

// FetchResult holds the normalized result of a single HTTP fetch.
type FetchResult struct {
	URL           string      `json:"url"`
	FinalURL      string      `json:"final_url"`
	StatusCode    int         `json:"status_code"`
	Headers       http.Header `json:"headers"`
	ContentType   string      `json:"content_type"`
	Body          []byte      `json:"body"`
	Truncated     bool        `json:"truncated"`
	RedirectChain []string    `json:"redirect_chain,omitempty"`
	DurationMs    int64       `json:"duration_ms"`
}

type redirectCtxKey struct{}

type redirectCollector struct {
	chain []string
}

// Client is a concurrency-safe, SSRF-hardened HTTP fetcher with DNS pinning.
type Client struct {
	httpClient     *http.Client
	transport      *http.Transport
	maxBytes       int64
	maxRedirects   int
	userAgent      string
	accept         string
	redirectPolicy RedirectPolicy
}

// NewClient constructs a new SSRF-safe Client from opts.
func NewClient(opts FetchOptions) *Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects == 0 {
		maxRedirects = DefaultMaxRedirects
	} else if maxRedirects < 0 {
		maxRedirects = 0
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = DefaultUserAgent
	}
	accept := opts.Accept
	if accept == "" {
		accept = DefaultAccept
	}

	dialTimeout := timeout
	if dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}

	var tlsCfg *tls.Config
	if opts.TLSClientConfig != nil {
		tlsCfg = opts.TLSClientConfig.Clone()
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	transport := &http.Transport{
		// Explicitly disable environment proxies so traffic cannot bypass
		// DialContext SSRF enforcement.
		Proxy:                 nil,
		DialContext:           newSSRFCheckedDialContext(dialer, opts.AllowPrivateNetworksForTest, opts.LookupNetIP),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	blockDowngrade := opts.BlockSchemeDowngrade
	redirectPolicy := opts.RedirectPolicy
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("%w: exceeded limit of %d", ErrTooManyRedirects, maxRedirects)
			}
			validated, err := ValidateURL(req.URL.String())
			if err != nil {
				return err
			}
			if blockDowngrade && len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && validated.Scheme == "http" {
				return fmt.Errorf("%w: %s -> %s", ErrSchemeDowngrade, via[len(via)-1].URL.String(), validated.String())
			}
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Accept", accept)
			// Strip sensitive headers on any redirect hop as defense-in-depth.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			callPolicy, _ := req.Context().Value(callRedirectPolicyKey{}).(RedirectPolicy)
			if err := enforceRedirectPolicies(redirectPolicy, callPolicy, validated, via); err != nil {
				return err
			}
			if col, ok := req.Context().Value(redirectCtxKey{}).(*redirectCollector); ok && col != nil {
				col.chain = append(col.chain, validated.String())
			}
			return nil
		},
	}

	return &Client{
		httpClient:     httpClient,
		transport:      transport,
		maxBytes:       maxBytes,
		maxRedirects:   maxRedirects,
		userAgent:      ua,
		accept:         accept,
		redirectPolicy: redirectPolicy,
	}
}

// enforceRedirectPolicies runs the client default and the per-call policy.
// Both run when set; the first error stops the hop. Nil policies are skipped.
func enforceRedirectPolicies(clientPolicy, callPolicy RedirectPolicy, next *url.URL, via []*http.Request) error {
	if clientPolicy != nil {
		if err := clientPolicy(next, via); err != nil {
			return fmt.Errorf("fetchkit: redirect blocked by policy: %w", err)
		}
	}
	if callPolicy != nil {
		if err := callPolicy(next, via); err != nil {
			return fmt.Errorf("fetchkit: redirect blocked by policy: %w", err)
		}
	}
	return nil
}

// CloseIdleConnections closes any idle keep-alive connections held by the client.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Fetch performs an SSRF-safe HTTP GET request to rawURL.
func (c *Client) Fetch(ctx context.Context, rawURL string) (*FetchResult, error) {
	return c.FetchMethod(ctx, http.MethodGet, rawURL)
}

// Head performs an SSRF-safe HTTP HEAD request to rawURL.
func (c *Client) Head(ctx context.Context, rawURL string) (*FetchResult, error) {
	return c.FetchMethod(ctx, http.MethodHead, rawURL)
}

// FetchMethod performs an SSRF-safe HTTP request with the specified method (GET or HEAD).
// FetchWithPolicy performs an SSRF-safe HTTP GET using policy on every redirect hop.
// policy composes with the client's FetchOptions.RedirectPolicy: both run, and the
// first error aborts the hop. A nil policy leaves only the client policy, if any.
// The shared Client transport and connection pool are reused.
func (c *Client) FetchWithPolicy(ctx context.Context, rawURL string, policy RedirectPolicy) (*FetchResult, error) {
	return c.fetch(ctx, http.MethodGet, rawURL, policy)
}

// FetchMethod performs an SSRF-safe HTTP request with the specified method (GET or HEAD).
func (c *Client) FetchMethod(ctx context.Context, method, rawURL string) (*FetchResult, error) {
	return c.fetch(ctx, method, rawURL, nil)
}

func (c *Client) fetch(ctx context.Context, method, rawURL string, policy RedirectPolicy) (*FetchResult, error) {
	if c == nil || c.httpClient == nil {
		return nil, errors.New("fetchkit: client is nil")
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("fetchkit: unsupported method %q", method)
	}
	parsed, err := ValidateURL(rawURL)
	if err != nil {
		return nil, err
	}

	collector := &redirectCollector{}
	reqCtx := context.WithValue(ctx, redirectCtxKey{}, collector)
	if policy != nil {
		reqCtx = context.WithValue(reqCtx, callRedirectPolicyKey{}, policy)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", c.accept)

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	durationMs := time.Since(start).Milliseconds()
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var body []byte
	var truncated bool
	if method != http.MethodHead {
		limited := io.LimitReader(resp.Body, c.maxBytes+1)
		body, err = io.ReadAll(limited)
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > c.maxBytes {
			truncated = true
			body = body[:c.maxBytes]
		}
	}

	finalURL := parsed.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	headers := resp.Header.Clone()
	if headers == nil {
		headers = make(http.Header)
	}

	return &FetchResult{
		URL:           parsed.String(),
		FinalURL:      finalURL,
		StatusCode:    resp.StatusCode,
		Headers:       headers,
		ContentType:   resp.Header.Get("Content-Type"),
		Body:          body,
		Truncated:     truncated,
		RedirectChain: collector.chain,
		DurationMs:    durationMs,
	}, nil
}

// Fetch is a convenience one-shot wrapper around NewClient and Client.Fetch.
func Fetch(ctx context.Context, rawURL string, opts FetchOptions) (*FetchResult, error) {
	c := NewClient(opts)
	defer c.CloseIdleConnections()
	return c.Fetch(ctx, rawURL)
}
