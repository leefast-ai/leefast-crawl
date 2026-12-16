// Package fetchkit provides pure-stdlib SSRF-safe HTTP fetching, robots.txt and
// AI crawler auditing, streaming HTML extraction and Markdown conversion,
// security header and secret-leak auditing, and /llms.txt validation.
package fetchkit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var (
	// ErrInvalidURL indicates a malformed or disallowed URL (scheme, credentials, host, control chars).
	ErrInvalidURL = errors.New("fetchkit: invalid url")
	// ErrBlockedAddress indicates a host or resolved IP falls in a blocked/non-public network range.
	ErrBlockedAddress = errors.New("fetchkit: blocked network address")
	// ErrTooManyRedirects indicates the redirect chain exceeded the configured maximum.
	ErrTooManyRedirects = errors.New("fetchkit: too many redirects")
	// ErrSchemeDowngrade indicates a redirect attempted to downgrade from https to http.
	ErrSchemeDowngrade = errors.New("fetchkit: redirect scheme downgrade blocked")
)

// ipv6GlobalUnicast is the IANA IPv6 Global Unicast allocation (RFC 4291).
// All non-global IPv6 addresses (including reserved/unallocated space such as
// 5f00::/16, ULA, link-local, multicast, NAT64, etc.) are denied by allowlist.
var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// blockedPrefixes enumerates IPv4 ranges and special-purpose IPv6 ranges inside
// 2000::/3 that must never be reached by an untrusted fetch (loopback, RFC1918,
// link-local / cloud metadata, CGNAT / Alibaba Cloud metadata 100.100.100.200,
// unspecified, multicast, broadcast, Teredo/6to4 tunneling, and documentation/
// benchmark/reserved ranges).
var blockedPrefixes = []netip.Prefix{
	// IPv4
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network" / unspecified (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),      // Private-Use (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared Address Space / CGNAT (RFC 6598) & Alibaba metadata
	netip.MustParsePrefix("127.0.0.0/8"),     // Loopback (RFC 1122)
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-Local & AWS/GCP/Azure metadata (RFC 3927)
	netip.MustParsePrefix("172.16.0.0/12"),   // Private-Use (RFC 1918)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // Documentation TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 Relay Anycast (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),  // Private-Use (RFC 1918)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // Documentation TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // Documentation TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast (RFC 5771)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Future use + 255.255.255.255 broadcast (RFC 1112)

	// IPv6 special-purpose carve-outs within 2000::/3 (plus belt-and-suspenders)
	netip.MustParsePrefix("::/96"),           // Unspecified, loopback ::1, and deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0/96"),   // IPv4-mapped IPv6 (unmapped first, kept as belt-and-suspenders)
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated IPv6 (RFC 2765)
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),     // Benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling (RFC 3056)
	netip.MustParsePrefix("3fff::/20"),       // Documentation (RFC 9637)
	netip.MustParsePrefix("fc00::/7"),        // Unique Local Addresses / ULA (RFC 4193)
	netip.MustParsePrefix("fe80::/10"),       // Link-Local Unicast (RFC 4291)
	netip.MustParsePrefix("fec0::/10"),       // Deprecated Site-Local (RFC 3879)
	netip.MustParsePrefix("ff00::/8"),        // Multicast (RFC 4291)
}

// ValidateURL parses and validates raw as an HTTP or HTTPS URL suitable for
// SSRF-safe fetching. It rejects non-http(s) schemes, embedded credentials,
// empty or malformed hosts, IPv6 zone identifiers, invalid ports, and ASCII
// control characters.
func ValidateURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty url", ErrInvalidURL)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return nil, fmt.Errorf("%w: control character in url", ErrInvalidURL)
		}
	}
	if strings.TrimSpace(raw) != raw {
		return nil, fmt.Errorf("%w: leading or trailing whitespace", ErrInvalidURL)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: scheme %q not allowed", ErrInvalidURL, u.Scheme)
	}
	u.Scheme = scheme

	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque url not allowed", ErrInvalidURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: credentials not allowed", ErrInvalidURL)
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", ErrInvalidURL)
	}
	if strings.TrimRight(host, ".") == "" {
		return nil, fmt.Errorf("%w: invalid host %q", ErrInvalidURL, host)
	}
	if strings.ContainsAny(host, " \t\r\n%\\/@") {
		return nil, fmt.Errorf("%w: disallowed character in host", ErrInvalidURL)
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("%w: empty port in host %q", ErrInvalidURL, u.Host)
	}

	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrInvalidURL, portStr)
		}
	}

	return u, nil
}

// IsBlockedIP reports whether ip must be blocked by SSRF protections.
// Invalid addresses and zone-scoped addresses fail closed (return true).
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped before checks.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	// For IPv6 (after unmapping IPv4-mapped addresses), allow only global unicast
	// 2000::/3 minus the special-purpose carve-outs in blockedPrefixes below.
	if ip.Is6() && !ipv6GlobalUnicast.Contains(ip) {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(strings.TrimRight(host, "."))
	return h == "" ||
		h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		h == "local" ||
		strings.HasSuffix(h, ".local") ||
		h == "metadata.google.internal" ||
		h == "internal" ||
		strings.HasSuffix(h, ".internal")
}

type lookupNetIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// newSSRFCheckedDialContext returns a DialContext function that resolves hostnames
// via lookup, verifies EVERY resolved IP with IsBlockedIP (failing closed if ANY
// IP is blocked), and dials the verified literal IP directly to prevent DNS
// rebinding and TOCTOU races. When used as http.Transport.DialContext, net/http
// preserves the original URL hostname for TLS SNI and certificate verification.
func newSSRFCheckedDialContext(dialer *net.Dialer, allowPrivate bool, lookup lookupNetIPFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dial address %q", ErrInvalidURL, addr)
		}
		if host == "" {
			return nil, fmt.Errorf("%w: empty dial host", ErrInvalidURL)
		}

		// Case 1: IP literal
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !allowPrivate && IsBlockedIP(ip) {
				return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip.String())
			}
			pinned := net.JoinHostPort(ip.Unmap().String(), port)
			return dialer.DialContext(ctx, network, pinned)
		}

		// Case 2: Hostname — fail closed on reserved local/metadata names before DNS
		if !allowPrivate && isBlockedHostname(host) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, host)
		}

		ips, err := lookup(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no addresses resolved for %s", ErrBlockedAddress, host)
		}

		// Fail closed if ANY resolved IP is blocked.
		verified := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if !allowPrivate && IsBlockedIP(ip) {
				return nil, fmt.Errorf("%w: host %s resolved to blocked ip %s", ErrBlockedAddress, host, ip.String())
			}
			if !ip.IsValid() {
				return nil, fmt.Errorf("%w: invalid ip for host %s", ErrBlockedAddress, host)
			}
			verified = append(verified, ip.Unmap())
		}

		var lastErr error
		for _, ip := range verified {
			pinned := net.JoinHostPort(ip.String(), port)
			conn, dialErr := dialer.DialContext(ctx, network, pinned)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}
