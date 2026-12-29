// Package egress implements Module 6's deterministic Egress Gate HTTP client.
// It prevents SSRF, DNS rebinding, and redirect-to-metadata (CVE-2026-147688 class)
// by validating every host, resolved IP (with dial-time pinning), and redirect hop
// against the M1 Authorization & Scope Evaluator.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"oas-di/internal/authz"
)

// Resolver abstracts DNS resolution for deterministic testing and IP pinning.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type defaultResolver struct{}

func (defaultResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// Gate enforces scope, DNS-resolution checks, dial-time IP pinning, and redirect validation.
type Gate struct {
	Evaluator    *authz.Evaluator
	Resolver     Resolver
	MaxRedirects int
	Timeout      time.Duration
}

// NewGate constructs an Egress Gate bound to a deterministic M1 Evaluator.
func NewGate(eval *authz.Evaluator) (*Gate, error) {
	if eval == nil {
		return nil, errors.New("egress gate requires a non-nil authz.Evaluator")
	}
	return &Gate{
		Evaluator:    eval,
		Resolver:     defaultResolver{},
		MaxRedirects: 3,
		Timeout:      10 * time.Second,
	}, nil
}

// ValidateURL checks scheme, credentials, and hostname against the charter.
func (g *Gate) ValidateURL(ch *authz.AuthorizationCharter, rawURL string, level authz.Level, category string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("disallowed URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("URL userinfo credentials are not permitted")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("empty URL host")
	}
	dec := g.Evaluator.Evaluate(ch, host, level, category)
	if !dec.Allowed {
		return nil, fmt.Errorf("egress denied for host %q: %s", host, dec.Reason)
	}
	return u, nil
}

// ResolveAndPin resolves host once, validates EVERY returned IP against M1
// (blocking split-horizon/DNS-rebinding traps), and returns the first authorized IP.
func (g *Gate) ResolveAndPin(ctx context.Context, ch *authz.AuthorizationCharter, host string, level authz.Level, category string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		dec := g.Evaluator.Evaluate(ch, addr.String(), level, category)
		if !dec.Allowed {
			return netip.Addr{}, fmt.Errorf("egress denied for IP %q: %s", addr.String(), dec.Reason)
		}
		return addr, nil
	}
	res := g.Resolver
	if res == nil {
		res = defaultResolver{}
	}
	ips, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("DNS lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("DNS lookup returned no IPs for %q", host)
	}
	for _, ip := range ips {
		// Check resolved IP against hard-blocked ranges and charter rules.
		if ip.Zone() != "" {
			return netip.Addr{}, fmt.Errorf("egress denied: zoned IP %q", ip.String())
		}
		dec := g.Evaluator.Evaluate(ch, ip.String(), level, category)
		if !dec.Allowed {
			return netip.Addr{}, fmt.Errorf("egress denied for resolved IP %s of host %q: %s", ip.String(), host, dec.Reason)
		}
	}
	return ips[0], nil
}

// NewHTTPClient returns an *http.Client whose DialContext pins authorized IPs and
// whose CheckRedirect re-validates every redirect hop against the charter.
func (g *Gate) NewHTTPClient(ch *authz.AuthorizationCharter, level authz.Level, category string) *http.Client {
	dialer := &net.Dialer{Timeout: g.Timeout}
	transport := &http.Transport{
		Proxy: nil, // Never silently inherit ambient proxy variables.
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address %q: %w", address, err)
			}
			// Re-verify hostname at dial time.
			if dec := g.Evaluator.Evaluate(ch, host, level, category); !dec.Allowed {
				return nil, fmt.Errorf("dial denied for host %q: %s", host, dec.Reason)
			}
			pinnedIP, err := g.ResolveAndPin(ctx, ch, host, level, category)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(pinnedIP.String(), port))
		},
	}

	maxRedir := g.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = 3
	}

	return &http.Client{
		Transport: transport,
		Timeout:   g.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedir {
				return fmt.Errorf("exceeded max redirects (%d)", maxRedir)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect scheme %q disallowed", req.URL.Scheme)
			}
			if req.URL.User != nil {
				return errors.New("redirect URL userinfo disallowed")
			}
			host := strings.TrimSpace(req.URL.Hostname())
			dec := g.Evaluator.Evaluate(ch, host, level, category)
			if !dec.Allowed {
				return fmt.Errorf("redirect denied for host %q: %s", host, dec.Reason)
			}
			return nil
		},
	}
}
