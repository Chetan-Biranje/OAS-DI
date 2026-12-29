// Package authz implements Module 1 (Authorization & Scope Intelligence).
// It is strictly deterministic, fail-closed, and outside LLM trust boundaries.
package authz

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Level represents the permitted assessment safety tier.
type Level int

const (
	LevelInvalid Level = 0
	LevelL1      Level = 1 // Passive assessment (default)
	LevelL2      Level = 2 // Approved non-destructive validation
	LevelL3      Level = 3 // Restricted high-impact (requires separate lab + human supervision)
)

// ParseLevel converts a string level to Level.
func ParseLevel(s string) (Level, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "L1":
		return LevelL1, nil
	case "L2":
		return LevelL2, nil
	case "L3":
		return LevelL3, nil
	default:
		return LevelInvalid, fmt.Errorf("invalid assessment level: %q", s)
	}
}

// CharterPayload is the signed body of an AuthorizationCharter.
type CharterPayload struct {
	AuthID            string    `json:"auth_id"`
	TenantID          string    `json:"tenant_id"`
	AuthorityID       string    `json:"authority_id"`
	MaxLevel          string    `json:"max_level"`
	AllowedAssets     []string  `json:"allowed_assets"`     // exact hosts, *.domain suffixes, or CIDRs
	ExcludedAssets    []string  `json:"excluded_assets"`    // deny-overrides-allow
	AllowedCategories []string  `json:"allowed_categories"` // e.g., passive_intel, tls_config, authz_review
	ValidFrom         time.Time `json:"valid_from"`
	ValidUntil        time.Time `json:"valid_until"`
}

// AuthorizationCharter binds a CharterPayload to an Ed25519 signature.
type AuthorizationCharter struct {
	Payload   CharterPayload `json:"payload"`
	Signature []byte         `json:"signature"`
	Revoked   bool           `json:"revoked"`
}

// CanonicalBytes produces deterministic JSON bytes for signing/verification.
func (p CharterPayload) CanonicalBytes() ([]byte, error) {
	return json.Marshal(p)
}

// SignCharter signs a payload using the authority's Ed25519 private key.
func SignCharter(p CharterPayload, priv ed25519.PrivateKey) (*AuthorizationCharter, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key size")
	}
	b, err := p.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return &AuthorizationCharter{
		Payload:   p,
		Signature: ed25519.Sign(priv, b),
	}, nil
}

// Decision represents a deterministic scope evaluation outcome.
type Decision struct {
	Allowed bool
	Reason  string
}

// Never-allowed destination prefixes unless explicitly overridden by a separate lab harness (not allowed in Evaluator).
var neverAllowedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),   // link-local & AWS/GCP/Azure IMDS
	netip.MustParsePrefix("100.64.0.0/10"),    // CGNAT / Tailscale-style management ranges
	netip.MustParsePrefix("224.0.0.0/4"),      // multicast
	netip.MustParsePrefix("240.0.0.0/4"),      // reserved
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure WireServer
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// Evaluator enforces immutable, deny-overrides-allow authorization decisions.
type Evaluator struct {
	TrustedAuthorityKey ed25519.PublicKey
	Now                 func() time.Time
}

// NewEvaluator constructs an Evaluator with a pinned authority public key.
func NewEvaluator(pub ed25519.PublicKey) (*Evaluator, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key size")
	}
	return &Evaluator{
		TrustedAuthorityKey: pub,
		Now:                 time.Now,
	}, nil
}

// Evaluate validates the charter signature, validity window, revocation, level, category,
// hard-blocked network ranges, exclusions, and explicit allow-list.
// Fails closed on any error or ambiguity.
func (e *Evaluator) Evaluate(ch *AuthorizationCharter, target string, reqLevel Level, category string) Decision {
	if ch == nil {
		return Decision{false, "missing authorization charter"}
	}
	if ch.Revoked {
		return Decision{false, "authorization charter revoked"}
	}
	if len(ch.Signature) != ed25519.SignatureSize {
		return Decision{false, "invalid signature length"}
	}
	payloadBytes, err := ch.Payload.CanonicalBytes()
	if err != nil {
		return Decision{false, "failed to serialize charter payload"}
	}
	if !ed25519.Verify(e.TrustedAuthorityKey, payloadBytes, ch.Signature) {
		return Decision{false, "invalid charter signature"}
	}

	now := e.Now().UTC()
	if ch.Payload.ValidUntil.IsZero() || !ch.Payload.ValidUntil.After(ch.Payload.ValidFrom) {
		return Decision{false, "invalid charter validity window"}
	}
	if now.Before(ch.Payload.ValidFrom.UTC()) {
		return Decision{false, "authorization charter not yet valid"}
	}
	if !now.Before(ch.Payload.ValidUntil.UTC()) {
		return Decision{false, "authorization charter expired"}
	}

	maxLvl, err := ParseLevel(ch.Payload.MaxLevel)
	if err != nil || reqLevel == LevelInvalid {
		return Decision{false, "invalid assessment level"}
	}
	if reqLevel > maxLvl {
		return Decision{false, fmt.Sprintf("requested level L%d exceeds authorized max L%d", reqLevel, maxLvl)}
	}

	if !containsFold(ch.Payload.AllowedCategories, strings.TrimSpace(category)) {
		return Decision{false, fmt.Sprintf("category %q not authorized", category)}
	}

	normTarget, ip, isIP, err := normalizeTarget(target)
	if err != nil {
		return Decision{false, "invalid target: " + err.Error()}
	}

	// Hard-block sensitive/metadata/management destinations even if an allow-list includes 0.0.0.0/0.
	if isIP {
		if blocked, pfx := isNeverAllowedIP(ip); blocked {
			return Decision{false, fmt.Sprintf("target IP falls in hard-blocked range %s", pfx)}
		}
	} else if normTarget == "localhost" || strings.HasSuffix(normTarget, ".localhost") {
		return Decision{false, "localhost target is hard-blocked"}
	}

	// Empty allow-list fails closed (never permits open-ended discovery).
	if len(ch.Payload.AllowedAssets) == 0 {
		return Decision{false, "charter allow-list is empty"}
	}

	// Deny overrides allow.
	for _, rule := range ch.Payload.ExcludedAssets {
		if matchRule(rule, normTarget, ip, isIP) {
			return Decision{false, fmt.Sprintf("target matches excluded rule %q", rule)}
		}
	}

	for _, rule := range ch.Payload.AllowedAssets {
		if matchRule(rule, normTarget, ip, isIP) {
			return Decision{true, fmt.Sprintf("authorized by rule %q", rule)}
		}
	}

	return Decision{false, "target not in authorized allow-list"}
}

func containsFold(items []string, needle string) bool {
	if needle == "" {
		return false
	}
	for _, it := range items {
		if strings.EqualFold(strings.TrimSpace(it), needle) {
			return true
		}
	}
	return false
}

func normalizeTarget(raw string) (host string, ip netip.Addr, isIP bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", netip.Addr{}, false, errors.New("empty target")
	}
	if strings.ContainsAny(s, " \t\r\n/@?#") {
		return "", netip.Addr{}, false, errors.New("target must be a bare host or IP")
	}
	// Try direct IP parse first. Reject zone-qualified IPv6 literals because
	// netip.Prefix.Contains returns false for zoned addresses.
	if addr, perr := netip.ParseAddr(s); perr == nil {
		if addr.Zone() != "" {
			return "", netip.Addr{}, false, errors.New("zone-qualified IP addresses are not allowed")
		}
		return "", canonicalIP(addr), true, nil
	}
	// Enforce strict ASCII hostnames (internationalized domains must be punycode).
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return "", netip.Addr{}, false, errors.New("non-ASCII hostname must be punycode-encoded")
		}
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" {
		return "", netip.Addr{}, false, errors.New("empty hostname after normalization")
	}
	return s, netip.Addr{}, false, nil
}

func canonicalIP(a netip.Addr) netip.Addr {
	if a.Is4In6() {
		return a.Unmap()
	}
	return a
}

func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	if a.Is4In6() {
		return a.Unmap(), true
	}
	if nat64Prefix.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	if sixToFour.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

func isNeverAllowedIP(a netip.Addr) (bool, string) {
	a = canonicalIP(a)
	for _, pfx := range neverAllowedPrefixes {
		if pfx.Contains(a) {
			return true, pfx.String()
		}
	}
	if v4, ok := embeddedIPv4(a); ok {
		for _, pfx := range neverAllowedPrefixes {
			if pfx.Contains(v4) {
				return true, pfx.String() + " (embedded IPv4)"
			}
		}
	}
	return false, ""
}

func matchRule(rawRule, normHost string, ip netip.Addr, isIP bool) bool {
	r := strings.TrimSpace(rawRule)
	if r == "" {
		return false
	}
	if pfx, err := netip.ParsePrefix(r); err == nil {
		return isIP && pfx.Contains(ip)
	}
	if rAddr, err := netip.ParseAddr(r); err == nil {
		return isIP && canonicalIP(rAddr) == ip
	}
	if isIP {
		return false
	}
	r = strings.TrimSuffix(strings.ToLower(r), ".")
	if strings.HasPrefix(r, "*.") {
		suffix := r[1:] // ".example.com"
		return strings.HasSuffix(normHost, suffix) && len(normHost) > len(suffix)
	}
	return normHost == r
}
