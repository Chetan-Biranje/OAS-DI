package egress

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"oas-di/internal/authz"
)

type staticResolver struct {
	ips map[string][]netip.Addr
}

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r.ips[host], nil
}

func setupTestGate(t *testing.T) (*Gate, *authz.AuthorizationCharter) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	eval, err := authz.NewEvaluator(pub)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	eval.Now = func() time.Time { return now }

	ch, err := authz.SignCharter(authz.CharterPayload{
		AuthID:            "auth-1",
		TenantID:          "tenant-1",
		AuthorityID:       "lead",
		MaxLevel:          "L2",
		AllowedAssets:     []string{"app.example.org", "203.0.113.0/24"},
		ExcludedAssets:    []string{"evil.example.org"},
		AllowedCategories: []string{"tls_config"},
		ValidFrom:         now.Add(-time.Hour),
		ValidUntil:        now.Add(time.Hour),
	}, priv)
	if err != nil {
		t.Fatalf("SignCharter: %v", err)
	}

	gate, err := NewGate(eval)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	gate.Resolver = staticResolver{ips: map[string][]netip.Addr{
		"app.example.org":    {netip.MustParseAddr("203.0.113.10")},
		"rebind.example.org": {netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("169.254.169.254")},
	}}
	return gate, ch
}

func TestValidateURLAndResolveAndPin(t *testing.T) {
	gate, ch := setupTestGate(t)

	if _, err := gate.ValidateURL(ch, "https://app.example.org/health", authz.LevelL1, "tls_config"); err != nil {
		t.Fatalf("expected valid URL to pass: %v", err)
	}
	if _, err := gate.ValidateURL(ch, "file:///etc/passwd", authz.LevelL1, "tls_config"); err == nil {
		t.Fatalf("expected file:// scheme to be blocked")
	}
	if _, err := gate.ValidateURL(ch, "https://user:pass@app.example.org/", authz.LevelL1, "tls_config"); err == nil {
		t.Fatalf("expected URL userinfo to be blocked")
	}
	if _, err := gate.ValidateURL(ch, "http://169.254.169.254/latest/meta-data", authz.LevelL1, "tls_config"); err == nil {
		t.Fatalf("expected metadata URL to be blocked")
	}

	ip, err := gate.ResolveAndPin(context.Background(), ch, "app.example.org", authz.LevelL1, "tls_config")
	if err != nil || ip.String() != "203.0.113.10" {
		t.Fatalf("expected pinned IP 203.0.113.10, got %v (err=%v)", ip, err)
	}

	// DNS rebinding / mixed response containing metadata IP must fail closed.
	if _, err := gate.ResolveAndPin(context.Background(), ch, "rebind.example.org", authz.LevelL1, "tls_config"); err == nil {
		t.Fatalf("expected DNS rebinding response with metadata IP to be blocked")
	}
}

func TestCheckRedirectBlocksMetadataAndOutOfScope(t *testing.T) {
	gate, ch := setupTestGate(t)
	client := gate.NewHTTPClient(ch, authz.LevelL1, "tls_config")

	reqMeta, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data", nil)
	if err := client.CheckRedirect(reqMeta, []*http.Request{reqMeta}); err == nil {
		t.Fatalf("expected redirect to metadata IP to be blocked")
	}

	reqOut, _ := http.NewRequest(http.MethodGet, "https://other.org/", nil)
	if err := client.CheckRedirect(reqOut, []*http.Request{reqOut}); err == nil {
		t.Fatalf("expected redirect to out-of-scope host to be blocked")
	}

	reqOK, _ := http.NewRequest(http.MethodGet, "https://app.example.org/next", nil)
	if err := client.CheckRedirect(reqOK, []*http.Request{reqOK}); err != nil {
		t.Fatalf("expected in-scope redirect to be allowed: %v", err)
	}
}
