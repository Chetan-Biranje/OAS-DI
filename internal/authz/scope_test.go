package authz

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func mustCharter(t *testing.T, priv ed25519.PrivateKey, mutate func(*CharterPayload)) *AuthorizationCharter {
	t.Helper()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	p := CharterPayload{
		AuthID:            "00000000-0000-7000-8000-000000000001",
		TenantID:          "00000000-0000-7000-8000-000000000002",
		AuthorityID:       "research-lead",
		MaxLevel:          "L2",
		AllowedAssets:     []string{"*.example.org", "203.0.113.0/24", "0.0.0.0/0"},
		ExcludedAssets:    []string{"prod-db.example.org", "203.0.113.10"},
		AllowedCategories: []string{"passive_intel", "tls_config"},
		ValidFrom:         now.Add(-1 * time.Hour),
		ValidUntil:        now.Add(24 * time.Hour),
	}
	if mutate != nil {
		mutate(&p)
	}
	ch, err := SignCharter(p, priv)
	if err != nil {
		t.Fatalf("SignCharter: %v", err)
	}
	return ch
}

func TestEvaluateSecurityInvariants(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	eval, err := NewEvaluator(pub)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	fixedNow := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	eval.Now = func() time.Time { return fixedNow }

	ch := mustCharter(t, priv, nil)

	tests := []struct {
		name     string
		charter  *AuthorizationCharter
		target   string
		level    Level
		category string
		want     bool
	}{
		{"allowed subdomain L1", ch, "app.example.org", LevelL1, "passive_intel", true},
		{"allowed trailing dot normalized", ch, "APP.EXAMPLE.ORG.", LevelL2, "tls_config", true},
		{"allowed CIDR IP", ch, "203.0.113.25", LevelL1, "passive_intel", true},
		{"excluded host overrides allow", ch, "prod-db.example.org", LevelL1, "passive_intel", false},
		{"excluded IP overrides CIDR", ch, "203.0.113.10", LevelL1, "passive_intel", false},
		{"level L3 exceeds max L2", ch, "app.example.org", LevelL3, "passive_intel", false},
		{"unauthorized category", ch, "app.example.org", LevelL1, "exploit", false},
		{"hard-block loopback even with 0.0.0.0/0", ch, "127.0.0.1", LevelL1, "passive_intel", false},
		{"hard-block AWS/GCP metadata", ch, "169.254.169.254", LevelL1, "passive_intel", false},
		{"hard-block Alibaba metadata", ch, "100.100.100.200", LevelL1, "passive_intel", false},
		{"hard-block Azure WireServer", ch, "168.63.129.16", LevelL1, "passive_intel", false},
		{"hard-block IPv4-mapped metadata", ch, "::ffff:169.254.169.254", LevelL1, "passive_intel", false},
		{"hard-block NAT64 embedded metadata", ch, "64:ff9b::169.254.169.254", LevelL1, "passive_intel", false},
		{"hard-block zoned IPv6 link-local", ch, "fe80::1%eth0", LevelL1, "passive_intel", false},
		{"hard-block zoned IPv6 loopback", ch, "::1%lo", LevelL1, "passive_intel", false},
		{"hard-block localhost", ch, "localhost", LevelL1, "passive_intel", false},
		{"hard-block CGNAT/management", ch, "100.64.0.5", LevelL1, "passive_intel", false},
		{"reject non-ASCII hostname", ch, "bücher.example.org", LevelL1, "passive_intel", false},
		{"reject URL instead of bare host", ch, "https://app.example.org/admin", LevelL1, "passive_intel", false},
		{"reject nil charter", nil, "app.example.org", LevelL1, "passive_intel", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := eval.Evaluate(tc.charter, tc.target, tc.level, tc.category)
			if d.Allowed != tc.want {
				t.Fatalf("got Allowed=%v (%s), want %v", d.Allowed, d.Reason, tc.want)
			}
		})
	}

	t.Run("reject tampered charter", func(t *testing.T) {
		tampered := mustCharter(t, priv, nil)
		tampered.Payload.MaxLevel = "L3"
		if d := eval.Evaluate(tampered, "app.example.org", LevelL3, "passive_intel"); d.Allowed {
			t.Fatalf("tampered charter should be denied")
		}
	})

	t.Run("reject expired charter", func(t *testing.T) {
		expired := mustCharter(t, priv, func(p *CharterPayload) {
			p.ValidUntil = fixedNow.Add(-1 * time.Second)
		})
		if d := eval.Evaluate(expired, "app.example.org", LevelL1, "passive_intel"); d.Allowed {
			t.Fatalf("expired charter should be denied")
		}
	})

	t.Run("reject revoked charter", func(t *testing.T) {
		revoked := mustCharter(t, priv, nil)
		revoked.Revoked = true
		if d := eval.Evaluate(revoked, "app.example.org", LevelL1, "passive_intel"); d.Allowed {
			t.Fatalf("revoked charter should be denied")
		}
	})

	t.Run("reject empty allow-list", func(t *testing.T) {
		empty := mustCharter(t, priv, func(p *CharterPayload) {
			p.AllowedAssets = nil
		})
		if d := eval.Evaluate(empty, "app.example.org", LevelL1, "passive_intel"); d.Allowed {
			t.Fatalf("empty allow-list should fail closed")
		}
	})
}
