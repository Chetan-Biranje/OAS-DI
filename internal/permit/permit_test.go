package permit

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"oas-di/internal/authz"
)

func TestIssueAndVerifyPermitInvariants(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)

	// Reject lifetime > 1h.
	if _, err := Issue(Claims{
		PermitID:  "p-long",
		TaskID:    "t-1",
		AuthID:    "a-1",
		AgentID:   "worker-1",
		MaxLevel:  "L1",
		Category:  "passive_intel",
		IssuedAt:  now,
		ExpiresAt: now.Add(2 * time.Hour),
		MaxTokens: 1000,
	}, priv); err == nil {
		t.Fatalf("expected error for permit lifetime > 1h")
	}

	tok, err := Issue(Claims{
		PermitID:  "p-1",
		TaskID:    "t-1",
		AuthID:    "a-1",
		AgentID:   "worker-1",
		MaxLevel:  "L2",
		Category:  "tls_config",
		IssuedAt:  now,
		ExpiresAt: now.Add(15 * time.Minute),
		MaxTokens: 5000,
	}, priv)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if err := Verify(tok, pub, now.Add(time.Minute), "worker-1", authz.LevelL1, "tls_config"); err != nil {
		t.Fatalf("expected valid permit to pass: %v", err)
	}
	if err := Verify(tok, pub, now.Add(time.Minute), "worker-2", authz.LevelL1, "tls_config"); err == nil {
		t.Fatalf("expected wrong agent_id to fail")
	}
	if err := Verify(tok, pub, now.Add(time.Minute), "worker-1", authz.LevelL3, "tls_config"); err == nil {
		t.Fatalf("expected L3 > L2 to fail")
	}
	if err := Verify(tok, pub, now.Add(time.Minute), "worker-1", authz.LevelL1, "exploit"); err == nil {
		t.Fatalf("expected wrong category to fail")
	}
	if err := Verify(tok, pub, now.Add(20*time.Minute), "worker-1", authz.LevelL1, "tls_config"); err == nil {
		t.Fatalf("expected expired permit to fail")
	}
}
