package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"oas-di/internal/authz"
)

func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "auth.pub")
	privPath := filepath.Join(dir, "auth.key")
	payloadPath := filepath.Join(dir, "payload.json")
	charterPath := filepath.Join(dir, "charter.signed.json")
	evFile := filepath.Join(dir, "raw.txt")
	evDir := filepath.Join(dir, "evidence")

	if err := run([]string{"keygen", "-pub", pubPath, "-priv", privPath}); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Now().UTC()
	payload := authz.CharterPayload{
		AuthID:            "cli-auth-1",
		TenantID:          "cli-tenant-1",
		AuthorityID:       "cli-lead",
		MaxLevel:          "L2",
		AllowedAssets:     []string{"app.example.org"},
		ExcludedAssets:    []string{"prod.example.org"},
		AllowedCategories: []string{"passive_intel"},
		ValidFrom:         now.Add(-time.Hour),
		ValidUntil:        now.Add(time.Hour),
	}
	pb, _ := json.Marshal(payload)
	if err := os.WriteFile(payloadPath, pb, 0o600); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := run([]string{"charter", "sign", "-payload", payloadPath, "-priv", privPath, "-out", charterPath}); err != nil {
		t.Fatalf("charter sign: %v", err)
	}
	if err := run([]string{"charter", "verify", "-charter", charterPath, "-pub", pubPath}); err != nil {
		t.Fatalf("charter verify: %v", err)
	}
	if err := run([]string{"scope", "check", "-charter", charterPath, "-pub", pubPath, "-target", "app.example.org", "-level", "L1", "-category", "passive_intel"}); err != nil {
		t.Fatalf("scope check allowed target failed: %v", err)
	}
	if err := run([]string{"scope", "check", "-charter", charterPath, "-pub", pubPath, "-target", "169.254.169.254", "-level", "L1", "-category", "passive_intel"}); err == nil {
		t.Fatalf("expected metadata scope check to fail")
	}
	if err := os.WriteFile(evFile, []byte("token=AKIAIOSFODNN7EXAMPLE"), 0o600); err != nil {
		t.Fatalf("write evFile: %v", err)
	}
	if err := run([]string{"evidence", "seal", "-dir", evDir, "-file", evFile, "-redact=true"}); err != nil {
		t.Fatalf("evidence seal: %v", err)
	}
}
