package evidence

import (
	"os"
	"strings"
	"testing"
)

func TestRedactSecretsAndSealRedacted(t *testing.T) {
	raw := strings.Join([]string{
		"GET /api HTTP/1.1",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc",
		"aws_key=AKIAIOSFODNN7EXAMPLE",
		"gh=ghp_1234567890abcdefghij123456",
		"llm=sk-ant-1234567890abcdefghij",
		"url=https://admin:supersecret@example.org/panel",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
	}, "\n")

	ref, res, err := mustNewStore(t).SealRedacted(raw)
	if err != nil {
		t.Fatalf("SealRedacted: %v", err)
	}
	if res.Count < 6 {
		t.Fatalf("expected at least 6 redactions, got %d (%v)", res.Count, res.Types)
	}
	data, err := os.ReadFile(ref.Path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	s := string(data)
	for _, forbidden := range []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghij123456",
		"sk-ant-1234567890abcdefghij",
		"supersecret",
		"MIIE...",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("sealed evidence leaked secret: %q", forbidden)
		}
	}
}

func mustNewStore(t *testing.T) *Store {
	t.Helper()
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return st
}
