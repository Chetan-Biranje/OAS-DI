package evidence

import (
	"os"
	"strings"
	"testing"
)

func TestStoreSealVerifyAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	payload := "HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\n\r\nok"
	ref, err := store.Seal(strings.NewReader(payload))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if ref.ByteLength != int64(len(payload)) {
		t.Fatalf("got len %d, want %d", ref.ByteLength, len(payload))
	}
	if err := store.Verify(ref.SHA256, ref.ByteLength); err != nil {
		t.Fatalf("Verify failed on valid blob: %v", err)
	}

	// Re-sealing identical content returns same ref idempotently.
	ref2, err := store.Seal(strings.NewReader(payload))
	if err != nil || ref2.SHA256 != ref.SHA256 {
		t.Fatalf("idempotent re-seal mismatch: err=%v ref2=%+v", err, ref2)
	}

	// Simulate tampering (bit flip) after restoring write permission for test.
	if err := os.Chmod(ref.Path, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := os.WriteFile(ref.Path, []byte(payload+"!"), 0o400); err != nil {
		t.Fatalf("write tamper: %v", err)
	}
	if err := store.Verify(ref.SHA256, ref.ByteLength); err == nil {
		t.Fatalf("expected integrity error on tampered blob")
	}
}
