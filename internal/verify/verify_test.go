package verify

import (
	"os"
	"strings"
	"testing"

	"oas-di/internal/evidence"
)

func sealTestBlob(t *testing.T, st *evidence.Store, body string) EvidenceRef {
	t.Helper()
	ref, err := st.Seal(strings.NewReader(body))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return EvidenceRef{SHA256: ref.SHA256, ByteLength: ref.ByteLength}
}

func TestVerificationLifecycleAndInvariants(t *testing.T) {
	st, err := evidence.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng, err := NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	ev1 := sealTestBlob(t, st, "initial-observation")
	ev2 := sealTestBlob(t, st, "independent-reproduction")
	ev3 := sealTestBlob(t, st, "post-patch-retest-clean")

	// Reject finding with no evidence.
	if _, err := NewFinding("f-0", "asset-1", "CWE-79", "/search", "xss", "agent-a", 0.9, nil); err == nil {
		t.Fatalf("expected error for finding without evidence")
	}

	// Confidence capped at 0.50 while Unverified.
	f, err := NewFinding("f-1", "asset-1", "CWE-79", "/search", "reflected xss", "agent-a", 0.95, []EvidenceRef{ev1})
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	if f.Confidence != MaxUnverifiedConfidence {
		t.Fatalf("expected capped confidence %.2f, got %.2f", MaxUnverifiedConfidence, f.Confidence)
	}

	// Cannot verify before BeginReview.
	if err := eng.ApplyVerification(f, VerificationRequest{
		VerifierAgentID: "agent-b",
		Outcome:         StatusVerified,
		Confidence:      0.9,
		Evidence:        []EvidenceRef{ev2},
	}); err == nil {
		t.Fatalf("expected error verifying Unverified finding before review")
	}

	if err := eng.BeginReview(f); err != nil {
		t.Fatalf("BeginReview: %v", err)
	}

	// Self-verification MUST fail.
	if err := eng.ApplyVerification(f, VerificationRequest{
		VerifierAgentID: "agent-a",
		Outcome:         StatusVerified,
		Confidence:      0.9,
		Evidence:        []EvidenceRef{ev2},
	}); err == nil {
		t.Fatalf("expected anti-circular error for self-verification")
	}

	// Tampered evidence reference MUST fail.
	badEv := ev2
	badEv.ByteLength++
	if err := eng.ApplyVerification(f, VerificationRequest{
		VerifierAgentID: "agent-b",
		Outcome:         StatusVerified,
		Confidence:      0.9,
		Evidence:        []EvidenceRef{badEv},
	}); err == nil {
		t.Fatalf("expected evidence integrity failure")
	}

	// Independent verification succeeds.
	if err := eng.ApplyVerification(f, VerificationRequest{
		VerifierAgentID: "agent-b",
		Outcome:         StatusVerified,
		Confidence:      0.92,
		Evidence:        []EvidenceRef{ev2},
		Rationale:       "Reproduced with benign marker",
	}); err != nil {
		t.Fatalf("ApplyVerification: %v", err)
	}
	if f.Status != StatusVerified || f.Confidence != 0.92 {
		t.Fatalf("unexpected state after verify: %s (%.2f)", f.Status, f.Confidence)
	}

	// Retest flow: Verified -> Retest pending -> Remediated.
	if err := eng.RequestRetest(f); err != nil {
		t.Fatalf("RequestRetest: %v", err)
	}
	if err := eng.ApplyRetest(f, RetestRequest{
		VerifierAgentID: "agent-c",
		StillVulnerable: false,
		Evidence:        []EvidenceRef{ev3},
	}); err != nil {
		t.Fatalf("ApplyRetest: %v", err)
	}
	if f.Status != StatusRemediated {
		t.Fatalf("expected Remediated, got %s", f.Status)
	}
}

func TestFingerprintDeterministicAndNormalized(t *testing.T) {
	a := Fingerprint("Asset-1 ", "cwe-79", "/login")
	b := Fingerprint("asset-1", "CWE-79", "/login")
	c := Fingerprint("asset-1", "CWE-89", "/login")
	if a != b {
		t.Fatalf("expected normalized fingerprints to match")
	}
	if a == c {
		t.Fatalf("expected different CWE fingerprints to differ")
	}
	_ = os.DevNull
}
