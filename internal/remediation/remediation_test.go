package remediation

import (
	"strings"
	"testing"

	"oas-di/internal/evidence"
	"oas-di/internal/verify"
)

func TestCreatePlanAndRetestFlow(t *testing.T) {
	st, err := evidence.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng, err := verify.NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	seal := func(s string) verify.EvidenceRef {
		ref, err := st.Seal(strings.NewReader(s))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		return verify.EvidenceRef{SHA256: ref.SHA256, ByteLength: ref.ByteLength}
	}

	f, err := verify.NewFinding("f-1", "asset-1", "TLS-WEAK", ":443", "TLS 1.0 enabled", "agent-a", 0.4, []verify.EvidenceRef{seal("ev1")})
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	// Cannot create plan for Unverified finding.
	if _, err := CreatePlan("rem-0", f, "config_fix", []string{"Disable TLS 1.0"}, "", true); err == nil {
		t.Fatalf("expected error for Unverified finding")
	}

	if err := eng.BeginReview(f); err != nil {
		t.Fatalf("BeginReview: %v", err)
	}
	if err := eng.ApplyVerification(f, verify.VerificationRequest{
		VerifierAgentID: "agent-b",
		Outcome:         verify.StatusVerified,
		Confidence:      0.9,
		Evidence:        []verify.EvidenceRef{seal("ev2")},
	}); err != nil {
		t.Fatalf("ApplyVerification: %v", err)
	}

	plan, err := CreatePlan("rem-1", f, "config_fix", []string{"Set MinVersion=TLS1.2"}, "commit:abc123", true)
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if !plan.RequiresEngineerReview {
		t.Fatalf("AI-authored remediation plan must require engineer review")
	}

	if err := eng.RequestRetest(f); err != nil {
		t.Fatalf("RequestRetest: %v", err)
	}
	if err := CompleteRetest(eng, f, verify.RetestRequest{
		VerifierAgentID: "agent-c",
		StillVulnerable: false,
		Evidence:        []verify.EvidenceRef{seal("ev3")},
	}); err != nil {
		t.Fatalf("CompleteRetest: %v", err)
	}
	if f.Status != verify.StatusRemediated {
		t.Fatalf("expected Remediated, got %s", f.Status)
	}
}
