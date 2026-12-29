package risk

import (
	"testing"

	"oas-di/internal/verify"
)

func TestScoreAndRankInvariants(t *testing.T) {
	verifiedHigh, err := Score(Input{
		FindingID:        "f-verified",
		Status:           verify.StatusVerified,
		BaseScore:        9.0,
		AssetCriticality: CriticalityCritical,
		ExposureFactor:   1.0,
		EPSS:             0.8,
		KnownExploited:   true,
		Confidence:       0.95,
	})
	if err != nil {
		t.Fatalf("Score verifiedHigh: %v", err)
	}
	if !verifiedHigh.IsVerifiedRisk || verifiedHigh.SeverityBand != "Critical" {
		t.Fatalf("unexpected verifiedHigh assessment: %+v", verifiedHigh)
	}

	unverifiedCap, err := Score(Input{
		FindingID:        "f-unverified",
		Status:           verify.StatusUnverified,
		BaseScore:        9.8,
		AssetCriticality: CriticalityCritical,
		ExposureFactor:   1.0,
		EPSS:             0.9,
		KnownExploited:   true,
		Confidence:       0.99, // must be capped at 0.50
	})
	if err != nil {
		t.Fatalf("Score unverifiedCap: %v", err)
	}
	if unverifiedCap.Confidence != verify.MaxUnverifiedConfidence {
		t.Fatalf("expected unverified confidence cap %.2f, got %.2f", verify.MaxUnverifiedConfidence, unverifiedCap.Confidence)
	}

	remediated, err := Score(Input{
		FindingID: "f-remediated",
		Status:    verify.StatusRemediated,
		BaseScore: 9.8,
	})
	if err != nil {
		t.Fatalf("Score remediated: %v", err)
	}
	if remediated.CompositeScore != 0 || remediated.SeverityBand != "None" {
		t.Fatalf("expected remediated risk score 0/None, got %+v", remediated)
	}

	ranked := Rank([]Assessment{remediated, unverifiedCap, verifiedHigh})
	if ranked[0].FindingID != "f-verified" || ranked[1].FindingID != "f-unverified" || ranked[2].FindingID != "f-remediated" {
		t.Fatalf("unexpected rank order: %+v", ranked)
	}
}

func TestScoreRejectsInvalidBounds(t *testing.T) {
	if _, err := Score(Input{FindingID: "bad", BaseScore: 11}); err == nil {
		t.Fatalf("expected error for base_score > 10")
	}
	if _, err := Score(Input{FindingID: "", BaseScore: 5}); err == nil {
		t.Fatalf("expected error for empty finding_id")
	}
}
