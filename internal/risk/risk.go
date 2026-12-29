// Package risk implements Module 12 (Risk Intelligence).
// Scoring is strictly deterministic, versioned, and explainable (no black-box LLM scores).
package risk

import (
	"errors"
	"math"
	"sort"
	"strings"

	"oas-di/internal/verify"
)

// RubricVersion identifies the deterministic formula version stored in every RiskAssessment.
const RubricVersion = "oasdi-risk-v1.0"

// Criticality reflects Graph A asset criticality.
type Criticality string

const (
	CriticalityCritical Criticality = "CRITICAL"
	CriticalityHigh     Criticality = "HIGH"
	CriticalityMedium   Criticality = "MEDIUM"
	CriticalityLow      Criticality = "LOW"
	CriticalityAssumed  Criticality = "ASSUMED"
)

// Input carries the deterministic inputs for scoring a finding.
type Input struct {
	FindingID        string
	Status           verify.Status
	BaseScore        float64 // 0.0 - 10.0 (e.g., CVSS base)
	AssetCriticality Criticality
	ExposureFactor   float64 // 0.0 - 1.0 (e.g., internet-exposed = 1.0, internal = 0.5)
	EPSS             float64 // 0.0 - 1.0
	KnownExploited   bool    // e.g., CISA KEV flag
	Confidence       float64 // 0.0 - 1.0 (from M11)
}

// Assessment is the explainable, versioned risk output.
type Assessment struct {
	FindingID       string        `json:"finding_id"`
	Status          verify.Status `json:"status"`
	RubricVersion   string        `json:"rubric_version"`
	SeverityBand    string        `json:"severity_band"`    // Critical|High|Medium|Low|Info|None
	CompositeScore  float64       `json:"composite_score"`  // 0.0 - 100.0
	BaseScore       float64       `json:"base_score"`
	Criticality     Criticality   `json:"asset_criticality"`
	ExposureFactor  float64       `json:"exposure_factor"`
	EPSS            float64       `json:"epss"`
	KnownExploited  bool          `json:"known_exploited"`
	Confidence      float64       `json:"confidence"`
	IsVerifiedRisk  bool          `json:"is_verified_risk"`
	PriorityReasons []string      `json:"priority_reasons"`
}

func criticalityWeight(c Criticality) (float64, string) {
	switch Criticality(strings.ToUpper(strings.TrimSpace(string(c)))) {
	case CriticalityCritical:
		return 1.00, "criticality=CRITICAL"
	case CriticalityHigh:
		return 0.85, "criticality=HIGH"
	case CriticalityMedium:
		return 0.65, "criticality=MEDIUM"
	case CriticalityLow:
		return 0.40, "criticality=LOW"
	default:
		return 0.55, "criticality=ASSUMED"
	}
}

func severityBand(score float64, status verify.Status) string {
	if status == verify.StatusRejected || status == verify.StatusDuplicate || status == verify.StatusRemediated {
		return "None"
	}
	switch {
	case score >= 80:
		return "Critical"
	case score >= 60:
		return "High"
	case score >= 35:
		return "Medium"
	case score >= 15:
		return "Low"
	default:
		return "Info"
	}
}

// Score evaluates a single finding deterministically.
func Score(in Input) (Assessment, error) {
	if strings.TrimSpace(in.FindingID) == "" {
		return Assessment{}, errors.New("finding_id is required")
	}
	if in.BaseScore < 0 || in.BaseScore > 10 {
		return Assessment{}, errors.New("base_score must be within [0, 10]")
	}
	if in.ExposureFactor < 0 || in.ExposureFactor > 1 {
		return Assessment{}, errors.New("exposure_factor must be within [0, 1]")
	}
	if in.EPSS < 0 || in.EPSS > 1 {
		return Assessment{}, errors.New("epss must be within [0, 1]")
	}
	if in.Confidence < 0 || in.Confidence > 1 {
		return Assessment{}, errors.New("confidence must be within [0, 1]")
	}

	crit := in.AssetCriticality
	if crit == "" {
		crit = CriticalityAssumed
	}
	cw, critReason := criticalityWeight(crit)
	reasons := []string{critReason}

	// Closed/non-actionable findings carry zero active risk priority.
	if in.Status == verify.StatusRejected || in.Status == verify.StatusDuplicate || in.Status == verify.StatusRemediated {
		reasons = append(reasons, "status="+string(in.Status)+" (non-active)")
		return Assessment{
			FindingID:       in.FindingID,
			Status:          in.Status,
			RubricVersion:   RubricVersion,
			SeverityBand:    "None",
			CompositeScore:  0,
			BaseScore:       in.BaseScore,
			Criticality:     crit,
			ExposureFactor:  in.ExposureFactor,
			EPSS:            in.EPSS,
			KnownExploited:  in.KnownExploited,
			Confidence:      in.Confidence,
			IsVerifiedRisk:  false,
			PriorityReasons: reasons,
		}, nil
	}

	isVerified := in.Status == verify.StatusVerified || in.Status == verify.StatusRetestPending
	conf := in.Confidence
	if !isVerified && conf > verify.MaxUnverifiedConfidence {
		conf = verify.MaxUnverifiedConfidence
		reasons = append(reasons, "confidence capped at 0.50 (unverified)")
	}

	// Weighted additive score (0-100):
	// 50% BaseScore, 20% Criticality, 15% Exposure, 10% EPSS, 5% KEV bonus.
	raw := (in.BaseScore/10.0)*50.0 + cw*20.0 + in.ExposureFactor*15.0 + in.EPSS*10.0
	if in.KnownExploited {
		raw += 5.0
		reasons = append(reasons, "known_exploited=+5.0")
	}
	// Modulate final priority by confidence factor (0.5..1.0) so low-confidence items never dominate.
	score := raw * (0.5 + 0.5*conf)
	if score > 100 {
		score = 100
	}
	score = math.Round(score*100) / 100

	return Assessment{
		FindingID:       in.FindingID,
		Status:          in.Status,
		RubricVersion:   RubricVersion,
		SeverityBand:    severityBand(score, in.Status),
		CompositeScore:  score,
		BaseScore:       in.BaseScore,
		Criticality:     crit,
		ExposureFactor:  in.ExposureFactor,
		EPSS:            in.EPSS,
		KnownExploited:  in.KnownExploited,
		Confidence:      conf,
		IsVerifiedRisk:  isVerified,
		PriorityReasons: reasons,
	}, nil
}

// Rank sorts assessments deterministically: verified first, then composite score desc, then FindingID asc.
func Rank(items []Assessment) []Assessment {
	out := make([]Assessment, len(items))
	copy(out, items)
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsVerifiedRisk != out[j].IsVerifiedRisk {
			return out[i].IsVerifiedRisk
		}
		if out[i].CompositeScore != out[j].CompositeScore {
			return out[i].CompositeScore > out[j].CompositeScore
		}
		return out[i].FindingID < out[j].FindingID
	})
	return out
}
