// Package remediation implements Module 13 (Remediation Intelligence).
// It creates structured remediation plans tied strictly to Verified findings,
// flags AI-authored guidance as requiring human engineering review, and
// coordinates post-remediation retests through M11 (internal/verify).
package remediation

import (
	"errors"
	"strings"
	"time"

	"oas-di/internal/verify"
)

// Plan captures an actionable remediation recommendation for a Verified finding.
type Plan struct {
	PlanID                 string    `json:"plan_id"`
	FindingID              string    `json:"finding_id"`
	ActionType             string    `json:"action_type"` // config_fix | patch | design_change
	Steps                  []string  `json:"steps"`
	PatchRef               string    `json:"patch_ref,omitempty"`
	AIAuthored             bool      `json:"ai_authored"`
	RequiresEngineerReview bool      `json:"requires_engineer_review"`
	CreatedAt              time.Time `json:"created_at_utc"`
}

// CreatePlan creates a remediation plan for a Verified finding.
// AI-authored plans ALWAYS enforce RequiresEngineerReview = true.
func CreatePlan(planID string, f *verify.Finding, actionType string, steps []string, patchRef string, aiAuthored bool) (*Plan, error) {
	if f == nil {
		return nil, errors.New("nil finding")
	}
	if f.Status != verify.StatusVerified {
		return nil, errors.New("remediation plans require a Verified finding")
	}
	if strings.TrimSpace(planID) == "" || strings.TrimSpace(actionType) == "" || len(steps) == 0 {
		return nil, errors.New("plan_id, action_type, and at least one remediation step are required")
	}
	return &Plan{
		PlanID:                 planID,
		FindingID:              f.FindingID,
		ActionType:             actionType,
		Steps:                  append([]string(nil), steps...),
		PatchRef:               patchRef,
		AIAuthored:             aiAuthored,
		RequiresEngineerReview: aiAuthored,
		CreatedAt:              time.Now().UTC(),
	}, nil
}

// CompleteRetest delegates retest verification to the deterministic M11 Engine.
func CompleteRetest(eng *verify.Engine, f *verify.Finding, req verify.RetestRequest) error {
	if eng == nil {
		return errors.New("nil verify.Engine")
	}
	return eng.ApplyRetest(f, req)
}
