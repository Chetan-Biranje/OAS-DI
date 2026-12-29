// Package verify implements Module 11 (Vulnerability Verification Engine).
// It enforces separation of duties (verifier != discoverer), valid sealed evidence,
// duplicate fingerprinting, deterministic 8-state lifecycle transitions, and
// confidence calibration caps.
package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"oas-di/internal/evidence"
)

// Status represents the 8-state finding verification lifecycle.
type Status string

const (
	StatusUnverified    Status = "Unverified"
	StatusUnderReview   Status = "Under review"
	StatusVerified      Status = "Verified"
	StatusRejected      Status = "Rejected"
	StatusDuplicate     Status = "Duplicate"
	StatusCannotConfirm Status = "Cannot confirm"
	StatusRetestPending Status = "Retest pending"
	StatusRemediated    Status = "Remediated"
)

// MaxUnverifiedConfidence caps confidence for findings that lack independent verification.
const MaxUnverifiedConfidence = 0.50

// EvidenceRef links a finding or verification to a content-addressed WORM blob.
type EvidenceRef struct {
	SHA256     string `json:"sha256"`
	ByteLength int64  `json:"byte_length"`
}

// Finding represents a security finding tracked in Graph B.
type Finding struct {
	FindingID         string        `json:"finding_id"`
	AssetID           string        `json:"asset_id"`
	Category          string        `json:"category"` // e.g., CWE-79, CWE-89, TLS-WEAK
	Location          string        `json:"location"`
	Description       string        `json:"description"`
	DiscovererAgentID string        `json:"discoverer_agent_id"`
	Status            Status        `json:"status"`
	Confidence        float64       `json:"confidence"`
	Evidence          []EvidenceRef `json:"evidence"`
	DuplicateOf       string        `json:"duplicate_of,omitempty"`
	UpdatedAt         time.Time     `json:"updated_at"`
}

// VerificationRequest captures an independent verifier's assessment of a finding.
type VerificationRequest struct {
	VerifierAgentID string        `json:"verifier_agent_id"`
	Outcome         Status        `json:"outcome"` // Verified | Rejected | Cannot confirm | Duplicate
	Confidence      float64       `json:"confidence"`
	Evidence        []EvidenceRef `json:"evidence"`
	DuplicateOf     string        `json:"duplicate_of,omitempty"`
	Rationale       string        `json:"rationale"`
}

// RetestRequest captures post-remediation validation evidence.
type RetestRequest struct {
	VerifierAgentID string        `json:"verifier_agent_id"`
	StillVulnerable bool          `json:"still_vulnerable"`
	Evidence        []EvidenceRef `json:"evidence"`
}

// Fingerprint computes a deterministic deduplication key for a finding.
func Fingerprint(assetID, category, location string) string {
	norm := strings.ToLower(strings.TrimSpace(assetID)) + "|" +
		strings.ToUpper(strings.TrimSpace(category)) + "|" +
		strings.TrimSpace(location)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// NewFinding creates a finding strictly in Unverified state with confidence capped at 0.50.
func NewFinding(id, assetID, category, location, desc, discoverer string, conf float64, ev []EvidenceRef) (*Finding, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(assetID) == "" || strings.TrimSpace(discoverer) == "" {
		return nil, errors.New("finding_id, asset_id, and discoverer_agent_id are required")
	}
	if len(ev) == 0 {
		return nil, errors.New("evidence-before-findings invariant violated: at least one evidence ref is required")
	}
	if conf < 0 {
		conf = 0
	}
	if conf > MaxUnverifiedConfidence {
		conf = MaxUnverifiedConfidence
	}
	return &Finding{
		FindingID:         id,
		AssetID:           assetID,
		Category:          category,
		Location:          location,
		Description:       desc,
		DiscovererAgentID: discoverer,
		Status:            StatusUnverified,
		Confidence:        conf,
		Evidence:          ev,
		UpdatedAt:         time.Now().UTC(),
	}, nil
}

// Engine executes deterministic, integrity-checked verification transitions.
type Engine struct {
	Store *evidence.Store
	Now   func() time.Time
}

// NewEngine creates a Verification Engine bound to a WORM Evidence Store.
func NewEngine(store *evidence.Store) (*Engine, error) {
	if store == nil {
		return nil, errors.New("verification engine requires a non-nil evidence.Store")
	}
	return &Engine{Store: store, Now: time.Now}, nil
}

func (e *Engine) verifyEvidenceList(refs []EvidenceRef) error {
	if len(refs) == 0 {
		return errors.New("at least one sealed evidence artifact is required")
	}
	for _, r := range refs {
		if err := e.Store.Verify(r.SHA256, r.ByteLength); err != nil {
			return fmt.Errorf("evidence verification failed for %s: %w", r.SHA256, err)
		}
	}
	return nil
}

// BeginReview moves an Unverified finding to Under review.
func (e *Engine) BeginReview(f *Finding) error {
	if f == nil {
		return errors.New("nil finding")
	}
	if f.Status != StatusUnverified {
		return fmt.Errorf("cannot begin review from state %q", f.Status)
	}
	f.Status = StatusUnderReview
	f.UpdatedAt = e.Now().UTC()
	return nil
}

// ApplyVerification enforces separation of duties (verifier != discoverer), valid sealed evidence,
// and state transitions from Under review.
func (e *Engine) ApplyVerification(f *Finding, req VerificationRequest) error {
	if f == nil {
		return errors.New("nil finding")
	}
	if f.Status != StatusUnderReview {
		return fmt.Errorf("finding must be in %q state before verification, got %q", StatusUnderReview, f.Status)
	}
	vID := strings.TrimSpace(req.VerifierAgentID)
	if vID == "" {
		return errors.New("verifier_agent_id is required")
	}
	if strings.EqualFold(vID, strings.TrimSpace(f.DiscovererAgentID)) {
		return errors.New("anti-circular invariant violated: verifier_agent_id must differ from discoverer_agent_id")
	}
	if err := e.verifyEvidenceList(req.Evidence); err != nil {
		return err
	}
	if req.Confidence < 0 || req.Confidence > 1 {
		return errors.New("confidence must be within [0.0, 1.0]")
	}

	switch req.Outcome {
	case StatusVerified, StatusRejected, StatusCannotConfirm:
		f.Status = req.Outcome
		f.Confidence = req.Confidence
	case StatusDuplicate:
		if strings.TrimSpace(req.DuplicateOf) == "" {
			return errors.New("duplicate_of is required for Duplicate status")
		}
		f.Status = StatusDuplicate
		f.DuplicateOf = req.DuplicateOf
		f.Confidence = req.Confidence
	default:
		return fmt.Errorf("invalid verification outcome %q", req.Outcome)
	}
	f.Evidence = append(f.Evidence, req.Evidence...)
	f.UpdatedAt = e.Now().UTC()
	return nil
}

// RequestRetest moves a Verified finding to Retest pending.
func (e *Engine) RequestRetest(f *Finding) error {
	if f == nil {
		return errors.New("nil finding")
	}
	if f.Status != StatusVerified {
		return fmt.Errorf("cannot request retest from state %q", f.Status)
	}
	f.Status = StatusRetestPending
	f.UpdatedAt = e.Now().UTC()
	return nil
}

// ApplyRetest closes a finding as Remediated only with valid sealed retest evidence.
func (e *Engine) ApplyRetest(f *Finding, req RetestRequest) error {
	if f == nil {
		return errors.New("nil finding")
	}
	if f.Status != StatusRetestPending {
		return fmt.Errorf("finding must be in %q state before retest, got %q", StatusRetestPending, f.Status)
	}
	if strings.TrimSpace(req.VerifierAgentID) == "" {
		return errors.New("verifier_agent_id is required for retest")
	}
	if err := e.verifyEvidenceList(req.Evidence); err != nil {
		return err
	}
	if req.StillVulnerable {
		f.Status = StatusVerified
	} else {
		f.Status = StatusRemediated
	}
	f.Evidence = append(f.Evidence, req.Evidence...)
	f.UpdatedAt = e.Now().UTC()
	return nil
}
