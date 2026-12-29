// Package permit implements short-lived, Ed25519-signed Task Permit Tokens.
// Every worker execution must hold a valid, unexpired permit bound to a single
// task, agent, charter, safety level, and category.
package permit

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"oas-di/internal/authz"
)

// Claims defines the immutable scope and lifetime of a single task permit.
type Claims struct {
	PermitID   string    `json:"permit_id"`
	TaskID     string    `json:"task_id"`
	AuthID     string    `json:"auth_id"`
	AgentID    string    `json:"agent_id"`
	MaxLevel   string    `json:"max_level"`
	Category   string    `json:"category"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	MaxTokens  int64     `json:"max_tokens"`
}

// Token binds Claims to an Ed25519 signature.
type Token struct {
	Claims    Claims `json:"claims"`
	Signature []byte `json:"signature"`
}

func (c Claims) canonical() ([]byte, error) {
	return json.Marshal(c)
}

// Issue signs a short-lived permit token (max lifetime 1 hour by policy).
func Issue(c Claims, priv ed25519.PrivateKey) (*Token, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key size")
	}
	if strings.TrimSpace(c.PermitID) == "" || strings.TrimSpace(c.TaskID) == "" || strings.TrimSpace(c.AuthID) == "" || strings.TrimSpace(c.AgentID) == "" {
		return nil, errors.New("permit_id, task_id, auth_id, and agent_id are required")
	}
	if _, err := authz.ParseLevel(c.MaxLevel); err != nil {
		return nil, err
	}
	if c.MaxTokens <= 0 {
		return nil, errors.New("max_tokens must be positive")
	}
	if !c.ExpiresAt.After(c.IssuedAt) {
		return nil, errors.New("expires_at must be after issued_at")
	}
	if c.ExpiresAt.Sub(c.IssuedAt) > time.Hour {
		return nil, errors.New("permit lifetime cannot exceed 1 hour")
	}
	b, err := c.canonical()
	if err != nil {
		return nil, err
	}
	return &Token{
		Claims:    c,
		Signature: ed25519.Sign(priv, b),
	}, nil
}

// Verify checks signature, validity window, agent binding, category, and assessment level.
func Verify(tok *Token, pub ed25519.PublicKey, now time.Time, agentID string, reqLevel authz.Level, category string) error {
	if tok == nil {
		return errors.New("missing task permit token")
	}
	if len(pub) != ed25519.PublicKeySize || len(tok.Signature) != ed25519.SignatureSize {
		return errors.New("invalid key or signature size")
	}
	b, err := tok.Claims.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, b, tok.Signature) {
		return errors.New("invalid permit signature")
	}
	nowUTC := now.UTC()
	if nowUTC.Before(tok.Claims.IssuedAt.UTC()) {
		return errors.New("permit not yet valid")
	}
	if !nowUTC.Before(tok.Claims.ExpiresAt.UTC()) {
		return errors.New("permit expired")
	}
	if !strings.EqualFold(strings.TrimSpace(tok.Claims.AgentID), strings.TrimSpace(agentID)) {
		return fmt.Errorf("permit bound to agent %q, not %q", tok.Claims.AgentID, agentID)
	}
	maxLvl, err := authz.ParseLevel(tok.Claims.MaxLevel)
	if err != nil || reqLevel == authz.LevelInvalid || reqLevel > maxLvl {
		return fmt.Errorf("requested level L%d exceeds permit max %s", reqLevel, tok.Claims.MaxLevel)
	}
	if !strings.EqualFold(strings.TrimSpace(tok.Claims.Category), strings.TrimSpace(category)) {
		return fmt.Errorf("permit category %q does not authorize %q", tok.Claims.Category, category)
	}
	return nil
}
