// Package governance implements Module 15 (Governance & Safety Controller):
// append-only SHA-256 hash-chained audit logging, instant emergency kill switch,
// and mandatory-on hierarchical budget tracking with wrap-up reserve.
package governance

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// GenesisHash seeds the first entry in the audit hash chain.
var GenesisHash = strings.Repeat("0", 64)

// AuditEvent is a tamper-evident entry in the append-only governance ledger.
type AuditEvent struct {
	SeqID        uint64    `json:"seq_id"`
	PrevHash     string    `json:"prev_hash"`
	EventHash    string    `json:"event_hash"`
	ActorID      string    `json:"actor_id"`
	Action       string    `json:"action"`
	TargetRef    string    `json:"target_ref"`
	Decision     string    `json:"decision"` // ALLOW|DENY|HALT|ERROR|INFO
	Reason       string    `json:"reason"`
	TimestampUTC time.Time `json:"timestamp_utc"`
}

func computeEventHash(e AuditEvent) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s|%s|%s",
		e.SeqID,
		e.PrevHash,
		e.ActorID,
		e.Action,
		e.TargetRef,
		e.Decision,
		e.Reason,
		e.TimestampUTC.UTC().Format(time.RFC3339Nano),
	)
	return hex.EncodeToString(h.Sum(nil))
}

// AuditLog maintains an in-memory append-only hash-chained ledger (backed by PostgreSQL in later phases).
type AuditLog struct {
	mu     sync.Mutex
	events []AuditEvent
	now    func() time.Time
}

// NewAuditLog initializes an empty hash-chained AuditLog.
func NewAuditLog() *AuditLog {
	return &AuditLog{now: time.Now}
}

// Append seals and appends a new audit event chained to the previous event hash.
func (l *AuditLog) Append(actorID, action, targetRef, decision, reason string) AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	prev := GenesisHash
	seq := uint64(1)
	if n := len(l.events); n > 0 {
		prev = l.events[n-1].EventHash
		seq = l.events[n-1].SeqID + 1
	}
	ev := AuditEvent{
		SeqID:        seq,
		PrevHash:     prev,
		ActorID:      actorID,
		Action:       action,
		TargetRef:    targetRef,
		Decision:     decision,
		Reason:       reason,
		TimestampUTC: l.now().UTC(),
	}
	ev.EventHash = computeEventHash(ev)
	l.events = append(l.events, ev)
	return ev
}

// Events returns a copy of all audit events.
func (l *AuditLog) Events() []AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AuditEvent, len(l.events))
	copy(out, l.events)
	return out
}

// VerifyChain validates sequential ordering and cryptographic linkage of every event.
func (l *AuditLog) VerifyChain() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	prev := GenesisHash
	for i, ev := range l.events {
		expectedSeq := uint64(i + 1)
		if ev.SeqID != expectedSeq {
			return fmt.Errorf("audit seq mismatch at index %d: got %d, want %d", i, ev.SeqID, expectedSeq)
		}
		if ev.PrevHash != prev {
			return fmt.Errorf("audit chain broken at seq %d: prev_hash mismatch", ev.SeqID)
		}
		if want := computeEventHash(ev); ev.EventHash != want {
			return fmt.Errorf("audit event tampered at seq %d: hash mismatch", ev.SeqID)
		}
		prev = ev.EventHash
	}
	return nil
}

// KillSwitch provides instantaneous fail-closed halt propagation across active workers.
type KillSwitch struct {
	halted atomic.Bool
	mu     sync.RWMutex
	reason string
}

// Halt triggers the emergency stop.
func (k *KillSwitch) Halt(reason string) {
	k.mu.Lock()
	k.reason = reason
	k.mu.Unlock()
	k.halted.Store(true)
}

// IsHalted reports whether execution must stop immediately.
func (k *KillSwitch) IsHalted() bool {
	return k.halted.Load()
}

// Reason returns the halt reason if halted.
func (k *KillSwitch) Reason() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.reason
}

// BudgetTracker enforces mandatory-on token/turn/cost limits with a 10% wrap-up reserve.
type BudgetTracker struct {
	mu           sync.Mutex
	maxTokens    int64
	maxTurns     int64
	maxCostMicro int64
	usedTokens   int64
	usedTurns    int64
	usedCost     int64
}

var ErrBudgetExceeded = errors.New("mandatory governance budget exceeded (reserve reached)")

// NewBudgetTracker requires strictly positive caps (zero/unlimited is prohibited).
func NewBudgetTracker(maxTokens, maxTurns, maxCostMicro int64) (*BudgetTracker, error) {
	if maxTokens <= 0 || maxTurns <= 0 || maxCostMicro <= 0 {
		return nil, errors.New("budget caps must be strictly positive (unlimited is disallowed)")
	}
	return &BudgetTracker{
		maxTokens:    maxTokens,
		maxTurns:     maxTurns,
		maxCostMicro: maxCostMicro,
	}, nil
}

// Charge atomically reserves consumption while preserving a 10% wrap-up reserve.
func (b *BudgetTracker) Charge(tokens, turns, costMicro int64) error {
	if tokens < 0 || turns < 0 || costMicro < 0 {
		return errors.New("negative budget charge disallowed")
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	tokLimit := b.maxTokens - (b.maxTokens / 10)
	turnLimit := b.maxTurns - (b.maxTurns / 10)
	if turnLimit < 1 {
		turnLimit = 1
	}
	costLimit := b.maxCostMicro - (b.maxCostMicro / 10)

	if b.usedTokens+tokens > tokLimit || b.usedTurns+turns > turnLimit || b.usedCost+costMicro > costLimit {
		return ErrBudgetExceeded
	}
	b.usedTokens += tokens
	b.usedTurns += turns
	b.usedCost += costMicro
	return nil
}
