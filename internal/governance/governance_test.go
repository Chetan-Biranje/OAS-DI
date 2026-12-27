package governance

import (
	"errors"
	"testing"
)

func TestAuditLogChainAndTamperDetection(t *testing.T) {
	log := NewAuditLog()
	log.Append("agent-1", "scope_check", "app.example.org", "ALLOW", "rule match")
	log.Append("agent-1", "safe_probe", "app.example.org", "ALLOW", "L1 ok")
	log.Append("agent-2", "scope_check", "169.254.169.254", "DENY", "hard-blocked")

	if err := log.VerifyChain(); err != nil {
		t.Fatalf("valid chain failed verification: %v", err)
	}

	// Tamper with a historical event.
	log.events[1].Decision = "DENY"
	if err := log.VerifyChain(); err == nil {
		t.Fatalf("expected tamper detection error, got nil")
	}
}

func TestKillSwitch(t *testing.T) {
	var ks KillSwitch
	if ks.IsHalted() {
		t.Fatalf("kill switch should start unhalted")
	}
	ks.Halt("scope uncertainty")
	if !ks.IsHalted() || ks.Reason() != "scope uncertainty" {
		t.Fatalf("kill switch did not propagate halt state/reason")
	}
}

func TestBudgetTrackerMandatoryAndReserve(t *testing.T) {
	if _, err := NewBudgetTracker(0, 10, 100); err == nil {
		t.Fatalf("expected error for zero/unlimited budget")
	}

	bt, err := NewBudgetTracker(1000, 10, 1000)
	if err != nil {
		t.Fatalf("NewBudgetTracker: %v", err)
	}
	// 10% reserve leaves 900 tokens, 9 turns, 900 costMicro.
	if err := bt.Charge(500, 5, 500); err != nil {
		t.Fatalf("unexpected charge failure: %v", err)
	}
	if err := bt.Charge(400, 4, 400); err != nil {
		t.Fatalf("unexpected charge failure at reserve boundary: %v", err)
	}
	if err := bt.Charge(1, 0, 0); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded, got %v", err)
	}
}
