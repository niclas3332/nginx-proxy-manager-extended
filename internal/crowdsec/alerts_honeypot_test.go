package crowdsec

import (
	"net/netip"
	"testing"
	"time"
)

// A honeypot block is pushed with scenario npme/honeypot, every other block with npme/scanner.
func TestAlertScenario(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParsePrefix("203.0.113.5/32")
	out := buildAlerts([]pendingAlert{{target: ip, scenario: honeypotScenario, at: now}, {target: ip, at: now}}, now)
	if out[0].Scenario != "npme/honeypot" || out[0].Decisions[0].Scenario != "npme/honeypot" {
		t.Fatalf("honeypot alert %+v", out[0])
	}
	if out[1].Scenario != "npme/scanner" || out[1].Decisions[0].Scenario != "npme/scanner" {
		t.Fatalf("scanner alert %+v", out[1])
	}
}
