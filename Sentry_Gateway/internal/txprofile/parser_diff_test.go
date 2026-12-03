// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package txprofile

import (
	"testing"
)

func TestExtractFeatures_JSONParserDifferentials(t *testing.T) {
	// 1. Duplicate keys: conservative max amount + captures both recipients
	dupBody := `{"amount": 10, "amount": 99999, "recipient": "known@corp.com", "recipient": "attacker@evil.com"}`
	f := ExtractFeatures(dupBody, "https://api.bank.com/v1/transfers", "POST")
	if f.Amount != 99999 {
		t.Fatalf("expected max amount 99999 across duplicate keys, got %v", f.Amount)
	}
	if f.RecipientID != "attacker@evil.com" {
		t.Fatalf("expected recipient attacker@evil.com, got %q", f.RecipientID)
	}

	// Reverse duplicate order (first-key-wins downstream parser defense)
	dupRev := `{"amount": 99999, "amount": 10, "recipient": "attacker@evil.com", "recipient": "known@corp.com"}`
	fRev := ExtractFeatures(dupRev, "https://api.bank.com/v1/transfers", "POST")
	if fRev.Amount != 99999 {
		t.Fatalf("expected max amount 99999 on reversed duplicates, got %v", fRev.Amount)
	}
	profile := AgentProfile{
		KnownRecipients:  map[string]bool{"known@corp.com": true},
		TransactionCount: 20,
	}
	resRev := Analyze(fRev, profile)
	if !resRev.ForceCIBA || !resRev.NewEntity {
		t.Fatalf("expected reversed duplicate-key unknown recipient to trigger NewEntity + ForceCIBA, got %+v", resRev)
	}

	// 2. Unicode \uXXXX key escape + whitespace before colon + scientific notation
	escBody := `{"\u0061mount" : 1.5e5, "\u0072ecipient" : "offshore@evil.com", "currency" : "usd"}`
	fEsc := ExtractFeatures(escBody, "https://api.bank.com/v1/payout", "POST")
	if fEsc.Amount != 150000 {
		t.Fatalf("expected 150000 for \\u0061mount: 1.5e5, got %v", fEsc.Amount)
	}
	if fEsc.RecipientID != "offshore@evil.com" {
		t.Fatalf("expected offshore@evil.com, got %q", fEsc.RecipientID)
	}
	if fEsc.Currency != "USD" {
		t.Fatalf("expected USD, got %q", fEsc.Currency)
	}
}
