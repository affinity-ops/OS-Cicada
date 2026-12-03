// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

func TestHybridDecisionSignature_EnforcesLogicalAND(t *testing.T) {
	pubB64, privB64, err := pqc.GenerateMLDSA65Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA65KeyPair: %v", err)
	}
	payload := "8:hold-123\n7:APPROVE\n7:nonce-1\n20:2026-12-03T00:00:00Z\n6:hash01"
	validSig, err := pqc.SignMLDSA65(privB64, []byte(payload))
	if err != nil {
		t.Fatalf("SignMLDSA65: %v", err)
	}

	// 1. Enrolled device + valid signature passes.
	if err := verifyHybridDecisionSignature(payload, pubB64, validSig, false); err != nil {
		t.Fatalf("expected valid hybrid signature to pass, got %v", err)
	}

	// 2. Enrolled device stripping ML-DSA-65 MUST be rejected even when enforcePQC=false.
	if err := verifyHybridDecisionSignature(payload, pubB64, "", false); err == nil {
		t.Fatal("expected downgrade rejection when enrolled device omits ML-DSA-65 signature")
	}

	// 3. Enrolled device with tampered/stub signature MUST be rejected.
	if err := verifyHybridDecisionSignature(payload, pubB64, "STUB_ML_DSA65_SIGNATURE", false); err == nil {
		t.Fatal("expected rejection for stub ML-DSA-65 signature")
	}

	// 4. Unenrolled device rejected when enforcePQC=true.
	if err := verifyHybridDecisionSignature(payload, "", "", true); err == nil {
		t.Fatal("expected rejection when enforcePQC=true and device has no ML-DSA-65 key")
	}
}

func TestAuthorizeHoldDevice_CrossTenantAndTargetBinding(t *testing.T) {
	// Matching tenant and target device passes.
	if err := authorizeHoldDevice("dev-A", "tenant-1", "dev-A", "tenant-1", 1); err != nil {
		t.Fatalf("expected authorized device to pass, got %v", err)
	}

	// Cross-tenant device rejected even in quorum mode.
	if err := authorizeHoldDevice("dev-B", "tenant-2", "dev-A", "tenant-1", 2); err == nil {
		t.Fatal("expected cross-tenant decision to be denied")
	}

	// Same-tenant non-target device rejected on single-approver hold.
	if err := authorizeHoldDevice("dev-B", "tenant-1", "dev-A", "tenant-1", 1); err == nil {
		t.Fatal("expected non-target device to be denied on single-approver hold")
	}

	// Same-tenant secondary device allowed on M-of-N quorum hold.
	if err := authorizeHoldDevice("dev-B", "tenant-1", "dev-A", "tenant-1", 2); err != nil {
		t.Fatalf("expected same-tenant quorum voter to pass, got %v", err)
	}
}

func TestVerifyHeartbeatPoP_AndShortPubSafety(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	ts := now.Format(time.RFC3339)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	sig := ed25519.Sign(priv, []byte("heartbeat:"+pubB64+":"+ts))
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	if !verifyHeartbeatPoP(HeartbeatRequest{
		Ed25519Pub:       pubB64,
		Timestamp:        ts,
		SignatureEd25519: sigB64,
	}, now) {
		t.Fatal("expected valid PoP heartbeat to verify")
	}

	// Missing signature fails PoP.
	if verifyHeartbeatPoP(HeartbeatRequest{Ed25519Pub: pubB64}, now) {
		t.Fatal("expected unsigned heartbeat to fail PoP")
	}

	// Stale timestamp (>5m) fails PoP.
	staleTS := now.Add(-10 * time.Minute).Format(time.RFC3339)
	staleSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("heartbeat:"+pubB64+":"+staleTS)))
	if verifyHeartbeatPoP(HeartbeatRequest{
		Ed25519Pub:       pubB64,
		Timestamp:        staleTS,
		SignatureEd25519: staleSig,
	}, now) {
		t.Fatal("expected stale PoP heartbeat to be rejected")
	}

	// shortPub must never panic on short/empty strings.
	for _, s := range []string{"", "a", "short", "123456789012", pubB64} {
		_ = shortPub(s)
	}
}
