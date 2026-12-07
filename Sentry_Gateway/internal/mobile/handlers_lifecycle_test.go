// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/asai/cicada/sentry/pkg/pqc"
	"github.com/go-chi/chi/v5"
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

func TestPushTokenAndQuorum_RequireDevicePoPOrOperatorAuth(t *testing.T) {
	t.Setenv("CICADA_INTERNAL_KEY", "test-internal-secret")
	t.Setenv("CICADA_OPERATOR_KEY", "test-operator-secret")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	ts := now.Format(time.RFC3339)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	// 1. Unauthenticated POST /v1/mobile/push-token MUST be rejected (401)
	unauthBody, _ := json.Marshal(PushTokenRequest{
		PushToken:             "fcm-tok-1",
		Platform:              "ios",
		Ed25519PubFingerprint: pubB64,
	})
	rr1 := httptest.NewRecorder()
	HandlePushToken(rr1, httptest.NewRequest(http.MethodPost, "/v1/mobile/push-token", bytes.NewReader(unauthBody)))
	if rr1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated push-token, got %d: %s", rr1.Code, rr1.Body.String())
	}

	// 2. Valid device PoP passes push-token auth (hits DB==nil -> 503, not 401)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("push-token:"+pubB64+":ios:fcm-tok-1:"+ts)))
	authBody, _ := json.Marshal(PushTokenRequest{
		PushToken:             "fcm-tok-1",
		Platform:              "ios",
		Ed25519PubFingerprint: pubB64,
		Timestamp:             ts,
		SignatureEd25519:      sig,
	})
	rr2 := httptest.NewRecorder()
	HandlePushToken(rr2, httptest.NewRequest(http.MethodPost, "/v1/mobile/push-token", bytes.NewReader(authBody)))
	if rr2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 (past auth, nil DB) for valid PoP push-token, got %d: %s", rr2.Code, rr2.Body.String())
	}

	// 3. Unauthenticated GET /v1/hitl/hold/{holdRef}/quorum MUST be rejected (401)
	makeQuorumReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/v1/hitl/hold/hold-99/quorum", nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("holdRef", "hold-99")
		return req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	}
	rr3 := httptest.NewRecorder()
	HandleQuorumStatus(rr3, makeQuorumReq())
	if rr3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated quorum query, got %d: %s", rr3.Code, rr3.Body.String())
	}

	// 4. Valid device PoP headers pass quorum auth (hits DB==nil -> 503, not 401)
	qReq := makeQuorumReq()
	qSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("quorum:hold-99:"+ts)))
	qReq.Header.Set("X-Device-Pub", pubB64)
	qReq.Header.Set("X-Device-Timestamp", ts)
	qReq.Header.Set("X-Device-Signature", qSig)
	rr4 := httptest.NewRecorder()
	HandleQuorumStatus(rr4, qReq)
	if rr4.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 (past auth, nil DB) for valid PoP quorum query, got %d: %s", rr4.Code, rr4.Body.String())
	}

	// 5. Valid operator secret passes quorum auth (hits DB==nil -> 503, not 401)
	opReq := makeQuorumReq()
	opReq.Header.Set("X-Operator-Secret", "test-operator-secret")
	rr5 := httptest.NewRecorder()
	HandleQuorumStatus(rr5, opReq)
	if rr5.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 (past auth, nil DB) for operator quorum query, got %d: %s", rr5.Code, rr5.Body.String())
	}
}

func TestAgileDecisionSignature_MLDSA87AndCrossFamilyStepUp(t *testing.T) {
	pub87, priv87, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA87Keypair: %v", err)
	}
	slhPub, slhPriv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f)
	if err != nil {
		t.Fatalf("GenerateSLHDSAKeypair: %v", err)
	}

	payload := "7:hold-87\n7:APPROVE\n7:nonce-1\n20:2026-12-06T00:00:00Z\n6:hash01"
	sig87, err := pqc.SignMLDSA87(priv87, []byte(payload))
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	sigSLH, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, []byte(payload))
	if err != nil {
		t.Fatalf("SignSLHDSA: %v", err)
	}

	keys := DevicePQCKeys{
		PqcSigAlg:  pqc.AlgMLDSA87,
		MlDsa87Pub: pub87,
		SlhDsaPub:  slhPub,
	}

	// Routine ML-DSA-87 passes
	if err := verifyAgileDecisionSignature(payload, keys, BatchDecision{
		PqcSigAlg:        pqc.AlgMLDSA87,
		SignatureMlDsa87: sig87,
	}, false, true); err != nil {
		t.Fatalf("expected valid ML-DSA-87 signature to pass: %v", err)
	}

	// Cross-family step-up passes when both ML-DSA-87 and SLH-DSA-SHA2-128f verify
	if err := verifyAgileDecisionSignature(payload, keys, BatchDecision{
		PqcSigAlg:        pqc.AlgMLDSA87,
		SignatureMlDsa87: sig87,
		SignatureSlhDsa:  sigSLH,
		SlhDsaAlg:        pqc.AlgSLHDSASHA2128f,
	}, true, true); err != nil {
		t.Fatalf("expected valid cross-family step-up to pass: %v", err)
	}

	// Tampered SLH-DSA fails even with valid ML-DSA-87
	badSLH, _ := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, []byte("other"))
	if err := verifyAgileDecisionSignature(payload, keys, BatchDecision{
		PqcSigAlg:        pqc.AlgMLDSA87,
		SignatureMlDsa87: sig87,
		SignatureSlhDsa:  badSLH,
	}, true, true); err == nil {
		t.Fatal("expected rejection when SLH-DSA step-up fails")
	}

	// Tampered ML-DSA-87 fails even with valid SLH-DSA
	bad87, _ := pqc.SignMLDSA87(priv87, []byte("other"))
	if err := verifyAgileDecisionSignature(payload, keys, BatchDecision{
		PqcSigAlg:        pqc.AlgMLDSA87,
		SignatureMlDsa87: bad87,
		SignatureSlhDsa:  sigSLH,
	}, true, true); err == nil {
		t.Fatal("expected rejection when ML-DSA-87 fails")
	}

	// Classical-only rejected under fail-closed default
	t.Setenv("CICADA_ENFORCE_PQC", "")
	t.Setenv("CICADA_DEV_MODE", "")
	if err := verifyAgileDecisionSignature(payload, DevicePQCKeys{}, BatchDecision{}, false, pqc.EnforcePQC()); err == nil {
		t.Fatal("expected fail-closed rejection of classical-only decision")
	}

	// Pairing validation
	kem1024Pub, _, _ := pqc.GenerateMLKEM1024Keypair()
	alg, err := validatePairingPQCKeys(&HandshakeRequest{
		PqcSigAlg:    pqc.AlgMLDSA87,
		MlDsa87Pub:   pub87,
		SlhDsaPub:    slhPub,
		MlKem1024Pub: kem1024Pub,
	}, true)
	if err != nil || alg != pqc.AlgMLDSA87 {
		t.Fatalf("expected valid ML-DSA-87 pairing, got alg=%q err=%v", alg, err)
	}
	if _, err := validatePairingPQCKeys(&HandshakeRequest{}, true); err == nil {
		t.Fatal("expected fail-closed rejection of classical-only pairing")
	}
}
