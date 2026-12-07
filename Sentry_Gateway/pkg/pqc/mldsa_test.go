// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package pqc_test

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/asai/cicada/sentry/pkg/pqc"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestVerifyMLDSA65_Success(t *testing.T) {
	pubKey, privKey, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate keys: %v", err)
	}

	var pubKeyBytes [mldsa65.PublicKeySize]byte
	pubKey.Pack(&pubKeyBytes)
	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKeyBytes[:])

	payload := []byte(`{"action":"approve","amount":50000}`)
	var sigBytes [mldsa65.SignatureSize]byte
	err = mldsa65.SignTo(privKey, payload, nil, false, sigBytes[:])
	if err != nil {
		t.Fatalf("Failed to sign payload: %v", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes[:])

	err = pqc.VerifyMLDSA65(pubKeyB64, payload, sigB64)
	if err != nil {
		t.Fatalf("Expected valid signature to pass, got error: %v", err)
	}
}

func TestVerifyMLDSA65_TamperedPayload(t *testing.T) {
	pubKey, privKey, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate keys: %v", err)
	}

	var pubKeyBytes [mldsa65.PublicKeySize]byte
	pubKey.Pack(&pubKeyBytes)
	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKeyBytes[:])

	originalPayload := []byte(`{"action":"approve","amount":50}`)
	tamperedPayload := []byte(`{"action":"approve","amount":50000}`)

	var sigBytes [mldsa65.SignatureSize]byte
	err = mldsa65.SignTo(privKey, originalPayload, nil, false, sigBytes[:])
	if err != nil {
		t.Fatalf("Failed to sign payload: %v", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes[:])

	err = pqc.VerifyMLDSA65(pubKeyB64, tamperedPayload, sigB64)
	if err == nil {
		t.Fatal("Expected tampered payload to fail verification, but it passed")
	}
	if !strings.Contains(err.Error(), "verification failed") {
		t.Errorf("Expected verification failure error, got: %v", err)
	}
}

func TestVerifyMLDSA65_ValidationFailures(t *testing.T) {
	validKey := base64.StdEncoding.EncodeToString(make([]byte, mldsa65.PublicKeySize))
	validSig := base64.StdEncoding.EncodeToString(make([]byte, mldsa65.SignatureSize))

	corruptSigBytes := make([]byte, mldsa65.SignatureSize)
	corruptSigBytes[100] = 0xFF
	corruptSig := base64.StdEncoding.EncodeToString(corruptSigBytes)

	tests := []struct {
		name        string
		pubKey      string
		signature   string
		expectedErr string
	}{
		{"Short Public Key", base64.StdEncoding.EncodeToString([]byte("short")), validSig, "public key size mismatch"},
		{"Short Signature", validKey, base64.StdEncoding.EncodeToString([]byte("short")), "signature size mismatch"},
		{"Corrupt Key Base64", "!!!not-valid!!!", validSig, "invalid public key encoding"},
		{"Corrupt Sig Base64", validKey, "!!!not-valid!!!", "invalid signature encoding"},
		{"Interior Byte Corruption", validKey, corruptSig, "signature verification failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := pqc.VerifyMLDSA65(tt.pubKey, []byte("test"), tt.signature)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.expectedErr)
			}
			if !strings.Contains(err.Error(), tt.expectedErr) {
				t.Errorf("expected error %q, got: %v", tt.expectedErr, err)
			}
		})
	}
}

func TestVerifyMLDSA65_FeatureFlag(t *testing.T) {
	if !pqc.IsMLDSA65Available() {
		t.Fatal("Expected IsMLDSA65Available to return true")
	}
	if !pqc.IsMLDSA87Available() {
		t.Fatal("Expected IsMLDSA87Available to return true")
	}
	if !pqc.IsSLHDSAAvailable() {
		t.Fatal("Expected IsSLHDSAAvailable to return true")
	}
}

func TestMLDSA65_ContextDomainSeparation(t *testing.T) {
	pubB64, privB64, err := pqc.GenerateMLDSA65Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA65Keypair: %v", err)
	}
	msg := []byte("cicada-domain-separated-payload")

	sig, err := pqc.SignMLDSA65WithContext(privB64, msg, []byte(pqc.ContextLicenseV1))
	if err != nil {
		t.Fatalf("SignMLDSA65WithContext: %v", err)
	}

	if err := pqc.VerifyMLDSA65WithContext(pubB64, msg, []byte(pqc.ContextLicenseV1), sig); err != nil {
		t.Fatalf("VerifyMLDSA65WithContext (matching ctx): %v", err)
	}
	if err := pqc.VerifyMLDSA65WithContext(pubB64, msg, []byte(pqc.ContextBinaryV1), sig); err == nil {
		t.Fatal("VerifyMLDSA65WithContext MUST fail on mismatched context")
	}
	if err := pqc.VerifyMLDSA65(pubB64, msg, sig); err == nil {
		t.Fatal("VerifyMLDSA65 (nil ctx) MUST fail on context-bound signature")
	}

	oversized := make([]byte, pqc.MaxContextLen+1)
	if _, err := pqc.SignMLDSA65WithContext(privB64, msg, oversized); err == nil {
		t.Fatal("SignMLDSA65WithContext MUST reject context > 255 bytes")
	}
	if err := pqc.VerifyMLDSA65WithContext(pubB64, msg, oversized, sig); err == nil {
		t.Fatal("VerifyMLDSA65WithContext MUST reject context > 255 bytes")
	}
}

func TestMLDSA87_SignVerifyAndFailures(t *testing.T) {
	pubB64, privB64, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA87Keypair: %v", err)
	}

	pubBytes, _ := base64.StdEncoding.DecodeString(pubB64)
	if len(pubBytes) != 2592 {
		t.Fatalf("expected ML-DSA-87 public key 2592 bytes, got %d", len(pubBytes))
	}

	payload := []byte("hold-87|APPROVE|nonce-87|2026-12-06T00:00:00Z|hash87")
	sigB64, err := pqc.SignMLDSA87(privB64, payload)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}

	sigBytes, _ := base64.StdEncoding.DecodeString(sigB64)
	if len(sigBytes) != 4627 {
		t.Fatalf("expected ML-DSA-87 signature 4627 bytes, got %d", len(sigBytes))
	}

	if err := pqc.VerifyMLDSA87(pubB64, payload, sigB64); err != nil {
		t.Fatalf("VerifyMLDSA87 failed on valid signature: %v", err)
	}

	// Tampered payload rejected
	if err := pqc.VerifyMLDSA87(pubB64, append(payload, '!'), sigB64); err == nil {
		t.Fatal("VerifyMLDSA87 MUST reject tampered payload")
	}

	// Context separation
	ctxSig, err := pqc.SignMLDSA87WithContext(privB64, payload, []byte(pqc.ContextCIBAV1))
	if err != nil {
		t.Fatalf("SignMLDSA87WithContext: %v", err)
	}
	if err := pqc.VerifyMLDSA87WithContext(pubB64, payload, []byte(pqc.ContextCIBAV1), ctxSig); err != nil {
		t.Fatalf("VerifyMLDSA87WithContext matching ctx: %v", err)
	}
	if err := pqc.VerifyMLDSA87WithContext(pubB64, payload, []byte(pqc.ContextGossipV1), ctxSig); err == nil {
		t.Fatal("VerifyMLDSA87WithContext MUST fail on mismatched context")
	}
}

func TestSLHDSA_SignVerifyAndFailures(t *testing.T) {
	algs := []struct {
		alg     string
		pubLen  int
		sigLen  int
	}{
		{pqc.AlgSLHDSASHA2128f, 32, 17088},
		{pqc.AlgSLHDSASHA2128s, 32, 7856},
	}

	msg := []byte("high-risk-tainted-approval-payload")

	for _, tc := range algs {
		t.Run(tc.alg, func(t *testing.T) {
			pubB64, privB64, err := pqc.GenerateSLHDSAKeypair(tc.alg)
			if err != nil {
				t.Fatalf("GenerateSLHDSAKeypair(%s): %v", tc.alg, err)
			}

			pubRaw, _ := base64.StdEncoding.DecodeString(pubB64)
			if len(pubRaw) != tc.pubLen {
				t.Fatalf("expected pub len %d, got %d", tc.pubLen, len(pubRaw))
			}

			sigB64, err := pqc.SignSLHDSA(tc.alg, privB64, msg)
			if err != nil {
				t.Fatalf("SignSLHDSA(%s): %v", tc.alg, err)
			}

			sigRaw, _ := base64.StdEncoding.DecodeString(sigB64)
			if len(sigRaw) != tc.sigLen {
				t.Fatalf("expected sig len %d, got %d", tc.sigLen, len(sigRaw))
			}

			if err := pqc.VerifySLHDSA(tc.alg, pubB64, msg, sigB64); err != nil {
				t.Fatalf("VerifySLHDSA(%s) failed on valid sig: %v", tc.alg, err)
			}

			// Tampered message rejected
			if err := pqc.VerifySLHDSA(tc.alg, pubB64, []byte("tampered"), sigB64); err == nil {
				t.Fatalf("VerifySLHDSA(%s) MUST reject tampered message", tc.alg)
			}

			// Short signature rejected
			shortSig := base64.StdEncoding.EncodeToString([]byte("short"))
			if err := pqc.VerifySLHDSA(tc.alg, pubB64, msg, shortSig); err == nil {
				t.Fatalf("VerifySLHDSA(%s) MUST reject short signature", tc.alg)
			}

			// Wrong context rejected
			ctxSig, err := pqc.SignSLHDSAWithContext(tc.alg, privB64, msg, []byte(pqc.ContextLicenseV1))
			if err != nil {
				t.Fatalf("SignSLHDSAWithContext(%s): %v", tc.alg, err)
			}
			if err := pqc.VerifySLHDSAWithContext(tc.alg, pubB64, msg, []byte(pqc.ContextLicenseV1), ctxSig); err != nil {
				t.Fatalf("VerifySLHDSAWithContext matching ctx: %v", err)
			}
			if err := pqc.VerifySLHDSAWithContext(tc.alg, pubB64, msg, []byte(pqc.ContextCIBAV1), ctxSig); err == nil {
				t.Fatalf("VerifySLHDSAWithContext MUST fail on mismatched context")
			}
		})
	}
}

func TestSLHDSA_SHA2_256s_RootSigning(t *testing.T) {
	pubB64, privB64, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2256s)
	if err != nil {
		t.Fatalf("GenerateSLHDSAKeypair(256s): %v", err)
	}
	pubRaw, _ := base64.StdEncoding.DecodeString(pubB64)
	if len(pubRaw) != 64 {
		t.Fatalf("expected 64B pub key for SLH-DSA-SHA2-256s, got %d", len(pubRaw))
	}

	msg := []byte("root-license-payload-category-5")
	sigB64, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2256s, privB64, msg)
	if err != nil {
		t.Fatalf("SignSLHDSA(256s): %v", err)
	}
	sigRaw, _ := base64.StdEncoding.DecodeString(sigB64)
	if len(sigRaw) != 29792 {
		t.Fatalf("expected 29792B sig for SLH-DSA-SHA2-256s, got %d", len(sigRaw))
	}
	if err := pqc.VerifySLHDSA(pqc.AlgSLHDSASHA2256s, pubB64, msg, sigB64); err != nil {
		t.Fatalf("VerifySLHDSA(256s) failed: %v", err)
	}
}

func TestMLKEM_1024And768_RoundTrip(t *testing.T) {
	for _, tc := range []struct {
		alg   string
		pkLen int
		ctLen int
	}{
		{pqc.AlgMLKEM1024, 1568, 1568},
		{pqc.AlgMLKEM768, 1184, 1088},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			var pubB64, privB64 string
			var err error
			if tc.alg == pqc.AlgMLKEM1024 {
				pubB64, privB64, err = pqc.GenerateMLKEM1024Keypair()
			} else {
				pubB64, privB64, err = pqc.GenerateMLKEM768Keypair()
			}
			if err != nil {
				t.Fatalf("Generate %s keypair: %v", tc.alg, err)
			}

			pubRaw, _ := base64.StdEncoding.DecodeString(pubB64)
			if len(pubRaw) != tc.pkLen {
				t.Fatalf("expected %dB pub key, got %d", tc.pkLen, len(pubRaw))
			}

			ctB64, ssEnc, err := pqc.EncapsulateAgile(tc.alg, pubB64)
			if err != nil {
				t.Fatalf("EncapsulateAgile(%s): %v", tc.alg, err)
			}
			ctRaw, _ := base64.StdEncoding.DecodeString(ctB64)
			if len(ctRaw) != tc.ctLen {
				t.Fatalf("expected %dB ciphertext, got %d", tc.ctLen, len(ctRaw))
			}

			ssDec, err := pqc.DecapsulateAgile(tc.alg, privB64, ctB64)
			if err != nil {
				t.Fatalf("DecapsulateAgile(%s): %v", tc.alg, err)
			}
			if ssEnc != ssDec {
				t.Fatalf("%s shared secrets do not match", tc.alg)
			}
		})
	}
}

func TestCrossFamily_MLDSA87_Plus_SLHDSA_IndependentVerification(t *testing.T) {
	mlPub, mlPriv, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA87Keypair: %v", err)
	}
	slhPub, slhPriv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f)
	if err != nil {
		t.Fatalf("GenerateSLHDSAKeypair: %v", err)
	}

	msg := []byte("tainted-ciba-step-up-approval")
	mlSig, err := pqc.SignMLDSA87(mlPriv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	slhSig, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, msg)
	if err != nil {
		t.Fatalf("SignSLHDSA: %v", err)
	}

	// Both valid -> PASS
	if err := pqc.VerifyCrossFamily(pqc.AlgMLDSA87, mlPub, mlSig, pqc.AlgSLHDSASHA2128f, slhPub, slhSig, msg, nil); err != nil {
		t.Fatalf("VerifyCrossFamily valid pair failed: %v", err)
	}

	// Tampered ML-DSA-87 sig (SLH-DSA still valid) -> MUST REJECT
	badMLSig, _ := pqc.SignMLDSA87(mlPriv, []byte("other"))
	if err := pqc.VerifyCrossFamily(pqc.AlgMLDSA87, mlPub, badMLSig, pqc.AlgSLHDSASHA2128f, slhPub, slhSig, msg, nil); err == nil {
		t.Fatal("VerifyCrossFamily MUST reject when ML-DSA-87 fails even if SLH-DSA is valid")
	}

	// Tampered SLH-DSA sig (ML-DSA-87 still valid) -> MUST REJECT
	badSLHSig, _ := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, []byte("other"))
	if err := pqc.VerifyCrossFamily(pqc.AlgMLDSA87, mlPub, mlSig, pqc.AlgSLHDSASHA2128f, slhPub, badSLHSig, msg, nil); err == nil {
		t.Fatal("VerifyCrossFamily MUST reject when SLH-DSA fails even if ML-DSA-87 is valid")
	}

	// Missing SLH-DSA sig -> MUST REJECT
	if err := pqc.VerifyCrossFamily(pqc.AlgMLDSA87, mlPub, mlSig, pqc.AlgSLHDSASHA2128f, slhPub, "", msg, nil); err == nil {
		t.Fatal("VerifyCrossFamily MUST reject when SLH-DSA signature is missing")
	}
}

func TestAgilePolicy_FailClosedAndMinPQCLevel(t *testing.T) {
	// Default (both unset) -> fail-closed EnforcePQC() == true
	t.Setenv("CICADA_ENFORCE_PQC", "")
	t.Setenv("CICADA_DEV_MODE", "")
	if !pqc.EnforcePQC() {
		t.Fatal("EnforcePQC MUST default to true (fail-closed) when unset outside dev mode")
	}

	// Dev mode without explicit override -> false
	t.Setenv("CICADA_DEV_MODE", "true")
	if pqc.EnforcePQC() {
		t.Fatal("EnforcePQC should be false when CICADA_DEV_MODE=true and CICADA_ENFORCE_PQC is unset")
	}

	// Explicit CICADA_ENFORCE_PQC=true overrides dev mode
	t.Setenv("CICADA_ENFORCE_PQC", "true")
	if !pqc.EnforcePQC() {
		t.Fatal("EnforcePQC MUST be true when CICADA_ENFORCE_PQC=true even in dev mode")
	}

	// Explicit CICADA_ENFORCE_PQC=false disables enforcement
	t.Setenv("CICADA_DEV_MODE", "")
	t.Setenv("CICADA_ENFORCE_PQC", "false")
	if pqc.EnforcePQC() {
		t.Fatal("EnforcePQC should be false when CICADA_ENFORCE_PQC=false")
	}

	// MinPQCLevel backward compat vs level 87 enforcement
	pub65, priv65, err := pqc.GenerateMLDSA65Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA65Keypair: %v", err)
	}
	msg := []byte("policy-test")
	sig65, err := pqc.SignMLDSA65(priv65, msg)
	if err != nil {
		t.Fatalf("SignMLDSA65: %v", err)
	}

	t.Setenv("CICADA_MIN_PQC_LEVEL", "")
	if err := pqc.VerifyAgile(pqc.AlgMLDSA65, pub65, msg, nil, sig65); err != nil {
		t.Fatalf("ML-DSA-65 should be accepted when CICADA_MIN_PQC_LEVEL is unset: %v", err)
	}

	t.Setenv("CICADA_MIN_PQC_LEVEL", "87")
	if err := pqc.VerifyAgile(pqc.AlgMLDSA65, pub65, msg, nil, sig65); err == nil {
		t.Fatal("ML-DSA-65 MUST be rejected when CICADA_MIN_PQC_LEVEL=87")
	}
}
