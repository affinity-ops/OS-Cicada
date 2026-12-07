// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

func TestGenerateMasterKeysAndMintCrossFamilyLicense(t *testing.T) {
	keys, err := GenerateMasterKeys()
	if err != nil {
		t.Fatalf("GenerateMasterKeys: %v", err)
	}
	if keys.MLDSA87PublicKey == "" || keys.SLHDSAPublicKey == "" || keys.MLDSA65PublicKey == "" {
		t.Fatal("expected Ed25519, ML-DSA-87, SLH-DSA, and ML-DSA-65 keys to be generated")
	}
	if keys.SLHDSAAlg != DefaultRootSLHDSAAlg {
		t.Fatalf("expected SLHDSAAlg %q, got %q", DefaultRootSLHDSAAlg, keys.SLHDSAAlg)
	}

	claims := LicenseClaims{
		TenantID:    "tenant-pqc-root",
		MaxAgents:   100,
		IssuedAt:    time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(365 * 24 * time.Hour),
		Tier:        "enterprise",
		LicenseTier: "root",
		MeshAccess:  true,
		MeshTier:    "enterprise",
	}

	lic, err := MintLicense(claims, keys)
	if err != nil {
		t.Fatalf("MintLicense: %v", err)
	}
	if lic.PqcSigAlg != "ML-DSA-87" || lic.SignatureMLDSA87 == "" || lic.SignatureSLHDSA == "" || lic.SignatureMLDSA65 == "" {
		t.Fatalf("expected cross-family signatures (ML-DSA-87 + SLH-DSA + ML-DSA-65 compat), got alg=%q", lic.PqcSigAlg)
	}

	payload, err := base64.StdEncoding.DecodeString(lic.PayloadB64)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}

	// Verify Ed25519
	edPub, _ := base64.StdEncoding.DecodeString(keys.Ed25519PublicKey)
	edSig, _ := base64.StdEncoding.DecodeString(lic.SignatureEd25519)
	if !ed25519.Verify(ed25519.PublicKey(edPub), payload, edSig) {
		t.Fatal("Ed25519 verification failed")
	}

	// Verify ML-DSA-87
	pk87Raw, _ := base64.StdEncoding.DecodeString(keys.MLDSA87PublicKey)
	sig87Raw, _ := base64.StdEncoding.DecodeString(lic.SignatureMLDSA87)
	var pk87 mldsa87.PublicKey
	pk87.Unpack((*[mldsa87.PublicKeySize]byte)(pk87Raw))
	if !mldsa87.Verify(&pk87, payload, nil, sig87Raw) {
		t.Fatal("ML-DSA-87 verification failed")
	}

	// Verify SLH-DSA-SHA2-256s
	slhPubRaw, _ := base64.StdEncoding.DecodeString(keys.SLHDSAPublicKey)
	slhSigRaw, _ := base64.StdEncoding.DecodeString(lic.SignatureSLHDSA)
	slhPub := slhdsa.PublicKey{ID: slhdsa.SHA2_256s}
	if err := slhPub.UnmarshalBinary(slhPubRaw); err != nil {
		t.Fatalf("unmarshal SLH-DSA pub: %v", err)
	}
	if !slhdsa.Verify(&slhPub, slhdsa.NewMessage(payload), slhSigRaw, nil) {
		t.Fatal("SLH-DSA-SHA2-256s verification failed")
	}

	// Verify backward-compatible ML-DSA-65
	pk65Raw, _ := base64.StdEncoding.DecodeString(keys.MLDSA65PublicKey)
	sig65Raw, _ := base64.StdEncoding.DecodeString(lic.SignatureMLDSA65)
	var pk65 mldsa65.PublicKey
	pk65.Unpack((*[mldsa65.PublicKeySize]byte)(pk65Raw))
	if !mldsa65.Verify(&pk65, payload, nil, sig65Raw) {
		t.Fatal("ML-DSA-65 compat verification failed")
	}
}

func TestMintLicense_RejectsClassicalOnlyVault(t *testing.T) {
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	classicalOnly := &MasterKeyPair{
		Ed25519PublicKey:  base64.StdEncoding.EncodeToString(edPub),
		Ed25519PrivateKey: base64.StdEncoding.EncodeToString(edPriv),
	}
	_, err := MintLicense(LicenseClaims{TenantID: "t"}, classicalOnly)
	if err == nil {
		t.Fatal("MintLicense MUST refuse to mint a classical-only license without PQC keys")
	}
}
