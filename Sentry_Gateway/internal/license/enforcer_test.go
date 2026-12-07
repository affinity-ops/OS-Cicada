// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

func TestMeshAllowed(t *testing.T) {
	// Backup original state
	origActiveLicense := ActiveLicense
	defer func() { ActiveLicense = origActiveLicense }()

	// Case 1: ActiveLicense is nil
	ActiveLicense = nil
	if MeshAllowed() {
		t.Error("MeshAllowed() should return false when ActiveLicense is nil")
	}

	// Case 2: MeshAccess is true
	ActiveLicense = &LicenseClaims{
		MeshAccess: true,
	}
	if !MeshAllowed() {
		t.Error("MeshAllowed() should return true when ActiveLicense.MeshAccess is true")
	}

	// Case 3: MeshAccess is false
	ActiveLicense = &LicenseClaims{
		MeshAccess: false,
	}
	if MeshAllowed() {
		t.Error("MeshAllowed() should return false when ActiveLicense.MeshAccess is false")
	}
}

func TestGetMeshTier(t *testing.T) {
	// Backup original state
	origActiveLicense := ActiveLicense
	defer func() { ActiveLicense = origActiveLicense }()

	// Case 1: ActiveLicense is nil
	ActiveLicense = nil
	if tier := GetMeshTier(); tier != "standalone" {
		t.Errorf("GetMeshTier() should return 'standalone' when ActiveLicense is nil, got %s", tier)
	}

	// Case 2: MeshTier is empty string
	ActiveLicense = &LicenseClaims{
		MeshTier: "",
	}
	if tier := GetMeshTier(); tier != "standalone" {
		t.Errorf("GetMeshTier() should return 'standalone' when MeshTier is empty, got %s", tier)
	}

	// Case 3: MeshTier is set to "connected"
	ActiveLicense = &LicenseClaims{
		MeshTier: "connected",
	}
	if tier := GetMeshTier(); tier != "connected" {
		t.Errorf("GetMeshTier() should return 'connected' when MeshTier is 'connected', got %s", tier)
	}

	// Case 4: MeshTier is set to "enterprise"
	ActiveLicense = &LicenseClaims{
		MeshTier: "enterprise",
	}
	if tier := GetMeshTier(); tier != "enterprise" {
		t.Errorf("GetMeshTier() should return 'enterprise' when MeshTier is 'enterprise', got %s", tier)
	}
}

func TestGetMaxAgents(t *testing.T) {
	// Backup original state
	origActiveLicense := ActiveLicense
	defer func() { ActiveLicense = origActiveLicense }()

	// Case 1: ActiveLicense is nil
	ActiveLicense = nil
	if max := GetMaxAgents(); max != 0 {
		t.Errorf("GetMaxAgents() should return 0 when ActiveLicense is nil, got %d", max)
	}

	// Case 2: MaxAgents is set
	ActiveLicense = &LicenseClaims{
		MaxAgents: 42,
	}
	if max := GetMaxAgents(); max != 42 {
		t.Errorf("GetMaxAgents() should return 42, got %d", max)
	}
}

func TestDevModeBypass(t *testing.T) {
	// Backup original state
	origActiveLicense := ActiveLicense
	defer func() { ActiveLicense = origActiveLicense }()

	// Backup environment
	origDevMode := os.Getenv("CICADA_DEV_MODE")
	defer os.Setenv("CICADA_DEV_MODE", origDevMode)

	// Set dev mode to true
	os.Setenv("CICADA_DEV_MODE", "true")

	// Call EnforceOrDie with NO license path (should activate dev license)
	ActiveLicense = nil
	EnforceOrDie("")

	if ActiveLicense == nil {
		t.Fatal("EnforceOrDie did not set ActiveLicense under CICADA_DEV_MODE")
	}

	if ActiveLicense.TenantID != "dev-tenant" {
		t.Errorf("Expected TenantID 'dev-tenant', got %s", ActiveLicense.TenantID)
	}
	if ActiveLicense.MaxAgents != 9999 {
		t.Errorf("Expected MaxAgents 9999, got %d", ActiveLicense.MaxAgents)
	}
	if !ActiveLicense.MeshAccess {
		t.Error("Expected MeshAccess to be true")
	}
	if ActiveLicense.MeshTier != "enterprise" {
		t.Errorf("Expected MeshTier 'enterprise', got %s", ActiveLicense.MeshTier)
	}
	if ActiveLicense.Tier != "enterprise" {
		t.Errorf("Expected Tier 'enterprise', got %s", ActiveLicense.Tier)
	}
	if ActiveLicense.ExpiresAt.Before(time.Now()) {
		t.Error("Expected license to be valid (not expired)")
	}
}

func TestDevMode_NeverBypassesExplicitLicensePath(t *testing.T) {
	origActiveLicense := ActiveLicense
	defer func() { ActiveLicense = origActiveLicense }()

	t.Setenv("CICADA_DEV_MODE", "true")
	t.Setenv("CICADA_SIMULATION_MODE", "true")
	ActiveLicense = nil

	if err := Enforce("non_existent_file.lic"); err == nil {
		t.Fatal("Enforce MUST fail closed when an explicit --license path is provided, even in dev/simulation mode")
	}
	if ActiveLicense != nil {
		t.Fatal("ActiveLicense must remain nil when explicit license verification fails")
	}
}

func TestRuntimeExpiryAndIssuedAtSkew(t *testing.T) {
	origActiveLicense := ActiveLicense
	defer func() { ActiveLicense = origActiveLicense }()

	now := time.Now().UTC()

	// Valid active license with LicenseTier & RootTenantID preserved
	ActiveLicense = &LicenseClaims{
		TenantID:     "sub-tenant",
		MaxAgents:    25,
		IssuedAt:     now.Add(-time.Minute),
		ExpiresAt:    now.Add(time.Hour),
		Tier:         "enterprise",
		LicenseTier:  "subsidiary",
		RootTenantID: "root-hq",
		MeshAccess:   true,
		MeshTier:     "enterprise",
	}
	if IsExpired() {
		t.Fatal("active license should not be reported expired")
	}
	if err := ValidateActive(); err != nil {
		t.Fatalf("ValidateActive failed on valid license: %v", err)
	}
	if ActiveLicense.LicenseTier != "subsidiary" || ActiveLicense.RootTenantID != "root-hq" {
		t.Fatalf("expected LicenseTier/RootTenantID preserved, got %+v", ActiveLicense)
	}

	// Expired license fails closed dynamically
	ActiveLicense.ExpiresAt = now.Add(-time.Second)
	if !IsExpired() {
		t.Fatal("expired license MUST report IsExpired() == true")
	}
	if err := ValidateActive(); err == nil {
		t.Fatal("ValidateActive MUST return error for expired license")
	}
	if GetMaxAgents() != 0 || MeshAllowed() || GetMeshTier() != "standalone" {
		t.Fatal("entitlement helpers MUST fail closed when ActiveLicense is expired")
	}

	// IssuedAt >5m in the future rejected
	futureClaims := &LicenseClaims{
		TenantID:  "future-tenant",
		IssuedAt:  now.Add(6 * time.Minute),
		ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := ValidateClaims(futureClaims, now); err == nil {
		t.Fatal("ValidateClaims MUST reject IssuedAt >5m in the future")
	}

	// Subsidiary license without RootTenantID rejected
	badSub := &LicenseClaims{
		TenantID:    "sub-no-root",
		IssuedAt:    now,
		ExpiresAt:   now.Add(time.Hour),
		LicenseTier: "subsidiary",
	}
	if err := ValidateClaims(badSub, now); err == nil {
		t.Fatal("ValidateClaims MUST reject subsidiary license missing RootTenantID")
	}
}

func TestVerifySignedLicense_CrossFamilyAndBackwardCompat(t *testing.T) {
	now := time.Now().UTC()
	claims := LicenseClaims{
		TenantID:   "acme-pqc",
		MaxAgents:  250,
		IssuedAt:   now.Add(-time.Minute),
		ExpiresAt:  now.Add(24 * time.Hour),
		Tier:       "enterprise",
		MeshAccess: true,
		MeshTier:   "enterprise",
	}
	payload, _ := json.Marshal(claims)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edSig := base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, payload))

	pub87, priv87, err := pqc.GenerateMLDSA87Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA87Keypair: %v", err)
	}
	sig87, err := pqc.SignMLDSA87(priv87, payload)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}

	slhPub, slhPriv, err := pqc.GenerateSLHDSAKeypair(pqc.AlgSLHDSASHA2128f)
	if err != nil {
		t.Fatalf("GenerateSLHDSAKeypair: %v", err)
	}
	slhSig, err := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, payload)
	if err != nil {
		t.Fatalf("SignSLHDSA: %v", err)
	}

	pub65, priv65, err := pqc.GenerateMLDSA65Keypair()
	if err != nil {
		t.Fatalf("GenerateMLDSA65Keypair: %v", err)
	}
	sig65, err := pqc.SignMLDSA65(priv65, payload)
	if err != nil {
		t.Fatalf("SignMLDSA65: %v", err)
	}

	keys := MasterPublicKeys{
		Ed25519Pub: base64.StdEncoding.EncodeToString(edPub),
		MLDSA87Pub: pub87,
		MLDSA65Pub: pub65,
		SLHDSAPub:  slhPub,
		SLHDSAAlg:  pqc.AlgSLHDSASHA2128f,
	}

	validLic := &SignedLicense{
		PayloadB64:       base64.StdEncoding.EncodeToString(payload),
		SignatureEd25519: edSig,
		PqcSigAlg:        pqc.AlgMLDSA87,
		SignatureMLDSA87: sig87,
		SLHDSAAlg:        pqc.AlgSLHDSASHA2128f,
		SignatureSLHDSA:  slhSig,
	}
	got, err := VerifySignedLicense(validLic, keys, now)
	if err != nil || got.TenantID != "acme-pqc" {
		t.Fatalf("expected valid cross-family license to pass, got %+v err=%v", got, err)
	}

	badSLH, _ := pqc.SignSLHDSA(pqc.AlgSLHDSASHA2128f, slhPriv, []byte("other"))
	tamperedSLH := *validLic
	tamperedSLH.SignatureSLHDSA = badSLH
	if _, err := VerifySignedLicense(&tamperedSLH, keys, now); err == nil {
		t.Fatal("expected rejection when SLH-DSA root signature fails")
	}

	bad87, _ := pqc.SignMLDSA87(priv87, []byte("other"))
	tampered87 := *validLic
	tampered87.SignatureMLDSA87 = bad87
	if _, err := VerifySignedLicense(&tampered87, keys, now); err == nil {
		t.Fatal("expected rejection when ML-DSA-87 signature fails")
	}

	classicalLic := &SignedLicense{
		PayloadB64:       base64.StdEncoding.EncodeToString(payload),
		SignatureEd25519: edSig,
	}
	if _, err := VerifySignedLicense(classicalLic, MasterPublicKeys{
		Ed25519Pub: keys.Ed25519Pub,
		MLDSA65Pub: pub65,
	}, now); err == nil {
		t.Fatal("expected classical-only license to be REJECTED")
	}

	legacyLic := &SignedLicense{
		PayloadB64:       base64.StdEncoding.EncodeToString(payload),
		SignatureEd25519: edSig,
		SignatureMLDSA65: sig65,
	}
	legacyKeys := MasterPublicKeys{
		Ed25519Pub: keys.Ed25519Pub,
		MLDSA65Pub: pub65,
	}
	t.Setenv("CICADA_MIN_PQC_LEVEL", "")
	if _, err := VerifySignedLicense(legacyLic, legacyKeys, now); err != nil {
		t.Fatalf("legacy ML-DSA-65 license should pass by default: %v", err)
	}
	t.Setenv("CICADA_MIN_PQC_LEVEL", "87")
	if _, err := VerifySignedLicense(legacyLic, legacyKeys, now); err == nil {
		t.Fatal("legacy ML-DSA-65 license MUST be rejected when CICADA_MIN_PQC_LEVEL=87")
	}
}
