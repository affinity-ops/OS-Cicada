// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

// MaxIssuedAtFutureSkew bounds how far in the future a license's issued_at
// timestamp may be relative to wall-clock time.
const MaxIssuedAtFutureSkew = 5 * time.Minute

// Hardcoded Master Public Keys used for enterprise zero-trust enforcement.
// If the private keys are lost, these values must be updated in a new binary release.
const (
	masterEd25519Pub = "vhJYqy+mag/srEBs+abtSNI9lRQ51/4W8z01GHoFgmo="
	masterMLDSA65Pub = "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"
)

// MasterPublicKeys holds the classical and cross-family post-quantum root
// public keys used to verify SignedLicense envelopes.
type MasterPublicKeys struct {
	Ed25519Pub string
	MLDSA87Pub string
	MLDSA65Pub string
	SLHDSAPub  string
	SLHDSAAlg  string // defaults to pqc.DefaultRootStepUpAlg ("SLH-DSA-SHA2-256s")
}

// ActiveLicense holds the verified entitlements for the currently running node.
var ActiveLicense *LicenseClaims

type LicenseClaims struct {
	TenantID     string    `json:"tenant_id"`
	MaxAgents    int       `json:"max_agents"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Tier         string    `json:"tier"`
	LicenseTier  string    `json:"license_tier,omitempty"`   // "root" or "subsidiary"
	RootTenantID string    `json:"root_tenant_id,omitempty"` // Mandatory when LicenseTier == "subsidiary"
	MeshAccess   bool      `json:"mesh_access"`              // Whether this gateway can join the P2P mesh
	MeshTier     string    `json:"mesh_tier"`                // "standalone", "connected", "enterprise"
}

type SignedLicense struct {
	PayloadB64       string `json:"payload"`
	SignatureEd25519 string `json:"sig_ed25519"`
	PqcSigAlg        string `json:"pqc_sig_alg,omitempty"`
	SignatureMLDSA87 string `json:"sig_mldsa87,omitempty"`
	SLHDSAAlg        string `json:"slh_dsa_alg,omitempty"`
	SignatureSLHDSA  string `json:"sig_slh_dsa,omitempty"`
	SignatureMLDSA65 string `json:"sig_mldsa65,omitempty"`
}

// DefaultMasterPublicKeys returns the embedded master public keys plus any
// ML-DSA-87 / SLH-DSA root public keys configured for key rotation.
func DefaultMasterPublicKeys() MasterPublicKeys {
	return MasterPublicKeys{
		Ed25519Pub: masterEd25519Pub,
		MLDSA87Pub: strings.TrimSpace(os.Getenv("CICADA_LICENSE_MASTER_MLDSA87_PUB")),
		MLDSA65Pub: masterMLDSA65Pub,
		SLHDSAPub:  strings.TrimSpace(os.Getenv("CICADA_LICENSE_MASTER_SLHDSA_PUB")),
		SLHDSAAlg:  strings.TrimSpace(os.Getenv("CICADA_LICENSE_MASTER_SLHDSA_ALG")),
	}
}

// VerifySignedLicense verifies Ed25519 AND post-quantum signatures (ML-DSA-87
// preferred, ML-DSA-65 backward-compatible unless CICADA_MIN_PQC_LEVEL=87, plus
// independent SLH-DSA FIPS 205 cross-family root verification whenever an
// SLH-DSA root key is configured or an SLH-DSA signature is attached).
//
// Fail-closed: classical-only (Ed25519-only) licenses are ALWAYS rejected.
func VerifySignedLicense(lic *SignedLicense, keys MasterPublicKeys, now time.Time) (*LicenseClaims, error) {
	if lic == nil {
		return nil, errors.New("license is nil")
	}

	payloadBytes, err := base64.StdEncoding.DecodeString(lic.PayloadB64)
	if err != nil {
		return nil, fmt.Errorf("license payload encoding invalid: %w", err)
	}

	edPubBytes, err := base64.StdEncoding.DecodeString(keys.Ed25519Pub)
	if err != nil || len(edPubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("master Ed25519 public key is invalid")
	}
	sigBytes, sigErr := base64.StdEncoding.DecodeString(lic.SignatureEd25519)
	if sigErr != nil || !ed25519.Verify(ed25519.PublicKey(edPubBytes), payloadBytes, sigBytes) {
		return nil, errors.New("classical Ed25519 verification FAILED — license tampered or forged")
	}

	var primaryAlg, primaryPub, primarySig string
	switch {
	case keys.MLDSA87Pub != "":
		primaryAlg = pqc.AlgMLDSA87
		primaryPub = keys.MLDSA87Pub
		primarySig = lic.SignatureMLDSA87
		if primarySig == "" {
			return nil, errors.New("post-quantum ML-DSA-87 signature missing — downgrade rejected")
		}
	case lic.SignatureMLDSA87 != "":
		return nil, errors.New("license carries ML-DSA-87 signature but no ML-DSA-87 master public key is configured")
	case lic.SignatureMLDSA65 != "":
		primaryAlg = pqc.AlgMLDSA65
		primaryPub = keys.MLDSA65Pub
		primarySig = lic.SignatureMLDSA65
	default:
		return nil, errors.New("classical-only license rejected — post-quantum signature required")
	}

	if keys.SLHDSAPub != "" || lic.SignatureSLHDSA != "" {
		if keys.SLHDSAPub == "" {
			return nil, errors.New("license carries SLH-DSA signature but no SLH-DSA master public key is configured")
		}
		if lic.SignatureSLHDSA == "" {
			return nil, errors.New("cross-family SLH-DSA root signature required but missing")
		}
		slhAlg := lic.SLHDSAAlg
		if slhAlg == "" {
			slhAlg = keys.SLHDSAAlg
		}
		if slhAlg == "" {
			slhAlg = pqc.DefaultRootStepUpAlg
		}
		if err := pqc.VerifyCrossFamily(
			primaryAlg, primaryPub, primarySig,
			slhAlg, keys.SLHDSAPub, lic.SignatureSLHDSA,
			payloadBytes, nil,
		); err != nil {
			return nil, fmt.Errorf("cross-family PQC license verification FAILED: %w", err)
		}
	} else {
		if err := pqc.VerifyAgile(primaryAlg, primaryPub, payloadBytes, nil, primarySig); err != nil {
			return nil, fmt.Errorf("post-quantum %s verification FAILED: %w", primaryAlg, err)
		}
	}

	var claims LicenseClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("could not parse verified license claims: %w", err)
	}
	if err := ValidateClaims(&claims, now); err != nil {
		return nil, err
	}
	return &claims, nil
}

// ValidateClaims enforces temporal and structural license invariants:
//   - IssuedAt must not be more than MaxIssuedAtFutureSkew (5m) in the future.
//   - ExpiresAt must be present and strictly in the future.
//   - Subsidiary licenses must specify RootTenantID.
func ValidateClaims(claims *LicenseClaims, now time.Time) error {
	if claims == nil {
		return errors.New("license claims are nil")
	}
	nowUTC := now.UTC()
	if !claims.IssuedAt.IsZero() && claims.IssuedAt.After(nowUTC.Add(MaxIssuedAtFutureSkew)) {
		return fmt.Errorf("license issued_at %s is more than %s in the future",
			claims.IssuedAt.Format(time.RFC3339), MaxIssuedAtFutureSkew)
	}
	if claims.ExpiresAt.IsZero() {
		return errors.New("license missing expires_at")
	}
	if nowUTC.After(claims.ExpiresAt) {
		return fmt.Errorf("license for tenant %q expired on %s",
			claims.TenantID, claims.ExpiresAt.Format(time.RFC1123))
	}
	if claims.LicenseTier == "subsidiary" && strings.TrimSpace(claims.RootTenantID) == "" {
		return errors.New("subsidiary license missing required root_tenant_id")
	}
	return nil
}

// Enforce loads and verifies the license file (or activates a dev license ONLY
// when licensePath is empty and CICADA_DEV_MODE or CICADA_SIMULATION_MODE is true).
// If licensePath is explicitly provided, dev/simulation flags NEVER bypass
// cryptographic verification (H-03).
func Enforce(licensePath string) error {
	trimmedPath := strings.TrimSpace(licensePath)

	// DEV MODE BYPASS — strictly allowed ONLY when no --license path was passed.
	// If an operator explicitly passes --license <path>, the file MUST be
	// cryptographically verified even if CICADA_DEV_MODE/CICADA_SIMULATION_MODE is set.
	if trimmedPath == "" {
		if os.Getenv("CICADA_DEV_MODE") == "true" || os.Getenv("CICADA_SIMULATION_MODE") == "true" {
			log.Printf("[LICENSING] ⚠️  DEV MODE — bypassing license verification (no --license path provided). DO NOT USE IN PRODUCTION.")
			ActiveLicense = &LicenseClaims{
				TenantID:   "dev-tenant",
				MaxAgents:  9999,
				IssuedAt:   time.Now().UTC(),
				ExpiresAt:  time.Now().UTC().AddDate(1, 0, 0),
				Tier:       "enterprise",
				MeshAccess: true,
				MeshTier:   "enterprise",
			}
			log.Printf("[LICENSING] Dev license active: TenantID=%s, MaxAgents=%d, MeshAccess=%v",
				ActiveLicense.TenantID, ActiveLicense.MaxAgents, ActiveLicense.MeshAccess)
			return nil
		}
		return errors.New("no license file path provided and neither CICADA_DEV_MODE nor CICADA_SIMULATION_MODE is enabled")
	}

	log.Printf("[LICENSING] Initialising Enterprise Zero-Trust License Verification...")

	data, err := os.ReadFile(trimmedPath)
	if err != nil {
		return fmt.Errorf("could not read license file at %s: %w", trimmedPath, err)
	}

	var lic SignedLicense
	if err := json.Unmarshal(data, &lic); err != nil {
		return fmt.Errorf("license file is corrupt or invalid JSON: %w", err)
	}

	claims, err := VerifySignedLicense(&lic, DefaultMasterPublicKeys(), time.Now().UTC())
	if err != nil {
		return err
	}

	ActiveLicense = claims

	log.Printf("[LICENSING] ✅ Cryptographic verification passed. PQC Hybrid signatures valid.")
	log.Printf("[LICENSING] ✅ License active for Tenant: %s (Tier: %s, LicenseTier: %s, Max Agents: %d, Expires: %s)",
		claims.TenantID, claims.Tier, claims.LicenseTier, claims.MaxAgents, claims.ExpiresAt.Format("2006-01-02"))
	if claims.MeshAccess {
		log.Printf("[LICENSING] ✅ Mesh access granted (tier: %s)", claims.MeshTier)
	} else {
		log.Printf("[LICENSING] Mesh access not included in license — gateway will operate standalone")
	}
	return nil
}

// EnforceOrDie reads the .lic file provided at boot, verifies both the classical
// and post-quantum cryptographic signatures, checks expiration, and halts the binary
// if any check fails.
func EnforceOrDie(licensePath string) {
	if err := Enforce(licensePath); err != nil {
		log.Fatalf("[FATAL] [LICENSING] %v. Gateway boot halted.", err)
	}
}

// IsExpired performs a runtime check on ActiveLicense expiration (M-01).
// Returns true if no license is loaded, ExpiresAt is missing, or the license has expired.
func IsExpired() bool {
	if ActiveLicense == nil || ActiveLicense.ExpiresAt.IsZero() {
		return true
	}
	return time.Now().UTC().After(ActiveLicense.ExpiresAt)
}

// ValidateActive performs a runtime validity check on ActiveLicense (M-01),
// verifying that a license is active, not expired, and has valid timestamps.
func ValidateActive() error {
	return ValidateClaims(ActiveLicense, time.Now().UTC())
}

// GetMaxAgents returns the capacity limit enforced by the current license.
func GetMaxAgents() int {
	if ActiveLicense == nil {
		return 0
	}
	if !ActiveLicense.ExpiresAt.IsZero() && time.Now().UTC().After(ActiveLicense.ExpiresAt) {
		return 0
	}
	return ActiveLicense.MaxAgents
}

// MeshAllowed returns true if the current license grants mesh access.
// If no license is loaded or the license is expired, returns false.
func MeshAllowed() bool {
	if ActiveLicense == nil {
		return false
	}
	if !ActiveLicense.ExpiresAt.IsZero() && time.Now().UTC().After(ActiveLicense.ExpiresAt) {
		return false
	}
	return ActiveLicense.MeshAccess
}

// GetMeshTier returns the mesh tier from the current license.
func GetMeshTier() string {
	if ActiveLicense == nil {
		return "standalone"
	}
	if !ActiveLicense.ExpiresAt.IsZero() && time.Now().UTC().After(ActiveLicense.ExpiresAt) {
		return "standalone"
	}
	if ActiveLicense.MeshTier == "" {
		return "standalone"
	}
	return ActiveLicense.MeshTier
}
