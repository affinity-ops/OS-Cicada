// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

type LicenseClaims struct {
	TenantID     string    `json:"tenant_id"`      // Unique identifier linking this gateway to the Core API
	MaxAgents    int       `json:"max_agents"`     // Hard cap on the number of agents this gateway can register
	IssuedAt     time.Time `json:"issued_at"`      // Timestamp of license generation
	ExpiresAt    time.Time `json:"expires_at"`     // Hard expiration timestamp for this license
	Tier         string    `json:"tier"`           // e.g., "enterprise", "defense", "standard"
	LicenseTier  string    `json:"license_tier"`   // "root" (for HQ) or "subsidiary" (for local gateways)
	RootTenantID string    `json:"root_tenant_id"` // Mandatory if LicenseTier == "subsidiary", otherwise empty
	MeshAccess   bool      `json:"mesh_access"`    // Whether this gateway can join the P2P gossip mesh
	MeshTier     string    `json:"mesh_tier"`      // "standalone", "connected", "enterprise"
}

// SignedLicense is the signed license artifact (.lic) delivered to a gateway.
// It carries a classical Ed25519 signature plus crypto-agile cross-family PQC
// signatures (ML-DSA-87 FIPS 204 + SLH-DSA FIPS 205), with optional ML-DSA-65
// retained for backward compatibility with older gateways.
type SignedLicense struct {
	PayloadB64       string `json:"payload"`
	SignatureEd25519 string `json:"sig_ed25519"`
	PqcSigAlg        string `json:"pqc_sig_alg,omitempty"` // "ML-DSA-87" or "ML-DSA-65"
	SignatureMLDSA87 string `json:"sig_mldsa87,omitempty"` // NIST FIPS 204 Category 5
	SLHDSAAlg        string `json:"slh_dsa_alg,omitempty"` // e.g., "SLH-DSA-SHA2-256s" or "SLH-DSA-SHA2-128s"
	SignatureSLHDSA  string `json:"sig_slh_dsa,omitempty"` // NIST FIPS 205 cross-family root signature
	SignatureMLDSA65 string `json:"sig_mldsa65,omitempty"` // Legacy NIST FIPS 204 Category 3
}

// ResolveSLHDSAID maps a canonical SLH-DSA algorithm string to a CIRCL ID.
func ResolveSLHDSAID(alg string) (slhdsa.ID, error) {
	if alg == "" {
		alg = DefaultRootSLHDSAAlg
	}
	switch alg {
	case "SLH-DSA-SHA2-256s":
		return slhdsa.SHA2_256s, nil
	case "SLH-DSA-SHA2-128s":
		return slhdsa.SHA2_128s, nil
	case "SLH-DSA-SHA2-128f":
		return slhdsa.SHA2_128f, nil
	default:
		return 0, fmt.Errorf("unsupported SLH-DSA parameter set %q", alg)
	}
}

// SignSLHDSABytes signs payload using an SLH-DSA private key (base64).
func SignSLHDSABytes(alg, privKeyB64 string, payload []byte) (string, string, error) {
	if alg == "" {
		alg = DefaultRootSLHDSAAlg
	}
	id, err := ResolveSLHDSAID(alg)
	if err != nil {
		return "", "", err
	}
	privBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", "", fmt.Errorf("failed to decode slh-dsa private key: %w", err)
	}
	priv := slhdsa.PrivateKey{ID: id}
	if err := priv.UnmarshalBinary(privBytes); err != nil {
		return "", "", fmt.Errorf("failed to unpack slh-dsa private key: %w", err)
	}
	sig, err := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(payload), nil)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate %s signature: %w", alg, err)
	}
	return alg, base64.StdEncoding.EncodeToString(sig), nil
}

// MintLicense serializes claims and signs them with Ed25519 and all configured
// post-quantum keys (ML-DSA-87 + SLH-DSA cross-family root, plus ML-DSA-65 if
// present for backward compatibility).
func MintLicense(claims LicenseClaims, keys *MasterKeyPair) (*SignedLicense, error) {
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal license claims: %w", err)
	}

	// 1. Classical Ed25519 signature (always required)
	edPrivBytes, err := base64.StdEncoding.DecodeString(keys.Ed25519PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ed25519 private key: %w", err)
	}
	if len(edPrivBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key size")
	}
	sigEd25519 := ed25519.Sign(ed25519.PrivateKey(edPrivBytes), payloadBytes)

	if keys.MLDSA87PrivateKey == "" && keys.MLDSA65PrivateKey == "" {
		return nil, fmt.Errorf("refusing to mint classical-only license: at least one ML-DSA private key is required")
	}

	lic := &SignedLicense{
		PayloadB64:       base64.StdEncoding.EncodeToString(payloadBytes),
		SignatureEd25519: base64.StdEncoding.EncodeToString(sigEd25519),
	}

	// 2. Primary PQC signature: ML-DSA-87 (FIPS 204 Category 5)
	if keys.MLDSA87PrivateKey != "" {
		privBytes, err := base64.StdEncoding.DecodeString(keys.MLDSA87PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decode mldsa87 private key: %w", err)
		}
		if len(privBytes) != mldsa87.PrivateKeySize {
			return nil, fmt.Errorf("invalid mldsa87 private key size: got %d, expected %d", len(privBytes), mldsa87.PrivateKeySize)
		}
		var priv mldsa87.PrivateKey
		priv.Unpack((*[mldsa87.PrivateKeySize]byte)(privBytes))
		var sig [mldsa87.SignatureSize]byte
		if err := mldsa87.SignTo(&priv, payloadBytes, nil, false, sig[:]); err != nil {
			return nil, fmt.Errorf("failed to generate mldsa87 signature: %w", err)
		}
		lic.PqcSigAlg = "ML-DSA-87"
		lic.SignatureMLDSA87 = base64.StdEncoding.EncodeToString(sig[:])
	}

	// 3. Cross-family PQC root signature: SLH-DSA (FIPS 205)
	if keys.SLHDSAPrivateKey != "" {
		slhAlg, slhSig, err := SignSLHDSABytes(keys.SLHDSAAlg, keys.SLHDSAPrivateKey, payloadBytes)
		if err != nil {
			return nil, err
		}
		lic.SLHDSAAlg = slhAlg
		lic.SignatureSLHDSA = slhSig
	}

	// 4. Backward-compatible PQC signature: ML-DSA-65 (FIPS 204 Category 3)
	if keys.MLDSA65PrivateKey != "" {
		mldsaPrivBytes, err := base64.StdEncoding.DecodeString(keys.MLDSA65PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decode mldsa65 private key: %w", err)
		}
		if len(mldsaPrivBytes) != mldsa65.PrivateKeySize {
			return nil, fmt.Errorf("invalid mldsa65 private key size")
		}
		var mldsaPriv mldsa65.PrivateKey
		mldsaPriv.Unpack((*[mldsa65.PrivateKeySize]byte)(mldsaPrivBytes))
		var sigMLDSA65 [mldsa65.SignatureSize]byte
		if err := mldsa65.SignTo(&mldsaPriv, payloadBytes, nil, false, sigMLDSA65[:]); err != nil {
			return nil, fmt.Errorf("failed to generate mldsa65 signature: %w", err)
		}
		lic.SignatureMLDSA65 = base64.StdEncoding.EncodeToString(sigMLDSA65[:])
		if lic.PqcSigAlg == "" {
			lic.PqcSigAlg = "ML-DSA-65"
		}
	}

	return lic, nil
}
