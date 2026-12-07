// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package pqc

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// Canonical PQC algorithm identifiers used across wire JSON, database records,
// gossip headers, license envelopes, and the Ciba_Flutter_App companion.
const (
	// Routine lattice-based signatures (NIST FIPS 204)
	AlgMLDSA87 = "ML-DSA-87" // Category 5 (CNSA 2.0 default)
	AlgMLDSA65 = "ML-DSA-65" // Category 3 (backward-compatible)

	// Cross-family stateless hash-based signatures (NIST FIPS 205)
	AlgSLHDSASHA2128f = "SLH-DSA-SHA2-128f" // Category 1 fast (mobile CIBA step-up)
	AlgSLHDSASHA2128s = "SLH-DSA-SHA2-128s" // Category 1 small
	AlgSLHDSASHA2256s = "SLH-DSA-SHA2-256s" // Category 5 small (Licensing Authority root)

	// Key encapsulation mechanisms (NIST FIPS 203)
	AlgMLKEM1024 = "ML-KEM-1024" // Category 5 (CNSA 2.0 default)
	AlgMLKEM768  = "ML-KEM-768"  // Category 3 (backward-compatible)

	// Defaults
	DefaultSigAlg         = AlgMLDSA87
	DefaultStepUpSigAlg   = AlgSLHDSASHA2128f
	DefaultRootStepUpAlg  = AlgSLHDSASHA2256s
	DefaultKEMAlg         = AlgMLKEM1024
)

// KeySizes describes exact decoded wire sizes in bytes for an algorithm.
type KeySizes struct {
	Algorithm      string
	PublicKeySize  int
	PrivateKeySize int
	SignatureSize  int // 0 for KEMs
	CiphertextSize int // 0 for signatures
	SharedKeySize  int // 0 for signatures
}

// EnforcePQC returns true when post-quantum signatures are mandatory (fail-closed).
//
// Fail-closed production policy:
//   - CICADA_ENFORCE_PQC=true  -> always enforce (even if CICADA_DEV_MODE=true)
//   - CICADA_ENFORCE_PQC=false -> explicitly disabled (dev/rollout override)
//   - CICADA_ENFORCE_PQC unset -> enforce UNLESS CICADA_DEV_MODE == "true"
func EnforcePQC() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CICADA_ENFORCE_PQC"))) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return strings.ToLower(strings.TrimSpace(os.Getenv("CICADA_DEV_MODE"))) != "true"
	}
}

// MinPQCLevel returns the minimum permitted ML-DSA security level (65 or 87).
// Defaults to 65 for backward compatibility with existing paired devices and
// licenses; set CICADA_MIN_PQC_LEVEL=87 to reject ML-DSA-65 downgrades.
func MinPQCLevel() int {
	if strings.TrimSpace(os.Getenv("CICADA_MIN_PQC_LEVEL")) == "87" {
		return 87
	}
	return 65
}

// ValidateSigAlgAllowed enforces CICADA_MIN_PQC_LEVEL against the given routine
// signature algorithm identifier.
func ValidateSigAlgAllowed(alg string) error {
	switch alg {
	case AlgMLDSA87:
		return nil
	case AlgMLDSA65:
		if MinPQCLevel() >= 87 {
			return fmt.Errorf("pqc policy: %s rejected because CICADA_MIN_PQC_LEVEL=87 requires %s", AlgMLDSA65, AlgMLDSA87)
		}
		return nil
	case AlgSLHDSASHA2128f, AlgSLHDSASHA2128s, AlgSLHDSASHA2256s:
		return nil
	default:
		return fmt.Errorf("pqc: unsupported signature algorithm %q", alg)
	}
}

// GenerateSigKeypair generates a base64 keypair for any supported PQC signature algorithm.
func GenerateSigKeypair(alg string) (pubKeyB64, privKeyB64 string, err error) {
	if alg == "" {
		alg = DefaultSigAlg
	}
	switch alg {
	case AlgMLDSA87:
		return GenerateMLDSA87Keypair()
	case AlgMLDSA65:
		return GenerateMLDSA65Keypair()
	case AlgSLHDSASHA2128f, AlgSLHDSASHA2128s, AlgSLHDSASHA2256s:
		return GenerateSLHDSAKeypair(alg)
	default:
		return "", "", fmt.Errorf("pqc: unsupported signature algorithm %q", alg)
	}
}

// SignAgile signs message with the specified PQC signature algorithm and optional
// FIPS 204/205 domain-separation context.
func SignAgile(alg, privKeyB64 string, message, ctx []byte) (string, error) {
	if alg == "" {
		alg = DefaultSigAlg
	}
	switch alg {
	case AlgMLDSA87:
		return SignMLDSA87WithContext(privKeyB64, message, ctx)
	case AlgMLDSA65:
		return SignMLDSA65WithContext(privKeyB64, message, ctx)
	case AlgSLHDSASHA2128f, AlgSLHDSASHA2128s, AlgSLHDSASHA2256s:
		return SignSLHDSAWithContext(alg, privKeyB64, message, ctx)
	default:
		return "", fmt.Errorf("pqc: unsupported signature algorithm %q", alg)
	}
}

// VerifyAgile verifies a PQC signature using crypto-agile algorithm dispatch,
// enforcing CICADA_MIN_PQC_LEVEL policy before verification.
func VerifyAgile(alg, pubKeyB64 string, message, ctx []byte, sigB64 string) error {
	if alg == "" {
		alg = DefaultSigAlg
	}
	if err := ValidateSigAlgAllowed(alg); err != nil {
		return err
	}
	switch alg {
	case AlgMLDSA87:
		return VerifyMLDSA87WithContext(pubKeyB64, message, ctx, sigB64)
	case AlgMLDSA65:
		return VerifyMLDSA65WithContext(pubKeyB64, message, ctx, sigB64)
	case AlgSLHDSASHA2128f, AlgSLHDSASHA2128s, AlgSLHDSASHA2256s:
		return VerifySLHDSAWithContext(alg, pubKeyB64, message, ctx, sigB64)
	default:
		return fmt.Errorf("pqc: unsupported signature algorithm %q", alg)
	}
}

// VerifyCrossFamily verifies BOTH a lattice-based ML-DSA signature (FIPS 204)
// AND a stateless hash-based SLH-DSA signature (FIPS 205) independently over
// the same message and context. If either signature is missing or invalid, the
// verification fails closed.
func VerifyCrossFamily(
	primaryAlg, primaryPubB64, primarySigB64 string,
	slhAlg, slhPubB64, slhSigB64 string,
	message, ctx []byte,
) error {
	if primaryAlg == "" {
		primaryAlg = AlgMLDSA87
	}
	if primaryAlg != AlgMLDSA87 && primaryAlg != AlgMLDSA65 {
		return fmt.Errorf("cross-family pqc: primary algorithm must be ML-DSA-87 or ML-DSA-65, got %q", primaryAlg)
	}
	if slhAlg == "" {
		slhAlg = DefaultStepUpSigAlg
	}
	if _, err := resolveSLHDSASpec(slhAlg); err != nil {
		return fmt.Errorf("cross-family pqc: invalid secondary algorithm: %w", err)
	}
	if primaryPubB64 == "" || primarySigB64 == "" {
		return fmt.Errorf("cross-family pqc: missing primary %s key or signature", primaryAlg)
	}
	if slhPubB64 == "" || slhSigB64 == "" {
		return fmt.Errorf("cross-family pqc: missing secondary %s key or signature", slhAlg)
	}

	if err := VerifyAgile(primaryAlg, primaryPubB64, message, ctx, primarySigB64); err != nil {
		return fmt.Errorf("cross-family pqc: primary %s verification failed: %w", primaryAlg, err)
	}
	if err := VerifySLHDSAWithContext(slhAlg, slhPubB64, message, ctx, slhSigB64); err != nil {
		return fmt.Errorf("cross-family pqc: secondary %s verification failed: %w", slhAlg, err)
	}
	return nil
}

// ValidateSigPublicKey checks that pubKeyB64 decodes to the exact expected byte
// length and unpacks cleanly for the specified signature algorithm.
func ValidateSigPublicKey(alg, pubKeyB64 string) error {
	switch alg {
	case AlgMLDSA87:
		b, err := base64.StdEncoding.DecodeString(pubKeyB64)
		if err != nil {
			return fmt.Errorf("ml-dsa-87: invalid public key encoding: %w", err)
		}
		if len(b) != mldsa87.PublicKeySize {
			return fmt.Errorf("ml-dsa-87: public key size mismatch: got %d bytes, expected %d", len(b), mldsa87.PublicKeySize)
		}
		var pk mldsa87.PublicKey
		pk.Unpack((*[mldsa87.PublicKeySize]byte)(b))
		return nil
	case AlgMLDSA65:
		b, err := base64.StdEncoding.DecodeString(pubKeyB64)
		if err != nil {
			return fmt.Errorf("ml-dsa-65: invalid public key encoding: %w", err)
		}
		if len(b) != mldsa65.PublicKeySize {
			return fmt.Errorf("ml-dsa-65: public key size mismatch: got %d bytes, expected %d", len(b), mldsa65.PublicKeySize)
		}
		var pk mldsa65.PublicKey
		pk.Unpack((*[mldsa65.PublicKeySize]byte)(b))
		return nil
	case AlgSLHDSASHA2128f, AlgSLHDSASHA2128s, AlgSLHDSASHA2256s:
		return ValidateSLHDSAPublicKey(alg, pubKeyB64)
	default:
		return fmt.Errorf("pqc: unsupported signature algorithm %q", alg)
	}
}

// ValidateKEMPublicKey checks that pubKeyB64 decodes and unpacks cleanly for
// ML-KEM-1024 or ML-KEM-768.
func ValidateKEMPublicKey(alg, pubKeyB64 string) error {
	b, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return fmt.Errorf("%s: invalid public key encoding: %w", alg, err)
	}
	switch alg {
	case AlgMLKEM1024:
		if len(b) != mlkem1024.PublicKeySize {
			return fmt.Errorf("ml-kem-1024: public key size mismatch: got %d bytes, expected %d", len(b), mlkem1024.PublicKeySize)
		}
		var pk mlkem1024.PublicKey
		return pk.Unpack(b)
	case AlgMLKEM768:
		if len(b) != mlkem768.PublicKeySize {
			return fmt.Errorf("ml-kem-768: public key size mismatch: got %d bytes, expected %d", len(b), mlkem768.PublicKeySize)
		}
		var pk mlkem768.PublicKey
		return pk.Unpack(b)
	default:
		return fmt.Errorf("pqc: unsupported KEM algorithm %q", alg)
	}
}

// EncapsulateAgile performs ML-KEM-1024 (default) or ML-KEM-768 encapsulation.
func EncapsulateAgile(alg, pubKeyB64 string) (ctB64, ssB64 string, err error) {
	if alg == "" {
		alg = DefaultKEMAlg
	}
	switch alg {
	case AlgMLKEM1024:
		return EncapsulateMLKEM1024(pubKeyB64)
	case AlgMLKEM768:
		return EncapsulateMLKEM768(pubKeyB64)
	default:
		return "", "", fmt.Errorf("pqc: unsupported KEM algorithm %q", alg)
	}
}

// DecapsulateAgile performs ML-KEM-1024 (default) or ML-KEM-768 decapsulation.
func DecapsulateAgile(alg, privKeyB64, ctB64 string) (string, error) {
	if alg == "" {
		alg = DefaultKEMAlg
	}
	switch alg {
	case AlgMLKEM1024:
		return DecapsulateMLKEM1024(privKeyB64, ctB64)
	case AlgMLKEM768:
		return DecapsulateMLKEM768(privKeyB64, ctB64)
	default:
		return "", fmt.Errorf("pqc: unsupported KEM algorithm %q", alg)
	}
}

// DetectMLDSAPrivateKeyAlg inspects a base64 ML-DSA private key's decoded size
// to distinguish ML-DSA-87 (4896B) from ML-DSA-65 (4032B).
func DetectMLDSAPrivateKeyAlg(privKeyB64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("pqc: invalid private key encoding: %w", err)
	}
	switch len(b) {
	case mldsa87.PrivateKeySize:
		return AlgMLDSA87, nil
	case mldsa65.PrivateKeySize:
		return AlgMLDSA65, nil
	default:
		return "", fmt.Errorf("pqc: unrecognized ML-DSA private key length %d (expected %d for ML-DSA-87 or %d for ML-DSA-65)",
			len(b), mldsa87.PrivateKeySize, mldsa65.PrivateKeySize)
	}
}

// AlgorithmSizes returns exact NIST FIPS 203/204/205 wire sizes for an algorithm.
func AlgorithmSizes(alg string) (KeySizes, error) {
	switch alg {
	case AlgMLDSA87:
		return KeySizes{
			Algorithm:      AlgMLDSA87,
			PublicKeySize:  mldsa87.PublicKeySize,
			PrivateKeySize: mldsa87.PrivateKeySize,
			SignatureSize:  mldsa87.SignatureSize,
		}, nil
	case AlgMLDSA65:
		return KeySizes{
			Algorithm:      AlgMLDSA65,
			PublicKeySize:  mldsa65.PublicKeySize,
			PrivateKeySize: mldsa65.PrivateKeySize,
			SignatureSize:  mldsa65.SignatureSize,
		}, nil
	case AlgSLHDSASHA2128f:
		return KeySizes{
			Algorithm:      AlgSLHDSASHA2128f,
			PublicKeySize:  SLHDSASHA2128fPublicKeySize,
			PrivateKeySize: SLHDSASHA2128fPrivateKeySize,
			SignatureSize:  SLHDSASHA2128fSignatureSize,
		}, nil
	case AlgSLHDSASHA2128s:
		return KeySizes{
			Algorithm:      AlgSLHDSASHA2128s,
			PublicKeySize:  SLHDSASHA2128sPublicKeySize,
			PrivateKeySize: SLHDSASHA2128sPrivateKeySize,
			SignatureSize:  SLHDSASHA2128sSignatureSize,
		}, nil
	case AlgSLHDSASHA2256s:
		return KeySizes{
			Algorithm:      AlgSLHDSASHA2256s,
			PublicKeySize:  SLHDSASHA2256sPublicKeySize,
			PrivateKeySize: SLHDSASHA2256sPrivateKeySize,
			SignatureSize:  SLHDSASHA2256sSignatureSize,
		}, nil
	case AlgMLKEM1024:
		return KeySizes{
			Algorithm:      AlgMLKEM1024,
			PublicKeySize:  mlkem1024.PublicKeySize,
			PrivateKeySize: mlkem1024.PrivateKeySize,
			CiphertextSize: mlkem1024.CiphertextSize,
			SharedKeySize:  mlkem1024.SharedKeySize,
		}, nil
	case AlgMLKEM768:
		return KeySizes{
			Algorithm:      AlgMLKEM768,
			PublicKeySize:  mlkem768.PublicKeySize,
			PrivateKeySize: mlkem768.PrivateKeySize,
			CiphertextSize: mlkem768.CiphertextSize,
			SharedKeySize:  mlkem768.SharedKeySize,
		}, nil
	default:
		return KeySizes{}, fmt.Errorf("pqc: unknown algorithm %q", alg)
	}
}
