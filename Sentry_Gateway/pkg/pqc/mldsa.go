// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// Package pqc provides post-quantum cryptographic key generation, signing,
// verification, and key encapsulation for the Cicada Sentry Gateway.
//
// This package uses Cloudflare CIRCL (github.com/cloudflare/circl) which
// provides native Go implementations of NIST FIPS 204 (ML-DSA), FIPS 205
// (SLH-DSA), and FIPS 203 (ML-KEM). No CGO or external C libraries required.
//
// Security model:
//
//	Routine signatures use ML-DSA-87 (FIPS 204 Category 5, CNSA 2.0) paired
//	with Ed25519 in a hybrid logical-AND construction, with ML-DSA-65 retained
//	for backward-compatible verification of existing paired devices and
//	licenses unless CICADA_MIN_PQC_LEVEL=87 is set. High-risk / tainted CIBA
//	approvals and Licensing Authority roots additionally require a cross-family
//	SLH-DSA (FIPS 205) stateless hash-based signature verified independently.
//
// NIST references:
//   - ML-DSA-87:         FIPS 204 (Category 5, CNSA 2.0 default)
//   - ML-DSA-65:         FIPS 204 (Category 3, backward-compatible)
//   - SLH-DSA-SHA2-128f: FIPS 205 (Category 1 fast, CIBA step-up)
//   - SLH-DSA-SHA2-128s: FIPS 205 (Category 1 small)
//   - SLH-DSA-SHA2-256s: FIPS 205 (Category 5 small, Licensing Authority root)
//   - ML-KEM-1024:       FIPS 203 (Category 5, CNSA 2.0 default)
//   - ML-KEM-768:        FIPS 203 (Category 3, backward-compatible)
package pqc

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// FIPS 204 / FIPS 205 domain-separation context strings (max 255 bytes).
const (
	MaxContextLen    = 255
	ContextLicenseV1 = "cicada-license-v1"
	ContextBinaryV1  = "cicada-binary-v1"
	ContextCIBAV1    = "cicada-ciba-v1"
	ContextGossipV1  = "cicada-gossip-v1"
)

// ─── ML-DSA-87 (FIPS 204 Category 5 — Default Routine PQC Signature) ─────────

// VerifyMLDSA87 verifies an ML-DSA-87 (FIPS 204) signature with an empty context.
//
// Parameters:
//   - publicKeyB64: base64-encoded ML-DSA-87 public key (2592 bytes decoded)
//   - message: the raw bytes that were signed
//   - signatureB64: base64-encoded ML-DSA-87 signature (4627 bytes decoded)
func VerifyMLDSA87(publicKeyB64 string, message []byte, signatureB64 string) error {
	return VerifyMLDSA87WithContext(publicKeyB64, message, nil, signatureB64)
}

// VerifyMLDSA87WithContext verifies a FIPS 204 ML-DSA-87 signature bound to a
// domain-separation context string (len <= 255 bytes).
func VerifyMLDSA87WithContext(publicKeyB64 string, message, ctx []byte, signatureB64 string) error {
	if len(ctx) > MaxContextLen {
		return fmt.Errorf("ml-dsa-87: context length %d exceeds FIPS 204 maximum of %d bytes", len(ctx), MaxContextLen)
	}

	pubKeyBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return fmt.Errorf("ml-dsa-87: invalid public key encoding: %w", err)
	}
	if len(pubKeyBytes) != mldsa87.PublicKeySize {
		return fmt.Errorf("ml-dsa-87: public key size mismatch: got %d bytes, expected %d",
			len(pubKeyBytes), mldsa87.PublicKeySize)
	}

	var pubKey mldsa87.PublicKey
	pubKey.Unpack((*[mldsa87.PublicKeySize]byte)(pubKeyBytes))

	sigBytes, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("ml-dsa-87: invalid signature encoding: %w", err)
	}
	if len(sigBytes) != mldsa87.SignatureSize {
		return fmt.Errorf("ml-dsa-87: signature size mismatch: got %d bytes, expected %d",
			len(sigBytes), mldsa87.SignatureSize)
	}

	if !mldsa87.Verify(&pubKey, message, ctx, sigBytes) {
		return errors.New("ml-dsa-87: signature verification failed — payload may have been tampered with")
	}
	return nil
}

// IsMLDSA87Available returns true because ML-DSA-87 is compiled in via CIRCL.
func IsMLDSA87Available() bool {
	return true
}

// GenerateMLDSA87Keypair generates a new ML-DSA-87 keypair (FIPS 204 Category 5).
// Public key: 2592 bytes, Private key: 4896 bytes (base64-encoded).
func GenerateMLDSA87Keypair() (pubKeyB64, privKeyB64 string, err error) {
	pubKey, privKey, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("ml-dsa-87: key generation failed: %w", err)
	}

	var pubBytes [mldsa87.PublicKeySize]byte
	var privBytes [mldsa87.PrivateKeySize]byte
	pubKey.Pack(&pubBytes)
	privKey.Pack(&privBytes)

	return base64.StdEncoding.EncodeToString(pubBytes[:]),
		base64.StdEncoding.EncodeToString(privBytes[:]),
		nil
}

// SignMLDSA87 signs a message with an ML-DSA-87 private key using an empty context.
func SignMLDSA87(privKeyB64 string, message []byte) (string, error) {
	return SignMLDSA87WithContext(privKeyB64, message, nil)
}

// SignMLDSA87WithContext signs a message with an ML-DSA-87 private key bound to
// a FIPS 204 domain-separation context string (len <= 255 bytes).
func SignMLDSA87WithContext(privKeyB64 string, message, ctx []byte) (string, error) {
	if len(ctx) > MaxContextLen {
		return "", fmt.Errorf("ml-dsa-87: context length %d exceeds FIPS 204 maximum of %d bytes", len(ctx), MaxContextLen)
	}

	privKeyBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("ml-dsa-87: invalid private key encoding: %w", err)
	}
	if len(privKeyBytes) != mldsa87.PrivateKeySize {
		return "", fmt.Errorf("ml-dsa-87: private key size mismatch: got %d bytes, expected %d",
			len(privKeyBytes), mldsa87.PrivateKeySize)
	}

	var privKey mldsa87.PrivateKey
	privKey.Unpack((*[mldsa87.PrivateKeySize]byte)(privKeyBytes))

	var sig [mldsa87.SignatureSize]byte
	if err := mldsa87.SignTo(&privKey, message, ctx, false, sig[:]); err != nil {
		return "", fmt.Errorf("ml-dsa-87: signing failed: %w", err)
	}

	return base64.StdEncoding.EncodeToString(sig[:]), nil
}

// ─── ML-DSA-65 (FIPS 204 Category 3 — Backward-Compatible) ───────────────────

// VerifyMLDSA65 verifies an ML-DSA-65 (FIPS 204) signature with an empty context.
//
// Parameters:
//   - publicKeyB64: base64-encoded ML-DSA-65 public key (1952 bytes decoded)
//   - message: the raw bytes that were signed
//   - signatureB64: base64-encoded ML-DSA-65 signature (3309 bytes decoded)
func VerifyMLDSA65(publicKeyB64 string, message []byte, signatureB64 string) error {
	return VerifyMLDSA65WithContext(publicKeyB64, message, nil, signatureB64)
}

// VerifyMLDSA65WithContext verifies a FIPS 204 ML-DSA-65 signature bound to a
// domain-separation context string (len <= 255 bytes). Domain separation prevents
// cross-protocol signature reuse across licenses, binary manifests, CIBA, and gossip.
func VerifyMLDSA65WithContext(publicKeyB64 string, message, ctx []byte, signatureB64 string) error {
	if len(ctx) > MaxContextLen {
		return fmt.Errorf("ml-dsa-65: context length %d exceeds FIPS 204 maximum of %d bytes", len(ctx), MaxContextLen)
	}

	pubKeyBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return fmt.Errorf("ml-dsa-65: invalid public key encoding: %w", err)
	}

	// ML-DSA-65 public key is exactly 1952 bytes (FIPS 204 spec)
	if len(pubKeyBytes) != mldsa65.PublicKeySize {
		return fmt.Errorf("ml-dsa-65: public key size mismatch: got %d bytes, expected %d",
			len(pubKeyBytes), mldsa65.PublicKeySize)
	}

	var pubKey mldsa65.PublicKey
	pubKey.Unpack((*[mldsa65.PublicKeySize]byte)(pubKeyBytes))

	sigBytes, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("ml-dsa-65: invalid signature encoding: %w", err)
	}

	// ML-DSA-65 signature is exactly 3309 bytes (FIPS 204 spec)
	if len(sigBytes) != mldsa65.SignatureSize {
		return fmt.Errorf("ml-dsa-65: signature size mismatch: got %d bytes, expected %d",
			len(sigBytes), mldsa65.SignatureSize)
	}

	valid := mldsa65.Verify(&pubKey, message, ctx, sigBytes)
	if !valid {
		return errors.New("ml-dsa-65: signature verification failed — payload may have been tampered with")
	}

	return nil
}

// IsMLDSA65Available returns true if ML-DSA-65 support is compiled in.
func IsMLDSA65Available() bool {
	return true
}

// GenerateMLDSA65Keypair generates a new ML-DSA-65 keypair.
// Public key: 1952 bytes, Private key: 4032 bytes (base64-encoded).
func GenerateMLDSA65Keypair() (pubKeyB64, privKeyB64 string, err error) {
	pubKey, privKey, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("ml-dsa-65: key generation failed: %w", err)
	}

	var pubBytes [mldsa65.PublicKeySize]byte
	var privBytes [mldsa65.PrivateKeySize]byte
	pubKey.Pack(&pubBytes)
	privKey.Pack(&privBytes)

	return base64.StdEncoding.EncodeToString(pubBytes[:]),
		base64.StdEncoding.EncodeToString(privBytes[:]),
		nil
}

// SignMLDSA65 signs a message with an ML-DSA-65 private key using an empty context.
func SignMLDSA65(privKeyB64 string, message []byte) (string, error) {
	return SignMLDSA65WithContext(privKeyB64, message, nil)
}

// SignMLDSA65WithContext signs a message with an ML-DSA-65 private key bound to
// a FIPS 204 domain-separation context string (len <= 255 bytes).
func SignMLDSA65WithContext(privKeyB64 string, message, ctx []byte) (string, error) {
	if len(ctx) > MaxContextLen {
		return "", fmt.Errorf("ml-dsa-65: context length %d exceeds FIPS 204 maximum of %d bytes", len(ctx), MaxContextLen)
	}

	privKeyBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("ml-dsa-65: invalid private key encoding: %w", err)
	}

	if len(privKeyBytes) != mldsa65.PrivateKeySize {
		return "", fmt.Errorf("ml-dsa-65: private key size mismatch: got %d bytes, expected %d",
			len(privKeyBytes), mldsa65.PrivateKeySize)
	}

	var privKey mldsa65.PrivateKey
	privKey.Unpack((*[mldsa65.PrivateKeySize]byte)(privKeyBytes))

	var sig [mldsa65.SignatureSize]byte
	if err := mldsa65.SignTo(&privKey, message, ctx, false, sig[:]); err != nil {
		return "", fmt.Errorf("ml-dsa-65: signing failed: %w", err)
	}

	return base64.StdEncoding.EncodeToString(sig[:]), nil
}

// ─── ML-KEM-1024 (FIPS 203 Category 5 — Default KEM) ─────────────────────────

// GenerateMLKEM1024Keypair generates a new ML-KEM-1024 keypair.
// Public key: 1568 bytes, Private key: 3168 bytes (base64-encoded).
func GenerateMLKEM1024Keypair() (pubKeyB64, privKeyB64 string, err error) {
	pk, sk, err := mlkem1024.GenerateKeyPair(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("ml-kem-1024: key generation failed: %w", err)
	}

	var pubBytes [mlkem1024.PublicKeySize]byte
	var privBytes [mlkem1024.PrivateKeySize]byte
	pk.Pack(pubBytes[:])
	sk.Pack(privBytes[:])

	return base64.StdEncoding.EncodeToString(pubBytes[:]),
		base64.StdEncoding.EncodeToString(privBytes[:]),
		nil
}

// EncapsulateMLKEM1024 encapsulates a 32-byte shared secret against a base64 ML-KEM-1024 public key.
// Returns base64 ciphertext (1568 bytes) and base64 shared secret (32 bytes).
func EncapsulateMLKEM1024(pubKeyB64 string) (ctB64, ssB64 string, err error) {
	pubBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return "", "", fmt.Errorf("ml-kem-1024: invalid public key encoding: %w", err)
	}
	if len(pubBytes) != mlkem1024.PublicKeySize {
		return "", "", fmt.Errorf("ml-kem-1024: public key size mismatch: got %d bytes, expected %d",
			len(pubBytes), mlkem1024.PublicKeySize)
	}

	var pk mlkem1024.PublicKey
	if err := pk.Unpack(pubBytes); err != nil {
		return "", "", fmt.Errorf("ml-kem-1024: invalid public key: %w", err)
	}

	var ct [mlkem1024.CiphertextSize]byte
	var ss [mlkem1024.SharedKeySize]byte
	pk.EncapsulateTo(ct[:], ss[:], nil)

	return base64.StdEncoding.EncodeToString(ct[:]),
		base64.StdEncoding.EncodeToString(ss[:]),
		nil
}

// DecapsulateMLKEM1024 decapsulates a base64 ML-KEM-1024 ciphertext using a base64 private key.
// Returns the 32-byte shared secret (base64-encoded).
func DecapsulateMLKEM1024(privKeyB64, ctB64 string) (string, error) {
	privBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("ml-kem-1024: invalid private key encoding: %w", err)
	}
	if len(privBytes) != mlkem1024.PrivateKeySize {
		return "", fmt.Errorf("ml-kem-1024: private key size mismatch: got %d bytes, expected %d",
			len(privBytes), mlkem1024.PrivateKeySize)
	}

	ctBytes, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return "", fmt.Errorf("ml-kem-1024: invalid ciphertext encoding: %w", err)
	}
	if len(ctBytes) != mlkem1024.CiphertextSize {
		return "", fmt.Errorf("ml-kem-1024: ciphertext size mismatch: got %d bytes, expected %d",
			len(ctBytes), mlkem1024.CiphertextSize)
	}

	var sk mlkem1024.PrivateKey
	if err := sk.Unpack(privBytes); err != nil {
		return "", fmt.Errorf("ml-kem-1024: invalid private key: %w", err)
	}

	var ss [mlkem1024.SharedKeySize]byte
	sk.DecapsulateTo(ss[:], ctBytes)
	return base64.StdEncoding.EncodeToString(ss[:]), nil
}

// ─── ML-KEM-768 (FIPS 203 Category 3 — Backward-Compatible KEM) ──────────────

// GenerateMLKEM768Keypair generates a new ML-KEM-768 keypair.
// Public key: 1184 bytes, Private key: 2400 bytes (base64-encoded).
func GenerateMLKEM768Keypair() (pubKeyB64, privKeyB64 string, err error) {
	pk, sk, err := mlkem768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("ml-kem-768: key generation failed: %w", err)
	}

	var pubBytes [mlkem768.PublicKeySize]byte
	var privBytes [mlkem768.PrivateKeySize]byte
	pk.Pack(pubBytes[:])
	sk.Pack(privBytes[:])

	return base64.StdEncoding.EncodeToString(pubBytes[:]),
		base64.StdEncoding.EncodeToString(privBytes[:]),
		nil
}

// EncapsulateMLKEM768 encapsulates a 32-byte shared secret against a base64 ML-KEM-768 public key.
// Returns base64 ciphertext (1088 bytes) and base64 shared secret (32 bytes).
func EncapsulateMLKEM768(pubKeyB64 string) (ctB64, ssB64 string, err error) {
	pubBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return "", "", fmt.Errorf("ml-kem-768: invalid public key encoding: %w", err)
	}
	if len(pubBytes) != mlkem768.PublicKeySize {
		return "", "", fmt.Errorf("ml-kem-768: public key size mismatch: got %d bytes, expected %d",
			len(pubBytes), mlkem768.PublicKeySize)
	}

	var pk mlkem768.PublicKey
	if err := pk.Unpack(pubBytes); err != nil {
		return "", "", fmt.Errorf("ml-kem-768: invalid public key: %w", err)
	}

	var ct [mlkem768.CiphertextSize]byte
	var ss [mlkem768.SharedKeySize]byte
	pk.EncapsulateTo(ct[:], ss[:], nil)

	return base64.StdEncoding.EncodeToString(ct[:]),
		base64.StdEncoding.EncodeToString(ss[:]),
		nil
}

// DecapsulateMLKEM768 decapsulates a base64 ML-KEM-768 ciphertext using a base64 private key.
// Returns the 32-byte shared secret (base64-encoded).
func DecapsulateMLKEM768(privKeyB64, ctB64 string) (string, error) {
	privBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("ml-kem-768: invalid private key encoding: %w", err)
	}
	if len(privBytes) != mlkem768.PrivateKeySize {
		return "", fmt.Errorf("ml-kem-768: private key size mismatch: got %d bytes, expected %d",
			len(privBytes), mlkem768.PrivateKeySize)
	}

	ctBytes, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return "", fmt.Errorf("ml-kem-768: invalid ciphertext encoding: %w", err)
	}
	if len(ctBytes) != mlkem768.CiphertextSize {
		return "", fmt.Errorf("ml-kem-768: ciphertext size mismatch: got %d bytes, expected %d",
			len(ctBytes), mlkem768.CiphertextSize)
	}

	var sk mlkem768.PrivateKey
	if err := sk.Unpack(privBytes); err != nil {
		return "", fmt.Errorf("ml-kem-768: invalid private key: %w", err)
	}

	var ss [mlkem768.SharedKeySize]byte
	sk.DecapsulateTo(ss[:], ctBytes)
	return base64.StdEncoding.EncodeToString(ss[:]), nil
}
