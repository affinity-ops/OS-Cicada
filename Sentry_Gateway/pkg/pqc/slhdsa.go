// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package pqc

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// SLH-DSA (NIST FIPS 205) exact parameter sizes in bytes.
const (
	SLHDSASHA2128fPublicKeySize  = 32
	SLHDSASHA2128fPrivateKeySize = 64
	SLHDSASHA2128fSignatureSize  = 17088

	SLHDSASHA2128sPublicKeySize  = 32
	SLHDSASHA2128sPrivateKeySize = 64
	SLHDSASHA2128sSignatureSize  = 7856

	SLHDSASHA2256sPublicKeySize  = 64
	SLHDSASHA2256sPrivateKeySize = 128
	SLHDSASHA2256sSignatureSize  = 29792
)

type slhParamSpec struct {
	id       slhdsa.ID
	pubSize  int
	privSize int
	sigSize  int
}

func resolveSLHDSASpec(alg string) (slhParamSpec, error) {
	switch alg {
	case AlgSLHDSASHA2128f:
		return slhParamSpec{
			id:       slhdsa.SHA2_128f,
			pubSize:  SLHDSASHA2128fPublicKeySize,
			privSize: SLHDSASHA2128fPrivateKeySize,
			sigSize:  SLHDSASHA2128fSignatureSize,
		}, nil
	case AlgSLHDSASHA2128s:
		return slhParamSpec{
			id:       slhdsa.SHA2_128s,
			pubSize:  SLHDSASHA2128sPublicKeySize,
			privSize: SLHDSASHA2128sPrivateKeySize,
			sigSize:  SLHDSASHA2128sSignatureSize,
		}, nil
	case AlgSLHDSASHA2256s:
		return slhParamSpec{
			id:       slhdsa.SHA2_256s,
			pubSize:  SLHDSASHA2256sPublicKeySize,
			privSize: SLHDSASHA2256sPrivateKeySize,
			sigSize:  SLHDSASHA2256sSignatureSize,
		}, nil
	default:
		return slhParamSpec{}, fmt.Errorf("slh-dsa: unsupported parameter set %q", alg)
	}
}

// IsSLHDSAAvailable returns true because FIPS 205 SLH-DSA is compiled in via CIRCL.
func IsSLHDSAAvailable() bool {
	return true
}

// GenerateSLHDSAKeypair generates an SLH-DSA (FIPS 205) keypair for the given
// parameter set (e.g., AlgSLHDSASHA2128f, AlgSLHDSASHA2128s, AlgSLHDSASHA2256s).
// Returns base64-encoded public and private keys.
func GenerateSLHDSAKeypair(alg string) (pubKeyB64, privKeyB64 string, err error) {
	spec, err := resolveSLHDSASpec(alg)
	if err != nil {
		return "", "", err
	}

	pub, priv, err := slhdsa.GenerateKey(rand.Reader, spec.id)
	if err != nil {
		return "", "", fmt.Errorf("%s: key generation failed: %w", alg, err)
	}

	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return "", "", fmt.Errorf("%s: public key marshal failed: %w", alg, err)
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return "", "", fmt.Errorf("%s: private key marshal failed: %w", alg, err)
	}

	return base64.StdEncoding.EncodeToString(pubBytes),
		base64.StdEncoding.EncodeToString(privBytes),
		nil
}

// SignSLHDSA signs a message with an SLH-DSA private key using an empty context
// (matching pure FIPS 205 liboqs OQS_SIG_alg_slh_dsa_pure_*).
func SignSLHDSA(alg, privKeyB64 string, message []byte) (string, error) {
	return SignSLHDSAWithContext(alg, privKeyB64, message, nil)
}

// SignSLHDSAWithContext signs a message with an SLH-DSA private key bound to a
// FIPS 205 domain-separation context string (len <= 255 bytes).
func SignSLHDSAWithContext(alg, privKeyB64 string, message, ctx []byte) (string, error) {
	if len(ctx) > MaxContextLen {
		return "", fmt.Errorf("%s: context length %d exceeds FIPS 205 maximum of %d bytes", alg, len(ctx), MaxContextLen)
	}

	spec, err := resolveSLHDSASpec(alg)
	if err != nil {
		return "", err
	}

	privBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("%s: invalid private key encoding: %w", alg, err)
	}
	if len(privBytes) != spec.privSize {
		return "", fmt.Errorf("%s: private key size mismatch: got %d bytes, expected %d",
			alg, len(privBytes), spec.privSize)
	}

	priv := slhdsa.PrivateKey{ID: spec.id}
	if err := priv.UnmarshalBinary(privBytes); err != nil {
		return "", fmt.Errorf("%s: failed to unpack private key: %w", alg, err)
	}

	sig, err := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(message), ctx)
	if err != nil {
		return "", fmt.Errorf("%s: signing failed: %w", alg, err)
	}
	if len(sig) != spec.sigSize {
		return "", fmt.Errorf("%s: unexpected signature length %d (expected %d)", alg, len(sig), spec.sigSize)
	}

	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifySLHDSA verifies a pure FIPS 205 SLH-DSA signature with an empty context.
func VerifySLHDSA(alg, publicKeyB64 string, message []byte, signatureB64 string) error {
	return VerifySLHDSAWithContext(alg, publicKeyB64, message, nil, signatureB64)
}

// VerifySLHDSAWithContext verifies a FIPS 205 SLH-DSA signature bound to a
// domain-separation context string (len <= 255 bytes).
func VerifySLHDSAWithContext(alg, publicKeyB64 string, message, ctx []byte, signatureB64 string) error {
	if len(ctx) > MaxContextLen {
		return fmt.Errorf("%s: context length %d exceeds FIPS 205 maximum of %d bytes", alg, len(ctx), MaxContextLen)
	}

	spec, err := resolveSLHDSASpec(alg)
	if err != nil {
		return err
	}

	pubBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return fmt.Errorf("%s: invalid public key encoding: %w", alg, err)
	}
	if len(pubBytes) != spec.pubSize {
		return fmt.Errorf("%s: public key size mismatch: got %d bytes, expected %d",
			alg, len(pubBytes), spec.pubSize)
	}

	pub := slhdsa.PublicKey{ID: spec.id}
	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		return fmt.Errorf("%s: failed to unpack public key: %w", alg, err)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("%s: invalid signature encoding: %w", alg, err)
	}
	if len(sigBytes) != spec.sigSize {
		return fmt.Errorf("%s: signature size mismatch: got %d bytes, expected %d",
			alg, len(sigBytes), spec.sigSize)
	}

	if !slhdsa.Verify(&pub, slhdsa.NewMessage(message), sigBytes, ctx) {
		return errors.New(alg + ": signature verification failed — payload may have been tampered with")
	}
	return nil
}

// ValidateSLHDSAPublicKey validates that publicKeyB64 is a well-formed SLH-DSA
// public key of exact byte length for the specified parameter set.
func ValidateSLHDSAPublicKey(alg, publicKeyB64 string) error {
	spec, err := resolveSLHDSASpec(alg)
	if err != nil {
		return err
	}
	pubBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return fmt.Errorf("%s: invalid public key encoding: %w", alg, err)
	}
	if len(pubBytes) != spec.pubSize {
		return fmt.Errorf("%s: public key size mismatch: got %d bytes, expected %d",
			alg, len(pubBytes), spec.pubSize)
	}
	pub := slhdsa.PublicKey{ID: spec.id}
	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		return fmt.Errorf("%s: failed to unpack public key: %w", alg, err)
	}
	return nil
}
