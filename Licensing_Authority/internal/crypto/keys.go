// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// DefaultRootSLHDSAAlg is the FIPS 205 Category 5 parameter set used for
// cross-family Licensing Authority root signatures alongside ML-DSA-87.
const DefaultRootSLHDSAAlg = "SLH-DSA-SHA2-256s"

// MasterKeyPair holds the classical and cross-family post-quantum keys used to
// sign licenses and binary release manifests.
//
// Legacy MLDSA65 fields are retained for backward compatibility with existing
// gateways and master_keys.json vaults.
type MasterKeyPair struct {
	Ed25519PrivateKey string `json:"ed25519_private_key"`
	Ed25519PublicKey  string `json:"ed25519_public_key"`

	MLDSA87PrivateKey string `json:"mldsa87_private_key,omitempty"`
	MLDSA87PublicKey  string `json:"mldsa87_public_key,omitempty"`

	SLHDSAAlg        string `json:"slh_dsa_alg,omitempty"`
	SLHDSAPrivateKey string `json:"slh_dsa_private_key,omitempty"`
	SLHDSAPublicKey  string `json:"slh_dsa_public_key,omitempty"`

	MLDSA65PrivateKey string `json:"mldsa65_private_key,omitempty"`
	MLDSA65PublicKey  string `json:"mldsa65_public_key,omitempty"`
}

// GenerateMasterKeys generates Ed25519 (classical), ML-DSA-87 (FIPS 204 Cat 5),
// SLH-DSA-SHA2-256s (FIPS 205 Cat 5 cross-family root), and ML-DSA-65
// (backward-compatible Cat 3) key pairs as base64 strings.
func GenerateMasterKeys() (*MasterKeyPair, error) {
	// 1. Classical Ed25519
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ed25519 keygen failed: %w", err)
	}

	// 2. Primary PQC: ML-DSA-87 (FIPS 204 Category 5, CNSA 2.0)
	mldsa87Pub, mldsa87Priv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ml-dsa-87 keygen failed: %w", err)
	}
	var mldsa87PubBytes [mldsa87.PublicKeySize]byte
	var mldsa87PrivBytes [mldsa87.PrivateKeySize]byte
	mldsa87Pub.Pack(&mldsa87PubBytes)
	mldsa87Priv.Pack(&mldsa87PrivBytes)

	// 3. Cross-family root PQC: SLH-DSA-SHA2-256s (FIPS 205 Category 5)
	slhPub, slhPriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_256s)
	if err != nil {
		return nil, fmt.Errorf("slh-dsa-sha2-256s keygen failed: %w", err)
	}
	slhPubBytes, err := slhPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("slh-dsa public key marshal failed: %w", err)
	}
	slhPrivBytes, err := slhPriv.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("slh-dsa private key marshal failed: %w", err)
	}

	// 4. Backward-compatible PQC: ML-DSA-65 (FIPS 204 Category 3)
	mldsa65Pub, mldsa65Priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ml-dsa-65 keygen failed: %w", err)
	}
	var mldsa65PubBytes [mldsa65.PublicKeySize]byte
	var mldsa65PrivBytes [mldsa65.PrivateKeySize]byte
	mldsa65Pub.Pack(&mldsa65PubBytes)
	mldsa65Priv.Pack(&mldsa65PrivBytes)

	return &MasterKeyPair{
		Ed25519PrivateKey: base64.StdEncoding.EncodeToString(edPriv),
		Ed25519PublicKey:  base64.StdEncoding.EncodeToString(edPub),
		MLDSA87PrivateKey: base64.StdEncoding.EncodeToString(mldsa87PrivBytes[:]),
		MLDSA87PublicKey:  base64.StdEncoding.EncodeToString(mldsa87PubBytes[:]),
		SLHDSAAlg:         DefaultRootSLHDSAAlg,
		SLHDSAPrivateKey:  base64.StdEncoding.EncodeToString(slhPrivBytes),
		SLHDSAPublicKey:   base64.StdEncoding.EncodeToString(slhPubBytes),
		MLDSA65PrivateKey: base64.StdEncoding.EncodeToString(mldsa65PrivBytes[:]),
		MLDSA65PublicKey:  base64.StdEncoding.EncodeToString(mldsa65PubBytes[:]),
	}, nil
}

// SaveMasterKeys writes the keys to a 0600 JSON file.
func SaveMasterKeys(filepath string, kp *MasterKeyPair) error {
	data, err := json.MarshalIndent(kp, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath, data, 0600)
}

// LoadMasterKeys reads the keys from the JSON file.
func LoadMasterKeys(filepath string) (*MasterKeyPair, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}

	var kp MasterKeyPair
	if err := json.Unmarshal(data, &kp); err != nil {
		return nil, err
	}

	return &kp, nil
}
