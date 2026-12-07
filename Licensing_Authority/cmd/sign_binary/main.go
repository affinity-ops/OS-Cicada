// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/asai/cicada/licensing/internal/crypto"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type BinaryManifest struct {
	BinaryName       string    `json:"binary_name"`
	Version          string    `json:"version"`
	BuildDate        time.Time `json:"build_date"`
	SHA256Hash       string    `json:"sha256_hash"`
	SignatureEd25519 string    `json:"sig_ed25519"`
	PqcSigAlg        string    `json:"pqc_sig_alg,omitempty"`
	SignatureMLDSA87 string    `json:"sig_mldsa87,omitempty"`
	SLHDSAAlg        string    `json:"slh_dsa_alg,omitempty"`
	SignatureSLHDSA  string    `json:"sig_slh_dsa,omitempty"`
	SignatureMLDSA65 string    `json:"sig_mldsa65,omitempty"`
}

func main() {
	fmt.Println("Cicada Licensing Authority - PQC Binary Signer")
	fmt.Println("==============================================")

	binaryPath := flag.String("binary", "", "Path to the binary file to sign")
	version := flag.String("version", "v1.0.0", "Release version of the binary")
	keysFile := flag.String("keys", "master_keys.json", "Path to the Master Keys JSON file")
	outPath := flag.String("output", ".", "Output directory for the generated manifest")
	flag.Parse()

	if *binaryPath == "" {
		log.Fatalf("ABORTING: You must provide a valid --binary flag.")
	}

	binaryName := filepath.Base(*binaryPath)

	fmt.Printf("[*] Reading binary: %s\n", *binaryPath)
	data, err := os.ReadFile(*binaryPath)
	if err != nil {
		log.Fatalf("Failed to read binary: %v", err)
	}

	hash := sha256.Sum256(data)
	hashHex := fmt.Sprintf("%x", hash)
	fmt.Printf("[*] SHA-256 Hash: %s\n", hashHex)

	fmt.Printf("[*] Loading Master Keys from %s...\n", *keysFile)
	keys, err := crypto.LoadMasterKeys(*keysFile)
	if err != nil {
		log.Fatalf("Failed to load master keys: %v", err)
	}

	edPrivBytes, err := base64.StdEncoding.DecodeString(keys.Ed25519PrivateKey)
	if err != nil || len(edPrivBytes) != ed25519.PrivateKeySize {
		log.Fatalf("Invalid ed25519 private key")
	}
	sigEd25519 := ed25519.Sign(ed25519.PrivateKey(edPrivBytes), hash[:])

	if keys.MLDSA87PrivateKey == "" && keys.MLDSA65PrivateKey == "" {
		log.Fatalf("ABORTING: master keys file has no PQC signing key")
	}

	manifest := &BinaryManifest{
		BinaryName:       binaryName,
		Version:          *version,
		BuildDate:        time.Now().UTC(),
		SHA256Hash:       hashHex,
		SignatureEd25519: base64.StdEncoding.EncodeToString(sigEd25519),
	}

	if keys.MLDSA87PrivateKey != "" {
		privBytes, err := base64.StdEncoding.DecodeString(keys.MLDSA87PrivateKey)
		if err != nil || len(privBytes) != mldsa87.PrivateKeySize {
			log.Fatalf("Invalid mldsa87 private key")
		}
		var priv mldsa87.PrivateKey
		priv.Unpack((*[mldsa87.PrivateKeySize]byte)(privBytes))
		var sig [mldsa87.SignatureSize]byte
		if err := mldsa87.SignTo(&priv, hash[:], nil, false, sig[:]); err != nil {
			log.Fatalf("Failed to sign binary with ML-DSA-87: %v", err)
		}
		manifest.PqcSigAlg = "ML-DSA-87"
		manifest.SignatureMLDSA87 = base64.StdEncoding.EncodeToString(sig[:])
	}

	if keys.SLHDSAPrivateKey != "" {
		slhAlg, slhSig, err := crypto.SignSLHDSABytes(keys.SLHDSAAlg, keys.SLHDSAPrivateKey, hash[:])
		if err != nil {
			log.Fatalf("Failed to sign binary with SLH-DSA: %v", err)
		}
		manifest.SLHDSAAlg = slhAlg
		manifest.SignatureSLHDSA = slhSig
	}

	if keys.MLDSA65PrivateKey != "" {
		mldsaPrivBytes, err := base64.StdEncoding.DecodeString(keys.MLDSA65PrivateKey)
		if err != nil || len(mldsaPrivBytes) != mldsa65.PrivateKeySize {
			log.Fatalf("Invalid mldsa65 private key")
		}
		var mldsaPriv mldsa65.PrivateKey
		mldsaPriv.Unpack((*[mldsa65.PrivateKeySize]byte)(mldsaPrivBytes))
		var sigMLDSA65 [mldsa65.SignatureSize]byte
		if err := mldsa65.SignTo(&mldsaPriv, hash[:], nil, false, sigMLDSA65[:]); err != nil {
			log.Fatalf("Failed to sign binary with ML-DSA-65: %v", err)
		}
		manifest.SignatureMLDSA65 = base64.StdEncoding.EncodeToString(sigMLDSA65[:])
		if manifest.PqcSigAlg == "" {
			manifest.PqcSigAlg = "ML-DSA-65"
		}
	}

	outputFilename := filepath.Join(*outPath, fmt.Sprintf("%s.manifest.json", binaryName))

	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		log.Fatalf("Failed to serialize signed manifest: %v", err)
	}

	if err := os.WriteFile(outputFilename, manifestData, 0644); err != nil {
		log.Fatalf("Failed to write manifest file: %v", err)
	}

	absPath, _ := filepath.Abs(outputFilename)
	fmt.Printf("[+] Success! Binary %s signed with Ed25519 + %s", binaryName, manifest.PqcSigAlg)
	if manifest.SignatureSLHDSA != "" {
		fmt.Printf(" + %s (cross-family)", manifest.SLHDSAAlg)
	}
	fmt.Printf(".\n    Manifest saved to: %s\n", absPath)
}
