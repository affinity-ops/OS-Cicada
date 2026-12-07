// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package gossip

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

// PeerIdentity represents a known gossip peer with classical (Ed25519) and
// crypto-agile post-quantum (ML-DSA-87 default, ML-DSA-65 backward-compatible,
// optional SLH-DSA) public keys for hybrid verification.
type PeerIdentity struct {
	NodeID     string `json:"node_id"`
	TenantID   string `json:"tenant_id"`
	Endpoint   string `json:"endpoint"`
	Ed25519Pub string `json:"ed25519_pub"`              // base64-encoded Ed25519 public key (32 bytes)
	PqcSigAlg  string `json:"pqc_sig_alg,omitempty"`    // "ML-DSA-87" (default) or "ML-DSA-65"
	MlDsa87Pub string `json:"ml_dsa87_pub,omitempty"`   // base64-encoded ML-DSA-87 public key (2592 bytes)
	SlhDsaPub  string `json:"slh_dsa_pub,omitempty"`    // base64-encoded SLH-DSA public key (optional step-up)
	MlDsa65Pub string `json:"ml_dsa65_pub,omitempty"`   // base64-encoded ML-DSA-65 public key (1952 bytes, legacy)
}

// HasPQCKey reports whether the peer has an enrolled post-quantum signature key.
func (p *PeerIdentity) HasPQCKey() bool {
	return p != nil && (p.MlDsa87Pub != "" || p.MlDsa65Pub != "")
}

// ActivePQCAlg returns the effective routine PQC signature algorithm for this peer.
func (p *PeerIdentity) ActivePQCAlg() string {
	if p == nil {
		return ""
	}
	if p.MlDsa87Pub != "" {
		return pqc.AlgMLDSA87
	}
	if p.MlDsa65Pub != "" {
		return pqc.AlgMLDSA65
	}
	return ""
}

// PeerRegistry holds known gossip peers and provides thread-safe lookup.
// Peers can be loaded from a JSON config file or dynamically added via
// the mesh directory service (Phase 4).
type PeerRegistry struct {
	mu    sync.RWMutex
	peers map[string]*PeerIdentity // keyed by NodeID
}

// NewPeerRegistry creates an empty peer registry.
func NewPeerRegistry() *PeerRegistry {
	return &PeerRegistry{
		peers: make(map[string]*PeerIdentity),
	}
}

// Lookup returns the PeerIdentity for the given node ID, or nil if unknown.
func (r *PeerRegistry) Lookup(nodeID string) *PeerIdentity {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.peers[nodeID]
}

// Register adds or updates a peer in the registry.
func (r *PeerRegistry) Register(peer *PeerIdentity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.peers[peer.NodeID] = peer
	log.Printf("[GOSSIP] Registered peer %s (tenant: %s, endpoint: %s, pqc_alg: %s)",
		peer.NodeID, peer.TenantID, peer.Endpoint, peer.ActivePQCAlg())
}

// Endpoints returns the list of all peer gossip receive URLs.
// Used by shipCompressedBatch to push gossip to all known peers.
func (r *PeerRegistry) Endpoints() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.peers))
	for _, p := range r.peers {
		if p.Endpoint != "" {
			out = append(out, p.Endpoint)
		}
	}
	return out
}

// Count returns the number of registered peers.
func (r *PeerRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.peers)
}

// LoadPeersFromConfig reads a JSON file containing an array of PeerIdentity
// objects and populates the registry. The config file path is typically
// set via CICADA_GOSSIP_PEERS_CONFIG environment variable.
func (r *PeerRegistry) LoadPeersFromConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read peer config %s: %w", path, err)
	}

	var peers []PeerIdentity
	if err := json.Unmarshal(data, &peers); err != nil {
		return fmt.Errorf("failed to parse peer config %s: %w", path, err)
	}

	for i := range peers {
		r.Register(&peers[i])
	}

	log.Printf("[GOSSIP] Loaded %d peers from config %s", len(peers), path)
	return nil
}

// ─── Crypto-Agile Dual-Signature Signing (Ed25519 + ML-DSA-87 / ML-DSA-65) ──

// SignBatch dual-signs a compressed gossip batch payload using Ed25519 and
// either ML-DSA-87 (4896B key) or ML-DSA-65 (4032B key), auto-detecting the
// ML-DSA parameter set from the decoded private key size.
func SignBatch(payload []byte, edPriv ed25519.PrivateKey, mldsaPrivB64 string) (edSigB64, mldsaSigB64 string) {
	edSigB64, _, mldsaSigB64 = SignBatchAgile(payload, edPriv, "", mldsaPrivB64)
	return edSigB64, mldsaSigB64
}

// SignBatchAgile dual-signs a compressed gossip batch payload using Ed25519
// and the specified PQC algorithm (auto-detected if pqcAlg is empty).
func SignBatchAgile(payload []byte, edPriv ed25519.PrivateKey, pqcAlg, mldsaPrivB64 string) (edSigB64, pqcAlgOut, pqcSigB64 string) {
	edSig := ed25519.Sign(edPriv, payload)
	edSigB64 = base64.StdEncoding.EncodeToString(edSig)

	if mldsaPrivB64 == "" {
		return edSigB64, "", ""
	}

	alg := pqcAlg
	if alg == "" {
		detected, err := pqc.DetectMLDSAPrivateKeyAlg(mldsaPrivB64)
		if err != nil {
			log.Printf("[GOSSIP] WARNING: could not detect ML-DSA key algorithm: %v — sending Ed25519-only", err)
			return edSigB64, "", ""
		}
		alg = detected
	}

	sig, err := pqc.SignAgile(alg, mldsaPrivB64, payload, nil)
	if err != nil {
		log.Printf("[GOSSIP] WARNING: %s signing failed: %v — batch will be sent with Ed25519-only", alg, err)
		return edSigB64, "", ""
	}
	return edSigB64, alg, sig
}

// ─── Crypto-Agile Dual-Signature Verification ───────────────────────────────

// VerifyBatchSignature verifies a gossip batch against a known peer's public keys.
//
// Verification rules:
//   - Ed25519 signature MUST always be valid (hard requirement).
//   - If peer has MlDsa87Pub registered, ML-DSA-87 signature MUST be valid.
//   - Else if peer has MlDsa65Pub registered, ML-DSA-65 signature MUST be valid
//     (and is rejected when CICADA_MIN_PQC_LEVEL=87).
//   - If peer has no PQC key registered, classical-only batches are REJECTED
//     under fail-closed pqc.EnforcePQC() (production default), and accepted
//     only when CICADA_ENFORCE_PQC=false or CICADA_DEV_MODE=true.
func VerifyBatchSignature(payload []byte, peer *PeerIdentity, edSigB64, mldsaSigB64 string) error {
	return VerifyBatchSignatureAgile(payload, peer, edSigB64, "", mldsaSigB64)
}

// VerifyBatchSignatureAgile verifies a gossip batch using explicit or peer-pinned
// PQC algorithm selection with fail-closed PQC enforcement.
func VerifyBatchSignatureAgile(payload []byte, peer *PeerIdentity, edSigB64, pqcAlg, pqcSigB64 string) error {
	// ── 1. Verify Ed25519 (always required) ──────────────────────────────
	edPubBytes, err := base64.StdEncoding.DecodeString(peer.Ed25519Pub)
	if err != nil {
		return fmt.Errorf("peer %s: invalid Ed25519 public key encoding: %w", peer.NodeID, err)
	}
	if len(edPubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("peer %s: Ed25519 public key size mismatch: got %d, expected %d",
			peer.NodeID, len(edPubBytes), ed25519.PublicKeySize)
	}

	edSigBytes, err := base64.StdEncoding.DecodeString(edSigB64)
	if err != nil {
		return fmt.Errorf("peer %s: invalid Ed25519 signature encoding: %w", peer.NodeID, err)
	}

	if !ed25519.Verify(ed25519.PublicKey(edPubBytes), payload, edSigBytes) {
		return fmt.Errorf("peer %s: Ed25519 signature verification FAILED", peer.NodeID)
	}

	// ── 2. Verify PQC signature (ML-DSA-87 preferred, ML-DSA-65 compat) ──
	if peer.MlDsa87Pub != "" {
		if pqcAlg != "" && pqcAlg != pqc.AlgMLDSA87 {
			return fmt.Errorf("peer %s: PQC algorithm downgrade rejected (peer pinned to %s, batch claimed %s)",
				peer.NodeID, pqc.AlgMLDSA87, pqcAlg)
		}
		if pqcSigB64 == "" {
			return fmt.Errorf("peer %s: peer has ML-DSA-87 key registered but batch has no ML-DSA-87 signature", peer.NodeID)
		}
		if err := pqc.VerifyAgile(pqc.AlgMLDSA87, peer.MlDsa87Pub, payload, nil, pqcSigB64); err != nil {
			return fmt.Errorf("peer %s: ML-DSA-87 verification FAILED: %w", peer.NodeID, err)
		}
		return nil
	}

	if peer.MlDsa65Pub != "" {
		if pqcSigB64 == "" {
			return fmt.Errorf("peer %s: peer has PQC key registered but batch has no ML-DSA-65 signature", peer.NodeID)
		}
		if err := pqc.VerifyAgile(pqc.AlgMLDSA65, peer.MlDsa65Pub, payload, nil, pqcSigB64); err != nil {
			return fmt.Errorf("peer %s: ML-DSA-65 verification FAILED: %w", peer.NodeID, err)
		}
		return nil
	}

	if pqc.EnforcePQC() {
		return fmt.Errorf("peer %s: classical-only gossip batch rejected under fail-closed PQC enforcement", peer.NodeID)
	}

	return nil
}
