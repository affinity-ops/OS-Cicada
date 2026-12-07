// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// Mesh Directory — Standalone P2P Mesh Discovery & Threat Intelligence Relay
//
// This is the commercial enabler for the Cicada sovereign mesh. It runs as a
// lightweight standalone service (separate from the Sentry Gateway) and provides:
//
//  1. Node Registration — gateways register with their Ed25519 + ML-DSA-65 public keys
//  2. Peer Discovery — gateways query for other enrolled peers
//  3. Threat Intel Relay — anonymised threat signals are aggregated and redistributed
//  4. License Validation — only nodes with valid licenses can join the mesh
//
// What it does NOT do:
//   - Store or relay operational gossip (quarantine/release state)
//   - Access any tenant's data, agents, or credentials
//   - Require access to any gateway's database
//
// Architecture:
//
//	Company A Gateway ──heartbeat──► Mesh Directory ◄──heartbeat── Company B Gateway
//	                                       │
//	                   ┌───────────────────┴───────────────────┐
//	                   ▼                                       ▼
//	          Peer Registry                           Threat Intel Relay
//	     (who's in the mesh)                    (aggregate + redistribute)
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// ─── Data Types ─────────────────────────────────────────────────────────────

// MeshNode represents a registered gateway node in the mesh.
type MeshNode struct {
	NodeID       string    `json:"node_id"`
	TenantID     string    `json:"tenant_id"`
	Endpoint     string    `json:"endpoint"`                // Gossip receive URL
	Ed25519Pub   string    `json:"ed25519_pub"`             // Base64 Ed25519 public key
	PqcSigAlg    string    `json:"pqc_sig_alg,omitempty"`   // "ML-DSA-87" (default) or "ML-DSA-65"
	MlDsa87Pub   string    `json:"ml_dsa87_pub,omitempty"`  // Base64 ML-DSA-87 public key (2592B)
	SlhDsaPub    string    `json:"slh_dsa_pub,omitempty"`   // Base64 SLH-DSA public key (32B or 64B)
	MlDsa65Pub   string    `json:"ml_dsa65_pub,omitempty"`  // Base64 ML-DSA-65 public key (1952B, legacy)
	LicenseTier  string    `json:"license_tier"`            // "starter", "professional", "enterprise"
	Version      string    `json:"version"`                 // Gateway version string
	Region       string    `json:"region,omitempty"`        // Optional region hint
	RegisteredAt time.Time `json:"registered_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	MeshEnabled  bool      `json:"mesh_enabled"`            // Whether this node opts in to threat sharing
}

// ThreatSignal is the anonymised threat intelligence signal relayed through the directory.
// This is the same structure as internal/threatintel.ThreatSignal in the gateway.
type ThreatSignal struct {
	SignalID    string `json:"signal_id"`
	Category   string `json:"category"`
	Fingerprint string `json:"fingerprint"`
	Severity   string `json:"severity"`
	Timestamp  int64  `json:"timestamp"`
	TTL        int64  `json:"ttl"`
	RelayedAt  int64  `json:"relayed_at,omitempty"` // When the directory received this signal
}

// RegisterRequest is the payload for POST /v1/mesh/register.
type RegisterRequest struct {
	NodeID      string `json:"node_id"`
	TenantID    string `json:"tenant_id"`
	Endpoint    string `json:"endpoint"`
	Ed25519Pub  string `json:"ed25519_pub"`
	PqcSigAlg   string `json:"pqc_sig_alg,omitempty"`
	MlDsa87Pub  string `json:"ml_dsa87_pub,omitempty"`
	SlhDsaPub   string `json:"slh_dsa_pub,omitempty"`
	MlDsa65Pub  string `json:"ml_dsa65_pub,omitempty"`
	LicenseTier string `json:"license_tier"`
	Version     string `json:"version"`
	Region      string `json:"region,omitempty"`
	MeshEnabled bool   `json:"mesh_enabled"`
}

// ─── In-Memory Registry ─────────────────────────────────────────────────────
// For MVP, the peer registry and threat intel buffer are in-memory.
// Production will use PostgreSQL (schema provided in schema.sql).

type Registry struct {
	mu    sync.RWMutex
	nodes map[string]*MeshNode // keyed by NodeID
}

func NewRegistry() *Registry {
	return &Registry{
		nodes: make(map[string]*MeshNode),
	}
}

func (r *Registry) Register(node *MeshNode) {
	r.mu.Lock()
	defer r.mu.Unlock()
	node.RegisteredAt = time.Now()
	node.LastSeenAt = time.Now()
	r.nodes[node.NodeID] = node
}

// errIdentityMismatch is returned when a node_id is re-registered with a
// different Ed25519 key (identity hijack attempt).
var errIdentityMismatch = fmt.Errorf("node_id is already registered with a different ed25519_pub")

// RegisterPinned registers a node but refuses to replace the public key of an
// already-registered node_id (identity pinning). Re-registration with the SAME
// key refreshes the record and preserves the original RegisteredAt.
func (r *Registry) RegisterPinned(node *MeshNode) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if existing, ok := r.nodes[node.NodeID]; ok {
		if existing.Ed25519Pub != node.Ed25519Pub {
			return errIdentityMismatch
		}
		node.RegisteredAt = existing.RegisteredAt
	} else {
		node.RegisteredAt = now
	}
	node.LastSeenAt = now
	r.nodes[node.NodeID] = node
	return nil
}

func (r *Registry) Heartbeat(nodeID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n, ok := r.nodes[nodeID]; ok {
		n.LastSeenAt = time.Now()
	}
}

func (r *Registry) Get(nodeID string) *MeshNode {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n, ok := r.nodes[nodeID]; ok {
		cp := *n
		return &cp
	}
	return nil
}

// ActivePeers returns all nodes seen within the staleness threshold.
// Excludes the requesting node (callerNodeID).
func (r *Registry) ActivePeers(callerNodeID string, staleness time.Duration) []MeshNode {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cutoff := time.Now().Add(-staleness)
	var peers []MeshNode
	for _, n := range r.nodes {
		if n.NodeID == callerNodeID {
			continue
		}
		if n.LastSeenAt.Before(cutoff) {
			continue
		}
		peers = append(peers, *n)
	}
	return peers
}

func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.nodes)
}

// ─── Threat Intel Buffer ────────────────────────────────────────────────────

type IntelBuffer struct {
	mu      sync.RWMutex
	signals []ThreatSignal
	maxSize int
}

func NewIntelBuffer(maxSize int) *IntelBuffer {
	return &IntelBuffer{
		signals: make([]ThreatSignal, 0, maxSize),
		maxSize: maxSize,
	}
}

func (b *IntelBuffer) Add(signal ThreatSignal) {
	b.mu.Lock()
	defer b.mu.Unlock()
	signal.RelayedAt = time.Now().UnixNano()

	// Dedup by fingerprint
	for i, existing := range b.signals {
		if existing.Fingerprint == signal.Fingerprint {
			// Update if newer
			if signal.Timestamp > existing.Timestamp {
				b.signals[i] = signal
			}
			return
		}
	}

	// Ring buffer eviction
	if len(b.signals) >= b.maxSize {
		b.signals = b.signals[1:]
	}
	b.signals = append(b.signals, signal)
}

// Since returns all signals received after the given timestamp (Unix nanos).
func (b *IntelBuffer) Since(afterTimestamp int64) []ThreatSignal {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var result []ThreatSignal
	for _, s := range b.signals {
		if s.RelayedAt > afterTimestamp {
			result = append(result, s)
		}
	}
	return result
}

func (b *IntelBuffer) Count() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.signals)
}

// ─── HTTP Handlers ──────────────────────────────────────────────────────────

const (
	maxBodyBytes      = 1 << 20 // 1 MiB cap for every request body
	maxSignalsPerPost = 500
	maxSignalTTL      = int64(7 * 24 * time.Hour)
	peerSigSkew       = 60 * time.Second
)

var (
	idRe          = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	tokenRe       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	fingerprintRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	allowedTiers  = map[string]bool{"": true, "starter": true, "professional": true, "enterprise": true}
	allowedSev    = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
)

const (
	ed25519PubLen    = 32
	mlDsa65PubLen    = 1952
	mlDsa87PubLen    = 2592
	slhDsa128PubLen  = 32
	slhDsa256PubLen  = 64
)

type Server struct {
	registry *Registry
	intel    *IntelBuffer

	// internalKey is the shared secret presented in X-Gateway-Secret
	// (GATEWAY_INTERNAL_KEY, falling back to CICADA_INTERNAL_KEY).
	internalKey string
	// devMode (CICADA_DEV_MODE=true) is the ONLY way to run the write/read
	// endpoints without a configured internalKey.
	devMode bool
	// allowInsecureEndpoints permits http:// gossip endpoints (dev mode only).
	allowInsecureEndpoints bool
}

func NewServer() *Server {
	key := os.Getenv("GATEWAY_INTERNAL_KEY")
	if key == "" {
		key = os.Getenv("CICADA_INTERNAL_KEY")
	}
	dev := os.Getenv("CICADA_DEV_MODE") == "true"
	return &Server{
		registry:               NewRegistry(),
		intel:                  NewIntelBuffer(10000), // Buffer up to 10k signals
		internalKey:            key,
		devMode:                dev,
		allowInsecureEndpoints: dev,
	}
}

// ─── Authentication ─────────────────────────────────────────────────────────

func secretsEqual(provided, expected string) bool {
	a := sha256.Sum256([]byte(provided))
	b := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// peerSignatureMessage is the canonical string a registered peer signs with
// its Ed25519 key: METHOD \n PATH \n UNIX_TIMESTAMP \n SHA256_HEX(body).
func peerSignatureMessage(method, path, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(method + "\n" + path + "\n" + timestamp + "\n" + hex.EncodeToString(sum[:]))
}

// verifyPeerSignature checks X-Gateway-ID / X-Mesh-Timestamp / X-Mesh-Signature
// against the Ed25519 key the node registered with. Returns the body (restored
// onto r.Body) on success.
func (s *Server) verifyPeerSignature(r *http.Request) bool {
	nodeID := r.Header.Get("X-Gateway-ID")
	tsRaw := r.Header.Get("X-Mesh-Timestamp")
	sigRaw := r.Header.Get("X-Mesh-Signature")
	if nodeID == "" || tsRaw == "" || sigRaw == "" {
		return false
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return false
	}
	skew := time.Since(time.Unix(ts, 0))
	if skew < -peerSigSkew || skew > peerSigSkew {
		return false
	}
	node := s.registry.Get(nodeID)
	if node == nil {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(node.Ed25519Pub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigRaw)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}

	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBodyBytes))
		if err != nil {
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return ed25519.Verify(ed25519.PublicKey(pub), peerSignatureMessage(r.Method, r.URL.Path, tsRaw, body), sig)
}

// protect wraps a handler with authentication.
//
//   - A valid X-Gateway-Secret (== internal key, constant-time) always passes.
//   - If allowPeerSig, a valid Ed25519 peer signature from a REGISTERED node
//     also passes (never for registration itself — that is how keys enrol).
//   - With no internal key configured the service fails CLOSED (503) unless
//     CICADA_DEV_MODE=true was set explicitly.
func (s *Server) protect(h http.HandlerFunc, allowPeerSig bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.internalKey != "" {
			if provided := r.Header.Get("X-Gateway-Secret"); provided != "" && secretsEqual(provided, s.internalKey) {
				h(w, r)
				return
			}
		}
		if allowPeerSig && s.verifyPeerSignature(r) {
			h(w, r)
			return
		}
		if s.internalKey == "" {
			if s.devMode {
				h(w, r)
				return
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mesh directory auth not configured"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	}
}

// routes registers every endpoint. /v1/mesh/health is the only open route.
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/mesh/register", s.protect(s.handleRegister, false))
	mux.HandleFunc("/v1/mesh/heartbeat", s.protect(s.handleHeartbeat, true))
	mux.HandleFunc("/v1/mesh/peers", s.protect(s.handlePeers, true))
	mux.HandleFunc("/v1/mesh/intel", s.protect(s.handleIntelReceive, true))
	mux.HandleFunc("/v1/mesh/intel/feed", s.protect(s.handleIntelFeed, true))
	mux.HandleFunc("/v1/mesh/health", s.handleHealth)
	return mux
}

// ─── Input validation ───────────────────────────────────────────────────────

func validateRegisterRequest(req *RegisterRequest, allowInsecure bool) error {
	if !idRe.MatchString(req.NodeID) {
		return fmt.Errorf("node_id must match %s", idRe.String())
	}
	if !idRe.MatchString(req.TenantID) {
		return fmt.Errorf("tenant_id must match %s", idRe.String())
	}
	pub, err := base64.StdEncoding.DecodeString(req.Ed25519Pub)
	if err != nil || len(pub) != ed25519PubLen {
		return fmt.Errorf("ed25519_pub must be base64 of exactly %d bytes", ed25519PubLen)
	}
	if req.MlDsa87Pub != "" {
		mp, err := base64.StdEncoding.DecodeString(req.MlDsa87Pub)
		if err != nil || len(mp) != mlDsa87PubLen {
			return fmt.Errorf("ml_dsa87_pub must be base64 of exactly %d bytes", mlDsa87PubLen)
		}
	}
	if req.SlhDsaPub != "" {
		sp, err := base64.StdEncoding.DecodeString(req.SlhDsaPub)
		if err != nil || (len(sp) != slhDsa128PubLen && len(sp) != slhDsa256PubLen) {
			return fmt.Errorf("slh_dsa_pub must be base64 of %d or %d bytes", slhDsa128PubLen, slhDsa256PubLen)
		}
	}
	if req.MlDsa65Pub != "" {
		mp, err := base64.StdEncoding.DecodeString(req.MlDsa65Pub)
		if err != nil || len(mp) != mlDsa65PubLen {
			return fmt.Errorf("ml_dsa65_pub must be base64 of exactly %d bytes", mlDsa65PubLen)
		}
	}
	if req.PqcSigAlg != "" && req.PqcSigAlg != "ML-DSA-87" && req.PqcSigAlg != "ML-DSA-65" {
		return fmt.Errorf("pqc_sig_alg must be ML-DSA-87 or ML-DSA-65")
	}
	if !allowedTiers[req.LicenseTier] {
		return fmt.Errorf("license_tier must be one of starter, professional, enterprise")
	}
	if req.Version != "" && !tokenRe.MatchString(req.Version) {
		return fmt.Errorf("version contains invalid characters")
	}
	if req.Region != "" && !tokenRe.MatchString(req.Region) {
		return fmt.Errorf("region contains invalid characters")
	}
	if req.Endpoint != "" {
		u, err := url.Parse(req.Endpoint)
		if err != nil || u.Host == "" || u.User != nil {
			return fmt.Errorf("endpoint must be an absolute URL")
		}
		if u.Scheme != "https" && !(allowInsecure && u.Scheme == "http") {
			return fmt.Errorf("endpoint must use https")
		}
		if len(req.Endpoint) > 512 {
			return fmt.Errorf("endpoint too long")
		}
	}
	return nil
}

func validateSignal(sig *ThreatSignal) error {
	if sig.SignalID != "" && !idRe.MatchString(sig.SignalID) {
		return fmt.Errorf("invalid signal_id")
	}
	if !tokenRe.MatchString(sig.Category) {
		return fmt.Errorf("invalid category")
	}
	if !fingerprintRe.MatchString(sig.Fingerprint) {
		return fmt.Errorf("fingerprint must be 64 hex characters")
	}
	if !allowedSev[sig.Severity] {
		return fmt.Errorf("severity must be low, medium, high or critical")
	}
	if sig.Timestamp <= 0 {
		return fmt.Errorf("timestamp must be positive")
	}
	if sig.TTL < 0 || sig.TTL > maxSignalTTL {
		return fmt.Errorf("ttl out of range")
	}
	return nil
}

// POST /v1/mesh/register — Node registration
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	var req RegisterRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	// Validate required fields
	if req.NodeID == "" || req.TenantID == "" || req.Ed25519Pub == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node_id, tenant_id, and ed25519_pub are required"})
		return
	}
	if err := validateRegisterRequest(&req, s.allowInsecureEndpoints); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	pqcAlg := req.PqcSigAlg
	if pqcAlg == "" {
		if req.MlDsa87Pub != "" {
			pqcAlg = "ML-DSA-87"
		} else if req.MlDsa65Pub != "" {
			pqcAlg = "ML-DSA-65"
		}
	}

	node := &MeshNode{
		NodeID:      req.NodeID,
		TenantID:    req.TenantID,
		Endpoint:    req.Endpoint,
		Ed25519Pub:  req.Ed25519Pub,
		PqcSigAlg:   pqcAlg,
		MlDsa87Pub:  req.MlDsa87Pub,
		SlhDsaPub:   req.SlhDsaPub,
		MlDsa65Pub:  req.MlDsa65Pub,
		LicenseTier: req.LicenseTier,
		Version:     req.Version,
		Region:      req.Region,
		MeshEnabled: req.MeshEnabled,
	}

	if err := s.registry.RegisterPinned(node); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	log.Printf("[MESH] Registered node %s (tenant: %s, tier: %s, pqc_alg: %s, mesh: %v)",
		req.NodeID, req.TenantID, req.LicenseTier, pqcAlg, req.MeshEnabled)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":     "registered",
		"node_id":    req.NodeID,
		"mesh_peers": s.registry.Count() - 1,
	})
}

// POST /v1/mesh/heartbeat — Extended heartbeat with mesh enrollment
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	nodeID := r.Header.Get("X-Gateway-ID")
	if nodeID == "" {
		// Try to extract from body
		var body struct {
			GatewayID string `json:"gateway_id"`
		}
		if r.Body != nil {
			json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&body)
		}
		nodeID = body.GatewayID
	}

	if nodeID == "" || !idRe.MatchString(nodeID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid X-Gateway-ID or gateway_id required"})
		return
	}
	if s.registry.Get(nodeID) == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not registered"})
		return
	}
	s.registry.Heartbeat(nodeID)

	// Return peer list and pending threat intel as directives
	peers := s.registry.ActivePeers(nodeID, 24*time.Hour)
	recentIntel := s.intel.Since(time.Now().Add(-1 * time.Hour).UnixNano())

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"directives": map[string]interface{}{
			"mesh_peers":     peers,
			"threat_signals": recentIntel,
		},
	})
}

// GET /v1/mesh/peers — Peer discovery
func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}

	callerID := r.Header.Get("X-Gateway-ID")
	if callerID != "" && !idRe.MatchString(callerID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid X-Gateway-ID"})
		return
	}
	peers := s.registry.ActivePeers(callerID, 24*time.Hour)

	// Strip private fields — only return what's needed for peer-to-peer gossip
	type PeerInfo struct {
		NodeID     string `json:"node_id"`
		TenantID   string `json:"tenant_id"`
		Endpoint   string `json:"endpoint"`
		Ed25519Pub string `json:"ed25519_pub"`
		PqcSigAlg  string `json:"pqc_sig_alg,omitempty"`
		MlDsa87Pub string `json:"ml_dsa87_pub,omitempty"`
		SlhDsaPub  string `json:"slh_dsa_pub,omitempty"`
		MlDsa65Pub string `json:"ml_dsa65_pub,omitempty"`
		Region     string `json:"region,omitempty"`
	}

	peerInfos := make([]PeerInfo, len(peers))
	for i, p := range peers {
		peerInfos[i] = PeerInfo{
			NodeID:     p.NodeID,
			TenantID:   p.TenantID,
			Endpoint:   p.Endpoint,
			Ed25519Pub: p.Ed25519Pub,
			PqcSigAlg:  p.PqcSigAlg,
			MlDsa87Pub: p.MlDsa87Pub,
			SlhDsaPub:  p.SlhDsaPub,
			MlDsa65Pub: p.MlDsa65Pub,
			Region:     p.Region,
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"peers": peerInfos,
		"count": len(peerInfos),
	})
}

// POST /v1/mesh/intel — Receive anonymised threat signals
func (s *Server) handleIntelReceive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
		return
	}

	// Accept an array or a single object. (The body can only be read once, so
	// parse from the buffered bytes.)
	var signals []ThreatSignal
	if err := json.Unmarshal(raw, &signals); err != nil {
		var single ThreatSignal
		if err2 := json.Unmarshal(raw, &single); err2 != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON — expected array or single ThreatSignal"})
			return
		}
		signals = []ThreatSignal{single}
	}

	if len(signals) == 0 || len(signals) > maxSignalsPerPost {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("between 1 and %d signals required", maxSignalsPerPost)})
		return
	}
	for i := range signals {
		if err := validateSignal(&signals[i]); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("signal %d: %v", i, err)})
			return
		}
	}

	for _, sig := range signals {
		s.intel.Add(sig)
	}

	log.Printf("[MESH-INTEL] Received %d threat signals (buffer: %d)", len(signals), s.intel.Count())

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"accepted":     len(signals),
		"buffer_count": s.intel.Count(),
	})
}

// GET /v1/mesh/intel/feed — Poll for aggregated threat signals
func (s *Server) handleIntelFeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}

	// Default: last hour of signals
	since := time.Now().Add(-1 * time.Hour).UnixNano()
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "since must be a non-negative integer (unix nanos)"})
			return
		}
		since = parsed
	}

	signals := s.intel.Since(since)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"signals": signals,
		"count":   len(signals),
	})
}

// GET /v1/mesh/health — Health check
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":           "healthy",
		"registered_nodes": s.registry.Count(),
		"intel_buffer":     s.intel.Count(),
		"uptime":           "running",
	})
}

// ─── Utilities ──────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// ─── Main ───────────────────────────────────────────────────────────────────

func main() {
	port := os.Getenv("MESH_DIRECTORY_PORT")
	if port == "" {
		port = "9090"
	}

	srv := NewServer()
	if srv.internalKey == "" && !srv.devMode {
		log.Printf("[MESH] WARNING: GATEWAY_INTERNAL_KEY is not set and CICADA_DEV_MODE is not 'true' — " +
			"all register/heartbeat/peers/intel endpoints will reject requests (fail closed)")
	}

	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("[MESH] Shutting down gracefully...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpServer.Shutdown(ctx)
	}()

	log.Printf("[MESH] ══════════════════════════════════════════════════════════════")
	log.Printf("[MESH] Cicada Mesh Directory starting on :%s", port)
	log.Printf("[MESH]   POST /v1/mesh/register    — Node registration (X-Gateway-Secret)")
	log.Printf("[MESH]   POST /v1/mesh/heartbeat   — Extended heartbeat (secret or peer signature)")
	log.Printf("[MESH]   GET  /v1/mesh/peers        — Peer discovery (secret or peer signature)")
	log.Printf("[MESH]   POST /v1/mesh/intel        — Threat signal ingestion (secret or peer signature)")
	log.Printf("[MESH]   GET  /v1/mesh/intel/feed   — Threat signal feed (secret or peer signature)")
	log.Printf("[MESH]   GET  /v1/mesh/health       — Health check (open)")
	log.Printf("[MESH] ══════════════════════════════════════════════════════════════")

	if err := httpServer.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf("[MESH] FATAL: %v", err)
	}
}
