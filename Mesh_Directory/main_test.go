// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNodeRegistration(t *testing.T) {
	srv := NewServer()

	body, _ := json.Marshal(RegisterRequest{
		NodeID:      "sentry-acme-01",
		TenantID:    "tenant-acme",
		Endpoint:    "https://sentry.acme.internal:8080",
		Ed25519Pub:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		MlDsa65Pub:  base64.StdEncoding.EncodeToString(make([]byte, 1952)),
		LicenseTier: "professional",
		Version:     "1.0.0",
		MeshEnabled: true,
	})

	req := httptest.NewRequest("POST", "/v1/mesh/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	srv.handleRegister(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp["status"] != "registered" {
		t.Errorf("Expected status 'registered', got %v", resp["status"])
	}
	if resp["node_id"] != "sentry-acme-01" {
		t.Errorf("Expected node_id 'sentry-acme-01', got %v", resp["node_id"])
	}

	if srv.registry.Count() != 1 {
		t.Errorf("Expected 1 registered node, got %d", srv.registry.Count())
	}
}

func TestRegistrationMissingFields(t *testing.T) {
	srv := NewServer()

	// Missing ed25519_pub
	body, _ := json.Marshal(RegisterRequest{
		NodeID:   "node-1",
		TenantID: "tenant-1",
	})

	req := httptest.NewRequest("POST", "/v1/mesh/register", bytes.NewReader(body))
	rr := httptest.NewRecorder()

	srv.handleRegister(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for missing fields, got %d", rr.Code)
	}
}

func TestPeerDiscovery(t *testing.T) {
	srv := NewServer()

	// Register two nodes
	for _, nodeID := range []string{"node-a", "node-b"} {
		srv.registry.Register(&MeshNode{
			NodeID:     nodeID,
			TenantID:   "tenant-" + nodeID,
			Endpoint:   "https://" + nodeID + ":8080",
			Ed25519Pub: "key-" + nodeID,
			MeshEnabled: true,
		})
	}

	// Query peers as node-a — should only see node-b
	req := httptest.NewRequest("GET", "/v1/mesh/peers", nil)
	req.Header.Set("X-Gateway-ID", "node-a")
	rr := httptest.NewRecorder()

	srv.handlePeers(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var resp struct {
		Peers []struct {
			NodeID string `json:"node_id"`
		} `json:"peers"`
		Count int `json:"count"`
	}
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Count != 1 {
		t.Errorf("Expected 1 peer (not self), got %d", resp.Count)
	}
	if len(resp.Peers) > 0 && resp.Peers[0].NodeID != "node-b" {
		t.Errorf("Expected peer node-b, got %s", resp.Peers[0].NodeID)
	}
}

func TestPeerStalenessEviction(t *testing.T) {
	srv := NewServer()

	// Register a stale node (last seen 48 hours ago)
	staleNode := &MeshNode{
		NodeID:     "stale-node",
		TenantID:   "tenant-stale",
		Ed25519Pub: "stale-key",
		MeshEnabled: true,
	}
	srv.registry.Register(staleNode)

	// Manually backdate LastSeenAt
	srv.registry.mu.Lock()
	srv.registry.nodes["stale-node"].LastSeenAt = time.Now().Add(-48 * time.Hour)
	srv.registry.mu.Unlock()

	// Register a fresh node
	srv.registry.Register(&MeshNode{
		NodeID:     "fresh-node",
		TenantID:   "tenant-fresh",
		Ed25519Pub: "fresh-key",
		MeshEnabled: true,
	})

	// Query peers — stale node should be excluded
	peers := srv.registry.ActivePeers("", 24*time.Hour)
	if len(peers) != 1 {
		t.Errorf("Expected 1 active peer (stale excluded), got %d", len(peers))
	}
	if len(peers) > 0 && peers[0].NodeID != "fresh-node" {
		t.Errorf("Expected fresh-node, got %s", peers[0].NodeID)
	}
}

func TestThreatIntelRelay(t *testing.T) {
	srv := NewServer()

	signals := []ThreatSignal{
		{
			SignalID:    "sig-1",
			Category:   "prompt_injection",
			Fingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Severity:   "critical",
			Timestamp:  time.Now().UnixNano(),
			TTL:        int64(24 * time.Hour),
		},
		{
			SignalID:    "sig-2",
			Category:   "exfiltration",
			Fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Severity:   "high",
			Timestamp:  time.Now().UnixNano(),
			TTL:        int64(24 * time.Hour),
		},
	}

	body, _ := json.Marshal(signals)
	req := httptest.NewRequest("POST", "/v1/mesh/intel", bytes.NewReader(body))
	rr := httptest.NewRecorder()

	srv.handleIntelReceive(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	if srv.intel.Count() != 2 {
		t.Errorf("Expected 2 signals in buffer, got %d", srv.intel.Count())
	}
}

func TestThreatIntelFeed(t *testing.T) {
	srv := NewServer()

	// Add signals directly
	srv.intel.Add(ThreatSignal{
		SignalID:    "feed-sig-1",
		Category:   "prompt_injection",
		Fingerprint: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		Severity:   "critical",
		Timestamp:  time.Now().UnixNano(),
		TTL:        int64(24 * time.Hour),
	})

	// Query feed
	req := httptest.NewRequest("GET", "/v1/mesh/intel/feed?since=0", nil)
	rr := httptest.NewRecorder()

	srv.handleIntelFeed(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var resp struct {
		Signals []ThreatSignal `json:"signals"`
		Count   int            `json:"count"`
	}
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Count != 1 {
		t.Errorf("Expected 1 signal in feed, got %d", resp.Count)
	}
}

func TestThreatIntelDedup(t *testing.T) {
	srv := NewServer()

	// Same fingerprint from two different sources
	sig := ThreatSignal{
		SignalID:    "dedup-1",
		Category:   "prompt_injection",
		Fingerprint: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		Severity:   "critical",
		Timestamp:  time.Now().UnixNano(),
		TTL:        int64(24 * time.Hour),
	}

	srv.intel.Add(sig)
	sig.SignalID = "dedup-2" // Different signal ID, same fingerprint
	srv.intel.Add(sig)

	if srv.intel.Count() != 1 {
		t.Errorf("Expected 1 signal (deduplicated), got %d", srv.intel.Count())
	}
}

func TestHeartbeatWithMeshDirectives(t *testing.T) {
	srv := NewServer()

	// Register a node first
	srv.registry.Register(&MeshNode{
		NodeID:     "heartbeat-node",
		TenantID:   "tenant-hb",
		Ed25519Pub: "hb-key",
		MeshEnabled: true,
	})

	// Add a threat signal
	srv.intel.Add(ThreatSignal{
		SignalID:    "hb-sig",
		Category:   "credential_scan",
		Fingerprint: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		Severity:   "high",
		Timestamp:  time.Now().UnixNano(),
		TTL:        int64(24 * time.Hour),
	})

	// Send heartbeat
	req := httptest.NewRequest("POST", "/v1/mesh/heartbeat", nil)
	req.Header.Set("X-Gateway-ID", "heartbeat-node")
	rr := httptest.NewRecorder()

	srv.handleHeartbeat(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var resp struct {
		Status     string `json:"status"`
		Directives struct {
			MeshPeers     []MeshNode     `json:"mesh_peers"`
			ThreatSignals []ThreatSignal `json:"threat_signals"`
		} `json:"directives"`
	}
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp.Status != "ok" {
		t.Errorf("Expected status ok, got %s", resp.Status)
	}
}

func TestHealthEndpoint(t *testing.T) {
	srv := NewServer()

	req := httptest.NewRequest("GET", "/v1/mesh/health", nil)
	rr := httptest.NewRecorder()

	srv.handleHealth(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(rr.Body).Decode(&resp)

	if resp["status"] != "healthy" {
		t.Errorf("Expected status 'healthy', got %v", resp["status"])
	}
}

func TestRingBufferEviction(t *testing.T) {
	buf := NewIntelBuffer(3) // Max 3 signals

	for i := 0; i < 5; i++ {
		buf.Add(ThreatSignal{
			SignalID:    fmt.Sprintf("ring-%d", i),
			Fingerprint: fmt.Sprintf("%064d", i), // Unique fingerprint
			Category:   "test",
			Severity:   "medium",
			Timestamp:  time.Now().UnixNano(),
			TTL:        int64(24 * time.Hour),
		})
	}

	if buf.Count() != 3 {
		t.Errorf("Ring buffer should cap at 3, got %d", buf.Count())
	}
}


// ─── H-15: authentication & input validation ───────────────────────────────

func newAuthServer(key string, dev bool) *Server {
	srv := NewServer()
	srv.internalKey = key
	srv.devMode = dev
	srv.allowInsecureEndpoints = dev
	return srv
}

func validRegisterBody(nodeID string, pub string) []byte {
	b, _ := json.Marshal(RegisterRequest{
		NodeID:      nodeID,
		TenantID:    "tenant-1",
		Endpoint:    "https://" + nodeID + ".example.com:8080",
		Ed25519Pub:  pub,
		LicenseTier: "professional",
		Version:     "1.0.0",
		MeshEnabled: true,
	})
	return b
}

func doMux(mux http.Handler, method, path string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func b64Pub(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }

func TestAuthRequiredOnAllMeshEndpoints(t *testing.T) {
	srv := newAuthServer("mesh-secret", false)
	mux := srv.routes()

	cases := []struct{ method, path string }{
		{"POST", "/v1/mesh/register"},
		{"POST", "/v1/mesh/heartbeat"},
		{"GET", "/v1/mesh/peers"},
		{"POST", "/v1/mesh/intel"},
		{"GET", "/v1/mesh/intel/feed?since=0"},
	}
	for _, c := range cases {
		if rr := doMux(mux, c.method, c.path, []byte("{}"), nil); rr.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without secret: expected 401, got %d", c.method, c.path, rr.Code)
		}
		if rr := doMux(mux, c.method, c.path, []byte("{}"), map[string]string{"X-Gateway-Secret": "wrong"}); rr.Code != http.StatusUnauthorized {
			t.Errorf("%s %s wrong secret: expected 401, got %d", c.method, c.path, rr.Code)
		}
	}

	if rr := doMux(mux, "GET", "/v1/mesh/health", nil, nil); rr.Code != http.StatusOK {
		t.Errorf("health should remain open, got %d", rr.Code)
	}
}

func TestAuthFailsClosedWithoutKeyOutsideDevMode(t *testing.T) {
	mux := newAuthServer("", false).routes()
	rr := doMux(mux, "POST", "/v1/mesh/register", validRegisterBody("n1", b64Pub(make([]byte, 32))), nil)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed, got %d", rr.Code)
	}
	// An arbitrary header must not unlock it either.
	rr = doMux(mux, "GET", "/v1/mesh/peers", nil, map[string]string{"X-Gateway-Secret": ""})
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed, got %d", rr.Code)
	}
}

func TestDevModeAllowsWithoutKey(t *testing.T) {
	mux := newAuthServer("", true).routes()
	rr := doMux(mux, "POST", "/v1/mesh/register", validRegisterBody("n1", b64Pub(make([]byte, 32))), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("explicit dev mode should allow, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestRegisterWithSecretAndIdentityPinning(t *testing.T) {
	srv := newAuthServer("mesh-secret", false)
	mux := srv.routes()
	hdr := map[string]string{"X-Gateway-Secret": "mesh-secret"}

	pubA, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)

	if rr := doMux(mux, "POST", "/v1/mesh/register", validRegisterBody("node-x", b64Pub(pubA)), hdr); rr.Code != http.StatusOK {
		t.Fatalf("register: expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	// Same key may refresh.
	if rr := doMux(mux, "POST", "/v1/mesh/register", validRegisterBody("node-x", b64Pub(pubA)), hdr); rr.Code != http.StatusOK {
		t.Fatalf("re-register same key: expected 200, got %d", rr.Code)
	}
	// A different key for the same node_id is an identity hijack.
	if rr := doMux(mux, "POST", "/v1/mesh/register", validRegisterBody("node-x", b64Pub(pubB)), hdr); rr.Code != http.StatusConflict {
		t.Fatalf("hijack: expected 409, got %d", rr.Code)
	}
}

func TestRegisterInputValidation(t *testing.T) {
	srv := newAuthServer("k", false)
	mux := srv.routes()
	hdr := map[string]string{"X-Gateway-Secret": "k"}
	goodPub := b64Pub(make([]byte, 32))

	bad := []RegisterRequest{
		{NodeID: "bad node!", TenantID: "t", Ed25519Pub: goodPub},
		{NodeID: "n", TenantID: "t", Ed25519Pub: "not-base64!!"},
		{NodeID: "n", TenantID: "t", Ed25519Pub: base64.StdEncoding.EncodeToString([]byte("short"))},
		{NodeID: "n", TenantID: "t", Ed25519Pub: goodPub, MlDsa65Pub: base64.StdEncoding.EncodeToString([]byte("stub"))},
		{NodeID: "n", TenantID: "t", Ed25519Pub: goodPub, LicenseTier: "godmode"},
		{NodeID: "n", TenantID: "t", Ed25519Pub: goodPub, Endpoint: "http://insecure.example.com"},
		{NodeID: "n", TenantID: "t", Ed25519Pub: goodPub, Endpoint: "javascript:alert(1)"},
	}
	for i, req := range bad {
		b, _ := json.Marshal(req)
		if rr := doMux(mux, "POST", "/v1/mesh/register", b, hdr); rr.Code != http.StatusBadRequest {
			t.Errorf("case %d: expected 400, got %d (%s)", i, rr.Code, rr.Body.String())
		}
	}
	if srv.registry.Count() != 0 {
		t.Errorf("no invalid node should have been registered, got %d", srv.registry.Count())
	}
}

func TestIntelValidationAndSingleSignalBody(t *testing.T) {
	srv := newAuthServer("k", false)
	mux := srv.routes()
	hdr := map[string]string{"X-Gateway-Secret": "k"}

	good := ThreatSignal{
		SignalID: "s1", Category: "prompt_injection", Fingerprint: strings.Repeat("a", 64),
		Severity: "high", Timestamp: time.Now().UnixNano(), TTL: int64(time.Hour),
	}
	// Single (non-array) signal must be accepted (previously the body was consumed twice).
	b, _ := json.Marshal(good)
	if rr := doMux(mux, "POST", "/v1/mesh/intel", b, hdr); rr.Code != http.StatusOK {
		t.Fatalf("single signal: expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	invalid := []ThreatSignal{
		{Category: "x", Fingerprint: "short", Severity: "high", Timestamp: 1},
		{Category: "x", Fingerprint: strings.Repeat("b", 64), Severity: "apocalyptic", Timestamp: 1},
		{Category: "<script>", Fingerprint: strings.Repeat("b", 64), Severity: "high", Timestamp: 1},
		{Category: "x", Fingerprint: strings.Repeat("b", 64), Severity: "high", Timestamp: 0},
		{Category: "x", Fingerprint: strings.Repeat("b", 64), Severity: "high", Timestamp: 1, TTL: int64(30 * 24 * time.Hour)},
	}
	for i, sig := range invalid {
		b, _ := json.Marshal([]ThreatSignal{sig})
		if rr := doMux(mux, "POST", "/v1/mesh/intel", b, hdr); rr.Code != http.StatusBadRequest {
			t.Errorf("invalid signal %d: expected 400, got %d", i, rr.Code)
		}
	}
	if srv.intel.Count() != 1 {
		t.Errorf("only the valid signal should be buffered, got %d", srv.intel.Count())
	}

	if rr := doMux(mux, "GET", "/v1/mesh/intel/feed?since=abc", nil, hdr); rr.Code != http.StatusBadRequest {
		t.Errorf("bad since: expected 400, got %d", rr.Code)
	}
}

func TestPeerSignatureAuth(t *testing.T) {
	srv := newAuthServer("mesh-secret", false)
	mux := srv.routes()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv.registry.Register(&MeshNode{NodeID: "peer-1", TenantID: "t", Ed25519Pub: b64Pub(pub), MeshEnabled: true})

	sign := func(method, path string, body []byte, ts int64) map[string]string {
		tsStr := strconv.FormatInt(ts, 10)
		sig := ed25519.Sign(priv, peerSignatureMessage(method, path, tsStr, body))
		return map[string]string{
			"X-Gateway-ID":     "peer-1",
			"X-Mesh-Timestamp": tsStr,
			"X-Mesh-Signature": base64.StdEncoding.EncodeToString(sig),
		}
	}

	body := []byte(`[]`)
	// Valid signature on a read endpoint
	if rr := doMux(mux, "GET", "/v1/mesh/peers", nil, sign("GET", "/v1/mesh/peers", nil, time.Now().Unix())); rr.Code != http.StatusOK {
		t.Fatalf("valid peer signature: expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	// Stale timestamp
	if rr := doMux(mux, "GET", "/v1/mesh/peers", nil, sign("GET", "/v1/mesh/peers", nil, time.Now().Add(-10*time.Minute).Unix())); rr.Code != http.StatusUnauthorized {
		t.Fatalf("stale signature: expected 401, got %d", rr.Code)
	}
	// Signature for a different path must not verify
	if rr := doMux(mux, "GET", "/v1/mesh/intel/feed", nil, sign("GET", "/v1/mesh/peers", nil, time.Now().Unix())); rr.Code != http.StatusUnauthorized {
		t.Fatalf("path-confused signature: expected 401, got %d", rr.Code)
	}
	// Tampered body
	h := sign("POST", "/v1/mesh/intel", body, time.Now().Unix())
	if rr := doMux(mux, "POST", "/v1/mesh/intel", []byte(`[{"x":1}]`), h); rr.Code != http.StatusUnauthorized {
		t.Fatalf("tampered body: expected 401, got %d", rr.Code)
	}
	// Unregistered peer
	h = sign("GET", "/v1/mesh/peers", nil, time.Now().Unix())
	h["X-Gateway-ID"] = "ghost"
	if rr := doMux(mux, "GET", "/v1/mesh/peers", nil, h); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unregistered peer: expected 401, got %d", rr.Code)
	}
	// Peer signatures can NOT be used to register (keys enrol via the secret only)
	h = sign("POST", "/v1/mesh/register", validRegisterBody("peer-1", b64Pub(pub)), time.Now().Unix())
	if rr := doMux(mux, "POST", "/v1/mesh/register", validRegisterBody("peer-1", b64Pub(pub)), h); rr.Code != http.StatusUnauthorized {
		t.Fatalf("register via peer signature: expected 401, got %d", rr.Code)
	}
}

func TestHeartbeatRequiresRegisteredNode(t *testing.T) {
	srv := newAuthServer("k", false)
	mux := srv.routes()
	hdr := map[string]string{"X-Gateway-Secret": "k", "X-Gateway-ID": "ghost"}
	if rr := doMux(mux, "POST", "/v1/mesh/heartbeat", nil, hdr); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown node heartbeat: expected 404, got %d", rr.Code)
	}
	delete(hdr, "X-Gateway-ID")
	if rr := doMux(mux, "POST", "/v1/mesh/heartbeat", nil, hdr); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing node id: expected 400, got %d", rr.Code)
	}
}

func TestCryptoAgilePQCNodeRegistrationAndDiscovery(t *testing.T) {
	srv := newAuthServer("pqc-secret", false)
	mux := srv.routes()
	hdr := map[string]string{"X-Gateway-Secret": "pqc-secret"}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ml87Pub := base64.StdEncoding.EncodeToString(make([]byte, mlDsa87PubLen))
	slhPub := base64.StdEncoding.EncodeToString(make([]byte, slhDsa128PubLen))

	body, _ := json.Marshal(RegisterRequest{
		NodeID:      "sentry-pqc87-01",
		TenantID:    "tenant-pqc",
		Endpoint:    "https://sentry87.internal:8080",
		Ed25519Pub:  b64Pub(pub),
		PqcSigAlg:   "ML-DSA-87",
		MlDsa87Pub:  ml87Pub,
		SlhDsaPub:   slhPub,
		LicenseTier: "enterprise",
		Version:     "1.1.0",
		MeshEnabled: true,
	})
	if rr := doMux(mux, "POST", "/v1/mesh/register", body, hdr); rr.Code != http.StatusOK {
		t.Fatalf("valid ML-DSA-87 registration: expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Malformed ML-DSA-87 length must be rejected (400)
	badBody, _ := json.Marshal(RegisterRequest{
		NodeID:      "sentry-pqc87-bad",
		TenantID:    "tenant-pqc",
		Endpoint:    "https://sentry87.internal:8080",
		Ed25519Pub:  b64Pub(pub),
		MlDsa87Pub:  base64.StdEncoding.EncodeToString([]byte("short")),
		LicenseTier: "enterprise",
	})
	if rr := doMux(mux, "POST", "/v1/mesh/register", badBody, hdr); rr.Code != http.StatusBadRequest {
		t.Fatalf("short ml_dsa87_pub: expected 400, got %d", rr.Code)
	}

	// Peer discovery returns ML-DSA-87 + SLH-DSA fields
	rr := doMux(mux, "GET", "/v1/mesh/peers", nil, map[string]string{
		"X-Gateway-Secret": "pqc-secret",
		"X-Gateway-ID":     "other-node",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /v1/mesh/peers: expected 200, got %d", rr.Code)
	}
	var resp struct {
		Peers []struct {
			NodeID     string `json:"node_id"`
			PqcSigAlg  string `json:"pqc_sig_alg"`
			MlDsa87Pub string `json:"ml_dsa87_pub"`
			SlhDsaPub  string `json:"slh_dsa_pub"`
		} `json:"peers"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode peers: %v", err)
	}
	if len(resp.Peers) != 1 || resp.Peers[0].PqcSigAlg != "ML-DSA-87" || resp.Peers[0].MlDsa87Pub != ml87Pub || resp.Peers[0].SlhDsaPub != slhPub {
		t.Fatalf("unexpected peer discovery output: %+v", resp.Peers)
	}
}
