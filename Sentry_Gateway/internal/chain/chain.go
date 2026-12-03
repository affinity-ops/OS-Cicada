// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// Package chain — cryptographically signed inter-agent delegation chains.
//
// When Agent B acts on behalf of Agent A, the delegation must be
// cryptographically verifiable. A compromised agent cannot forge or reset
// the chain depth because each hop's entry is signed by the gateway's
// Ed25519 key at the time of transit.
//
// Wire format: the X-Cicada-Agent-Chain header contains a base64-encoded
// JSON array of ChainHop entries. Each entry includes the agent ID, depth,
// timestamp, and an Ed25519 signature over the preceding fields. The
// gateway verifies all existing signatures before appending a new hop.
//
// Why Ed25519 (not HMAC): Ed25519 signatures are publicly verifiable.
// Any gateway node in the cluster can verify without sharing a secret key.
// This is critical for the gossip mesh where verification happens on
// different nodes than signing.
//
// Chain depth enforcement: if the chain exceeds maxDepth (default: 3),
// the gateway returns a 403 requiring CIBA hold. This prevents infinite
// delegation loops where Agent A → B → C → A → B → ...
package chain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// DefaultMaxChainAge is the maximum age of any hop in a delegation chain
	// before it is rejected as expired/replayed (M-03).
	DefaultMaxChainAge = 5 * time.Minute

	// MaxHopFutureSkew bounds allowable clock drift into the future.
	MaxHopFutureSkew = 30 * time.Second
)

// ChainHop represents a single delegation step in the agent chain.
type ChainHop struct {
	AgentID   string `json:"agent_id"`
	Depth     int    `json:"depth"`
	Timestamp int64  `json:"ts"`                  // Unix milliseconds
	PrevHash  string `json:"prev_hash,omitempty"` // SHA-256 hex digest linking to previous hop (empty for depth 1)
	Signature []byte `json:"sig"`                 // Ed25519 signature over AgentID+Depth+Timestamp+PrevHash
}

// ChainResult is returned after verifying and extending a chain.
type ChainResult struct {
	Valid        bool       // Whether all signatures in the chain are valid
	Chain        []ChainHop // The full chain including the current hop
	CurrentDepth int        // The depth of the current (newest) hop
	ExceedsMax   bool       // Whether the chain exceeds the maximum allowed depth
	Error        string     // Human-readable error if invalid
}

// Verifier handles chain verification and extension.
type Verifier struct {
	pubKey   ed25519.PublicKey
	privKey  ed25519.PrivateKey
	maxDepth int
	maxAge   time.Duration
}

// NewVerifier creates a chain verifier with the gateway's Ed25519 key pair.
func NewVerifier(pubKey ed25519.PublicKey, privKey ed25519.PrivateKey, maxDepth int) *Verifier {
	if maxDepth <= 0 {
		maxDepth = 3
	}
	return &Verifier{
		pubKey:   pubKey,
		privKey:  privKey,
		maxDepth: maxDepth,
		maxAge:   DefaultMaxChainAge,
	}
}

// signablePayload creates the deterministic byte sequence that is signed
// for each hop, binding length-prefixed agentID, depth, timestamp, and prevHash (M-03).
func signablePayload(agentID string, depth int, ts int64, prevHash string) []byte {
	return []byte(fmt.Sprintf("%d:%s|%d|%d|%d:%s", len(agentID), agentID, depth, ts, len(prevHash), prevHash))
}

// hopDigest computes the SHA-256 hex hash of a signed hop so the next hop
// cryptographically commits to the full preceding chain (preventing truncation/reordering).
func hopDigest(hop ChainHop) string {
	h := sha256.New()
	h.Write(signablePayload(hop.AgentID, hop.Depth, hop.Timestamp, hop.PrevHash))
	h.Write([]byte("|"))
	h.Write(hop.Signature)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAndExtend parses the X-Cicada-Agent-Chain header, verifies all
// existing signatures, depth sequence (starting at 1), previous-hop hash
// chaining, and timestamp expiry, then appends a new signed hop for currentAgentID.
//
// If chainHeader is empty, this is the first hop (depth 1).
// Returns a ChainResult with the extended chain and validity status.
func (v *Verifier) VerifyAndExtend(chainHeader string, currentAgentID string) ChainResult {
	var chain []ChainHop
	now := time.Now()
	maxAge := v.maxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxChainAge
	}

	// Parse existing chain if present.
	if chainHeader != "" {
		decoded, err := base64.StdEncoding.DecodeString(chainHeader)
		if err != nil {
			return ChainResult{Valid: false, Error: "invalid chain encoding: " + err.Error()}
		}
		if err := json.Unmarshal(decoded, &chain); err != nil {
			return ChainResult{Valid: false, Error: "invalid chain JSON: " + err.Error()}
		}
		if len(chain) == 0 {
			return ChainResult{Valid: false, Error: "empty delegation chain"}
		}

		// Enforce root hop starts at depth 1 (prevents chain truncation) (M-03).
		if chain[0].Depth != 1 {
			return ChainResult{
				Valid: false,
				Error: fmt.Sprintf("chain must start at depth 1, got %d", chain[0].Depth),
			}
		}

		// Verify every existing hop: sequential depth, prev-hop hash link,
		// timestamp freshness/expiry, and Ed25519 signature.
		for i, hop := range chain {
			expectedDepth := i + 1
			if hop.Depth != expectedDepth {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("depth sequence broken at hop %d: expected %d, got %d",
						i, expectedDepth, hop.Depth),
				}
			}

			expectedPrevHash := ""
			if i > 0 {
				expectedPrevHash = hopDigest(chain[i-1])
			}
			if subtle.ConstantTimeCompare([]byte(hop.PrevHash), []byte(expectedPrevHash)) != 1 {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("previous-hop hash mismatch at hop %d (agent %s)", i, hop.AgentID),
				}
			}

			if hop.Timestamp <= 0 {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("invalid timestamp at hop %d", i),
				}
			}
			hopTime := time.UnixMilli(hop.Timestamp)
			if now.Sub(hopTime) > maxAge {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("hop %d expired (age %s > max %s)", i, now.Sub(hopTime).Round(time.Second), maxAge),
				}
			}
			if hopTime.Sub(now) > MaxHopFutureSkew {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("hop %d timestamp too far in future", i),
				}
			}
			if i > 0 && hop.Timestamp < chain[i-1].Timestamp-1000 {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("hop %d timestamp precedes previous hop", i),
				}
			}

			payload := signablePayload(hop.AgentID, hop.Depth, hop.Timestamp, hop.PrevHash)
			if !ed25519.Verify(v.pubKey, payload, hop.Signature) {
				return ChainResult{
					Valid: false,
					Error: fmt.Sprintf("signature verification failed at hop %d (agent %s)", i, hop.AgentID),
				}
			}
		}
	}

	// Determine the new depth and prev-hop hash link.
	newDepth := 1
	prevHash := ""
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		newDepth = last.Depth + 1
		prevHash = hopDigest(last)
	}

	// Sign the new hop.
	ts := now.UnixMilli()
	payload := signablePayload(currentAgentID, newDepth, ts, prevHash)
	sig := ed25519.Sign(v.privKey, payload)

	newHop := ChainHop{
		AgentID:   currentAgentID,
		Depth:     newDepth,
		Timestamp: ts,
		PrevHash:  prevHash,
		Signature: sig,
	}

	chain = append(chain, newHop)

	return ChainResult{
		Valid:        true,
		Chain:        chain,
		CurrentDepth: newDepth,
		ExceedsMax:   newDepth > v.maxDepth,
	}
}

// Encode serialises the chain to a base64 string for the X-Cicada-Agent-Chain header.
func Encode(chain []ChainHop) (string, error) {
	data, err := json.Marshal(chain)
	if err != nil {
		return "", fmt.Errorf("chain marshal: %w", err)
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

// Decode parses a chain from the base64-encoded header value.
func Decode(header string) ([]ChainHop, error) {
	if header == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		return nil, fmt.Errorf("invalid chain encoding: %w", err)
	}
	var chain []ChainHop
	if err := json.Unmarshal(decoded, &chain); err != nil {
		return nil, fmt.Errorf("invalid chain JSON: %w", err)
	}
	return chain, nil
}

// ExtractUpstreamAgent returns the agent ID of the most recent upstream hop,
// or empty string if this is the first hop.
func ExtractUpstreamAgent(chain []ChainHop) string {
	if len(chain) < 2 {
		return ""
	}
	return chain[len(chain)-2].AgentID
}

// ErrChainTooDeep is returned when the chain exceeds the maximum depth.
var ErrChainTooDeep = errors.New("agent delegation chain exceeds maximum depth — CIBA hold required")
