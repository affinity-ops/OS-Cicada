// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package mobile

// handlers_telemetry.go — Phase 5: Privacy-Preserving Telemetry
//                         Phase 7: Multi-Approval Quorum Status

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

func decodeEd25519Key(encoded string) (ed25519.PublicKey, error) {
	if b, err := base64.StdEncoding.DecodeString(encoded); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := hex.DecodeString(encoded); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("invalid ed25519 public key encoding")
}

func decodeEd25519Sig(encoded string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(encoded); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := hex.DecodeString(encoded); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, errors.New("invalid ed25519 signature encoding")
}

// hasOperatorOrInternalAuth returns true when the request presents a valid
// X-Gateway-Secret (matching CICADA_INTERNAL_KEY / GATEWAY_INTERNAL_KEY) or
// X-Operator-Secret (matching CICADA_OPERATOR_KEY) in constant time (H-11).
func hasOperatorOrInternalAuth(r *http.Request) bool {
	if r == nil {
		return false
	}
	internalWant := strings.TrimSpace(os.Getenv("CICADA_INTERNAL_KEY"))
	if internalWant == "" {
		internalWant = strings.TrimSpace(os.Getenv("GATEWAY_INTERNAL_KEY"))
	}
	if internalWant != "" {
		got := r.Header.Get("X-Gateway-Secret")
		if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(internalWant)) == 1 {
			return true
		}
	}
	operatorWant := strings.TrimSpace(os.Getenv("CICADA_OPERATOR_KEY"))
	if operatorWant != "" {
		got := r.Header.Get("X-Operator-Secret")
		if got == "" {
			got = r.Header.Get("X-Operator-Key")
		}
		if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(operatorWant)) == 1 {
			return true
		}
	}
	return false
}

// verifyQuorumHeaderPoP verifies an Ed25519 proof-of-possession signature in
// X-Device-Pub / X-Device-Timestamp / X-Device-Signature over
// "quorum:<holdRef>:<timestamp>" within ±5 minutes (H-11).
func verifyQuorumHeaderPoP(r *http.Request, holdRef string, now time.Time) (string, bool) {
	pubStr := strings.TrimSpace(r.Header.Get("X-Device-Pub"))
	tsStr := strings.TrimSpace(r.Header.Get("X-Device-Timestamp"))
	sigStr := strings.TrimSpace(r.Header.Get("X-Device-Signature"))
	if pubStr == "" || tsStr == "" || sigStr == "" {
		return "", false
	}
	ts, err := time.Parse(time.RFC3339, tsStr)
	if err != nil {
		return "", false
	}
	skew := now.Sub(ts)
	if skew < -5*time.Minute || skew > 5*time.Minute {
		return "", false
	}
	pubBytes, err := decodeEd25519Key(pubStr)
	if err != nil {
		return "", false
	}
	sigBytes, err := decodeEd25519Sig(sigStr)
	if err != nil {
		return "", false
	}
	payload := "quorum:" + holdRef + ":" + tsStr
	if !ed25519.Verify(pubBytes, []byte(payload), sigBytes) {
		return "", false
	}
	return pubStr, true
}

// HandleTelemetry processes POST /v1/mobile/telemetry.
//
// Phase 5 spec: The device sends a weekly aggregated telemetry report.
// All data is already bucketed and anonymised on-device:
//   - Date-only precision (no hours/minutes/seconds)
//   - Bucketed latency (0-5s, 5-15s, 15-30s, 30s+)
//   - ZERO geolocation, ZERO biometric data, ZERO IMEI
//
// The Gateway stores this for operational analytics only. The data
// cannot be used to identify individual operators or their behaviour.
func HandleTelemetry(w http.ResponseWriter, r *http.Request) {
	var report map[string]any
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		writeError(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	deviceFingerprint, _ := report["device_fingerprint"].(string)
	if deviceFingerprint == "" {
		writeError(w, "device_fingerprint is required", http.StatusBadRequest)
		return
	}

	// ── Verify device is active ───────────────────────────────────────────
	ctx := r.Context()
	var status string
	err := DB.QueryRow(ctx,
		`SELECT status FROM mobile_devices WHERE ed25519_pub = $1`,
		deviceFingerprint,
	).Scan(&status)
	if err != nil || status != "active" {
		writeError(w, "device not found or not active", http.StatusForbidden)
		return
	}

	// ── Store the telemetry report ────────────────────────────────────────
	// In production, this would go to a time-series database or analytics
	// pipeline. For now, we log it as structured JSON for the audit trail.
	reportJSON, _ := json.Marshal(report)
	log.Printf("[TELEMETRY] Weekly report from device %s: %s",
		shortPub(deviceFingerprint),
		string(reportJSON))

	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "accepted",
		"message": "telemetry report received",
	})
}

// HandleQuorumStatus processes GET /v1/hitl/hold/{holdRef}/quorum.
//
// Phase 7 spec: Returns the M-of-N quorum status for a multi-approval hold.
// Requires EITHER valid operator/internal auth OR a signed Ed25519 device PoP
// from an active device belonging to the hold's tenant (H-11).
func HandleQuorumStatus(w http.ResponseWriter, r *http.Request) {
	holdRef := chi.URLParam(r, "holdRef")
	if holdRef == "" {
		writeError(w, "hold_ref is required", http.StatusBadRequest)
		return
	}

	isPrivileged := hasOperatorOrInternalAuth(r)
	devicePub := ""
	if !isPrivileged {
		var ok bool
		devicePub, ok = verifyQuorumHeaderPoP(r, holdRef, time.Now().UTC())
		if !ok {
			writeError(w, "unauthorized — valid device Ed25519 PoP headers or operator auth required", http.StatusUnauthorized)
			return
		}
	}

	if DB == nil {
		writeError(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	ctx := r.Context()

	if !isPrivileged {
		// Verify the authenticated device is active and belongs to the hold's tenant.
		var deviceStatus, deviceTenant, holdTenant string
		if err := DB.QueryRow(ctx,
			`SELECT status, COALESCE(tenant_id::text, '') FROM mobile_devices WHERE ed25519_pub = $1`,
			devicePub,
		).Scan(&deviceStatus, &deviceTenant); err != nil || deviceStatus != "active" {
			writeError(w, "device not found or not active", http.StatusForbidden)
			return
		}
		if err := DB.QueryRow(ctx,
			`SELECT COALESCE(tenant_id::text, '') FROM ciba_authorization_requests WHERE trace_id = $1`,
			holdRef,
		).Scan(&holdTenant); err == nil && holdTenant != "" && deviceTenant != "" && holdTenant != deviceTenant {
			writeError(w, "forbidden — cross-tenant quorum query denied", http.StatusForbidden)
			return
		}
	}

	// ── Fetch quorum configuration for this hold ──────────────────────────
	// Fail closed on DB errors instead of downgrading quorum to 1-of-1 (H-11).
	var requiredVotes, totalVoters int
	err := DB.QueryRow(ctx,
		`SELECT COALESCE(required_approvals, 1), COALESCE(total_approvers, 1)
		   FROM ciba_authorization_requests
		  WHERE trace_id = $1`,
		holdRef,
	).Scan(&requiredVotes, &totalVoters)
	if err != nil {
		log.Printf("[QUORUM] Failed to load quorum config for hold %s: %v", holdRef, err)
		writeError(w, "failed to load hold quorum configuration", http.StatusServiceUnavailable)
		return
	}
	if requiredVotes < 1 {
		requiredVotes = 1
	}
	if totalVoters < requiredVotes {
		totalVoters = requiredVotes
	}

	// ── Count current votes ───────────────────────────────────────────────
	var approvals, rejections int
	_ = DB.QueryRow(ctx,
		`SELECT COUNT(*) FROM quorum_votes WHERE hold_ref = $1 AND vote = 'approve'`,
		holdRef,
	).Scan(&approvals)
	_ = DB.QueryRow(ctx,
		`SELECT COUNT(*) FROM quorum_votes WHERE hold_ref = $1 AND vote = 'reject'`,
		holdRef,
	).Scan(&rejections)

	// ── Fetch voter fingerprints ──────────────────────────────────────────
	rows, err := DB.Query(ctx,
		`SELECT device_fingerprint FROM quorum_votes WHERE hold_ref = $1`,
		holdRef,
	)
	var fingerprints []string
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var fp string
			if rows.Scan(&fp) == nil {
				fingerprints = append(fingerprints, fp)
			}
		}
	}
	if fingerprints == nil {
		fingerprints = []string{}
	}

	// ── Determine outcome ─────────────────────────────────────────────────
	resolved := false
	outcome := ""
	if approvals >= requiredVotes {
		resolved = true
		outcome = "approved"
	} else if rejections > (totalVoters - requiredVotes) {
		// Enough rejections that approval is mathematically impossible
		resolved = true
		outcome = "rejected"
	}

	writeJSON(w, http.StatusOK, QuorumResponse{
		HoldRef:           holdRef,
		RequiredVotes:     requiredVotes,
		TotalVoters:       totalVoters,
		CurrentApprovals:  approvals,
		CurrentRejects:    rejections,
		VoterFingerprints: fingerprints,
		Resolved:          resolved,
		Outcome:           outcome,
	})
}
