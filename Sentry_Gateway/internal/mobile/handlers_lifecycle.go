// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package mobile

// handlers_lifecycle.go — Phase 2: Hold Payload Fetch
//                         Phase 3: Batch Decision Sync
//                         Phase 6: Device Heartbeat

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

// DevicePQCKeys holds the enrolled post-quantum public keys for a paired device.
type DevicePQCKeys struct {
	PqcSigAlg    string
	MlDsa87Pub   string
	SlhDsaPub    string
	MlDsa65Pub   string
	MlKem1024Pub string
	MlKem768Pub  string
}

// shouldRequireStepUp returns true when a CIBA hold requires cross-family
// PQC step-up verification (ML-DSA-87 + SLH-DSA-SHA2-128f).
func shouldRequireStepUp(riskScore float64, riskReason string, explicitFlag bool) bool {
	if explicitFlag || riskScore >= 0.8 {
		return true
	}
	lower := strings.ToLower(riskReason)
	return strings.Contains(lower, "taint") || strings.Contains(lower, "exfil") || strings.Contains(lower, "critical")
}

// verifyAgileDecisionSignature enforces crypto-agile PQC verification and
// cross-family SLH-DSA step-up for CIBA mobile decisions.
func verifyAgileDecisionSignature(
	signingPayload string,
	keys DevicePQCKeys,
	d BatchDecision,
	requireStepUp bool,
	enforcePQC bool,
) error {
	hasPQCKey := keys.MlDsa87Pub != "" || keys.MlDsa65Pub != ""
	stepUpRequired := requireStepUp || d.RequireStepUpPQC || d.SignatureSlhDsa != ""

	if !hasPQCKey && !enforcePQC && !stepUpRequired {
		if d.SignatureMlDsa87 != "" || d.SignatureMlDsa65 != "" || d.SignatureSlhDsa != "" {
			return fmt.Errorf("PQC signature provided but no public key registered — re-pair required")
		}
		return nil
	}

	if !hasPQCKey {
		return fmt.Errorf("PQC public key not registered — classical-only approval rejected under fail-closed PQC enforcement")
	}

	var primaryAlg, primaryPub, primarySig string
	if keys.MlDsa87Pub != "" {
		primaryAlg = pqc.AlgMLDSA87
		primaryPub = keys.MlDsa87Pub
		primarySig = d.SignatureMlDsa87
		if primarySig == "" {
			return fmt.Errorf("ML-DSA-87 signature required — hybrid PQC downgrade rejected")
		}
	} else {
		primaryAlg = pqc.AlgMLDSA65
		primaryPub = keys.MlDsa65Pub
		primarySig = d.SignatureMlDsa65
		if primarySig == "" {
			return fmt.Errorf("ML-DSA-65 signature required — hybrid PQC downgrade rejected")
		}
	}

	if stepUpRequired {
		slhAlg := d.SlhDsaAlg
		if slhAlg == "" {
			slhAlg = pqc.DefaultStepUpSigAlg
		}
		if keys.SlhDsaPub == "" {
			return fmt.Errorf("SLH-DSA public key not registered — cross-family step-up requires re-pair")
		}
		if d.SignatureSlhDsa == "" {
			return fmt.Errorf("SLH-DSA step-up signature required for high-risk or tainted hold")
		}
		if err := pqc.VerifyCrossFamily(
			primaryAlg, primaryPub, primarySig,
			slhAlg, keys.SlhDsaPub, d.SignatureSlhDsa,
			[]byte(signingPayload), nil,
		); err != nil {
			return fmt.Errorf("cross-family PQC verification failed: %w", err)
		}
		return nil
	}

	if err := pqc.VerifyAgile(primaryAlg, primaryPub, []byte(signingPayload), nil, primarySig); err != nil {
		return fmt.Errorf("%s signature verification failed: %w", primaryAlg, err)
	}
	return nil
}

// verifyHeartbeatPoP verifies an Ed25519 proof-of-possession signature over
// "heartbeat:<ed25519_pub>:<timestamp>" within a +/-5 minute clock-skew window.
func verifyHeartbeatPoP(req HeartbeatRequest, now time.Time) bool {
	if req.Ed25519Pub == "" || req.Timestamp == "" || req.SignatureEd25519 == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, req.Timestamp)
	if err != nil {
		return false
	}
	skew := now.Sub(ts)
	if skew < -5*time.Minute || skew > 5*time.Minute {
		return false
	}
	pubBytes, err := base64.StdEncoding.DecodeString(req.Ed25519Pub)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	sigBytes, err := base64.StdEncoding.DecodeString(req.SignatureEd25519)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	payload := "heartbeat:" + req.Ed25519Pub + ":" + req.Timestamp
	return ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(payload), sigBytes)
}

// verifyHybridDecisionSignature checks Ed25519 + ML-DSA-65 hybrid policy.
// Exported for direct unit testing of downgrade and strict logical-AND invariants.
//
// Invariants:
//   - If deviceMlDsaPub is registered (non-empty) OR enforcePQC is true, a valid
//     ML-DSA-65 signature is strictly REQUIRED alongside Ed25519 (logical AND).
//     Stripping signatureMlDsa65 on a PQC-enrolled device is ALWAYS rejected.
//   - If signatureMlDsa65 is provided when deviceMlDsaPub is empty, reject.
func verifyHybridDecisionSignature(
	signingPayload string,
	deviceMlDsaPub string,
	signatureMlDsa65 string,
	enforcePQC bool,
) error {
	if deviceMlDsaPub != "" || enforcePQC {
		if deviceMlDsaPub == "" {
			return fmt.Errorf("ML-DSA-65 public key not registered — re-pair required")
		}
		if signatureMlDsa65 == "" {
			return fmt.Errorf("ML-DSA-65 signature required — hybrid PQC downgrade rejected")
		}
		if err := pqc.VerifyMLDSA65(deviceMlDsaPub, []byte(signingPayload), signatureMlDsa65); err != nil {
			return fmt.Errorf("ML-DSA-65 signature verification failed: %w", err)
		}
		return nil
	}
	if signatureMlDsa65 != "" {
		return fmt.Errorf("ML-DSA-65 signature provided but no public key registered — re-pair required")
	}
	return nil
}

// authorizeHoldDevice verifies that the signing device is permitted to act on
// the hold:
//   - Tenant isolation: if both holdTenantID and deviceTenantID are non-empty,
//     they MUST match in constant time.
//   - Single-approver binding (requiredVotes <= 1): the signing device MUST
//     match holdTargetDevice in constant time.
func authorizeHoldDevice(devicePub, deviceTenantID, holdTargetDevice, holdTenantID string, requiredVotes int) error {
	if holdTenantID != "" && deviceTenantID != "" {
		if subtle.ConstantTimeCompare([]byte(holdTenantID), []byte(deviceTenantID)) != 1 {
			return fmt.Errorf("cross-tenant decision denied")
		}
	}
	if requiredVotes <= 1 {
		if holdTargetDevice == "" || subtle.ConstantTimeCompare([]byte(holdTargetDevice), []byte(devicePub)) != 1 {
			return fmt.Errorf("device is not the designated approver for this hold")
		}
	}
	return nil
}

// HandleHeartbeat processes POST /v1/mobile/heartbeat.
//
// Security invariants:
//   - Suspended devices are NEVER reactivated without a valid Ed25519
//     proof-of-possession signature.
//   - Sensitive pending alert details (hold_ref, hold_payload_hash, target_url)
//     are returned ONLY when the caller proves possession of the device key
//     via Ed25519 signature (or explicitly in CICADA_DEV_MODE=true).
func HandleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req HeartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	if req.Ed25519Pub == "" {
		writeError(w, "ed25519_pub is required", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
	popVerified := verifyHeartbeatPoP(req, now)

	// ── Fetch the device record ───────────────────────────────────────────
	var status string
	var pairedAt time.Time
	var lastHeartbeat *time.Time
	err := DB.QueryRow(ctx,
		`SELECT status, paired_at, last_heartbeat_at
		 FROM mobile_devices WHERE ed25519_pub = $1`,
		req.Ed25519Pub,
	).Scan(&status, &pairedAt, &lastHeartbeat)
	if err != nil {
		writeError(w, "device not found", http.StatusNotFound)
		return
	}

	// ── Auto-suspend if offline >72 hours (Phase 6) ───────────────────────
	if status == "active" && lastHeartbeat != nil {
		offlineDuration := now.Sub(*lastHeartbeat)
		if offlineDuration > 72*time.Hour {
			log.Printf("[MOBILE] Auto-suspending device %s: offline for %s",
				shortPub(req.Ed25519Pub), offlineDuration)
			_, _ = DB.Exec(ctx,
				`UPDATE mobile_devices SET status = 'suspended', updated_at = $1
				 WHERE ed25519_pub = $2`,
				now, req.Ed25519Pub,
			)
			status = "suspended"
		}
	}

	// ── Suspension recovery (requires cryptographic PoP) ──────────────────
	// Never reactivate a suspended device from an unauthenticated request;
	// require a valid Ed25519 proof-of-possession signature.
	if status == "suspended" && popVerified {
		log.Printf("[MOBILE] Re-activating suspended device %s: PoP-verified heartbeat received",
			shortPub(req.Ed25519Pub))
		_, _ = DB.Exec(ctx,
			`UPDATE mobile_devices SET status = 'active',
			 last_heartbeat_at = $1, updated_at = $1
			 WHERE ed25519_pub = $2`,
			now, req.Ed25519Pub,
		)
		status = "active"
	}

	// ── Update heartbeat timestamp ────────────────────────────────────────
	if status == "active" && (popVerified || os.Getenv("CICADA_DEV_MODE") == "true") {
		_, _ = DB.Exec(ctx,
			`UPDATE mobile_devices SET last_heartbeat_at = $1, updated_at = $1
			 WHERE ed25519_pub = $2`,
			now, req.Ed25519Pub,
		)
	}

	// ── Count pending holds for this device ───────────────────────────────
	var pendingCount int
	_ = DB.QueryRow(ctx,
		`SELECT COUNT(*) FROM hold_payloads hp
		 WHERE hp.target_device = $1 AND hp.expires_at > $2`,
		req.Ed25519Pub, now,
	).Scan(&pendingCount)

	// ── Fetch pending hold details ONLY for PoP-verified active devices ───
	// Prevents unauthenticated callers from enumerating hold_ref and
	// hold_payload_hash by submitting a known public key.
	var pendingAlerts []map[string]any
	if pendingCount > 0 && status == "active" && (popVerified || os.Getenv("CICADA_DEV_MODE") == "true") {
		rows, err := DB.Query(ctx,
			`SELECT hp.hold_ref, car.agent_name, car.action_summary,
			        car.target_url, car.risk_score, car.risk_reason,
			        car.payload_preview, car.expires_at, car.created_at,
			        COALESCE(car.hold_payload_hash, encode(digest(hp.ciphertext, 'sha256'), 'hex'), '')
			 FROM hold_payloads hp
			 JOIN ciba_authorization_requests car ON car.trace_id = hp.hold_ref
			 WHERE hp.target_device = $1
			   AND hp.expires_at > $2
			   AND car.expires_at > $2
			   AND car.status = 'pending'
			 ORDER BY car.created_at DESC
			 LIMIT 10`,
			req.Ed25519Pub, now,
		)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var holdRef, agentName, actionSummary, holdPayloadHash string
				var targetURL, riskReason, payloadPreview *string
				var riskScore float64
				var expiresAt, createdAt time.Time
				if err := rows.Scan(&holdRef, &agentName, &actionSummary,
					&targetURL, &riskScore, &riskReason,
					&payloadPreview, &expiresAt, &createdAt, &holdPayloadHash); err != nil {
					continue
				}
				reasonStr := ""
				if riskReason != nil {
					reasonStr = *riskReason
				}
				stepUp := shouldRequireStepUp(riskScore, reasonStr, false)
				tainted := strings.Contains(strings.ToLower(reasonStr), "taint")
				alert := map[string]any{
					"hold_ref":            holdRef,
					"agent_name":          agentName,
					"action_detail":       actionSummary,
					"action_type":         "hitl/hold",
					"trust_score":         1.0 - riskScore,
					"severity":            "critical",
					"velocity":            "HIGH",
					"require_step_up_pqc": stepUp,
					"tainted":             tainted,
					"expires_at":          expiresAt.Format(time.RFC3339),
					"created_at":          createdAt.Format(time.RFC3339),
					"hold_payload_hash":   holdPayloadHash,
					"payload_hash":        holdPayloadHash,
				}
				if targetURL != nil {
					alert["action_target"] = *targetURL
				}
				if riskReason != nil {
					alert["risk_reason"] = *riskReason
				}
				pendingAlerts = append(pendingAlerts, alert)
			}
		}
	}

	// ── Check key rotation (>90 days since pairing) ───────────────────────
	keyRotationDue := now.Sub(pairedAt) > 90*24*time.Hour

	response := map[string]any{
		"status":           status,
		"pending_holds":    pendingCount,
		"server_time":      now.Format(time.RFC3339),
		"key_rotation_due": keyRotationDue,
	}
	if len(pendingAlerts) > 0 {
		response["alerts"] = pendingAlerts
	}
	writeJSON(w, http.StatusOK, response)
}

// HandleHoldPayload processes GET /v1/hitl/hold/{holdRef}/payload.
func HandleHoldPayload(w http.ResponseWriter, r *http.Request) {
	holdRef := chi.URLParam(r, "holdRef")
	deviceFingerprint := r.Header.Get("X-Device-Fingerprint")

	if holdRef == "" {
		writeError(w, "hold_ref is required", http.StatusBadRequest)
		return
	}
	if deviceFingerprint == "" {
		writeError(w, "X-Device-Fingerprint header is required", http.StatusUnauthorized)
		return
	}

	ctx := r.Context()

	// ── Verify the device is active & load KEM capabilities ──────────────
	var deviceStatus, mlKem1024Pub, mlKem768Pub string
	err := DB.QueryRow(ctx,
		`SELECT status, COALESCE(ml_kem1024_pub, ''), COALESCE(ml_kem768_pub, '')
		 FROM mobile_devices WHERE ed25519_pub = $1`,
		deviceFingerprint,
	).Scan(&deviceStatus, &mlKem1024Pub, &mlKem768Pub)
	if err != nil || deviceStatus != "active" {
		writeError(w, "device not found or not active", http.StatusForbidden)
		return
	}

	// ── Fetch the encrypted payload ───────────────────────────────────────
	var ciphertext, ephemeralPub, nonce string
	err = DB.QueryRow(ctx,
		`SELECT ciphertext, ephemeral_pub, nonce FROM hold_payloads
		 WHERE hold_ref = $1 AND target_device = $2 AND expires_at > NOW()`,
		holdRef, deviceFingerprint,
	).Scan(&ciphertext, &ephemeralPub, &nonce)
	if err != nil {
		writeError(w, "hold payload not found or expired", http.StatusNotFound)
		return
	}

	var riskScore float64
	var riskReason *string
	_ = DB.QueryRow(ctx,
		`SELECT COALESCE(risk_score, 0), risk_reason FROM ciba_authorization_requests WHERE trace_id = $1`,
		holdRef,
	).Scan(&riskScore, &riskReason)
	reasonStr := ""
	if riskReason != nil {
		reasonStr = *riskReason
	}
	requireStepUp := shouldRequireStepUp(riskScore, reasonStr, false)

	mlKemAlg := ""
	if mlKem1024Pub != "" {
		mlKemAlg = pqc.AlgMLKEM1024
	} else if mlKem768Pub != "" {
		mlKemAlg = pqc.AlgMLKEM768
	}

	log.Printf("[MOBILE] Hold payload served: hold=%s device=%s kem=%s step_up_pqc=%v",
		holdRef, shortPub(deviceFingerprint), mlKemAlg, requireStepUp)

	writeJSON(w, http.StatusOK, map[string]any{
		"encrypted":           true,
		"require_step_up_pqc": requireStepUp,
		"payload": map[string]string{
			"ciphertext":        ciphertext,
			"ephemeral_pub":     ephemeralPub,
			"nonce":             nonce,
			"ml_kem_alg":        mlKemAlg,
			"ml_kem_ciphertext": "", // Phase PQ: populated when KEM encapsulation is stored
		},
	})
}

// HandleBatchDecisions processes POST /v1/mobile/decisions/batch.
//
// Security invariants enforced:
//  1. Per-operator rate limit checked for EVERY distinct device in the batch.
//  2. Device must be active; tenant_id and ml_dsa65_pub are loaded unconditionally.
//  3. Ed25519 AND (when PQC-enrolled or CICADA_ENFORCE_PQC=true) ML-DSA-65
//     signatures are verified strictly BEFORE touching the nonce.
//  4. Hold must be pending, unexpired, and bound to the signing device's tenant
//     (and target_device for single-approver holds); hold_payload_hash verified
//     in constant time.
//  5. Nonce consumption is atomic (single INSERT ... ON CONFLICT DO UPDATE
//     WHERE consumed_at IS NULL), preventing concurrent TOCTOU replay.
//  6. Quorum lookup fails closed on DB error (never downgrades to required_votes=1).
func HandleBatchDecisions(w http.ResponseWriter, r *http.Request) {
	var decisions []BatchDecision
	if err := json.NewDecoder(r.Body).Decode(&decisions); err != nil {
		writeError(w, "invalid JSON payload — expected array of decisions", http.StatusBadRequest)
		return
	}

	if len(decisions) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"processed": 0,
			"results":   []any{},
		})
		return
	}

	// ── Rate limit: max 10 decisions per batch request ─────────────────────
	if len(decisions) > 10 {
		writeError(w, "batch size exceeds maximum of 10 decisions", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()

	// ── Per-operator sliding window rate limit (10 decisions/minute) ──────
	// Count per distinct operator public key in the batch so an attacker cannot
	// bypass the check by placing a throwaway device in decisions[0].
	batchCounts := make(map[string]int)
	for _, d := range decisions {
		if d.Ed25519Pub != "" {
			batchCounts[d.Ed25519Pub]++
		}
	}
	for operatorPub, batchForOp := range batchCounts {
		var recentCount int
		if err := DB.QueryRow(ctx,
			`SELECT COUNT(*) FROM decision_nonces
			 WHERE consumed_by = $1 AND consumed_at > $2`,
			operatorPub, now.Add(-1*time.Minute),
		).Scan(&recentCount); err != nil {
			writeError(w, "rate limit check failed", http.StatusServiceUnavailable)
			return
		}

		if recentCount+batchForOp > 10 {
			log.Printf("[MOBILE] Rate limit exceeded: device=%s recent=%d+batch=%d > 10/min",
				shortPub(operatorPub), recentCount, batchForOp)
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":          "per-operator rate limit exceeded: max 10 decisions per minute",
				"recent_count":   recentCount,
				"batch_size":     batchForOp,
				"retry_after_ms": 60000,
			})
			return
		}
	}

	enforceAttestation := os.Getenv("CICADA_ENFORCE_ATTESTATION") == "true"
	enforcePQC := pqc.EnforcePQC()

	results := make([]map[string]any, 0, len(decisions))

	for _, d := range decisions {
		result := map[string]any{
			"hold_ref": d.HoldRef,
			"accepted": false,
		}

		if d.HoldRef == "" || d.DecisionNonce == "" || d.Ed25519Pub == "" {
			result["error"] = "hold_ref, decision_nonce, and ed25519_pub are required"
			results = append(results, result)
			continue
		}
		if d.Decision != "APPROVE" && d.Decision != "REJECT" && d.Decision != "MODIFY" {
			result["error"] = "invalid decision value"
			results = append(results, result)
			continue
		}
		if d.GatewayTimestamp != "" {
			if gwTS, err := time.Parse(time.RFC3339, d.GatewayTimestamp); err == nil {
				age := now.Sub(gwTS)
				if age > 24*time.Hour || age < -5*time.Minute {
					result["error"] = "gateway_timestamp outside acceptable freshness window"
					results = append(results, result)
					continue
				}
			}
		}

		// ── Step 1: Verify device is active and load tenant_id + PQC keys ──
		var deviceStatus, deviceTenantID string
		var devKeys DevicePQCKeys
		err := DB.QueryRow(ctx,
			`SELECT status, COALESCE(tenant_id, ''),
			        COALESCE(pqc_sig_alg, ''),
			        COALESCE(ml_dsa87_pub, ''),
			        COALESCE(slh_dsa_pub, ''),
			        COALESCE(ml_dsa65_pub, '')
			 FROM mobile_devices WHERE ed25519_pub = $1`,
			d.Ed25519Pub,
		).Scan(&deviceStatus, &deviceTenantID, &devKeys.PqcSigAlg, &devKeys.MlDsa87Pub, &devKeys.SlhDsaPub, &devKeys.MlDsa65Pub)
		if err != nil || deviceStatus != "active" {
			result["error"] = "device not active"
			results = append(results, result)
			continue
		}

		// ── Step 1b: Enforce attestation token policy ─────────────────────
		invalidTokens := map[string]bool{
			"":                                               true,
			"PENDING_IMPLEMENTATION":                         true,
			"ATTESTATION_UNAVAILABLE":                        true,
			"ATTESTATION_ANDROID_PENDING_PLAY_CONSOLE_SETUP": true,
			"ATTESTATION_IOS_PENDING_XCODE_SETUP":            true,
		}
		if invalidTokens[d.AttestationToken] {
			if enforceAttestation {
				log.Printf("[MOBILE][SECURITY] Decision DENIED — invalid attestation token: "+
					"hold=%s device=%s token=%q",
					d.HoldRef, shortPub(d.Ed25519Pub), d.AttestationToken)
				result["error"] = "device attestation required — decisions without valid Play Integrity / App Attest token are denied in production"
				results = append(results, result)
				continue
			}
			log.Printf("[MOBILE][ATTESTATION] Non-production token accepted (enforcement off): "+
				"hold=%s token=%q", d.HoldRef, d.AttestationToken)
		}

		// ── Step 2: Verify Ed25519 signature BEFORE touching nonce ────────
		signingPayload := fmt.Sprintf(
			"%d:%s\n%d:%s\n%d:%s\n%d:%s\n%d:%s",
			len(d.HoldRef), d.HoldRef,
			len(d.Decision), d.Decision,
			len(d.DecisionNonce), d.DecisionNonce,
			len(d.GatewayTimestamp), d.GatewayTimestamp,
			len(d.HoldPayloadHash), d.HoldPayloadHash,
		)
		legacySigningPayload := d.HoldRef + "|" + d.Decision + "|" + d.DecisionNonce + "|" + d.GatewayTimestamp + "|" + d.HoldPayloadHash
		pubKeyBytes, err := base64.StdEncoding.DecodeString(d.Ed25519Pub)
		if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
			result["error"] = "invalid ed25519_pub encoding"
			results = append(results, result)
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(d.SignatureEd25519)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			result["error"] = "invalid signature encoding"
			results = append(results, result)
			continue
		}
		verifiedSigPayload := signingPayload
		if !ed25519.Verify(ed25519.PublicKey(pubKeyBytes), []byte(signingPayload), sigBytes) {
			if os.Getenv("CICADA_ALLOW_LEGACY_DECISION_SIG") == "true" &&
				ed25519.Verify(ed25519.PublicKey(pubKeyBytes), []byte(legacySigningPayload), sigBytes) {
				verifiedSigPayload = legacySigningPayload
			} else {
				log.Printf("[MOBILE] Signature verification FAILED: hold=%s device=%s",
					d.HoldRef, shortPub(d.Ed25519Pub))
				result["error"] = "Ed25519 signature verification failed"
				results = append(results, result)
				continue
			}
		}
		signingPayload = verifiedSigPayload

		// ── Step 2b: Strict Crypto-Agile + Cross-Family PQC verification ──
		// Enforces fail-closed PQC (pqc.EnforcePQC()), ML-DSA-87 default with
		// ML-DSA-65 backward compatibility (unless CICADA_MIN_PQC_LEVEL=87),
		// and independent SLH-DSA (FIPS 205) step-up for high-risk/tainted holds.
		var holdRiskScore float64
		var holdRiskReason *string
		_ = DB.QueryRow(ctx,
			`SELECT COALESCE(risk_score, 0), risk_reason FROM ciba_authorization_requests WHERE trace_id = $1`,
			d.HoldRef,
		).Scan(&holdRiskScore, &holdRiskReason)
		holdReasonStr := ""
		if holdRiskReason != nil {
			holdReasonStr = *holdRiskReason
		}
		requireStepUp := shouldRequireStepUp(holdRiskScore, holdReasonStr, d.RequireStepUpPQC)

		if pqcErr := verifyAgileDecisionSignature(signingPayload, devKeys, d, requireStepUp, enforcePQC); pqcErr != nil {
			log.Printf("[MOBILE][PQC] DENIED: hold=%s device=%s err=%v",
				d.HoldRef, shortPub(d.Ed25519Pub), pqcErr)
			result["error"] = pqcErr.Error()
			results = append(results, result)
			continue
		}
		if devKeys.MlDsa87Pub != "" || devKeys.MlDsa65Pub != "" {
			log.Printf("[MOBILE][PQC] Verification PASSED: hold=%s device=%s alg=%s step_up=%v",
				d.HoldRef, shortPub(d.Ed25519Pub), devKeys.PqcSigAlg, requireStepUp || d.SignatureSlhDsa != "")
		}

		// ── Step 3: Verify hold exists, is pending & unexpired, bound to device/tenant, and matches hash ──
		var storedHash, holdTargetDevice, holdTenantID string
		var requiredVotes int
		err = DB.QueryRow(ctx,
			`SELECT COALESCE(car.hold_payload_hash, encode(digest(hp.ciphertext, 'sha256'), 'hex'), ''),
			        COALESCE(hp.target_device, ''),
			        COALESCE(car.tenant_id::text, ''),
			        COALESCE(car.required_votes, 1)
			 FROM hold_payloads hp
			 JOIN ciba_authorization_requests car ON car.trace_id = hp.hold_ref
			 WHERE hp.hold_ref = $1
			   AND hp.expires_at > $2
			   AND car.expires_at > $2
			   AND car.status = 'pending'`,
			d.HoldRef, now,
		).Scan(&storedHash, &holdTargetDevice, &holdTenantID, &requiredVotes)
		if err != nil || storedHash == "" {
			log.Printf("[MOBILE] Hold unavailable, expired, or resolved: hold=%s err=%v", d.HoldRef, err)
			result["error"] = "hold not found, expired, or already resolved"
			results = append(results, result)
			continue
		}
		if requiredVotes < 1 {
			requiredVotes = 1
		}

		if authzErr := authorizeHoldDevice(d.Ed25519Pub, deviceTenantID, holdTargetDevice, holdTenantID, requiredVotes); authzErr != nil {
			log.Printf("[MOBILE][SECURITY] Unauthorized decision rejected: hold=%s device=%s err=%v",
				d.HoldRef, shortPub(d.Ed25519Pub), authzErr)
			result["error"] = authzErr.Error()
			results = append(results, result)
			continue
		}

		if subtle.ConstantTimeCompare([]byte(d.HoldPayloadHash), []byte(storedHash)) != 1 {
			log.Printf("[MOBILE] hold_payload_hash MISMATCH: hold=%s expected=%s got=%s",
				d.HoldRef, storedHash, d.HoldPayloadHash)
			result["error"] = "hold_payload_hash does not match stored action — possible action substitution"
			results = append(results, result)
			continue
		}

		// ── Step 4 & 5: Atomically consume nonce (eliminates TOCTOU replay) ──
		nonceTag, err := DB.Exec(ctx,
			`INSERT INTO decision_nonces (nonce, hold_ref, consumed_at, consumed_by, expires_at)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (nonce) DO UPDATE
			   SET consumed_at = EXCLUDED.consumed_at,
			       consumed_by = EXCLUDED.consumed_by
			   WHERE decision_nonces.consumed_at IS NULL
			     AND decision_nonces.hold_ref = EXCLUDED.hold_ref
			     AND decision_nonces.expires_at > EXCLUDED.consumed_at`,
			d.DecisionNonce, d.HoldRef, now, d.Ed25519Pub, now.Add(24*time.Hour),
		)
		if err != nil {
			log.Printf("[MOBILE] Nonce consumption DB error: hold=%s err=%v", d.HoldRef, err)
			result["error"] = "nonce consumption failed"
			results = append(results, result)
			continue
		}
		if nonceTag.RowsAffected() == 0 {
			result["error"] = "nonce already consumed or invalid — replay rejected"
			results = append(results, result)
			continue
		}

		// ── Step 6: Quorum handling (requiredVotes loaded atomically in Step 3) ──
		if requiredVotes > 1 {
			_, err = DB.Exec(ctx,
				`INSERT INTO quorum_votes (hold_ref, device_fingerprint, vote, signature, voted_at)
				 VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (hold_ref, device_fingerprint) DO NOTHING`,
				d.HoldRef, d.Ed25519Pub, d.Decision, d.SignatureEd25519, now,
			)
			if err != nil {
				result["error"] = "failed to record quorum vote"
				results = append(results, result)
				continue
			}

			var approvalCount int
			if err := DB.QueryRow(ctx,
				`SELECT COUNT(*) FROM quorum_votes
				 WHERE hold_ref = $1 AND vote = 'APPROVE'`,
				d.HoldRef,
			).Scan(&approvalCount); err != nil {
				result["error"] = "failed to tally quorum votes"
				results = append(results, result)
				continue
			}

			if approvalCount >= requiredVotes {
				_, _ = DB.Exec(ctx,
					`UPDATE ciba_authorization_requests
					 SET status = 'approved', responded_by = 'quorum',
					     responded_at = $1, updated_at = $1
					 WHERE trace_id = $2 AND status = 'pending' AND expires_at > $1`,
					now, d.HoldRef,
				)
				log.Printf("[MOBILE] Quorum met: hold=%s votes=%d/%d",
					d.HoldRef, approvalCount, requiredVotes)
			} else {
				log.Printf("[MOBILE] Quorum vote recorded: hold=%s votes=%d/%d",
					d.HoldRef, approvalCount, requiredVotes)
			}

			result["accepted"] = true
			result["quorum_status"] = map[string]any{
				"current_approvals": approvalCount,
				"required_votes":    requiredVotes,
				"resolved":          approvalCount >= requiredVotes,
			}
			results = append(results, result)
			continue
		}

		// ── Step 7: Single-approval mode — record directly ────────────────
		updTag, err := DB.Exec(ctx,
			`UPDATE ciba_authorization_requests
			 SET status = CASE WHEN $1 = 'APPROVE' THEN 'approved'
			                   WHEN $1 = 'REJECT' THEN 'denied'
			                   ELSE 'modified' END,
			     responded_by = $2,
			     responded_at = $3,
			     updated_at = $3
			 WHERE trace_id = $4 AND status = 'pending' AND expires_at > $3`,
			d.Decision, d.Ed25519Pub, now, d.HoldRef,
		)
		if err != nil {
			result["error"] = "failed to record decision"
			results = append(results, result)
			continue
		}
		if updTag.RowsAffected() == 0 {
			result["error"] = "hold expired or already resolved"
			results = append(results, result)
			continue
		}

		result["accepted"] = true
		results = append(results, result)

		log.Printf("[MOBILE] Decision verified+recorded: hold=%s decision=%s device=%s sig=VERIFIED",
			d.HoldRef, d.Decision, shortPub(d.Ed25519Pub))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"processed": len(decisions),
		"results":   results,
	})
}
