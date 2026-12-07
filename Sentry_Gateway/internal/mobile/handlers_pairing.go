// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package mobile

// handlers_pairing.go — Phase 1: Zero-Secret QR Handshake
//                       Phase 2: Push Token Registration

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/asai/cicada/sentry/pkg/pqc"
)

// validatePairingPQCKeys validates optional/required PQC public keys supplied
// during device pairing and returns the resolved routine signature algorithm
// ("ML-DSA-87", "ML-DSA-65", or "" when PQC enforcement is disabled).
func validatePairingPQCKeys(req *HandshakeRequest, enforcePQC bool) (string, error) {
	if req.MlDsa87Pub != "" {
		if err := pqc.ValidateSigPublicKey(pqc.AlgMLDSA87, req.MlDsa87Pub); err != nil {
			return "", fmt.Errorf("invalid ml_dsa87_pub: %w", err)
		}
	}
	if req.MlDsa65Pub != "" {
		if err := pqc.ValidateSigPublicKey(pqc.AlgMLDSA65, req.MlDsa65Pub); err != nil {
			return "", fmt.Errorf("invalid ml_dsa65_pub: %w", err)
		}
	}
	if req.SlhDsaPub != "" {
		slhAlg := req.SlhDsaAlg
		if slhAlg == "" {
			slhAlg = pqc.DefaultStepUpSigAlg
		}
		if err := pqc.ValidateSLHDSAPublicKey(slhAlg, req.SlhDsaPub); err != nil {
			return "", fmt.Errorf("invalid slh_dsa_pub: %w", err)
		}
	}
	if req.MlKem1024Pub != "" {
		if err := pqc.ValidateKEMPublicKey(pqc.AlgMLKEM1024, req.MlKem1024Pub); err != nil {
			return "", fmt.Errorf("invalid ml_kem1024_pub: %w", err)
		}
	}
	if req.MlKem768Pub != "" {
		if err := pqc.ValidateKEMPublicKey(pqc.AlgMLKEM768, req.MlKem768Pub); err != nil {
			return "", fmt.Errorf("invalid ml_kem768_pub: %w", err)
		}
	}

	resolvedAlg := ""
	if req.MlDsa87Pub != "" {
		resolvedAlg = pqc.AlgMLDSA87
	} else if req.MlDsa65Pub != "" {
		resolvedAlg = pqc.AlgMLDSA65
	}

	if req.PqcSigAlg != "" {
		if req.PqcSigAlg != pqc.AlgMLDSA87 && req.PqcSigAlg != pqc.AlgMLDSA65 {
			return "", fmt.Errorf("unsupported pqc_sig_alg %q", req.PqcSigAlg)
		}
		if req.PqcSigAlg == pqc.AlgMLDSA87 && req.MlDsa87Pub == "" {
			return "", fmt.Errorf("pqc_sig_alg=ML-DSA-87 requires ml_dsa87_pub")
		}
		if req.PqcSigAlg == pqc.AlgMLDSA65 && req.MlDsa65Pub == "" {
			return "", fmt.Errorf("pqc_sig_alg=ML-DSA-65 requires ml_dsa65_pub")
		}
		resolvedAlg = req.PqcSigAlg
	}

	if resolvedAlg != "" {
		if err := pqc.ValidateSigAlgAllowed(resolvedAlg); err != nil {
			return "", err
		}
		return resolvedAlg, nil
	}

	if enforcePQC {
		return "", fmt.Errorf("post-quantum public key required (ml_dsa87_pub) — classical-only pairing rejected under fail-closed PQC enforcement")
	}
	return "", nil
}

func HandleHandshake(w http.ResponseWriter, r *http.Request) {
	// Read raw body for debugging
	bodyBytes, readErr := io.ReadAll(r.Body)
	if readErr != nil {
		writeError(w, "failed to read body", http.StatusBadRequest)
		return
	}
	// Log truncated raw body (max 500 chars for readability)
	rawStr := string(bodyBytes)
	if len(rawStr) > 500 {
		rawStr = rawStr[:500] + "...(truncated)"
	}
	log.Printf("[MOBILE] Handshake RAW body (%d bytes): %s", len(bodyBytes), rawStr)

	var req HandshakeRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeError(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	// Debug: log PQC key lengths and diagnostic info from the app
	log.Printf("[MOBILE] Handshake received: ed25519=%d, x25519=%d, pqc_sig_alg=%q, ml_dsa87=%d, slh_dsa=%d, ml_kem1024=%d, ml_dsa65=%d, ml_kem768=%d, pqc_diag=%q",
		len(req.Ed25519Pub), len(req.X25519Pub), req.PqcSigAlg, len(req.MlDsa87Pub), len(req.SlhDsaPub), len(req.MlKem1024Pub), len(req.MlDsa65Pub), len(req.MlKem768Pub), req.PqcDiag)

	// ── Validate required fields ──────────────────────────────────────────
	if req.Ed25519Pub == "" || req.X25519Pub == "" ||
		req.Nonce == "" || req.ChallengeSignature == "" {
		writeError(w, "missing required fields: ed25519_pub, x25519_pub, nonce, challenge_signature", http.StatusBadRequest)
		return
	}

	// ── Validate PQC public keys & fail-closed PQC policy ─────────────────
	resolvedPqcSigAlg, pqcErr := validatePairingPQCKeys(&req, pqc.EnforcePQC())
	if pqcErr != nil {
		log.Printf("[MOBILE][PQC] Handshake rejected: %v", pqcErr)
		writeError(w, pqcErr.Error(), http.StatusBadRequest)
		return
	}

	ctx := r.Context()

	// ── Lookup the challenge nonce to find the TenantID ───────────────────
	// QR carries base64; DB stores hex — convert before lookup.
	nonceBytes, err := base64.StdEncoding.DecodeString(req.Nonce)
	if err != nil {
		writeError(w, "invalid nonce encoding", http.StatusBadRequest)
		return
	}
	hexNonce := hex.EncodeToString(nonceBytes)

	var tenantID string
	var expiresAt time.Time
	err = DB.QueryRow(ctx,
		`SELECT tenant_id, expires_at FROM mobile_pairing_challenges WHERE nonce = $1`,
		hexNonce,
	).Scan(&tenantID, &expiresAt)
	if err != nil {
		log.Printf("[MOBILE] Handshake failed: challenge nonce not found %s", req.Nonce)
		writeError(w, "challenge not found or already consumed", http.StatusUnauthorized)
		return
	}
	if time.Now().After(expiresAt) {
		log.Printf("[MOBILE] Handshake failed: challenge expired for nonce %s", req.Nonce)
		writeError(w, "challenge expired", http.StatusUnauthorized)
		return
	}

	// ── Decode the Ed25519 public key ─────────────────────────────────────
	pubKeyBytes, err := base64.StdEncoding.DecodeString(req.Ed25519Pub)
	if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
		writeError(w, "invalid ed25519_pub: must be valid base64 (32 bytes)", http.StatusBadRequest)
		return
	}
	pubKey := ed25519.PublicKey(pubKeyBytes)

	// ── Decode and verify the signature ───────────────────────────────────
	// The device signed the nonce from the QR payload's 'n' field.
	// The nonce is the sole signing payload — it's unique per challenge,
	// cryptographically random (32 bytes), and bound to this specific
	// pairing session via the database record.
	//
	// The device's newly-generated Ed25519 private key signs this nonce
	// to prove possession of the corresponding public key.
	expectedPayload := req.Nonce

	sigBytes, err := base64.StdEncoding.DecodeString(req.ChallengeSignature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		writeError(w, "invalid signature: must be valid base64 (64 bytes)", http.StatusBadRequest)
		return
	}

	if !ed25519.Verify(pubKey, []byte(expectedPayload), sigBytes) {
		log.Printf("[MOBILE] Handshake signature verification FAILED for tenant=%s (nonce=%s)", tenantID, req.Nonce)
		writeError(w, "signature verification failed — challenge response invalid", http.StatusUnauthorized)
		return
	}

	// ── Atomically consume the challenge (prevents concurrent TOCTOU replay) ──
	delTag, err := DB.Exec(ctx,
		`DELETE FROM mobile_pairing_challenges WHERE nonce = $1 AND expires_at > NOW()`,
		hexNonce,
	)
	if err != nil || delTag.RowsAffected() == 0 {
		writeError(w, "challenge already consumed or expired", http.StatusUnauthorized)
		return
	}

	// ── Revoke ALL existing devices for this tenant (security) ───────────
	// When a new device pairs, ALL old devices for the same tenant are
	// revoked. This prevents a scenario where an attacker with an
	// extracted key from an old device can still sign decisions while
	// the operator believes they've re-paired on a new device.
	revokeResult, err := DB.Exec(ctx,
		`UPDATE mobile_devices SET status = 'revoked', updated_at = $1
		 WHERE tenant_id = $2 AND status = 'active'`,
		time.Now().UTC(), tenantID,
	)
	if err != nil {
		log.Printf("[MOBILE] Failed to revoke old devices for tenant=%s: %v", tenantID, err)
	} else if revokeResult.RowsAffected() > 0 {
		log.Printf("[MOBILE] Revoked %d existing device(s) for tenant=%s on re-pairing",
			revokeResult.RowsAffected(), tenantID)
	}

	// ── Insert the new device record ──────────────────────────────────────
	// Store classical (Ed25519, X25519) and crypto-agile post-quantum public
	// keys (ML-DSA-87, SLH-DSA, ML-KEM-1024) alongside legacy ML-DSA-65 and
	// ML-KEM-768 columns for backward compatibility.
	now := time.Now().UTC()
	_, err = DB.Exec(ctx,
		`INSERT INTO mobile_devices
			(tenant_id, ed25519_pub, x25519_pub,
			 pqc_sig_alg, ml_dsa87_pub, slh_dsa_pub, ml_kem1024_pub,
			 ml_dsa65_pub, ml_kem768_pub,
			 status, paired_at, last_heartbeat_at, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', $10, $10, $10, $10)
		 ON CONFLICT (ed25519_pub) DO UPDATE SET
			pqc_sig_alg = EXCLUDED.pqc_sig_alg,
			ml_dsa87_pub = EXCLUDED.ml_dsa87_pub,
			slh_dsa_pub = EXCLUDED.slh_dsa_pub,
			ml_kem1024_pub = EXCLUDED.ml_kem1024_pub,
			ml_dsa65_pub = EXCLUDED.ml_dsa65_pub,
			ml_kem768_pub = EXCLUDED.ml_kem768_pub,
			status = 'active',
			paired_at = EXCLUDED.paired_at,
			updated_at = EXCLUDED.updated_at`,
		tenantID, req.Ed25519Pub, req.X25519Pub,
		resolvedPqcSigAlg, req.MlDsa87Pub, req.SlhDsaPub, req.MlKem1024Pub,
		req.MlDsa65Pub, req.MlKem768Pub, now,
	)
	if err != nil {
		log.Printf("[MOBILE] Failed to insert device: %v", err)
		writeError(w, "device registration failed", http.StatusInternalServerError)
		return
	}

	log.Printf("[MOBILE] Device paired: tenant=%s fingerprint=%s",
		tenantID, shortPub(req.Ed25519Pub))

	// ── Bootstrap aegis_devices record ───────────────────────────────────────
	// Insert a minimal record so the portal shows the device immediately.
	// The app's /v1/device/enroll call will upsert richer info (model, OS, etc.)
	// once it fires. This ensures the device always appears in the portal even
	// if enrollment fails.
	var gatewayNodeID string
	_ = DB.QueryRow(ctx, `SELECT id FROM gateway_instances LIMIT 1`).Scan(&gatewayNodeID)
	if gatewayNodeID != "" {
		_, _ = DB.Exec(ctx, `
			INSERT INTO aegis_devices
				(operator_evar_id, tenant_id, gateway_node_id, device_id, platform,
				 os_version, model, app_version, is_active, pairing_timestamp, last_seen_at)
			VALUES ('', $1, $2, $3, 'android', '', 'Unknown Device', '', true, NOW(), NOW())
			ON CONFLICT (device_id) DO UPDATE SET
				tenant_id        = EXCLUDED.tenant_id,
				gateway_node_id  = EXCLUDED.gateway_node_id,
				is_active        = true,
				pairing_timestamp = NOW(),
				last_seen_at     = NOW()`,
			tenantID, gatewayNodeID, req.Ed25519Pub,
		)
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "success",
		"data": map[string]any{
			"token": req.Ed25519Pub,
		},
	})
}

// verifyPushTokenPoP verifies an Ed25519 proof-of-possession signature over
// "push-token:<ed25519_pub>:<platform>:<push_token>:<timestamp>" within ±5m.
func verifyPushTokenPoP(req PushTokenRequest, now time.Time) bool {
	if req.Ed25519PubFingerprint == "" || req.Timestamp == "" || req.SignatureEd25519 == "" {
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
	pubBytes, err := decodeEd25519Key(req.Ed25519PubFingerprint)
	if err != nil {
		return false
	}
	sigBytes, err := decodeEd25519Sig(req.SignatureEd25519)
	if err != nil {
		return false
	}
	payload := fmt.Sprintf("push-token:%s:%s:%s:%s", req.Ed25519PubFingerprint, req.Platform, req.PushToken, req.Timestamp)
	return ed25519.Verify(pubBytes, []byte(payload), sigBytes)
}

// HandlePushToken processes POST /v1/mobile/push-token.
//
// Called by the app on boot and whenever the FCM/APNs token refreshes.
// Requires EITHER valid Ed25519 device proof-of-possession OR authenticated
// internal/operator gateway credentials (H-11).
func HandlePushToken(w http.ResponseWriter, r *http.Request) {
	var req PushTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	if req.PushToken == "" || req.Ed25519PubFingerprint == "" {
		writeError(w, "push_token and ed25519_pub_fingerprint are required", http.StatusBadRequest)
		return
	}

	if req.Platform != "android" && req.Platform != "ios" {
		writeError(w, "platform must be 'android' or 'ios'", http.StatusBadRequest)
		return
	}

	if !hasOperatorOrInternalAuth(r) && !verifyPushTokenPoP(req, time.Now().UTC()) {
		writeError(w, "unauthorized — valid device Ed25519 PoP signature or operator auth required", http.StatusUnauthorized)
		return
	}

	if DB == nil {
		writeError(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	// ── Update the device's push token ────────────────────────────────────
	ctx := r.Context()
	result, err := DB.Exec(ctx,
		`UPDATE mobile_devices
		 SET push_token = $1, push_platform = $2, updated_at = NOW()
		 WHERE ed25519_pub = $3 AND status = 'active'`,
		req.PushToken, req.Platform, req.Ed25519PubFingerprint,
	)
	if err != nil {
		log.Printf("[MOBILE] Push token update failed: %v", err)
		writeError(w, "push token update failed", http.StatusInternalServerError)
		return
	}

	if result.RowsAffected() == 0 {
		writeError(w, "device not found or not active", http.StatusNotFound)
		return
	}

	log.Printf("[MOBILE] Push token registered: device=%s platform=%s",
		shortPub(req.Ed25519PubFingerprint),
		req.Platform)

	writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
}
