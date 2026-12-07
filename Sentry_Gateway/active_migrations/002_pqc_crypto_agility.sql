-- © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
-- SPDX-License-Identifier: Apache-2.0
-- ============================================================================
-- Active Migration 002: Crypto-Agile Cross-Family PQC Columns on Mobile Devices
-- ============================================================================
--
-- Additive migration upgrading mobile_devices to support NIST FIPS 204
-- Category 5 (ML-DSA-87), NIST FIPS 205 stateless hash-based step-up
-- signatures (SLH-DSA-SHA2-128f), and NIST FIPS 203 Category 5 (ML-KEM-1024).
--
-- Backward compatibility:
--   ml_dsa65_pub and ml_kem768_pub (created in 001_isolated_schema.sql) are
--   NEVER dropped so existing paired devices continue to verify cleanly unless
--   CICADA_MIN_PQC_LEVEL=87 is enforced.
--
-- Safe to re-run: uses ADD COLUMN IF NOT EXISTS.
-- ============================================================================

ALTER TABLE mobile_devices ADD COLUMN IF NOT EXISTS pqc_sig_alg TEXT NOT NULL DEFAULT '';
ALTER TABLE mobile_devices ADD COLUMN IF NOT EXISTS ml_dsa87_pub TEXT NOT NULL DEFAULT '';
ALTER TABLE mobile_devices ADD COLUMN IF NOT EXISTS slh_dsa_pub TEXT NOT NULL DEFAULT '';
ALTER TABLE mobile_devices ADD COLUMN IF NOT EXISTS ml_kem1024_pub TEXT NOT NULL DEFAULT '';
