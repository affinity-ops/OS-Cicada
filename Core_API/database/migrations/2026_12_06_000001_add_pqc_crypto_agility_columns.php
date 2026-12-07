<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/**
 * Additive PQC Crypto-Agility Columns (ML-DSA-87 + SLH-DSA + ML-KEM-1024).
 *
 * Mirrors Sentry_Gateway/migrations/018_pqc_crypto_agility.sql.
 * Never drops legacy ml_dsa65_pub or ml_kem768_pub columns.
 * Uses ALTER TABLE IF EXISTS / ADD COLUMN IF NOT EXISTS so it is safe whether
 * mobile_devices lives in the Go-managed `sentry` schema or `public` schema.
 */
return new class extends Migration
{
    public function up(): void
    {
        foreach (['sentry.mobile_devices', 'public.mobile_devices'] as $table) {
            DB::statement("ALTER TABLE IF EXISTS {$table} ADD COLUMN IF NOT EXISTS pqc_sig_alg TEXT NOT NULL DEFAULT ''");
            DB::statement("ALTER TABLE IF EXISTS {$table} ADD COLUMN IF NOT EXISTS ml_dsa87_pub TEXT NOT NULL DEFAULT ''");
            DB::statement("ALTER TABLE IF EXISTS {$table} ADD COLUMN IF NOT EXISTS slh_dsa_pub TEXT NOT NULL DEFAULT ''");
            DB::statement("ALTER TABLE IF EXISTS {$table} ADD COLUMN IF NOT EXISTS ml_kem1024_pub TEXT NOT NULL DEFAULT ''");
        }
    }

    public function down(): void
    {
        // Additive PQC migration: intentionally no-op on down() to prevent
        // accidental loss of enrolled post-quantum device public keys.
    }
};
