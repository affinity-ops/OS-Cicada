<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;

/**
 * Gateway-to-Platform Authentication Middleware
 *
 * Protects Zone 3 (internal) and gateway heartbeat routes called by the Sentry
 * Gateway binary via a shared secret:
 *   X-Gateway-Secret header matched in constant time against GATEWAY_INTERNAL_KEY.
 *
 * Always fails closed (HTTP 503) if GATEWAY_INTERNAL_KEY is unset or empty,
 * including in local and testing environments.
 *
 * The Sentry Gateway sends this header from its CICADA_INTERNAL_KEY env var.
 */
class GatewayAuth
{
    public function handle(Request $request, Closure $next)
    {
        $expectedKey = config('services.gateway.internal_key');
        if ($expectedKey === null) {
            $expectedKey = env('GATEWAY_INTERNAL_KEY');
        }

        // ── Fail closed when GATEWAY_INTERNAL_KEY is unset or empty ───────
        if (!is_string($expectedKey) || trim($expectedKey) === '') {
            Log::error('GatewayAuth: GATEWAY_INTERNAL_KEY is not configured — refusing internal request.', [
                'env'  => app()->environment(),
                'path' => $request->path(),
            ]);
            return response()->json([
                'status'  => 'error',
                'message' => 'Gateway authentication is not configured on this server (GATEWAY_INTERNAL_KEY).',
            ], 503);
        }

        // ── Enforcement mode: validate the shared secret ──────────────────
        $providedKey = $request->header('X-Gateway-Secret');

        if (!is_string($providedKey) || $providedKey === '') {
            Log::warning('GatewayAuth: Rejected request — missing X-Gateway-Secret header', [
                'ip'   => $request->ip(),
                'path' => $request->path(),
            ]);
            return response()->json([
                'status'  => 'error',
                'message' => 'Internal authentication required.',
            ], 401);
        }

        // Constant-time comparison
        if (!hash_equals($expectedKey, $providedKey)) {
            Log::warning('GatewayAuth: Rejected request — invalid gateway secret', [
                'ip' => $request->ip(),
            ]);
            return response()->json([
                'status'  => 'error',
                'message' => 'Invalid internal key.',
            ], 403);
        }

        return $next($request);
    }
}
