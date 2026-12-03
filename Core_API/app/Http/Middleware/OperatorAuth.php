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
 * Operator Authentication Middleware
 *
 * Protects all operator/admin API routes via a pre-shared key:
 *   X-Operator-Key header matched in constant time against OPERATOR_API_KEY.
 *
 * Always fails closed (HTTP 503) if OPERATOR_API_KEY is unset or empty,
 * including in local and testing environments.
 *
 * Usage in routes:
 *   Route::middleware('operator.auth')->group(function () { ... });
 */
class OperatorAuth
{
    public function handle(Request $request, Closure $next)
    {
        $expectedKey = config('services.operator.api_key');
        if ($expectedKey === null) {
            $expectedKey = env('OPERATOR_API_KEY');
        }

        // ── Fail closed when OPERATOR_API_KEY is unset or empty ───────────
        // Never bypass authentication in any environment (including local/testing).
        if (!is_string($expectedKey) || trim($expectedKey) === '') {
            Log::error('OperatorAuth: OPERATOR_API_KEY is not configured — refusing admin request.', [
                'env'  => app()->environment(),
                'path' => $request->path(),
            ]);
            return response()->json([
                'status'  => 'error',
                'message' => 'Operator authentication is not configured on this server (OPERATOR_API_KEY).',
            ], 503);
        }

        // ── Enforcement mode: key is configured → validate ────────────────
        $providedKey = $request->header('X-Operator-Key');

        if (!is_string($providedKey) || $providedKey === '') {
            return response()->json([
                'status'  => 'error',
                'message' => 'Operator authentication required. Provide X-Operator-Key header.',
            ], 401);
        }

        // Constant-time comparison to prevent timing attacks
        if (!hash_equals($expectedKey, $providedKey)) {
            Log::warning('OperatorAuth: Invalid operator key attempt', [
                'ip' => $request->ip(),
            ]);
            return response()->json([
                'status'  => 'error',
                'message' => 'Invalid operator key.',
            ], 403);
        }

        return $next($request);
    }
}
