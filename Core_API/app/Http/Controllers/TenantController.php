<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Crypt;
use App\Services\AuditService;

class TenantController extends Controller
{
    /**
     * Store and encrypt a Bring-Your-Own-Key (BYOK) for the authenticated tenant.
     *
     * Operates behind 'portal.auth' middleware. The target tenant is always
     * derived from the authenticated session (`portal_tenant_id`); if a client
     * supplies `tenant_id`, it must match the authenticated tenant or HTTP 403
     * is returned.
     *
     * @param \Illuminate\Http\Request $request
     * @return \Illuminate\Http\JsonResponse
     */
    public function bindKey(Request $request)
    {
        $authenticatedTenantId = $request->attributes->get('portal_tenant_id');
        if (!is_string($authenticatedTenantId) || $authenticatedTenantId === '') {
            return response()->json([
                'status'  => 'error',
                'message' => 'Authenticated tenant context required.',
            ], 401);
        }

        // 1. Validate payload enforcing strict type-safety and presence constraints.
        $validated = $request->validate([
            'tenant_id'    => 'sometimes|uuid',
            'api_provider' => 'required|string|max:64|alpha_dash',
            'api_key'      => 'required|string|min:1|max:4096',
        ]);

        // Enforce strict tenant isolation: never allow binding keys for another tenant.
        if (isset($validated['tenant_id']) && !hash_equals($authenticatedTenantId, (string) $validated['tenant_id'])) {
            return response()->json([
                'status'  => 'error',
                'message' => 'Forbidden: cannot bind API keys for another tenant.',
            ], 403);
        }

        $tenantId = $authenticatedTenantId;

        // 2. Encryption
        // We never store raw API keys. We use Laravel's Crypt facade, which intrinsically
        // implements AES-256-GCM symmetric encryption using the APP_KEY environment variable.
        $encryptedKey = Crypt::encryptString($validated['api_key']);

        $existing = DB::table('tenant_keys')
            ->where('tenant_id', $tenantId)
            ->where('provider', $validated['api_provider'])
            ->first();

        // 3. Persistent Storage
        // We use updateOrInsert to handle key rotation gracefully, matching against
        // the unique constraint (tenant_id + provider) defined in our migration schema.
        DB::table('tenant_keys')->updateOrInsert(
            ['tenant_id' => $tenantId, 'provider' => $validated['api_provider']],
            ['payload_encrypted' => $encryptedKey, 'updated_at' => now()]
        );

        AuditService::log(
            $request,
            'api_key_rotated',
            'api_key',
            $tenantId . ':' . $validated['api_provider'],
            $existing ? ['action' => 'rotated'] : ['action' => 'created'],
            ['provider' => $validated['api_provider']],
            'Tenant bound or rotated API key'
        );

        return response()->json([
            'status'  => 'success',
            'message' => 'BYOK credentials bound securely.',
        ], 200);
    }
}
