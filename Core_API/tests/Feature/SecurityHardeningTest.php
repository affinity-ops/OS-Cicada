<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */
namespace Tests\Feature;

use App\Http\Controllers\CibaController;
use Carbon\Carbon;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

/**
 * Security Hardening Regression Suite (Wave 2 Audit Remediation):
 *   - C-08: Authenticated, tenant-scoped POST /api/v1/tenant/keys
 *   - C-09: Fail-closed OperatorAuth even in local/testing when key is unset
 *   - H-05: CIBA payload_hash + decision signature binding, expiry/status checks, authenticated registerDevice
 *   - M-05: Removal of hardcoded admin@cicada.local backdoor route
 *   - M-08: Authenticated gateway heartbeat route (X-Gateway-Secret)
 */
class SecurityHardeningTest extends TestCase
{
    use DatabaseTransactions;

    private const TEST_OPERATOR_KEY = 'test-operator-secret-security-suite';
    private const TEST_GATEWAY_KEY  = 'test-gateway-secret-security-suite';

    private function seedTenantAndContact(string $email = 'owner@tenant.test'): array
    {
        $tenantId  = (string) Str::uuid();
        $contactId = (string) Str::uuid();

        DB::table('tenants')->insert([
            'id'                => $tenantId,
            'name'              => 'Security Test Tenant',
            'status'            => 'active',
            'plan'              => 'enterprise',
            'email_verified_at' => now(),
            'created_at'        => now(),
            'updated_at'        => now(),
        ]);

        DB::table('contacts')->insert([
            'id'         => $contactId,
            'tenant_id'  => $tenantId,
            'name'       => 'Security Test Contact',
            'email'      => $email,
            'is_primary' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $token = Str::random(64);
        DB::table('personal_access_tokens')->insert([
            'tokenable_type' => 'contact',
            'tokenable_id'   => $contactId,
            'name'           => "{$contactId}|{$tenantId}",
            'token'          => hash('sha256', $token),
            'abilities'      => json_encode(['portal:access']),
            'created_at'     => now(),
            'updated_at'     => now(),
            'last_used_at'   => now(),
            'expires_at'     => now()->addDays(7),
        ]);

        return [
            'tenant_id'  => $tenantId,
            'contact_id' => $contactId,
            'token'      => $token,
        ];
    }

    // ═══════════════════════════════════════════════════════════════════════
    // C-08: Tenant BYOK Key Binding Authentication & Tenant Scoping
    // ═══════════════════════════════════════════════════════════════════════

    public function test_tenant_keys_rejects_unauthenticated_request(): void
    {
        $response = $this->postJson('/api/v1/tenant/keys', [
            'tenant_id'    => (string) Str::uuid(),
            'api_provider' => 'openai',
            'api_key'      => 'sk-attacker-injected-key',
        ]);

        $response->assertStatus(401);
    }

    public function test_tenant_keys_rejects_cross_tenant_overwrite(): void
    {
        $tenantA = $this->seedTenantAndContact('a@tenant.test');
        $tenantB = $this->seedTenantAndContact('b@tenant.test');

        $response = $this->postJson(
            '/api/v1/tenant/keys',
            [
                'tenant_id'    => $tenantB['tenant_id'],
                'api_provider' => 'openai',
                'api_key'      => 'sk-cross-tenant-takeover',
            ],
            ['Authorization' => "Bearer {$tenantA['token']}"]
        );

        $response->assertStatus(403);
        $this->assertDatabaseMissing('tenant_keys', [
            'tenant_id' => $tenantB['tenant_id'],
            'provider'  => 'openai',
        ]);
    }

    public function test_tenant_keys_allows_authenticated_tenant_to_bind_own_key(): void
    {
        $tenant = $this->seedTenantAndContact('self@tenant.test');

        $response = $this->postJson(
            '/api/v1/tenant/keys',
            [
                'tenant_id'    => $tenant['tenant_id'],
                'api_provider' => 'openai',
                'api_key'      => 'sk-legitimate-byok-key',
            ],
            ['Authorization' => "Bearer {$tenant['token']}"]
        );

        $response->assertStatus(200);
        $this->assertDatabaseHas('tenant_keys', [
            'tenant_id' => $tenant['tenant_id'],
            'provider'  => 'openai',
        ]);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // C-09: OperatorAuth Fail-Closed Regression Tests
    // ═══════════════════════════════════════════════════════════════════════

    public function test_operator_auth_fails_closed_when_key_unset_in_testing_and_local(): void
    {
        config()->set('services.operator.api_key', '');

        // Must refuse in testing environment (never fail open)
        $this->getJson('/api/v1/dashboard/summary')->assertStatus(503);

        // Must also refuse in local environment
        $origEnv = app()['config']->get('app.env');
        app()['config']->set('app.env', 'local');
        try {
            $this->getJson('/api/v1/dashboard/summary')->assertStatus(503);
        } finally {
            app()['config']->set('app.env', $origEnv);
        }
    }

    public function test_operator_auth_rejects_missing_and_invalid_key_headers(): void
    {
        config()->set('services.operator.api_key', self::TEST_OPERATOR_KEY);

        $this->getJson('/api/v1/dashboard/summary')->assertStatus(401);

        $this->getJson('/api/v1/dashboard/summary', [
            'X-Operator-Key' => 'wrong-operator-key',
        ])->assertStatus(403);

        $this->getJson('/api/v1/dashboard/summary', [
            'X-Operator-Key' => self::TEST_OPERATOR_KEY,
        ])->assertStatus(200);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // H-05: CIBA Payload Binding, Decision Signature, Expiry & Device Auth
    // ═══════════════════════════════════════════════════════════════════════

    public function test_ciba_register_device_rejects_unauthenticated_and_cross_user_takeover(): void
    {
        $victim   = $this->seedTenantAndContact('victim@ciba.test');
        $attacker = $this->seedTenantAndContact('attacker@ciba.test');

        $kp     = sodium_crypto_sign_keypair();
        $sk     = sodium_crypto_sign_secretkey($kp);
        $pkB64  = base64_encode(sodium_crypto_sign_publickey($kp));
        $ts     = Carbon::now()->toIso8601String();
        $sigB64 = base64_encode(sodium_crypto_sign_detached("REGISTER:{$victim['contact_id']}:{$ts}", $sk));

        // Unauthenticated request must fail with 401
        $this->postJson('/api/v1/ciba/device/register', [
            'public_key'       => $pkB64,
            'device_name'      => 'Rogue Phone',
            'owner_id'         => $victim['contact_id'],
            'device_signature' => $sigB64,
            'registered_at'    => $ts,
        ])->assertStatus(401);

        // Authenticated attacker attempting to overwrite victim's device must fail with 403
        $this->postJson(
            '/api/v1/ciba/device/register',
            [
                'public_key'       => $pkB64,
                'device_name'      => 'Rogue Phone',
                'owner_id'         => $victim['contact_id'],
                'device_signature' => $sigB64,
                'registered_at'    => $ts,
            ],
            ['Authorization' => "Bearer {$attacker['token']}"]
        )->assertStatus(403);
    }

    public function test_ciba_respond_rejects_missing_or_mismatched_payload_hash(): void
    {
        config()->set('services.operator.api_key', self::TEST_OPERATOR_KEY);
        [$traceId, $pkB64, $sk, $createdAtIso, $payloadHash] = $this->seedPendingCibaHold();

        $msg = CibaController::buildResponseSigningPayload('approve', $traceId, $createdAtIso, $payloadHash);
        $sig = base64_encode(sodium_crypto_sign_detached($msg, $sk));

        // Missing payload_hash -> 422 validation failure (never skipped)
        $this->postJson(
            "/api/v1/admin/ciba/{$traceId}/respond",
            [
                'decision'          => 'approve',
                'device_signature'  => $sig,
                'device_public_key' => $pkB64,
                'responded_at'      => now()->toIso8601String(),
            ],
            ['X-Operator-Key' => self::TEST_OPERATOR_KEY]
        )->assertStatus(422);

        // Wrong payload_hash -> 403 mismatch
        $this->postJson(
            "/api/v1/admin/ciba/{$traceId}/respond",
            [
                'decision'          => 'approve',
                'device_signature'  => $sig,
                'device_public_key' => $pkB64,
                'responded_at'      => now()->toIso8601String(),
                'payload_hash'      => str_repeat('a', 64),
            ],
            ['X-Operator-Key' => self::TEST_OPERATOR_KEY]
        )->assertStatus(403);
    }

    public function test_ciba_respond_rejects_deny_signature_replayed_as_approve(): void
    {
        config()->set('services.operator.api_key', self::TEST_OPERATOR_KEY);
        [$traceId, $pkB64, $sk, $createdAtIso, $payloadHash] = $this->seedPendingCibaHold();

        // Operator signs DENY
        $denyMsg = CibaController::buildResponseSigningPayload('deny', $traceId, $createdAtIso, $payloadHash);
        $denySig = base64_encode(sodium_crypto_sign_detached($denyMsg, $sk));

        // Attacker replays the DENY signature with decision=approve -> MUST be rejected
        $this->postJson(
            "/api/v1/admin/ciba/{$traceId}/respond",
            [
                'decision'          => 'approve',
                'device_signature'  => $denySig,
                'device_public_key' => $pkB64,
                'responded_at'      => now()->toIso8601String(),
                'payload_hash'      => $payloadHash,
            ],
            ['X-Operator-Key' => self::TEST_OPERATOR_KEY]
        )->assertStatus(403);
    }

    public function test_ciba_respond_rejects_expired_and_already_resolved_holds(): void
    {
        config()->set('services.operator.api_key', self::TEST_OPERATOR_KEY);
        [$expiredTraceId, $pkB64, $sk, $createdAtIso, $payloadHash] = $this->seedPendingCibaHold(expired: true);

        $msg = CibaController::buildResponseSigningPayload('approve', $expiredTraceId, $createdAtIso, $payloadHash);
        $sig = base64_encode(sodium_crypto_sign_detached($msg, $sk));

        $this->postJson(
            "/api/v1/admin/ciba/{$expiredTraceId}/respond",
            [
                'decision'          => 'approve',
                'device_signature'  => $sig,
                'device_public_key' => $pkB64,
                'responded_at'      => now()->toIso8601String(),
                'payload_hash'      => $payloadHash,
            ],
            ['X-Operator-Key' => self::TEST_OPERATOR_KEY]
        )->assertStatus(410);

        // Second attempt on now-expired/non-pending hold -> 409
        $this->postJson(
            "/api/v1/admin/ciba/{$expiredTraceId}/respond",
            [
                'decision'          => 'approve',
                'device_signature'  => $sig,
                'device_public_key' => $pkB64,
                'responded_at'      => now()->toIso8601String(),
                'payload_hash'      => $payloadHash,
            ],
            ['X-Operator-Key' => self::TEST_OPERATOR_KEY]
        )->assertStatus(409);
    }

    public function test_ciba_respond_accepts_valid_bound_signature(): void
    {
        config()->set('services.operator.api_key', self::TEST_OPERATOR_KEY);
        [$traceId, $pkB64, $sk, $createdAtIso, $payloadHash] = $this->seedPendingCibaHold();

        $msg = CibaController::buildResponseSigningPayload('approve', $traceId, $createdAtIso, $payloadHash);
        $sig = base64_encode(sodium_crypto_sign_detached($msg, $sk));

        $this->postJson(
            "/api/v1/admin/ciba/{$traceId}/respond",
            [
                'decision'          => 'approve',
                'device_signature'  => $sig,
                'device_public_key' => $pkB64,
                'responded_at'      => now()->toIso8601String(),
                'payload_hash'      => $payloadHash,
            ],
            ['X-Operator-Key' => self::TEST_OPERATOR_KEY]
        )->assertStatus(200)
         ->assertJsonPath('decision', 'approved');

        $this->assertDatabaseHas('ciba_authorization_requests', [
            'trace_id' => $traceId,
            'status'   => 'approved',
        ]);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // M-05 & M-08: Dev Backdoor Removed & Gateway Heartbeat Auth
    // ═══════════════════════════════════════════════════════════════════════

    public function test_hardcoded_dev_login_backdoor_route_is_removed(): void
    {
        $response = $this->postJson('/api/v1/auth/login', [
            'email'    => 'admin@cicada.local',
            'password' => 'password',
        ]);

        $this->assertContains($response->getStatusCode(), [404, 405]);
    }

    public function test_gateway_heartbeat_requires_gateway_secret(): void
    {
        $payload = ['gateway_id' => 'gw-sec-test-1'];

        // Unconfigured key fails closed (503)
        config()->set('services.gateway.internal_key', '');
        $this->postJson('/api/v1/gateway/heartbeat', $payload)->assertStatus(503);

        // Configured key: missing header -> 401, wrong secret -> 403, valid -> 200
        config()->set('services.gateway.internal_key', self::TEST_GATEWAY_KEY);
        $this->postJson('/api/v1/gateway/heartbeat', $payload)->assertStatus(401);
        $this->postJson('/api/v1/gateway/heartbeat', $payload, [
            'X-Gateway-Secret' => 'wrong-secret',
        ])->assertStatus(403);

        $this->postJson('/api/v1/gateway/heartbeat', $payload, [
            'X-Gateway-Secret' => self::TEST_GATEWAY_KEY,
        ])->assertStatus(200)
          ->assertJsonPath('status', 'ok');
    }

    private function seedPendingCibaHold(bool $expired = false): array
    {
        $owner   = $this->seedTenantAndContact('ciba-owner-' . Str::random(6) . '@tenant.test');
        $agentId = (string) Str::uuid();
        $traceId = 'trace-' . Str::uuid();
        $hash    = hash('sha256', 'POST:https://api.stripe.com/v1/transfers:{"amount":5000}');

        DB::table('agents')->insert([
            'id'                 => $agentId,
            'tenant_id'          => $owner['tenant_id'],
            'name'               => 'ciba-test-agent',
            'agent_type'         => 'reactive',
            'pub_key_hash'       => 'evar-' . $agentId,
            'scope_entitlements' => json_encode(['proxy:write']),
            'trust_tier'         => 'nominal',
            'created_at'         => now(),
        ]);

        $kp    = sodium_crypto_sign_keypair();
        $sk    = sodium_crypto_sign_secretkey($kp);
        $pkB64 = base64_encode(sodium_crypto_sign_publickey($kp));

        DB::table('devices')->insert([
            'owner_id'      => $owner['contact_id'],
            'public_key'    => $pkB64,
            'device_name'   => 'Test Companion',
            'registered_at' => now(),
            'created_at'    => now(),
            'updated_at'    => now(),
        ]);

        $createdAt = Carbon::now()->subSeconds(5);
        $expiresAt = $expired ? Carbon::now()->subSeconds(1) : Carbon::now()->addMinutes(2);

        DB::table('ciba_authorization_requests')->insert([
            'id'                => (string) Str::uuid(),
            'trace_id'          => $traceId,
            'agent_id'          => $agentId,
            'tenant_id'         => $owner['tenant_id'],
            'agent_name'        => 'ciba-test-agent',
            'action_summary'    => 'High-value transfer',
            'target_url'        => 'https://api.stripe.com/v1/transfers',
            'hold_payload_hash' => $hash,
            'risk_score'        => 0.95,
            'status'            => 'pending',
            'expires_at'        => $expiresAt,
            'created_at'        => $createdAt,
            'updated_at'        => $createdAt,
        ]);

        $stored = DB::table('ciba_authorization_requests')->where('trace_id', $traceId)->first();
        $createdAtIso = Carbon::parse($stored->created_at)->toIso8601String();

        return [$traceId, $pkB64, $sk, $createdAtIso, $hash];
    }
}
