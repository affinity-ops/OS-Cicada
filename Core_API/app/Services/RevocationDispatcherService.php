<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */
namespace App\Services;

use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Throwable;

/**
 * RevocationDispatcherService — Cross-System Revocation (H2.3).
 *
 * When Cicada quarantines an agent, the agent may still hold independent OAuth
 * tokens for Slack, Stripe, GitHub, etc. This service dispatches outbound
 * revocation events to configured external IdP/SIEM endpoints so those systems
 * can revoke the agent's sessions universally.
 *
 * Wire format follows the IETF Shared Signals Framework (SSF) / Continuous
 * Access Evaluation Protocol (CAEP) standard. IdPs that support CAEP (Okta,
 * Microsoft Entra, Google Workspace) can consume these events natively.
 *
 * @see https://openid.net/specs/openid-caep-specification-1_0.html
 */
class RevocationDispatcherService
{
    /**
     * Maximum consecutive failures before a webhook is auto-disabled.
     * After this threshold, an alert is raised and the webhook stops firing.
     */
    private const MAX_CONSECUTIVE_FAILURES = 5;

    /**
     * Dispatch a cross-system revocation event to all configured webhooks
     * for the given tenant that subscribe to the specified event type.
     *
     * This method is fire-and-forget: failures are logged but never propagate
     * to the caller. A webhook delivery failure must never prevent internal
     * quarantine from completing.
     *
     * @param string $eventType  One of: agent_quarantined, circuit_breaker_trip,
     *                           operator_quarantine, attestation_failed, canary_triggered
     * @param string $tenantId   UUID of the tenant
     * @param string $agentId    UUID of the quarantined agent
     * @param array  $context    Additional context (reason, trace_id, etc.)
     */
    public static function dispatch(string $eventType, string $tenantId, string $agentId, array $context = []): void
    {
        try {
            // Guard: if revocation_webhooks table doesn't exist yet (migration pending),
            // skip silently. This prevents crashes during rolling deployments.
            if (!Schema::hasTable('revocation_webhooks')) {
                return;
            }

            // Fetch enabled webhooks for this tenant that subscribe to this event type.
            $webhooks = DB::table('revocation_webhooks')
                ->where('tenant_id', $tenantId)
                ->where('enabled', true)
                ->whereJsonContains('event_types', $eventType)
                ->get();

            if ($webhooks->isEmpty()) {
                return;
            }

            // Build the CAEP-compatible Security Event Token (SET) payload.
            // This follows the IETF SSF/CAEP wire format so IdPs can consume
            // these events natively without custom integration code.
            $caepPayload = self::buildCaepEvent($eventType, $tenantId, $agentId, $context);

            foreach ($webhooks as $webhook) {
                try {
                    self::deliverWebhook($webhook, $caepPayload);
                } catch (Throwable $e) {
                    self::recordFailure($webhook, $e->getMessage());
                }
            }
        } catch (Throwable $e) {
            // Never fail the main quarantine operation if revocation dispatch fails.
            Log::error("RevocationDispatcherService: top-level failure: " . $e->getMessage());
        }
    }

    /**
     * Build a CAEP-compatible Security Event Token (SET) payload.
     *
     * Format follows OpenID CAEP specification 1.0:
     * - `iss`: Cicada instance identifier
     * - `iat`: Event timestamp
     * - `jti`: Unique event identifier
     * - `events`: CAEP event body keyed by event URI
     *
     * @see https://openid.net/specs/openid-caep-specification-1_0.html#section-3
     */
    private static function buildCaepEvent(string $eventType, string $tenantId, string $agentId, array $context): array
    {
        $eventUri = match ($eventType) {
            'agent_quarantined', 'operator_quarantine'
                => 'https://schemas.openid.net/secevent/caep/event-type/session-revoked',
            'circuit_breaker_trip'
                => 'https://schemas.openid.net/secevent/caep/event-type/credential-change',
            'attestation_failed'
                => 'https://schemas.openid.net/secevent/caep/event-type/assurance-level-change',
            'canary_triggered'
                => 'https://schemas.openid.net/secevent/caep/event-type/token-claims-change',
            default
                => 'https://schemas.openid.net/secevent/caep/event-type/session-revoked',
        };

        return [
            'iss'    => config('app.url', 'https://cicada.cloud'),
            'iat'    => now()->timestamp,
            'jti'    => (string) \Illuminate\Support\Str::uuid(),
            'aud'    => $tenantId,
            'events' => [
                $eventUri => [
                    'subject' => [
                        'subject_type' => 'agent',
                        'agent_id'     => $agentId,
                        'tenant_id'    => $tenantId,
                    ],
                    'event_timestamp' => now()->toIso8601String(),
                    'reason_admin'    => [
                        'en' => $context['reason'] ?? "Agent $agentId has been quarantined by Cicada governance platform.",
                    ],
                    'initiating_entity' => $context['initiator'] ?? 'cicada-governance',
                    'cicada_context'    => [
                        'event_type'   => $eventType,
                        'trace_id'     => $context['trace_id'] ?? null,
                        'risk_score'   => $context['risk_score'] ?? null,
                        'reason_codes' => $context['reason_codes'] ?? [],
                    ],
                ],
            ],
        ];
    }

    /**
     * Non-routable / private / reserved IPv4 CIDRs that must never be contacted
     * by outbound revocation webhooks (H-12).
     */
    private const BLOCKED_IPV4_CIDRS = [
        '0.0.0.0/8',          // "This network"
        '10.0.0.0/8',         // RFC 1918 private
        '100.64.0.0/10',      // RFC 6598 CGNAT / shared address space
        '127.0.0.0/8',        // Loopback
        '169.254.0.0/16',     // Link-local / cloud IMDS (169.254.169.254)
        '172.16.0.0/12',      // RFC 1918 private
        '192.0.0.0/24',       // IETF protocol assignments
        '192.0.2.0/24',       // TEST-NET-1
        '192.168.0.0/16',     // RFC 1918 private
        '198.18.0.0/15',      // Benchmarking
        '198.51.100.0/24',    // TEST-NET-2
        '203.0.113.0/24',     // TEST-NET-3
        '224.0.0.0/4',        // Multicast
        '240.0.0.0/4',        // Reserved & broadcast (255.255.255.255)
    ];

    /**
     * Non-routable / private / reserved IPv6 CIDRs that must never be contacted
     * by outbound revocation webhooks (H-12).
     */
    private const BLOCKED_IPV6_CIDRS = [
        '::/128',             // Unspecified
        '::1/128',            // Loopback
        '::/96',              // Deprecated IPv4-compatible IPv6
        '::ffff:0:0/96',      // IPv4-mapped IPv6 (prevents ::ffff:127.0.0.1 bypass)
        '64:ff9b::/96',       // NAT64 well-known prefix
        '64:ff9b:1::/48',     // NAT64 local-use prefix
        '100::/64',           // Discard-only
        '2001:10::/28',       // ORCHID
        '2001:db8::/32',      // Documentation
        'fc00::/7',           // Unique Local Address (ULA: fc00::/fd00::)
        'fe80::/10',          // Link-local
        'fec0::/10',          // Deprecated site-local
        'ff00::/8',           // Multicast
    ];

    /**
     * Check whether an IPv4 or IPv6 address is strictly a globally routable public IP.
     */
    public static function isSafePublicIp(string $ip): bool
    {
        $trimmed = trim($ip, " \t\n\r\0\x0B[]");
        if ($trimmed === '' || filter_var($trimmed, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        $ipBin = @inet_pton($trimmed);
        if ($ipBin === false) {
            return false;
        }

        $cidrs = strlen($ipBin) === 4 ? self::BLOCKED_IPV4_CIDRS : self::BLOCKED_IPV6_CIDRS;
        foreach ($cidrs as $cidr) {
            if (self::ipInCidr($ipBin, $cidr)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Resolve both A (IPv4) and AAAA (IPv6) records for a webhook URL and verify
     * that EVERY resolved IP is strictly public. Returns pinned host/port/IP
     * metadata suitable for CURLOPT_RESOLVE, or null if the endpoint is unsafe.
     *
     * @param callable|null $dnsResolver Optional resolver `fn(string $host): array<int, string>` for testing.
     * @return array{host: string, port: int, ip: string, ips: array<int, string>}|null
     */
    public static function resolveAndValidateEndpoint(string $url, ?callable $dnsResolver = null): ?array
    {
        $parsedUrl = parse_url($url);
        if (!is_array($parsedUrl)) {
            return null;
        }

        // Require HTTPS only; reject userinfo to prevent URL parser differentials
        if (strtolower((string) ($parsedUrl['scheme'] ?? '')) !== 'https') {
            return null;
        }
        if (isset($parsedUrl['user']) || isset($parsedUrl['pass'])) {
            return null;
        }

        $rawHost = $parsedUrl['host'] ?? null;
        if (!is_string($rawHost) || $rawHost === '') {
            return null;
        }

        $port = isset($parsedUrl['port']) ? (int) $parsedUrl['port'] : 443;
        if ($port < 1 || $port > 65535) {
            return null;
        }

        $cleanHost = strtolower(trim($rawHost, '[]'));
        if (
            $cleanHost === '' ||
            $cleanHost === 'localhost' ||
            str_ends_with($cleanHost, '.localhost') ||
            str_ends_with($cleanHost, '.local') ||
            str_ends_with($cleanHost, '.internal')
        ) {
            return null;
        }

        // Direct IP literal (IPv4 or IPv6)
        if (filter_var($cleanHost, FILTER_VALIDATE_IP) !== false) {
            if (!self::isSafePublicIp($cleanHost)) {
                return null;
            }
            return [
                'host' => $cleanHost,
                'port' => $port,
                'ip'   => $cleanHost,
                'ips'  => [$cleanHost],
            ];
        }

        // Resolve BOTH A (IPv4) and AAAA (IPv6) records
        $ips = $dnsResolver !== null
            ? $dnsResolver($cleanHost)
            : self::resolveAllIps($cleanHost);

        if (!is_array($ips) || count($ips) === 0) {
            return null;
        }

        // Every resolved IP MUST be globally routable (prevents dual-stack / multi-record bypass)
        $validatedIps = [];
        foreach ($ips as $ip) {
            if (!is_string($ip) || !self::isSafePublicIp($ip)) {
                return null;
            }
            $validatedIps[] = trim($ip, '[]');
        }

        return [
            'host' => $cleanHost,
            'port' => $port,
            'ip'   => $validatedIps[0],
            'ips'  => $validatedIps,
        ];
    }

    /**
     * Build a CURLOPT_RESOLVE pinning entry ("host:port:ip" or "host:port:[ipv6]")
     * so libcurl connects ONLY to the pre-validated IP (prevents DNS rebinding TOCTOU).
     */
    public static function buildCurlResolveEntry(string $host, int $port, string $ip): string
    {
        $cleanIp = trim($ip, '[]');
        $formattedIp = str_contains($cleanIp, ':') ? "[{$cleanIp}]" : $cleanIp;
        return "{$host}:{$port}:{$formattedIp}";
    }

    /**
     * Resolve all A and AAAA records for a hostname.
     *
     * @return array<int, string>
     */
    private static function resolveAllIps(string $host): array
    {
        $ips = [];

        $aRecords = @dns_get_record($host, DNS_A);
        if (is_array($aRecords)) {
            foreach ($aRecords as $rec) {
                if (!empty($rec['ip']) && is_string($rec['ip'])) {
                    $ips[] = $rec['ip'];
                }
            }
        }

        $aaaaRecords = @dns_get_record($host, DNS_AAAA);
        if (is_array($aaaaRecords)) {
            foreach ($aaaaRecords as $rec) {
                if (!empty($rec['ipv6']) && is_string($rec['ipv6'])) {
                    $ips[] = $rec['ipv6'];
                }
            }
        }

        return array_values(array_unique($ips));
    }

    private static function ipInCidr(string $ipBin, string $cidr): bool
    {
        [$subnet, $prefixLenStr] = explode('/', $cidr, 2);
        $subnetBin = @inet_pton($subnet);
        if ($subnetBin === false || strlen($subnetBin) !== strlen($ipBin)) {
            return false;
        }

        $prefixLen = (int) $prefixLenStr;
        $fullBytes = intdiv($prefixLen, 8);
        $remBits   = $prefixLen % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subnetBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Deliver a webhook payload to the configured endpoint with authentication.
     *
     * @throws \Exception on delivery failure
     */
    private static function deliverWebhook(object $webhook, array $payload): void
    {
        // SSRF protection (H-12): validate scheme, resolve both A and AAAA records,
        // reject all non-public IPv4/IPv6 ranges, and pin the validated IP via CURLOPT_RESOLVE.
        $resolved = self::resolveAndValidateEndpoint((string) $webhook->endpoint_url);
        if ($resolved === null) {
            Log::warning("RevocationDispatcher: blocked SSRF or unsafe destination for webhook [{$webhook->id}]");
            self::recordFailure($webhook, 'SSRF protection: destination URL or resolved IP is not permitted');
            return;
        }

        $curlOptions = [];
        if (defined('CURLOPT_RESOLVE')) {
            $curlOptions[CURLOPT_RESOLVE] = [
                self::buildCurlResolveEntry($resolved['host'], $resolved['port'], $resolved['ip']),
            ];
        }
        if (defined('CURLOPT_FOLLOWLOCATION')) {
            $curlOptions[CURLOPT_FOLLOWLOCATION] = false;
        }
        if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $curlOptions[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS')) {
            $curlOptions[CURLOPT_REDIR_PROTOCOLS] = 0;
        }

        // Build the HTTP request with redirects disabled and resolved IP pinned
        $request = Http::timeout(5)
            ->withoutRedirecting()
            ->withOptions(['curl' => $curlOptions])
            ->withHeaders([
                'Content-Type' => 'application/json',
                'User-Agent'   => 'Cicada-Revocation-Dispatcher/1.0',
            ]);

        $secret = null;
        if ($webhook->auth_secret) {
            try {
                $secret = Crypt::decryptString($webhook->auth_secret);
            } catch (Throwable $e) {
                Log::error("RevocationDispatcher: failed to decrypt auth_secret for webhook {$webhook->id}");
                throw new \RuntimeException('Webhook credential decryption failed');
            }
        }

        switch ($webhook->auth_method) {
            case 'bearer_token':
                if ($secret) {
                    $request = $request->withToken($secret);
                }
                break;

            case 'hmac_sha256':
                if ($secret) {
                    $bodyJson = json_encode($payload);
                    $signature = hash_hmac('sha256', $bodyJson, $secret);
                    $request = $request->withHeaders([
                        'X-Cicada-Signature' => "sha256=$signature",
                    ]);
                }
                break;

            case 'none':
            default:
                // No authentication — not recommended but supported.
                break;
        }

        $response = $request->post($webhook->endpoint_url, $payload);

        if ($response->successful()) {
            self::recordSuccess($webhook);
            Log::info("RevocationDispatcher: delivered to [{$webhook->name}] — HTTP {$response->status()}");
        } else {
            // Never log or persist upstream response bodies (prevents SSRF response-oracle leaks)
            throw new \RuntimeException("Webhook delivery failed with HTTP {$response->status()}");
        }
    }

    /**
     * Record a successful delivery — reset failure counter and update timestamp.
     */
    private static function recordSuccess(object $webhook): void
    {
        DB::table('revocation_webhooks')
            ->where('id', $webhook->id)
            ->update([
                'last_success_at'      => now(),
                'consecutive_failures' => 0,
                'last_failure_reason'  => null,
                'updated_at'           => now(),
            ]);
    }

    /**
     * Record a delivery failure — increment counter and auto-disable if threshold exceeded.
     */
    private static function recordFailure(object $webhook, string $reason): void
    {
        $failures = ($webhook->consecutive_failures ?? 0) + 1;

        $update = [
            'consecutive_failures' => $failures,
            'last_failure_reason'  => substr($reason, 0, 500),
            'updated_at'           => now(),
        ];

        // Auto-disable after MAX_CONSECUTIVE_FAILURES to prevent alert fatigue
        // and wasted HTTP calls to permanently-dead endpoints.
        if ($failures >= self::MAX_CONSECUTIVE_FAILURES) {
            $update['enabled'] = false;
            Log::error("RevocationDispatcher: webhook [{$webhook->name}] auto-disabled after {$failures} consecutive failures");

            // Raise an alert so the operator knows a revocation channel is down.
            AlertDispatcherService::dispatch(
                'revocation_webhook_disabled',
                $webhook->tenant_id,
                $webhook->id,
                [
                    'webhook_name'  => $webhook->name,
                    'endpoint_url'  => $webhook->endpoint_url,
                    'last_failure'  => $reason,
                    'failure_count' => $failures,
                ]
            );
        }

        DB::table('revocation_webhooks')
            ->where('id', $webhook->id)
            ->update($update);

        Log::warning("RevocationDispatcher: delivery to [{$webhook->name}] failed ({$failures}/{" . self::MAX_CONSECUTIVE_FAILURES . "}): {$reason}");
    }
}
