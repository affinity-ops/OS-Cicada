<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */
namespace Tests\Unit;

use App\Services\RevocationDispatcherService;
use PHPUnit\Framework\TestCase;

/**
 * Unit tests for H-12 outbound webhook SSRF & DNS-rebinding protections
 * in RevocationDispatcherService.
 */
class RevocationDispatcherSsrfTest extends TestCase
{
    public function test_blocks_private_loopback_link_local_cgnat_and_ipv6_ula_ranges(): void
    {
        $blocked = [
            '0.0.0.0',
            '10.0.0.1',
            '100.64.0.1',         // RFC 6598 CGNAT
            '100.127.255.254',    // RFC 6598 CGNAT upper bound
            '127.0.0.1',          // Loopback
            '127.255.255.254',
            '169.254.169.254',    // AWS/GCP/Azure IMDS link-local
            '172.16.0.1',
            '192.168.1.1',
            '198.18.0.1',         // Benchmarking
            '224.0.0.1',          // Multicast
            '255.255.255.255',    // Broadcast
            '::',                 // IPv6 unspecified
            '::1',                // IPv6 loopback
            'fc00::1',            // IPv6 ULA
            'fd12:3456:789a::1',  // IPv6 ULA
            'fe80::1',            // IPv6 link-local
            'ff02::1',            // IPv6 multicast
            '::ffff:127.0.0.1',   // IPv4-mapped IPv6 loopback
            '::ffff:169.254.169.254',
            '64:ff9b::127.0.0.1', // NAT64
        ];

        foreach ($blocked as $ip) {
            $this->assertFalse(
                RevocationDispatcherService::isSafePublicIp($ip),
                "Expected non-public IP [{$ip}] to be blocked."
            );
        }
    }

    public function test_allows_globally_routable_ipv4_and_ipv6_addresses(): void
    {
        $allowed = [
            '1.1.1.1',
            '8.8.8.8',
            '93.184.216.34',
            '2606:2800:220:1:248:1893:25c8:1946',
            '2001:4860:4860::8888',
        ];

        foreach ($allowed as $ip) {
            $this->assertTrue(
                RevocationDispatcherService::isSafePublicIp($ip),
                "Expected public IP [{$ip}] to be allowed."
            );
        }
    }

    public function test_resolve_and_validate_rejects_dual_stack_with_private_aaaa_record(): void
    {
        // Hostname has a valid public A record, but a loopback/ULA AAAA record
        $resultLoopback = RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://dualstack.example.com/caep',
            fn (string $host): array => ['93.184.216.34', '::1']
        );
        $this->assertNull($resultLoopback);

        $resultUla = RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://dualstack.example.com/caep',
            fn (string $host): array => ['93.184.216.34', 'fd00::1234']
        );
        $this->assertNull($resultUla);

        $resultEmpty = RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://nxdomain.example.com/caep',
            fn (string $host): array => []
        );
        $this->assertNull($resultEmpty);
    }

    public function test_resolve_and_validate_rejects_non_https_and_userinfo_urls(): void
    {
        $publicDns = fn (string $host): array => ['93.184.216.34'];

        $this->assertNull(RevocationDispatcherService::resolveAndValidateEndpoint(
            'http://hooks.example.com/caep',
            $publicDns
        ));
        $this->assertNull(RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://user:pass@hooks.example.com/caep',
            $publicDns
        ));
        $this->assertNull(RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://localhost/caep',
            $publicDns
        ));
        $this->assertNull(RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://[::1]/caep',
            $publicDns
        ));
    }

    public function test_resolve_and_validate_returns_pinned_curl_resolve_entry(): void
    {
        $v4 = RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://hooks.example.com/caep',
            fn (string $host): array => ['93.184.216.34']
        );
        $this->assertNotNull($v4);
        $this->assertSame('hooks.example.com', $v4['host']);
        $this->assertSame(443, $v4['port']);
        $this->assertSame('93.184.216.34', $v4['ip']);
        $this->assertSame(
            'hooks.example.com:443:93.184.216.34',
            RevocationDispatcherService::buildCurlResolveEntry($v4['host'], $v4['port'], $v4['ip'])
        );

        $v6 = RevocationDispatcherService::resolveAndValidateEndpoint(
            'https://hooks6.example.com:8443/caep',
            fn (string $host): array => ['2606:2800:220:1:248:1893:25c8:1946']
        );
        $this->assertNotNull($v6);
        $this->assertSame(
            'hooks6.example.com:8443:[2606:2800:220:1:248:1893:25c8:1946]',
            RevocationDispatcherService::buildCurlResolveEntry($v6['host'], $v6['port'], $v6['ip'])
        );
    }
}
