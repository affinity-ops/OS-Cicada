// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegistrationSecretOK_LoopbackGuardInDevMode(t *testing.T) {
	t.Setenv("CICADA_INTERNAL_KEY", "")
	t.Setenv("CICADA_DEV_MODE", "true")

	// Loopback IPv4 allowed
	reqLoop4 := httptest.NewRequest(http.MethodPost, "/v1/agent/register", nil)
	reqLoop4.RemoteAddr = "127.0.0.1:54321"
	if ok, msg := registrationSecretOK(reqLoop4); !ok {
		t.Fatalf("expected loopback IPv4 to be allowed in dev mode, got: %s", msg)
	}

	// Loopback IPv6 allowed
	reqLoop6 := httptest.NewRequest(http.MethodPost, "/v1/agent/register", nil)
	reqLoop6.RemoteAddr = "[::1]:54321"
	if ok, msg := registrationSecretOK(reqLoop6); !ok {
		t.Fatalf("expected loopback IPv6 to be allowed in dev mode, got: %s", msg)
	}

	// Remote non-loopback IP MUST be rejected even in dev mode (H-14)
	reqRemote := httptest.NewRequest(http.MethodPost, "/v1/agent/register", nil)
	reqRemote.RemoteAddr = "203.0.113.42:54321"
	if ok, _ := registrationSecretOK(reqRemote); ok {
		t.Fatal("expected remote IP to be rejected for anonymous dev-mode registration")
	}
}

func TestIsAllowedOrigin_NoWildcardFallback(t *testing.T) {
	t.Setenv("CICADA_CORS_ORIGINS", "")

	req := httptest.NewRequest(http.MethodGet, "https://gw.example.com/health", nil)
	req.Host = "gw.example.com"

	if !isAllowedOrigin("https://gw.example.com", req) {
		t.Error("expected same-origin to be allowed")
	}
	if !isAllowedOrigin("http://localhost:3000", req) {
		t.Error("expected localhost loopback origin to be allowed")
	}
	if !isAllowedOrigin("http://127.0.0.1:3001", req) {
		t.Error("expected 127.0.0.1 loopback origin to be allowed")
	}
	if isAllowedOrigin("https://evil.attacker.com", req) {
		t.Error("external cross-origin MUST NOT be allowed when CICADA_CORS_ORIGINS is empty")
	}

	// Explicit allowlist overrides loopback default
	t.Setenv("CICADA_CORS_ORIGINS", "https://dashboard.cicada.cloud")
	if !isAllowedOrigin("https://dashboard.cicada.cloud", req) {
		t.Error("expected configured origin to be allowed")
	}
	if isAllowedOrigin("http://localhost:3000", req) {
		t.Error("unlisted localhost origin must be rejected when CICADA_CORS_ORIGINS is explicitly configured")
	}
}
