// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func okHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func doReq(h http.HandlerFunc, secret string) int {
	req := httptest.NewRequest(http.MethodPost, "/sandbox/proxy", nil)
	if secret != "" {
		req.Header.Set("X-Gateway-Secret", secret)
	}
	rr := httptest.NewRecorder()
	h(rr, req)
	return rr.Code
}

func clearEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GATEWAY_INTERNAL_KEY", "")
	t.Setenv("CICADA_INTERNAL_KEY", "")
	t.Setenv("CICADA_DEV_MODE", "")
}

func TestRequireGatewaySecret_KeyConfigured(t *testing.T) {
	clearEnv(t)
	t.Setenv("GATEWAY_INTERNAL_KEY", "s3cret-internal-key")
	h := requireGatewaySecret(okHandler)

	if got := doReq(h, "s3cret-internal-key"); got != http.StatusNoContent {
		t.Fatalf("valid secret: expected 204, got %d", got)
	}
	if got := doReq(h, "wrong"); got != http.StatusUnauthorized {
		t.Fatalf("wrong secret: expected 401, got %d", got)
	}
	if got := doReq(h, ""); got != http.StatusUnauthorized {
		t.Fatalf("missing secret: expected 401, got %d", got)
	}
}

func TestRequireGatewaySecret_KeyConfiguredIgnoresDevMode(t *testing.T) {
	clearEnv(t)
	t.Setenv("GATEWAY_INTERNAL_KEY", "k")
	t.Setenv("CICADA_DEV_MODE", "true")
	h := requireGatewaySecret(okHandler)
	if got := doReq(h, ""); got != http.StatusUnauthorized {
		t.Fatalf("dev mode must NOT bypass a configured key: got %d", got)
	}
}

func TestRequireGatewaySecret_FailsClosedWithoutKey(t *testing.T) {
	clearEnv(t)
	h := requireGatewaySecret(okHandler)
	if got := doReq(h, ""); got != http.StatusServiceUnavailable {
		t.Fatalf("no key and no dev mode must fail closed (503), got %d", got)
	}
	if got := doReq(h, "anything"); got != http.StatusServiceUnavailable {
		t.Fatalf("no key and no dev mode must fail closed (503), got %d", got)
	}
}

func TestRequireGatewaySecret_ExplicitDevModeAllowsWithoutKey(t *testing.T) {
	clearEnv(t)
	t.Setenv("CICADA_DEV_MODE", "true")
	h := requireGatewaySecret(okHandler)
	if got := doReq(h, ""); got != http.StatusNoContent {
		t.Fatalf("explicit dev mode without key: expected 204, got %d", got)
	}
}

func TestRequireGatewaySecret_LegacyKeyAlias(t *testing.T) {
	clearEnv(t)
	t.Setenv("CICADA_INTERNAL_KEY", "legacy")
	h := requireGatewaySecret(okHandler)
	if got := doReq(h, "legacy"); got != http.StatusNoContent {
		t.Fatalf("legacy alias valid: got %d", got)
	}
	if got := doReq(h, "nope"); got != http.StatusUnauthorized {
		t.Fatalf("legacy alias invalid: got %d", got)
	}
}

func TestMuxProtectsExecutionEndpointsButNotHealth(t *testing.T) {
	clearEnv(t)
	t.Setenv("GATEWAY_INTERNAL_KEY", "k")
	mux := newMux()

	for _, path := range []string{"/sandbox/proxy", "/sandbox/events"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, nil))
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s without secret: expected 401, got %d", path, rr.Code)
		}
	}

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("/health should stay open, got %d", rr.Code)
	}
}

func TestSecretsEqual(t *testing.T) {
	if !secretsEqual("abc", "abc") {
		t.Fatal("equal secrets must match")
	}
	if secretsEqual("abc", "abd") || secretsEqual("", "abc") || secretsEqual("abc", "abcd") {
		t.Fatal("different secrets must not match")
	}
}
