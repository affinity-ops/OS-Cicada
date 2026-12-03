// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSanitizeClientProvenance_BlocksUnauthenticatedTrustedClaims(t *testing.T) {
	t.Setenv("CICADA_INTERNAL_KEY", "int-secret")
	t.Setenv("CICADA_OPERATOR_KEY", "op-secret")

	// Unauthenticated agent asserting "internal" MUST be stripped.
	req := httptest.NewRequest(http.MethodGet, "/v1/agent/proxy", nil)
	req.Header.Set("X-Cicada-Content-Provenance", "internal")
	if got := sanitizeClientProvenance(req); got != "" {
		t.Fatalf("expected unauthenticated trusted provenance to be stripped, got %q", got)
	}

	// Unauthenticated agent declaring "rag" (untrusted) MUST be preserved.
	reqRag := httptest.NewRequest(http.MethodPost, "/v1/agent/proxy", nil)
	reqRag.Header.Set("X-Cicada-Content-Provenance", "rag")
	if got := sanitizeClientProvenance(reqRag); got != "rag" {
		t.Fatalf("expected untrusted provenance 'rag' preserved, got %q", got)
	}

	// Authenticated internal service asserting "internal" is honored.
	reqAuth := httptest.NewRequest(http.MethodGet, "/v1/agent/proxy", nil)
	reqAuth.Header.Set("X-Cicada-Content-Provenance", "internal")
	reqAuth.Header.Set("X-Gateway-Secret", "int-secret")
	if got := sanitizeClientProvenance(reqAuth); got != "internal" {
		t.Fatalf("expected authenticated internal provenance preserved, got %q", got)
	}
}

func TestResolveTaintSessionID_PreventsUnauthenticatedRotation(t *testing.T) {
	t.Setenv("CICADA_INTERNAL_KEY", "int-secret")

	req := httptest.NewRequest(http.MethodPost, "/v1/agent/proxy", nil)
	req.Header.Set("X-Cicada-Session-ID", "attacker-rotated-session")
	if got := resolveTaintSessionID(req); got != "" {
		t.Fatalf("expected unauthenticated X-Cicada-Session-ID ignored, got %q", got)
	}

	reqAuth := httptest.NewRequest(http.MethodPost, "/v1/agent/proxy", nil)
	reqAuth.Header.Set("X-Cicada-Session-ID", "trusted-orch-sess-1")
	reqAuth.Header.Set("X-Gateway-Secret", "int-secret")
	if got := resolveTaintSessionID(reqAuth); got != "trusted-orch-sess-1" {
		t.Fatalf("expected authenticated session ID preserved, got %q", got)
	}
}

func TestRejectCompressedRequestBody_BlocksNonIdentityEncoding(t *testing.T) {
	for _, enc := range []string{"gzip", "deflate", "br", "zstd"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/agent/proxy", nil)
		req.Header.Set("Content-Encoding", enc)
		rec := httptest.NewRecorder()
		if !rejectCompressedRequestBody(rec, req) {
			t.Fatalf("expected Content-Encoding=%q to be rejected", enc)
		}
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected HTTP 415 for %q, got %d", enc, rec.Code)
		}
	}

	for _, enc := range []string{"", "identity"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/agent/proxy", nil)
		if enc != "" {
			req.Header.Set("Content-Encoding", enc)
		}
		rec := httptest.NewRecorder()
		if rejectCompressedRequestBody(rec, req) {
			t.Fatalf("expected Content-Encoding=%q to be allowed", enc)
		}
	}
}

func TestVerifyAegisAuth_ConstantTimeAndBearerPrefix(t *testing.T) {
	t.Setenv("CICADA_AEGIS_TOKEN", "super-secret-aegis-token")

	// Missing Bearer prefix rejected even if token value matches.
	reqNoBearer := httptest.NewRequest(http.MethodPost, "/v1/aegis/mcp/execute", nil)
	reqNoBearer.Header.Set("Authorization", "super-secret-aegis-token")
	if err := verifyAegisAuth(reqNoBearer); err == nil {
		t.Fatal("expected error when Authorization lacks Bearer prefix")
	}

	// Valid Bearer token succeeds.
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/aegis/mcp/execute", nil)
	reqOK.Header.Set("Authorization", "Bearer super-secret-aegis-token")
	if err := verifyAegisAuth(reqOK); err != nil {
		t.Fatalf("expected valid Bearer token to succeed, got %v", err)
	}
}
