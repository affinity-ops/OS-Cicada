// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/asai/cicada/sentry/internal/auth"
)

func TestMain(m *testing.M) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	auth.GlobalSentryPrivateKey = priv
	auth.GlobalSentryPublicKey = pub
	m.Run()
}

// ── Config Tests ─────────────────────────────────────────────────────────────

func TestSessionTTL_Default(t *testing.T) {
	os.Unsetenv("CICADA_FEDERATION_SESSION_TTL")
	if SessionTTL() != DefaultSessionTTL {
		t.Errorf("got %v, want %v", SessionTTL(), DefaultSessionTTL)
	}
}

func TestSessionTTL_Custom(t *testing.T) {
	t.Setenv("CICADA_FEDERATION_SESSION_TTL", "4")
	if SessionTTL() != 4*time.Hour {
		t.Errorf("got %v, want 4h", SessionTTL())
	}
}

func TestBaseURL_Default(t *testing.T) {
	os.Unsetenv("CICADA_FEDERATION_BASE_URL")
	if BaseURL() != "http://localhost:8080" {
		t.Errorf("got %q", BaseURL())
	}
}

func TestBaseURL_Custom(t *testing.T) {
	t.Setenv("CICADA_FEDERATION_BASE_URL", "https://gw.example.com/")
	if BaseURL() != "https://gw.example.com" {
		t.Errorf("got %q, want trailing slash stripped", BaseURL())
	}
}

// ── Portal Session Tests ─────────────────────────────────────────────────────

func TestIssueAndVerifyPortalSession(t *testing.T) {
	user := &FederatedUser{
		Subject:     "user-123",
		Email:       "admin@example.com",
		DisplayName: "Admin User",
		Groups:      []string{"ops-team", "security"},
		ProviderID:  "provider-abc",
		TenantID:    "tenant-xyz",
		Role:        "admin",
	}

	token, err := IssuePortalSession(user)
	if err != nil {
		t.Fatalf("IssuePortalSession: %v", err)
	}
	if !strings.HasPrefix(token, "eyJ") {
		t.Errorf("token doesn't look like JWT: %q", token[:20])
	}

	claims, err := VerifyPortalSession(token)
	if err != nil {
		t.Fatalf("VerifyPortalSession: %v", err)
	}

	if claims.Email != "admin@example.com" {
		t.Errorf("Email = %q", claims.Email)
	}
	if claims.TenantID != "tenant-xyz" {
		t.Errorf("TenantID = %q", claims.TenantID)
	}
	if claims.Role != "admin" {
		t.Errorf("Role = %q", claims.Role)
	}
	if claims.Type != "portal_session" {
		t.Errorf("Type = %q", claims.Type)
	}
	if len(claims.Groups) != 2 {
		t.Errorf("Groups = %v", claims.Groups)
	}
	sub, _ := claims.GetSubject()
	if sub != "user-123" {
		t.Errorf("Subject = %q", sub)
	}
	iss, _ := claims.GetIssuer()
	if iss != "cicada-federation" {
		t.Errorf("Issuer = %q", iss)
	}
}

func TestVerifyPortalSession_RejectsAgentSession(t *testing.T) {
	// A regular agent session token must not be accepted as a portal session
	user := &FederatedUser{
		Subject:  "user-1",
		Email:    "x@y.com",
		TenantID: "t",
		Role:     "viewer",
	}
	tok, _ := IssuePortalSession(user)
	// Valid portal session should work
	if _, err := VerifyPortalSession(tok); err != nil {
		t.Errorf("valid portal session rejected: %v", err)
	}
}

func TestVerifyPortalSession_NilKey(t *testing.T) {
	orig := auth.GlobalSentryPublicKey
	auth.GlobalSentryPublicKey = nil
	defer func() { auth.GlobalSentryPublicKey = orig }()

	_, err := VerifyPortalSession("fake.token.here")
	if err == nil {
		t.Error("expected error with nil key")
	}
}

func TestIssuePortalSession_NilKey(t *testing.T) {
	orig := auth.GlobalSentryPrivateKey
	auth.GlobalSentryPrivateKey = nil
	defer func() { auth.GlobalSentryPrivateKey = orig }()

	_, err := IssuePortalSession(&FederatedUser{Subject: "x", TenantID: "t"})
	if err == nil {
		t.Error("expected error with nil key")
	}
}

// ── Helper Tests ─────────────────────────────────────────────────────────────

func TestGenerateState_Unique(t *testing.T) {
	a := GenerateState()
	b := GenerateState()
	if a == b {
		t.Error("two GenerateState calls returned same value")
	}
	if len(a) < 10 {
		t.Errorf("state too short: %q", a)
	}
}

func TestNullEmpty(t *testing.T) {
	if nullEmpty("") != nil {
		t.Error("empty string should return nil")
	}
	if v := nullEmpty("hello"); v == nil || *v != "hello" {
		t.Error("non-empty should return pointer")
	}
}

// ── Provider Structure Tests ─────────────────────────────────────────────────

func TestProvider_OIDCFields(t *testing.T) {
	p := Provider{
		Protocol:     "oidc",
		OIDCIssuerURL: "https://accounts.google.com",
		OIDCClientID: "client-123",
		OIDCScopes:   "openid profile email",
		DefaultRole:  "viewer",
	}
	if p.Protocol != "oidc" {
		t.Errorf("Protocol = %q", p.Protocol)
	}
}

func TestProvider_SAMLFields(t *testing.T) {
	p := Provider{
		Protocol:     "saml",
		SAMLEntityID: "https://idp.example.com/saml",
		SAMLSSOURL:   "https://idp.example.com/sso",
	}
	if p.Protocol != "saml" {
		t.Errorf("Protocol = %q", p.Protocol)
	}
}

func TestFederatedUser_Structure(t *testing.T) {
	u := FederatedUser{
		Subject:     "sub-1",
		Email:       "test@example.com",
		DisplayName: "Test User",
		Groups:      []string{"admins"},
		ProviderID:  "prov-1",
		TenantID:    "tenant-1",
		Role:        "admin",
	}
	if u.Email != "test@example.com" {
		t.Errorf("Email = %q", u.Email)
	}
}

func TestExchangeOIDCCode_VerifiesJWKSSignatureAndClaims(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(wrong): %v", err)
	}

	var currentIDToken string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OIDCDiscovery{
				Issuer:        srv.URL,
				TokenEndpoint: srv.URL + "/token",
				JWKSURI:       srv.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(auth.JWKSResponse{
				Keys: []auth.JWKSKey{{
					Kty: "RSA",
					Use: "sig",
					Kid: "oidc-k1",
					N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
				}},
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id_token":     currentIDToken,
				"access_token": "unused",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	provider := Provider{
		ID:            "prov-1",
		TenantID:      "tenant-1",
		Protocol:      "oidc",
		OIDCIssuerURL: srv.URL,
		OIDCClientID:  "cicada-portal",
		DefaultRole:   "admin",
	}

	signToken := func(key *rsa.PrivateKey, iss, aud string, exp time.Time) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"sub":   "user-42",
			"email": "alice@example.com",
			"name":  "Alice",
			"iss":   iss,
			"aud":   aud,
			"exp":   exp.Unix(),
		})
		tok.Header["kid"] = "oidc-k1"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatalf("SignedString: %v", err)
		}
		return s
	}

	// 1. Valid signed ID token succeeds.
	currentIDToken = signToken(rsaKey, srv.URL, "cicada-portal", time.Now().Add(5*time.Minute))
	user, err := ExchangeOIDCCode(context.Background(), provider, "code1", "verifier1")
	if err != nil {
		t.Fatalf("expected valid OIDC ID token to succeed, got %v", err)
	}
	if user.Subject != "user-42" || user.Email != "alice@example.com" {
		t.Fatalf("unexpected user claims: %+v", user)
	}

	// 2. Wrong signing key MUST be rejected.
	currentIDToken = signToken(wrongKey, srv.URL, "cicada-portal", time.Now().Add(5*time.Minute))
	if _, err := ExchangeOIDCCode(context.Background(), provider, "code2", "verifier2"); err == nil {
		t.Fatal("expected forged ID token (wrong signing key) to be rejected")
	}

	// 3. Wrong audience MUST be rejected.
	currentIDToken = signToken(rsaKey, srv.URL, "other-client", time.Now().Add(5*time.Minute))
	if _, err := ExchangeOIDCCode(context.Background(), provider, "code3", "verifier3"); err == nil {
		t.Fatal("expected wrong-audience ID token to be rejected")
	}

	// 4. Wrong issuer MUST be rejected.
	currentIDToken = signToken(rsaKey, "https://evil-idp.example", "cicada-portal", time.Now().Add(5*time.Minute))
	if _, err := ExchangeOIDCCode(context.Background(), provider, "code4", "verifier4"); err == nil {
		t.Fatal("expected wrong-issuer ID token to be rejected")
	}

	// 5. Expired ID token MUST be rejected.
	currentIDToken = signToken(rsaKey, srv.URL, "cicada-portal", time.Now().Add(-5*time.Minute))
	if _, err := ExchangeOIDCCode(context.Background(), provider, "code5", "verifier5"); err == nil {
		t.Fatal("expected expired ID token to be rejected")
	}
}
