// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWKS_RSAPublicKeyAndFailClosed(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	jwk := JWKSKey{
		Kty: "RSA",
		Use: "sig",
		Kid: "rsa-k1",
		N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	pub, err := jwksKeyToPublicKey(jwk)
	if err != nil {
		t.Fatalf("jwksKeyToPublicKey(RSA): %v", err)
	}
	if _, ok := pub.(*rsa.PublicKey); !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", pub)
	}

	// Inject into per-URL cache so verification runs cleanly without loopback sockets.
	const fakeJWKS = "https://idp.test/.well-known/jwks.json"
	jwksCacheMu.Lock()
	jwksCache[fakeJWKS] = jwksCacheEntry{
		keys:      map[string]crypto.PublicKey{"rsa-k1": pub},
		fetchedAt: time.Now(),
	}
	jwksCacheMu.Unlock()
	defer func() {
		jwksCacheMu.Lock()
		delete(jwksCache, fakeJWKS)
		jwksCacheMu.Unlock()
	}()

	t.Setenv("CICADA_USER_CONTEXT_JWKS_URL", fakeJWKS)

	// 1. Valid RS256 JWT succeeds and sets Verified=true.
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, userContextClaims{
		Email: "alice@example.com",
		Name:  "Alice",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-alice",
			Issuer:    "https://idp.test",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	})
	tok.Header["kid"] = "rsa-k1"
	signed, err := tok.SignedString(rsaKey)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}

	uc := ParseUserContext(signed)
	if uc == nil || !uc.Verified || uc.Subject != "user-alice" || uc.Email != "alice@example.com" {
		t.Fatalf("expected verified UserContext for valid RS256 token, got %+v", uc)
	}

	// 2. Plain string or forged token MUST fail closed (return nil), never downgrade.
	if got := ParseUserContext("attacker@example.com"); got != nil {
		t.Fatalf("expected nil (fail-closed) when JWKS configured and plain string passed, got %+v", got)
	}
	if got := ParseUserContext(signed + "tampered"); got != nil {
		t.Fatalf("expected nil for tampered JWT, got %+v", got)
	}

	// 3. HS256 / alg:none confusion MUST be rejected.
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, userContextClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "attacker",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	})
	hsTok.Header["kid"] = "rsa-k1"
	hsSigned, _ := hsTok.SignedString([]byte("secret"))
	if got := ParseUserContext(hsSigned); got != nil {
		t.Fatalf("expected nil for HS256 algorithm-confusion JWT, got %+v", got)
	}
}

func TestVerifyEVARToken_RejectsSessionAndPortalTokenConfusion(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	origPub, origPriv := GlobalSentryPublicKey, GlobalSentryPrivateKey
	GlobalSentryPublicKey, GlobalSentryPrivateKey = pub, priv
	defer func() {
		GlobalSentryPublicKey, GlobalSentryPrivateKey = origPub, origPriv
	}()

	// Valid EVAR passes.
	evarTok, err := MintEVARToken(AgentSpecification{
		AgentID:  "agent-001",
		TenantID: "tenant-001",
		CodeHash: "sha256:abc",
		Scopes:   []string{"proxy:read"},
	})
	if err != nil {
		t.Fatalf("MintEVARToken: %v", err)
	}
	payload, err := VerifyEVARToken(evarTok)
	if err != nil || payload.AgentID != "agent-001" || payload.Type != "evar" {
		t.Fatalf("expected valid EVAR, got payload=%+v err=%v", payload, err)
	}

	// Session token signed with SAME Ed25519 root key MUST be rejected.
	sessTok, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"type":     "session",
		"agent_id": "agent-001",
		"iss":      "cicada-gateway-session",
		"exp":      time.Now().Add(5 * time.Minute).Unix(),
	}).SignedString(priv)
	if err != nil {
		t.Fatalf("sign session token: %v", err)
	}
	if _, err := VerifyEVARToken(sessTok); err == nil {
		t.Fatal("VerifyEVARToken MUST reject JIT session tokens signed by the same key")
	}

	// Portal session token signed with SAME Ed25519 root key MUST be rejected.
	portalTok, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"type": "portal_session",
		"sub":  "admin-user",
		"iss":  "cicada-federation",
		"exp":  time.Now().Add(time.Hour).Unix(),
	}).SignedString(priv)
	if err != nil {
		t.Fatalf("sign portal token: %v", err)
	}
	if _, err := VerifyEVARToken(portalTok); err == nil {
		t.Fatal("VerifyEVARToken MUST reject portal_session tokens signed by the same key")
	}
}

func TestMintAndVerifyEVARToken_DPoPCnfBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	origPub, origPriv := GlobalSentryPublicKey, GlobalSentryPrivateKey
	GlobalSentryPublicKey, GlobalSentryPrivateKey = pub, priv
	defer func() {
		GlobalSentryPublicKey, GlobalSentryPrivateKey = origPub, origPriv
	}()

	const wantJKT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	tok, err := MintEVARToken(AgentSpecification{
		AgentID:  "agent-dpop",
		TenantID: "tenant-dpop",
		CodeHash: "sha256:dpop",
		Scopes:   []string{"proxy:read"},
		DPoPJKT:  wantJKT,
	})
	if err != nil {
		t.Fatalf("MintEVARToken: %v", err)
	}
	payload, err := VerifyEVARToken(tok)
	if err != nil {
		t.Fatalf("VerifyEVARToken: %v", err)
	}
	if payload.DPoPJKT() != wantJKT {
		t.Fatalf("DPoPJKT = %q, want %q", payload.DPoPJKT(), wantJKT)
	}
}
