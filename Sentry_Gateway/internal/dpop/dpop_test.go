// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package dpop

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVerify_Ed25519_And_ES256_Valid(t *testing.T) {
	now := time.Unix(1770000000, 0)
	v := NewVerifier()
	v.NowFunc = func() time.Time { return now }

	// Ed25519
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	proofEd, jktEd, err := GenerateProof(edPriv, "POST", "https://gateway.example.com:443/v1/agent/proxy?foo=bar#frag", "tok-123", "jti-ed-1", now)
	if err != nil {
		t.Fatalf("GenerateProof Ed25519: %v", err)
	}
	resEd, err := v.Verify(proofEd, VerifyOptions{
		Method:      "POST",
		HTU:         "https://GATEWAY.EXAMPLE.COM/v1/agent/proxy?ignored=1",
		AccessToken: "tok-123",
		ExpectedJKT: jktEd,
	})
	if err != nil {
		t.Fatalf("Verify Ed25519 failed: %v", err)
	}
	if resEd.JKT != jktEd || resEd.Alg != "EdDSA" || resEd.HTU != "https://gateway.example.com/v1/agent/proxy" {
		t.Fatalf("unexpected Ed25519 result: %+v", resEd)
	}

	// ES256 (P-256)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	proofEC, jktEC, err := GenerateProof(ecPriv, "POST", "http://localhost:8080/v1/agent/session", "evar-xyz", "jti-ec-1", now)
	if err != nil {
		t.Fatalf("GenerateProof ES256: %v", err)
	}
	resEC, err := v.Verify(proofEC, VerifyOptions{
		Method:      "POST",
		HTU:         "http://localhost:8080/v1/agent/session",
		AccessToken: "evar-xyz",
		ExpectedJKT: jktEC,
	})
	if err != nil {
		t.Fatalf("Verify ES256 failed: %v", err)
	}
	if resEC.JKT != jktEC || resEC.Alg != "ES256" {
		t.Fatalf("unexpected ES256 result: %+v", resEC)
	}
}

func TestVerify_RejectsReplayAndCleansUpAfterTTL(t *testing.T) {
	now := time.Unix(1770000000, 0)
	v := NewVerifier()
	v.ReplayTTL = 2 * time.Minute
	v.NowFunc = func() time.Time { return now }

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	proof, jkt, err := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "tok", "same-jti", now)
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}

	opts := VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok", ExpectedJKT: jkt}
	if _, err := v.Verify(proof, opts); err != nil {
		t.Fatalf("first verify failed: %v", err)
	}
	if _, err := v.Verify(proof, opts); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Concurrent replay test (checks race freedom)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.Verify(proof, opts)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if !errors.Is(e, ErrReplayDetected) {
			t.Fatalf("expected ErrReplayDetected under concurrency, got %v", e)
		}
	}

	// Advance past ReplayTTL and mint a fresh proof with same jti (and updated iat)
	now = now.Add(3 * time.Minute)
	proof2, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "tok", "same-jti", now)
	if _, err := v.Verify(proof2, opts); err != nil {
		t.Fatalf("expected jti to expire after TTL cleanup, got %v", err)
	}
}

func TestVerify_RejectsPrivateAndSymmetricJWKsAndBadAlgs(t *testing.T) {
	now := time.Unix(1770000000, 0)
	v := NewVerifier()
	v.NowFunc = func() time.Time { return now }

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edPub := edPriv.Public().(ed25519.PublicKey)

	makeRawProof := func(hdr map[string]interface{}, claims map[string]interface{}) string {
		hb, _ := json.Marshal(hdr)
		cb, _ := json.Marshal(claims)
		si := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		sig := ed25519.Sign(edPriv, []byte(si))
		return si + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	baseClaims := map[string]interface{}{
		"jti": "jti-sec-1",
		"htm": "POST",
		"htu": "https://gw.test/v1/agent/proxy",
		"iat": now.Unix(),
	}
	opts := VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy"}

	// 1. Private parameter `d` embedded in OKP JWK
	pPrivate := makeRawProof(map[string]interface{}{
		"typ": "dpop+jwt",
		"alg": "EdDSA",
		"jwk": map[string]string{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(edPub),
			"d":   base64.RawURLEncoding.EncodeToString(edPriv.Seed()),
		},
	}, baseClaims)
	if _, err := v.Verify(pPrivate, opts); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for private key param d, got %v", err)
	}

	// 2. Symmetric key (kty=oct) + HS256
	pSym := makeRawProof(map[string]interface{}{
		"typ": "dpop+jwt",
		"alg": "HS256",
		"jwk": map[string]string{
			"kty": "oct",
			"k":   "c2VjcmV0",
		},
	}, baseClaims)
	if _, err := v.Verify(pSym, opts); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for symmetric key, got %v", err)
	}

	// 3. alg=none
	pNone := makeRawProof(map[string]interface{}{
		"typ": "dpop+jwt",
		"alg": "none",
		"jwk": map[string]string{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(edPub),
		},
	}, baseClaims)
	if _, err := v.Verify(pNone, opts); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg for alg=none, got %v", err)
	}

	// 4. Wrong typ header
	pTyp := makeRawProof(map[string]interface{}{
		"typ": "JWT",
		"alg": "EdDSA",
		"jwk": map[string]string{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(edPub),
		},
	}, baseClaims)
	if _, err := v.Verify(pTyp, opts); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for typ=JWT, got %v", err)
	}
}

func TestVerify_ClaimsChecks(t *testing.T) {
	now := time.Unix(1770000000, 0)
	v := NewVerifier()
	v.NowFunc = func() time.Time { return now }

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherJKT, _ := ComputeJKT(otherPriv.Public())

	// Wrong HTM
	p1, jkt, _ := GenerateProof(edPriv, "GET", "https://gw.test/v1/agent/proxy", "tok", "jti-1", now)
	if _, err := v.Verify(p1, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok", ExpectedJKT: jkt}); !errors.Is(err, ErrHTMMismatch) {
		t.Fatalf("expected ErrHTMMismatch, got %v", err)
	}

	// Wrong HTU
	p2, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/other", "tok", "jti-2", now)
	if _, err := v.Verify(p2, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok", ExpectedJKT: jkt}); !errors.Is(err, ErrHTUMismatch) {
		t.Fatalf("expected ErrHTUMismatch, got %v", err)
	}

	// Clock skew past (>60s) and future (>60s)
	pOld, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "tok", "jti-3", now.Add(-61*time.Second))
	if _, err := v.Verify(pOld, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok"}); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew for stale iat, got %v", err)
	}
	pFuture, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "tok", "jti-4", now.Add(61*time.Second))
	if _, err := v.Verify(pFuture, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok"}); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew for future iat, got %v", err)
	}

	// Missing/wrong ATH when access token is bound
	pNoATH, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "", "jti-5", now)
	if _, err := v.Verify(pNoATH, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok"}); !errors.Is(err, ErrATHMismatch) {
		t.Fatalf("expected ErrATHMismatch when ath omitted, got %v", err)
	}
	pBadATH, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "wrong-tok", "jti-6", now)
	if _, err := v.Verify(pBadATH, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok"}); !errors.Is(err, ErrATHMismatch) {
		t.Fatalf("expected ErrATHMismatch for wrong ath, got %v", err)
	}

	// Wrong cnf.jkt
	pGood, _, _ := GenerateProof(edPriv, "POST", "https://gw.test/v1/agent/proxy", "tok", "jti-7", now)
	if _, err := v.Verify(pGood, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok", ExpectedJKT: otherJKT}); !errors.Is(err, ErrJKTMismatch) {
		t.Fatalf("expected ErrJKTMismatch, got %v", err)
	}

	// Tampered signature
	parts := strings.Split(pGood, ".")
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if _, err := v.Verify(tampered, VerifyOptions{Method: "POST", HTU: "https://gw.test/v1/agent/proxy", AccessToken: "tok"}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}

func TestExtractAuthTokenAndRequestHTU(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://Example.COM:443/v1/agent/proxy?x=1", nil)
	req.Header.Set("Authorization", "DPoP my-token-123")
	tok, scheme := ExtractAuthToken(req)
	if tok != "my-token-123" || scheme != "DPoP" {
		t.Fatalf("got tok=%q scheme=%q", tok, scheme)
	}
	htu := RequestHTU(req)
	if htu != "https://example.com/v1/agent/proxy" {
		t.Fatalf("got htu=%q", htu)
	}

	req2 := httptest.NewRequest(http.MethodPost, "http://localhost:8080/v1/agent/session", nil)
	req2.Header.Set("Authorization", "Bearer evar-abc")
	tok2, scheme2 := ExtractAuthToken(req2)
	if tok2 != "evar-abc" || scheme2 != "Bearer" {
		t.Fatalf("got tok=%q scheme=%q", tok2, scheme2)
	}
}
