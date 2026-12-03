// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// Package dpop implements RFC 9449 OAuth 2.0 Demonstrating Proof of Possession
// (DPoP) verification and RFC 7638 JWK Thumbprint calculation.
//
// Supported asymmetric proof signing algorithms:
//   - EdDSA (OKP / Ed25519)
//   - ES256 (EC / P-256)
//
// Symmetric keys, private JWK parameters, alg=none, and unsupported algorithms
// are strictly rejected.
package dpop

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// HeaderName is the HTTP header carrying a DPoP proof JWT (RFC 9449 §5).
	HeaderName = "DPoP"

	// MediaType is the required JWT `typ` header value for DPoP proofs (RFC 9449 §4.2).
	MediaType = "dpop+jwt"

	// DefaultMaxClockSkew is the maximum allowed difference between a proof's
	// `iat` timestamp and the verifier's clock (±60 seconds).
	DefaultMaxClockSkew = 60 * time.Second

	// DefaultReplayTTL is how long a consumed `jti` is remembered to prevent replay.
	// Exceeds 2*DefaultMaxClockSkew so a proof cannot be replayed anywhere inside
	// its valid clock-skew window.
	DefaultReplayTTL = 3 * time.Minute

	// MaxProofLength bounds the raw DPoP header length to prevent abuse.
	MaxProofLength = 8192

	// MaxJTILength bounds the length of the `jti` claim.
	MaxJTILength = 256

	// DefaultMaxCacheEntries caps the in-memory replay cache size.
	DefaultMaxCacheEntries = 100000
)

// SupportedAlgorithms lists the JWS algorithms accepted for DPoP proofs.
var SupportedAlgorithms = []string{"EdDSA", "ES256"}

var (
	ErrMissingProof      = errors.New("dpop: missing DPoP proof header")
	ErrMalformedProof    = errors.New("dpop: malformed DPoP proof JWT")
	ErrInvalidHeader     = errors.New("dpop: invalid DPoP header")
	ErrUnsupportedAlg    = errors.New("dpop: unsupported or mismatched JWS algorithm")
	ErrInvalidJWK        = errors.New("dpop: invalid or forbidden embedded JWK")
	ErrInvalidSignature  = errors.New("dpop: cryptographic signature verification failed")
	ErrInvalidClaims     = errors.New("dpop: invalid DPoP claims")
	ErrHTMMismatch       = errors.New("dpop: htm claim does not match HTTP method")
	ErrHTUMismatch       = errors.New("dpop: htu claim does not match target URI")
	ErrClockSkew         = errors.New("dpop: iat claim outside acceptable clock skew")
	ErrReplayDetected    = errors.New("dpop: jti replay detected")
	ErrATHMismatch       = errors.New("dpop: ath claim missing or does not match access token")
	ErrJKTMismatch       = errors.New("dpop: proof key thumbprint does not match token cnf.jkt")
	ErrReplayCacheFull   = errors.New("dpop: replay cache capacity exceeded")
)

// forbiddenJWKParams lists private or symmetric JWK members that MUST NEVER
// appear in an embedded DPoP public JWK (RFC 9449 §4.2 / §4.3).
var forbiddenJWKParams = []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"}

// Result holds the validated properties of a verified DPoP proof.
type Result struct {
	JKT string
	JTI string
	Alg string
	HTM string
	HTU string
	IAT time.Time
}

// VerifyOptions specifies the expected bindings for a DPoP proof.
type VerifyOptions struct {
	// Method is the expected HTTP method (e.g. "POST"). Required.
	Method string
	// HTU is the expected target URI. Query and fragment are stripped during normalization. Required.
	HTU string
	// AccessToken is the presented bearer/DPoP access token. When non-empty,
	// the proof MUST carry a matching `ath` claim (base64url SHA-256 of AccessToken).
	AccessToken string
	// ExpectedJKT, when non-empty, requires the proof's RFC 7638 JWK thumbprint
	// to match this value in constant time (e.g. from JWT `cnf.jkt`).
	ExpectedJKT string
}

// Verifier validates RFC 9449 DPoP proofs and tracks `jti` replay state.
type Verifier struct {
	MaxClockSkew    time.Duration
	ReplayTTL       time.Duration
	MaxCacheEntries int
	NowFunc         func() time.Time

	mu          sync.Mutex
	seenJTI     map[string]time.Time
	lastCleanup time.Time
}

// NewVerifier constructs a Verifier with secure defaults.
func NewVerifier() *Verifier {
	return &Verifier{
		MaxClockSkew:    DefaultMaxClockSkew,
		ReplayTTL:       DefaultReplayTTL,
		MaxCacheEntries: DefaultMaxCacheEntries,
		NowFunc:         time.Now,
		seenJTI:         make(map[string]time.Time),
	}
}

// DefaultVerifier is the package-level verifier used by gateway HTTP handlers.
var DefaultVerifier = NewVerifier()

// IsEnforced returns true when CICADA_ENFORCE_DPOP=true is set in the environment.
func IsEnforced() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("CICADA_ENFORCE_DPOP")), "true")
}

// ExtractAuthToken extracts a raw token and its scheme ("Bearer" or "DPoP")
// from the HTTP Authorization header. Returns ("", "") if missing or unsupported.
func ExtractAuthToken(r *http.Request) (token string, scheme string) {
	if r == nil {
		return "", ""
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return "", ""
	}
	parts := strings.SplitN(hdr, " ", 2)
	if len(parts) != 2 {
		return "", ""
	}
	rawTok := strings.TrimSpace(parts[1])
	if rawTok == "" {
		return "", ""
	}
	switch {
	case strings.EqualFold(parts[0], "DPoP"):
		return rawTok, "DPoP"
	case strings.EqualFold(parts[0], "Bearer"):
		return rawTok, "Bearer"
	default:
		return "", ""
	}
}

// RequestHTU computes the normalized RFC 9449 `htu` (scheme + host + path,
// without query or fragment) for an incoming *http.Request without trusting
// spoofable X-Forwarded-* headers.
func RequestHTU(r *http.Request) string {
	if r == nil {
		return ""
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	raw := scheme + "://" + host + path
	norm, err := NormalizeHTU(raw)
	if err != nil {
		return raw
	}
	return norm
}

// NormalizeHTU canonicalizes an HTTP/HTTPS URI into scheme://host[:non-default-port]/path,
// stripping query parameters and fragments per RFC 9449 §4.2.
func NormalizeHTU(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: empty URI", ErrHTUMismatch)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrHTUMismatch, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: unsupported scheme %q", ErrHTUMismatch, u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%w: missing host", ErrHTUMismatch)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostPort := host
	if strings.Contains(host, ":") {
		// IPv6 literal
		if port != "" {
			hostPort = net.JoinHostPort(host, port)
		} else {
			hostPort = "[" + host + "]"
		}
	} else if port != "" {
		hostPort = net.JoinHostPort(host, port)
	}

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + hostPort + path, nil
}

// AccessTokenHash computes the RFC 9449 §4.2 `ath` claim value:
// base64url(SHA-256(ASCII(accessToken))) with no padding.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ComputeJKT computes the RFC 7638 SHA-256 JWK Thumbprint (base64url, unpadded)
// for a supported public key (*ecdsa.PublicKey on P-256 or ed25519.PublicKey).
func ComputeJKT(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", fmt.Errorf("%w: invalid Ed25519 public key length", ErrInvalidJWK)
		}
		x := base64.RawURLEncoding.EncodeToString(k)
		// RFC 8037 §2 / RFC 7638 lexicographical order: crv, kty, x
		canonical := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, x)
		sum := sha256.Sum256([]byte(canonical))
		return base64.RawURLEncoding.EncodeToString(sum[:]), nil

	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return "", fmt.Errorf("%w: EC key must be on P-256", ErrInvalidJWK)
		}
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		if k.X.BitLen() > 256 || k.Y.BitLen() > 256 || k.X.Sign() < 0 || k.Y.Sign() < 0 {
			return "", fmt.Errorf("%w: EC coordinates out of range", ErrInvalidJWK)
		}
		k.X.FillBytes(xBytes)
		k.Y.FillBytes(yBytes)
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xBytes)
		copy(uncompressed[33:65], yBytes)
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return "", fmt.Errorf("%w: EC point not on P-256 curve", ErrInvalidJWK)
		}
		x := base64.RawURLEncoding.EncodeToString(xBytes)
		y := base64.RawURLEncoding.EncodeToString(yBytes)
		// RFC 7638 §3.2 lexicographical order: crv, kty, x, y
		canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, x, y)
		sum := sha256.Sum256([]byte(canonical))
		return base64.RawURLEncoding.EncodeToString(sum[:]), nil

	default:
		return "", fmt.Errorf("%w: unsupported public key type %T", ErrInvalidJWK, pub)
	}
}

type proofHeader struct {
	Typ string                     `json:"typ"`
	Alg string                     `json:"alg"`
	JWK map[string]json.RawMessage `json:"jwk"`
}

type proofClaims struct {
	JTI string `json:"jti"`
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	IAT *int64 `json:"iat"`
	ATH string `json:"ath,omitempty"`
}

// VerifyProof validates a raw DPoP proof JWT using DefaultVerifier.
func VerifyProof(proofJWT string, opts VerifyOptions) (*Result, error) {
	return DefaultVerifier.Verify(proofJWT, opts)
}

// Verify validates a raw DPoP proof JWT according to RFC 9449.
func (v *Verifier) Verify(proofJWT string, opts VerifyOptions) (*Result, error) {
	proofJWT = strings.TrimSpace(proofJWT)
	if proofJWT == "" {
		return nil, ErrMissingProof
	}
	if len(proofJWT) > MaxProofLength {
		return nil, fmt.Errorf("%w: proof exceeds max length", ErrMalformedProof)
	}

	parts := strings.Split(proofJWT, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrMalformedProof
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header base64url decode failed", ErrMalformedProof)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload base64url decode failed", ErrMalformedProof)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature base64url decode failed", ErrMalformedProof)
	}

	var hdr proofHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: header JSON invalid", ErrInvalidHeader)
	}
	if !strings.EqualFold(hdr.Typ, MediaType) {
		return nil, fmt.Errorf("%w: typ must be %q, got %q", ErrInvalidHeader, MediaType, hdr.Typ)
	}

	pubKey, jkt, err := parseAndValidateJWK(hdr.Alg, hdr.JWK)
	if err != nil {
		return nil, err
	}

	// Verify signature over exact ASCII signing input ("<header>.<payload>")
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifySignature(hdr.Alg, pubKey, signingInput, sigBytes); err != nil {
		return nil, err
	}

	// If caller pinned a cnf.jkt, check thumbprint in constant time.
	if opts.ExpectedJKT != "" {
		if subtle.ConstantTimeCompare([]byte(jkt), []byte(opts.ExpectedJKT)) != 1 {
			return nil, ErrJKTMismatch
		}
	}

	var claims proofClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims JSON invalid", ErrInvalidClaims)
	}

	// Validate jti
	if claims.JTI == "" || len(claims.JTI) > MaxJTILength {
		return nil, fmt.Errorf("%w: jti must be non-empty and <= %d chars", ErrInvalidClaims, MaxJTILength)
	}

	// Validate htm
	expectedMethod := strings.ToUpper(strings.TrimSpace(opts.Method))
	if expectedMethod == "" || claims.HTM == "" || !strings.EqualFold(claims.HTM, expectedMethod) {
		return nil, fmt.Errorf("%w: got %q, expected %q", ErrHTMMismatch, claims.HTM, expectedMethod)
	}

	// Validate htu: proof MUST NOT include query or fragment, and normalized URI must match.
	parsedProofHTU, err := url.Parse(claims.HTU)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed proof htu", ErrHTUMismatch)
	}
	if parsedProofHTU.RawQuery != "" || parsedProofHTU.ForceQuery || parsedProofHTU.Fragment != "" {
		return nil, fmt.Errorf("%w: proof htu must not contain query or fragment", ErrHTUMismatch)
	}
	normProofHTU, err := NormalizeHTU(claims.HTU)
	if err != nil {
		return nil, err
	}
	normExpectedHTU, err := NormalizeHTU(opts.HTU)
	if err != nil {
		return nil, err
	}
	if normProofHTU != normExpectedHTU {
		return nil, fmt.Errorf("%w: got %q, expected %q", ErrHTUMismatch, normProofHTU, normExpectedHTU)
	}

	// Validate iat clock skew (±MaxClockSkew)
	if claims.IAT == nil || *claims.IAT <= 0 {
		return nil, fmt.Errorf("%w: missing or non-positive iat", ErrClockSkew)
	}
	now := v.now()
	iatTime := time.Unix(*claims.IAT, 0)
	skew := v.MaxClockSkew
	if skew <= 0 {
		skew = DefaultMaxClockSkew
	}
	diff := now.Sub(iatTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > skew {
		return nil, fmt.Errorf("%w: skew=%s exceeds max=%s", ErrClockSkew, diff.Round(time.Second), skew)
	}

	// Validate ath when an access token is bound
	if opts.AccessToken != "" {
		expectedATH := AccessTokenHash(opts.AccessToken)
		if claims.ATH == "" || subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(expectedATH)) != 1 {
			return nil, ErrATHMismatch
		}
	}

	// Atomically check and record jti to prevent replay.
	if err := v.recordJTI(claims.JTI, now); err != nil {
		return nil, err
	}

	return &Result{
		JKT: jkt,
		JTI: claims.JTI,
		Alg: hdr.Alg,
		HTM: strings.ToUpper(claims.HTM),
		HTU: normProofHTU,
		IAT: iatTime,
	}, nil
}

func (v *Verifier) now() time.Time {
	if v.NowFunc != nil {
		return v.NowFunc()
	}
	return time.Now()
}

func (v *Verifier) recordJTI(jti string, now time.Time) error {
	ttl := v.ReplayTTL
	if ttl <= 0 {
		ttl = DefaultReplayTTL
	}
	maxEntries := v.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCacheEntries
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.seenJTI == nil {
		v.seenJTI = make(map[string]time.Time)
	}

	// Periodic cleanup of expired JTIs
	if now.Sub(v.lastCleanup) >= time.Minute || len(v.seenJTI) >= maxEntries {
		for k, exp := range v.seenJTI {
			if !now.Before(exp) {
				delete(v.seenJTI, k)
			}
		}
		v.lastCleanup = now
	}

	if exp, exists := v.seenJTI[jti]; exists && now.Before(exp) {
		return ErrReplayDetected
	}

	if len(v.seenJTI) >= maxEntries {
		return ErrReplayCacheFull
	}

	v.seenJTI[jti] = now.Add(ttl)
	return nil
}

func parseAndValidateJWK(alg string, rawJWK map[string]json.RawMessage) (crypto.PublicKey, string, error) {
	if len(rawJWK) == 0 {
		return nil, "", fmt.Errorf("%w: missing jwk header", ErrInvalidJWK)
	}

	// Strictly reject any private or symmetric key material.
	for _, forbidden := range forbiddenJWKParams {
		if _, exists := rawJWK[forbidden]; exists {
			return nil, "", fmt.Errorf("%w: jwk contains forbidden private/symmetric parameter %q", ErrInvalidJWK, forbidden)
		}
	}

	kty, err := jwkStringField(rawJWK, "kty")
	if err != nil {
		return nil, "", err
	}
	if strings.EqualFold(kty, "oct") {
		return nil, "", fmt.Errorf("%w: symmetric keys (kty=oct) are forbidden", ErrInvalidJWK)
	}

	switch alg {
	case "EdDSA":
		if kty != "OKP" {
			return nil, "", fmt.Errorf("%w: EdDSA requires kty=OKP, got %q", ErrUnsupportedAlg, kty)
		}
		crv, err := jwkStringField(rawJWK, "crv")
		if err != nil || crv != "Ed25519" {
			return nil, "", fmt.Errorf("%w: EdDSA requires crv=Ed25519", ErrInvalidJWK)
		}
		xStr, err := jwkStringField(rawJWK, "x")
		if err != nil {
			return nil, "", err
		}
		xBytes, err := decodeExactBase64URL(xStr, ed25519.PublicKeySize)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid Ed25519 x coordinate: %v", ErrInvalidJWK, err)
		}
		pub := ed25519.PublicKey(xBytes)
		jkt, err := ComputeJKT(pub)
		if err != nil {
			return nil, "", err
		}
		return pub, jkt, nil

	case "ES256":
		if kty != "EC" {
			return nil, "", fmt.Errorf("%w: ES256 requires kty=EC, got %q", ErrUnsupportedAlg, kty)
		}
		crv, err := jwkStringField(rawJWK, "crv")
		if err != nil || crv != "P-256" {
			return nil, "", fmt.Errorf("%w: ES256 requires crv=P-256", ErrInvalidJWK)
		}
		xStr, err := jwkStringField(rawJWK, "x")
		if err != nil {
			return nil, "", err
		}
		yStr, err := jwkStringField(rawJWK, "y")
		if err != nil {
			return nil, "", err
		}
		xBytes, err := decodeExactBase64URL(xStr, 32)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid P-256 x coordinate: %v", ErrInvalidJWK, err)
		}
		yBytes, err := decodeExactBase64URL(yStr, 32)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid P-256 y coordinate: %v", ErrInvalidJWK, err)
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xBytes)
		copy(uncompressed[33:65], yBytes)
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return nil, "", fmt.Errorf("%w: point is not on P-256 curve", ErrInvalidJWK)
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		jkt, err := ComputeJKT(pub)
		if err != nil {
			return nil, "", err
		}
		return pub, jkt, nil

	default:
		return nil, "", fmt.Errorf("%w: %q (supported: EdDSA, ES256)", ErrUnsupportedAlg, alg)
	}
}

func jwkStringField(jwk map[string]json.RawMessage, field string) (string, error) {
	raw, ok := jwk[field]
	if !ok {
		return "", fmt.Errorf("%w: missing %q field", ErrInvalidJWK, field)
	}
	var val string
	if err := json.Unmarshal(raw, &val); err != nil || val == "" {
		return "", fmt.Errorf("%w: invalid %q field", ErrInvalidJWK, field)
	}
	return val, nil
}

func decodeExactBase64URL(s string, expectedLen int) ([]byte, error) {
	if strings.Contains(s, "=") {
		return nil, errors.New("padded base64url not permitted")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != expectedLen {
		return nil, fmt.Errorf("expected %d bytes, got %d", expectedLen, len(b))
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("non-canonical base64url encoding")
	}
	return b, nil
}

func verifySignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return ErrInvalidSignature
		}
		if !ed25519.Verify(edPub, signingInput, sig) {
			return ErrInvalidSignature
		}
		return nil

	case "ES256":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return ErrInvalidSignature
		}
		digest := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return ErrInvalidSignature
		}
		return nil

	default:
		return ErrUnsupportedAlg
	}
}

// GenerateProof creates a signed RFC 9449 DPoP proof JWT using an Ed25519 or
// ECDSA P-256 private key. Intended for SDK clients and tests.
func GenerateProof(signer crypto.Signer, method, htu, accessToken, jti string, iat time.Time) (string, string, error) {
	if jti == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", "", err
		}
		jti = base64.RawURLEncoding.EncodeToString(buf[:])
	}
	if iat.IsZero() {
		iat = time.Now()
	}

	var alg string
	var jwk map[string]string
	var jkt string

	switch k := signer.(type) {
	case ed25519.PrivateKey:
		pub := k.Public().(ed25519.PublicKey)
		alg = "EdDSA"
		jwk = map[string]string{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		}
		var err error
		jkt, err = ComputeJKT(pub)
		if err != nil {
			return "", "", err
		}
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return "", "", fmt.Errorf("%w: EC signer must use P-256", ErrUnsupportedAlg)
		}
		alg = "ES256"
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		k.X.FillBytes(xBytes)
		k.Y.FillBytes(yBytes)
		jwk = map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(xBytes),
			"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		}
		var err error
		jkt, err = ComputeJKT(&k.PublicKey)
		if err != nil {
			return "", "", err
		}
	default:
		return "", "", fmt.Errorf("%w: unsupported signer type %T", ErrUnsupportedAlg, signer)
	}

	normHTU, err := NormalizeHTU(htu)
	if err != nil {
		return "", "", err
	}

	hdrJSON, err := json.Marshal(map[string]interface{}{
		"typ": MediaType,
		"alg": alg,
		"jwk": jwk,
	})
	if err != nil {
		return "", "", err
	}

	claimsMap := map[string]interface{}{
		"jti": jti,
		"htm": strings.ToUpper(method),
		"htu": normHTU,
		"iat": iat.Unix(),
	}
	if accessToken != "" {
		claimsMap["ath"] = AccessTokenHash(accessToken)
	}
	payloadJSON, err := json.Marshal(claimsMap)
	if err != nil {
		return "", "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)

	var sig []byte
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(signingInput))
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			return "", "", err
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}

	proof := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return proof, jkt, nil
}
