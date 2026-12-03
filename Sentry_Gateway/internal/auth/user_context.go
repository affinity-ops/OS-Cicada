// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// Package auth — User-Context Propagation (H2.1).
//
// Parses and optionally validates the X-Cicada-User-Context header.
//
// The header carries the identity of the end-user on whose behalf the agent
// is acting. This closes the attribution gap: "Agent X performed this action
// on behalf of Customer Y" — critical for SOX, HIPAA, and PCI-DSS auditing
// in regulated industries.
//
// Supported formats:
//
//  1. Signed JWT (recommended): The agent SDK passes a JWT issued by the
//     customer's IdP. Cicada validates the signature against a configured
//     JWKS endpoint, extracts the `sub`, `email`, and `name` claims, and
//     persists them in the action ledger. This provides non-repudiable
//     user attribution. When CICADA_USER_CONTEXT_JWKS_URL is configured,
//     invalid or unverified tokens are rejected fail-closed (never downgraded
//     to plain identifier mode).
//
//  2. Plain identifier (cooperative mode): If no JWKS URL is configured, the
//     raw header value is stored as-is with Verified=false.
//
// Configuration:
//
//	CICADA_USER_CONTEXT_JWKS_URL — HTTPS URL of the JWKS endpoint to validate
//	  user-context JWTs. If empty, validation is skipped (plain identifier mode).
//	CICADA_USER_CONTEXT_REQUIRED — If "true", requests without a valid
//	  X-Cicada-User-Context header are rejected (403). Default: false.
//	CICADA_USER_CONTEXT_ISSUERS — Comma-separated list of accepted `iss` values.
//	  If empty, any issuer is accepted.
package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// UserContext represents the validated identity of the end-user on whose
// behalf an agent is acting. Extracted from X-Cicada-User-Context.
type UserContext struct {
	// Subject is the unique user identifier (JWT `sub` claim or raw header value).
	Subject string `json:"sub"`

	// Email is the user's email address (JWT `email` claim, if present).
	Email string `json:"email,omitempty"`

	// Name is the user's display name (JWT `name` claim, if present).
	Name string `json:"name,omitempty"`

	// Issuer is the IdP that issued the user-context token (JWT `iss` claim).
	Issuer string `json:"iss,omitempty"`

	// Verified indicates whether the user-context was cryptographically verified
	// against a JWKS endpoint (true) or accepted as a plain identifier (false).
	Verified bool `json:"verified"`

	// Raw is the original header value, preserved for audit logging.
	Raw string `json:"raw"`

	// ── OAuth 2.0 Token Exchange (RFC 8693) fields ─────────────────────────

	// ClientID is the OAuth client_id claim — identifies the application that
	// requested the token exchange. Present only in token-exchange JWTs.
	ClientID string `json:"client_id,omitempty"`

	// Scope contains the delegated scope string from the token exchange.
	// Example: "read:profile write:orders" — this is the subset of permissions
	// the end-user delegated to the agent for this session.
	Scope string `json:"scope,omitempty"`

	// ActorChain represents the delegation chain from the `act` claim (RFC 8693 §4.1).
	// Each entry is an actor in the chain, outermost first.
	// Example: [{"sub":"agent-service"}, {"sub":"orchestrator-api"}]
	// means the request was delegated: User → orchestrator-api → agent-service → Gateway.
	ActorChain []ActorClaim `json:"actor_chain,omitempty"`
}

// ActorClaim represents a single actor in the RFC 8693 `act` delegation chain.
// The `act` claim is recursive: {"act": {"sub": "A", "act": {"sub": "B"}}}.
// We flatten this into an ordered slice for storage and display.
type ActorClaim struct {
	Subject  string `json:"sub"`
	ClientID string `json:"client_id,omitempty"`
}

// String returns a human-readable representation for log lines and dashboard display.
// Format: "user@example.com (John Doe) [verified]" or "user_12345 [unverified]".
// If an actor chain is present, it is appended: "via agent-service → orchestrator-api".
func (uc UserContext) String() string {
	var parts []string
	if uc.Email != "" {
		parts = append(parts, uc.Email)
	} else if uc.Subject != "" {
		parts = append(parts, uc.Subject)
	}
	if uc.Name != "" {
		parts = append(parts, fmt.Sprintf("(%s)", uc.Name))
	}
	if uc.Verified {
		parts = append(parts, "[verified]")
	} else {
		parts = append(parts, "[unverified]")
	}
	if len(uc.ActorChain) > 0 {
		var actors []string
		for _, a := range uc.ActorChain {
			actors = append(actors, a.Subject)
		}
		parts = append(parts, fmt.Sprintf("via %s", strings.Join(actors, " → ")))
	}
	return strings.Join(parts, " ")
}

// ToJSON serialises the UserContext for storage in the action_ledger
// human_user_context JSONB column. Returns empty string if no user context.
func (uc UserContext) ToJSON() string {
	if uc.Subject == "" && uc.Raw == "" {
		return ""
	}
	b, err := json.Marshal(uc)
	if err != nil {
		return uc.Raw // fallback to raw string on marshal error
	}
	return string(b)
}

// ── JWKS cache ───────────────────────────────────────────────────────────────

type jwksCacheEntry struct {
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
}

// jwksCache stores fetched JWKS keys per URL with a TTL to avoid hitting the IdP
// on every request. Keys are refreshed every 5 minutes.
var (
	jwksCacheMu  sync.RWMutex
	jwksCache    = make(map[string]jwksCacheEntry)
	jwksCacheTTL = 5 * time.Minute
)

// allowedAsymmetricJWTAlgs restricts JWKS-verified JWTs strictly to asymmetric
// algorithms (preventing alg:none and HMAC/HS* symmetric key confusion).
var allowedAsymmetricJWTAlgs = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// JWKSKey represents a single key in a JWKS response.
type JWKSKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`   // RSA modulus
	E   string `json:"e"`   // RSA exponent
	Crv string `json:"crv"` // EC / OKP curve
	X   string `json:"x"`   // EC / OKP x coordinate
	Y   string `json:"y"`   // EC y coordinate
}

// JWKSResponse is the top-level JWKS JSON structure.
type JWKSResponse struct {
	Keys []JWKSKey `json:"keys"`
}

// ── Public API ───────────────────────────────────────────────────────────────

// ParseUserContext extracts and validates the X-Cicada-User-Context header.
//
// If CICADA_USER_CONTEXT_JWKS_URL is configured, the header value MUST be a
// cryptographically valid JWT signed by a key in that JWKS; validation failures
// fail closed and return nil (never falling back to plain identifier mode).
//
// If no JWKS URL is configured, the header value is accepted as a plain
// identifier (cooperative mode) and returned as an unverified UserContext.
//
// Returns nil if the header is empty, missing, or fails JWKS verification.
func ParseUserContext(headerValue string) *UserContext {
	headerValue = strings.TrimSpace(headerValue)
	if headerValue == "" {
		return nil
	}

	jwksURL := os.Getenv("CICADA_USER_CONTEXT_JWKS_URL")

	// If JWKS is configured, fail closed on any JWT validation error.
	if jwksURL != "" {
		uc, err := validateUserContextJWT(headerValue, jwksURL)
		if err != nil {
			log.Printf("[USER-CONTEXT] JWT validation failed (rejecting — JWKS configured): %v", err)
			return nil
		}
		return uc
	}

	// Plain identifier mode (only when no JWKS endpoint is configured).
	return &UserContext{
		Subject:  headerValue,
		Verified: false,
		Raw:      headerValue,
	}
}

// IsUserContextRequired returns true if CICADA_USER_CONTEXT_REQUIRED is set to "true".
// When true, requests without a valid X-Cicada-User-Context are rejected.
func IsUserContextRequired() bool {
	return strings.EqualFold(os.Getenv("CICADA_USER_CONTEXT_REQUIRED"), "true")
}

// ── JWT validation ───────────────────────────────────────────────────────────

// userContextClaims maps the JWT claims we extract from user-context tokens.
// Includes standard OIDC claims and RFC 8693 token exchange claims.
type userContextClaims struct {
	Email    string                 `json:"email"`
	Name     string                 `json:"name"`
	ClientID string                 `json:"client_id"`
	Scope    string                 `json:"scope"`
	Act      map[string]interface{} `json:"act"`
	jwt.RegisteredClaims
}

// VerifyJWTWithJWKS parses and cryptographically verifies a JWT against the
// asymmetric signing keys served at jwksURL. It enforces strict asymmetric
// algorithm allowlisting and matches token.Method to the resolved key type.
func VerifyJWTWithJWKS(tokenString, jwksURL string, claims jwt.Claims, opts ...jwt.ParserOption) (*jwt.Token, error) {
	keys, err := fetchJWKS(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("JWKS fetch failed: %w", err)
	}

	parseOpts := append([]jwt.ParserOption{jwt.WithValidMethods(allowedAsymmetricJWTAlgs)}, opts...)
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		var key crypto.PublicKey
		kid, ok := token.Header["kid"].(string)
		if !ok || kid == "" {
			if len(keys) == 1 {
				for _, k := range keys {
					key = k
				}
			} else {
				return nil, fmt.Errorf("missing kid header with %d keys in JWKS", len(keys))
			}
		} else {
			foundKey, found := keys[kid]
			if !found {
				return nil, fmt.Errorf("kid %q not found in JWKS", kid)
			}
			key = foundKey
		}

		if err := validateMethodMatchesKey(token.Method, key); err != nil {
			return nil, err
		}
		return key, nil
	}, parseOpts...)
	if err != nil {
		return nil, fmt.Errorf("JWT parse/verify failed: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	return token, nil
}

func validateMethodMatchesKey(method jwt.SigningMethod, key crypto.PublicKey) error {
	switch key.(type) {
	case *rsa.PublicKey:
		if _, ok := method.(*jwt.SigningMethodRSA); ok {
			return nil
		}
		if _, ok := method.(*jwt.SigningMethodRSAPSS); ok {
			return nil
		}
		return fmt.Errorf("signing algorithm %q incompatible with RSA key", method.Alg())
	case *ecdsa.PublicKey:
		if _, ok := method.(*jwt.SigningMethodECDSA); ok {
			return nil
		}
		return fmt.Errorf("signing algorithm %q incompatible with EC key", method.Alg())
	case ed25519.PublicKey:
		if _, ok := method.(*jwt.SigningMethodEd25519); ok {
			return nil
		}
		return fmt.Errorf("signing algorithm %q incompatible with Ed25519 key", method.Alg())
	default:
		return fmt.Errorf("unsupported verification key type %T", key)
	}
}

// validateUserContextJWT parses and validates a JWT user-context token against
// the configured JWKS endpoint. Returns a verified UserContext on success.
func validateUserContextJWT(tokenString, jwksURL string) (*UserContext, error) {
	claims := &userContextClaims{}
	token, err := VerifyJWTWithJWKS(tokenString, jwksURL, claims)
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Issuer validation: if CICADA_USER_CONTEXT_ISSUERS is configured,
	// the token's iss must be in the allowed list.
	if allowedIssuers := os.Getenv("CICADA_USER_CONTEXT_ISSUERS"); allowedIssuers != "" {
		issuer, _ := claims.GetIssuer()
		allowed := false
		for _, iss := range strings.Split(allowedIssuers, ",") {
			if strings.TrimSpace(iss) == issuer {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("issuer %q not in allowed list", issuer)
		}
	}

	// Audience validation: if CICADA_USER_CONTEXT_AUDIENCES is configured,
	// the token's aud must contain at least one of the allowed audiences.
	// This prevents token misuse — a token intended for Service A cannot be
	// replayed against Service B through the Cicada Gateway.
	if allowedAudiences := os.Getenv("CICADA_USER_CONTEXT_AUDIENCES"); allowedAudiences != "" {
		audiences, _ := claims.GetAudience()
		allowed := false
		for _, configAud := range strings.Split(allowedAudiences, ",") {
			configAud = strings.TrimSpace(configAud)
			for _, tokenAud := range audiences {
				if tokenAud == configAud {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("audience %v not in allowed list", audiences)
		}
	}

	sub, _ := claims.GetSubject()
	iss, _ := claims.GetIssuer()

	// Extract the RFC 8693 actor chain from the recursive `act` claim.
	actorChain := flattenActClaim(claims.Act)

	return &UserContext{
		Subject:    sub,
		Email:      claims.Email,
		Name:       claims.Name,
		Issuer:     iss,
		Verified:   true,
		Raw:        tokenString,
		ClientID:   claims.ClientID,
		Scope:      claims.Scope,
		ActorChain: actorChain,
	}, nil
}

// fetchJWKS retrieves the JWKS key set from the configured URL, using a local
// per-URL cache with a 5-minute TTL.
func fetchJWKS(jwksURL string) (map[string]crypto.PublicKey, error) {
	jwksCacheMu.RLock()
	if entry, ok := jwksCache[jwksURL]; ok && len(entry.keys) > 0 && time.Since(entry.fetchedAt) < jwksCacheTTL {
		keys := entry.keys
		jwksCacheMu.RUnlock()
		return keys, nil
	}
	jwksCacheMu.RUnlock()

	// Cache miss or expired — fetch fresh keys.
	jwksCacheMu.Lock()
	defer jwksCacheMu.Unlock()

	// Double-check after acquiring write lock (another goroutine may have refreshed).
	if entry, ok := jwksCache[jwksURL]; ok && len(entry.keys) > 0 && time.Since(entry.fetchedAt) < jwksCacheTTL {
		return entry.keys, nil
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(jwksURL)
	if err != nil {
		// On network error, return stale cache for this URL if available.
		if entry, ok := jwksCache[jwksURL]; ok && len(entry.keys) > 0 {
			log.Printf("[USER-CONTEXT] JWKS fetch failed, using stale cache: %v", err)
			return entry.keys, nil
		}
		return nil, fmt.Errorf("JWKS endpoint unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024)) // 512KB limit
	if err != nil {
		return nil, fmt.Errorf("JWKS read failed: %w", err)
	}

	var jwksResp JWKSResponse
	if err := json.Unmarshal(body, &jwksResp); err != nil {
		return nil, fmt.Errorf("JWKS parse failed: %w", err)
	}

	keys := make(map[string]crypto.PublicKey)
	for _, k := range jwksResp.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue // skip encryption keys
		}
		pubKey, err := jwksKeyToPublicKey(k)
		if err != nil {
			log.Printf("[USER-CONTEXT] Skipping JWKS key kid=%s: %v", k.Kid, err)
			continue
		}
		kid := k.Kid
		if kid == "" {
			kid = "__default__"
		}
		keys[kid] = pubKey
	}

	if len(keys) == 0 {
		return nil, fmt.Errorf("no usable signing keys in JWKS response")
	}

	jwksCache[jwksURL] = jwksCacheEntry{
		keys:      keys,
		fetchedAt: time.Now(),
	}
	log.Printf("[USER-CONTEXT] JWKS cache refreshed: %d keys from %s", len(keys), jwksURL)

	return keys, nil
}

// jwksKeyToPublicKey converts a JWK key to a Go crypto.PublicKey.
// Supports RSA (kty=RSA), ECDSA (kty=EC, P-256/P-384/P-521), and Ed25519 (kty=OKP).
func jwksKeyToPublicKey(k JWKSKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		return rsaJWKToPublicKey(k)
	case "EC":
		return ecJWKToPublicKey(k)
	case "OKP":
		return okpJWKToPublicKey(k)
	default:
		return nil, fmt.Errorf("unsupported key type: %s", k.Kty)
	}
}

// rsaJWKToPublicKey constructs an *rsa.PublicKey from JWK n and e values.
func rsaJWKToPublicKey(k JWKSKey) (crypto.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, fmt.Errorf("decode RSA modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 {
		return nil, fmt.Errorf("decode RSA exponent: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)

	if n.BitLen() < 2048 {
		return nil, fmt.Errorf("RSA modulus too small: %d bits (minimum 2048)", n.BitLen())
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64()%2 == 0 || e.Int64() > (1<<31-1) {
		return nil, fmt.Errorf("invalid RSA exponent")
	}

	return &rsa.PublicKey{
		N: n,
		E: int(e.Int64()),
	}, nil
}

// ecJWKToPublicKey constructs an *ecdsa.PublicKey from JWK crv, x, and y values.
func ecJWKToPublicKey(k JWKSKey) (crypto.PublicKey, error) {
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported EC curve: %s", k.Crv)
	}

	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) == 0 {
		return nil, fmt.Errorf("decode EC x coordinate: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) == 0 {
		return nil, fmt.Errorf("decode EC y coordinate: %w", err)
	}

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("EC public key point is not on curve %s", k.Crv)
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

// okpJWKToPublicKey constructs an ed25519.PublicKey from JWK crv=Ed25519 and x.
func okpJWKToPublicKey(k JWKSKey) (crypto.PublicKey, error) {
	if k.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported OKP curve: %s", k.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length")
	}
	return ed25519.PublicKey(xBytes), nil
}

// ── RFC 8693 Token Exchange helpers ──────────────────────────────────────────

// flattenActClaim recursively extracts the actor delegation chain from the
// RFC 8693 `act` claim. The claim is nested:
//
//	{"sub": "agent-service", "client_id": "abc", "act": {"sub": "orchestrator"}}
//
// We flatten this into an ordered slice: [{sub: "agent-service"}, {sub: "orchestrator"}].
// Depth is limited to 10 to prevent malicious unbounded recursion.
func flattenActClaim(act map[string]interface{}) []ActorClaim {
	if act == nil {
		return nil
	}

	var chain []ActorClaim
	current := act
	const maxDepth = 10

	for i := 0; i < maxDepth; i++ {
		sub, _ := current["sub"].(string)
		clientID, _ := current["client_id"].(string)
		if sub == "" && clientID == "" {
			break // no identifiable actor at this level
		}
		chain = append(chain, ActorClaim{
			Subject:  sub,
			ClientID: clientID,
		})

		// Descend into the nested act claim.
		nested, ok := current["act"].(map[string]interface{})
		if !ok {
			break
		}
		current = nested
	}

	return chain
}
