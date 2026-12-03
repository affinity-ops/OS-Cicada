// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"fmt"
	"github.com/golang-jwt/jwt/v5"
)

// EVARPayload maps directly to the exact JSON struct issued by Cicada
type EVARPayload struct {
	Type                    string                 `json:"type,omitempty"`
	AgentID                 string                 `json:"sub"`
	CodeHash                string                 `json:"hash"`
	Scopes                  []interface{}          `json:"scopes"` // Generic array unmarshaling from JWT
	ModelIntended           string                 `json:"model"`
	CertifiedReversalRoutes map[string]interface{} `json:"certified_reversal_routes"`
	DataResidencyRegion     string                 `json:"region,omitempty"`
	// Confirmation holds the optional RFC 9449 DPoP key thumbprint (`cnf.jkt`).
	Confirmation            *ConfirmationClaim     `json:"cnf,omitempty"`

	// Phase H2.2 - Enterprise Identity Federation
	// Currently, Sentry relies on the X-Cicada-User-Context header for human mapping.
	// Future: SAML 2.0 assertions will inject the enterprise `human_uid` natively
	// into the EVAR if an IdP (Okta/AzureAD) trusts the session, preventing header spoofing.
	// HumanOwnerID string `json:"human_owner_oidc,omitempty"`

	jwt.RegisteredClaims
}

// DPoPJKT returns the bound RFC 7638 JWK thumbprint if this EVAR is DPoP-bound.
func (p *EVARPayload) DPoPJKT() string {
	if p == nil || p.Confirmation == nil {
		return ""
	}
	return p.Confirmation.JKT
}

// VerifyEVARToken organically parses the EdDSA JWT string and validates timing and signature
// against the Sentry's root Ed25519 Public Key.
func VerifyEVARToken(tokenString string) (*EVARPayload, error) {
	if GlobalSentryPublicKey == nil {
		return nil, fmt.Errorf("FATAL: System missing Root Ed25519 Public Key memory mapping")
	}

	token, err := jwt.ParseWithClaims(tokenString, &EVARPayload{}, func(token *jwt.Token) (interface{}, error) {
		// Strictly enforce EdDSA as the asymmetric signing mechanism
		if _, ok := token.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing algorithm: %v", token.Header["alg"])
		}
		return GlobalSentryPublicKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("cryptographic verification failed: %w", err)
	}

	if claims, ok := token.Claims.(*EVARPayload); ok && token.Valid {
		// Enforce strict token-type separation: reject JIT session and portal
		// session JWTs signed by the same Ed25519 root key.
		if claims.Type != "" && claims.Type != "evar" {
			return nil, fmt.Errorf("token type %q is not an EVAR", claims.Type)
		}
		if claims.Issuer == "cicada-gateway-session" || claims.Issuer == "cicada-federation" {
			return nil, fmt.Errorf("token issuer %q is not a valid EVAR issuer", claims.Issuer)
		}
		if claims.AgentID == "" {
			return nil, fmt.Errorf("EVAR missing required subject (agent_id)")
		}
		return claims, nil
	}

	return nil, fmt.Errorf("invalid token mapping")
}
