// Package accesstoken is the AS-side issuance half of docs/design.md
// §15.3: holds the AS's signing key, mints access tokens shaped exactly
// like github.com/sirosfoundation/go-tokenauth's claims.AccessTokenClaims,
// and serves the corresponding JWKS.
//
// Verification is deliberately not reimplemented here: ingestion nodes
// and the ingress router use go-tokenauth's own validator/jwks/tokengin
// packages directly (its jwks.Fetcher + validator.Validator are exactly
// the offline, JWKS-cached verification §15.3 calls for), so a token
// minted here is verified by the same library used elsewhere in the org
// for this exact purpose, not a hand-rolled lookalike.
package accesstoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"

	tokenauthclaims "github.com/sirosfoundation/go-tokenauth/claims"

	"github.com/sirosfoundation/siros-status-service/internal/keyalg"
)

// KeyManager holds the AS's signing key (§15.8: a single static key for
// this prototype, not a rotating set) and issues/publishes it.
type KeyManager struct {
	key   crypto.Signer
	alg   *keyalg.Algorithm
	keyID string
}

// Algorithms lists what the AS signs access tokens with: the subset of
// keyalg.Signing that go-tokenauth's validator (used by every consumer
// of these tokens) accepts. go-tokenauth does not accept ES512 or
// ML-DSA (go-tokenauth#24).
var Algorithms = []*keyalg.Algorithm{keyalg.ES256, keyalg.ES384, keyalg.EdDSA}

// goTokenauthIssue tracks ES512 and ML-DSA access-token validation in
// go-tokenauth; until it lands, the AS refuses keys for them.
const goTokenauthIssue = "https://github.com/sirosfoundation/go-tokenauth/issues/24"

// NewKeyManager returns a KeyManager signing with key's own algorithm
// (ES256 for a P-256 key, ES384 for P-384, EdDSA for Ed25519). Any other
// key is refused; a P-521 or ML-DSA key with an error naming
// go-tokenauth#24, since the ingress router and ingestion service could
// not validate its tokens. key must be an in-memory *ecdsa.PrivateKey or
// ed25519.PrivateKey: go-jose signs with those concrete types, not an
// arbitrary crypto.Signer.
func NewKeyManager(key crypto.Signer, keyID string) (*KeyManager, error) {
	if key == nil {
		return nil, fmt.Errorf("accesstoken: no signing key")
	}
	if signing, err := keyalg.ForSigningKey(key.Public()); err == nil && !slices.Contains(Algorithms, signing) {
		return nil, fmt.Errorf("accesstoken: %s AS signing keys are not supported: go-tokenauth, which the ingress router and ingestion service validate access tokens with, accepts only %s (%s)",
			signing.JOSE, strings.Join(keyalg.Names(Algorithms), ", "), goTokenauthIssue)
	}
	alg, err := keyalg.ForPublicKey(key.Public(), Algorithms)
	if err != nil {
		return nil, fmt.Errorf("accesstoken: signing key: %w", err)
	}
	switch key.(type) {
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
	default:
		return nil, fmt.Errorf("accesstoken: signing key must be an in-memory ECDSA or Ed25519 private key, got %T", key)
	}
	return &KeyManager{key: key, alg: alg, keyID: keyID}, nil
}

// IssueParams collects what varies per token; Issue fills in iat/exp/jti
// consistently.
type IssueParams struct {
	Issuer   string
	Audience string
	Subject  string // the issuer's identity (docs/design.md §15.2)
	TenantID string // this service's "shard" (§15.5), carried as go-tokenauth's tenant_id
	TAC      tokenauthclaims.TAC
	TTL      time.Duration
}

// Issue signs an AccessTokenClaims token — the same shape
// go-tokenauth's validator parses, built with go-jose's jwt package
// (not golang-jwt) because that's what AccessTokenClaims itself embeds.
func (m *KeyManager) Issue(p IssueParams) (string, error) {
	if err := p.TAC.Validate(); err != nil {
		return "", fmt.Errorf("accesstoken: invalid tac: %w", err)
	}

	jti, err := randomID()
	if err != nil {
		return "", fmt.Errorf("accesstoken: generate jti: %w", err)
	}

	now := time.Now()
	claims := tokenauthclaims.AccessTokenClaims{
		Claims: gojosejwt.Claims{
			ID:       jti,
			Issuer:   p.Issuer,
			Subject:  p.Subject,
			Audience: gojosejwt.Audience{p.Audience},
			IssuedAt: gojosejwt.NewNumericDate(now),
			Expiry:   gojosejwt.NewNumericDate(now.Add(p.TTL)),
		},
		TenantID: p.TenantID,
		TAC:      p.TAC,
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.SignatureAlgorithm(m.alg.JOSE), Key: m.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", m.keyID),
	)
	if err != nil {
		return "", fmt.Errorf("accesstoken: create signer: %w", err)
	}

	token, err := gojosejwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("accesstoken: sign: %w", err)
	}
	return token, nil
}

// JWKS returns the public half of the signing key as a JSON Web Key Set,
// with the key's own `alg`, suitable for serving at /.well-known/jwks.json — exactly the shape
// go-tokenauth's jwks.Fetcher expects.
func (m *KeyManager) JWKS() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				Key:       m.key.Public(),
				KeyID:     m.keyID,
				Algorithm: m.alg.JOSE,
				Use:       "sig",
			},
		},
	}
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
