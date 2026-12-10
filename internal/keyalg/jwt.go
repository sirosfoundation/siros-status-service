package keyalg

import (
	"crypto"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// JWTMethod is a golang-jwt SigningMethod for one Algorithm. It signs
// through crypto.Signer, so an in-memory key and a PKCS#11-backed one
// (docs/design.md §26) work the same way; golang-jwt's own ECDSA and
// EdDSA methods accept only concrete *ecdsa.PrivateKey and
// ed25519.PrivateKey values. Sign and Verify go through Algorithm.Sign
// and Algorithm.Verify, so the key must match the algorithm, curve and
// parameter set included. The wire format is the standard JWS one, so
// any JWS verifier accepts it.
type JWTMethod struct {
	alg *Algorithm
}

// NewJWTMethod returns the JWTMethod for a.
func NewJWTMethod(a *Algorithm) JWTMethod { return JWTMethod{alg: a} }

// Alg returns the JOSE algorithm name.
func (m JWTMethod) Alg() string { return m.alg.JOSE }

// Sign signs signingString; key must be a crypto.Signer.
func (m JWTMethod) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("keyalg: sign: key does not implement crypto.Signer (got %T)", key)
	}
	return m.alg.Sign(signer, []byte(signingString))
}

// Verify checks sig over signingString; key must be a public key.
func (m JWTMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(crypto.PublicKey)
	if !ok || pub == nil {
		return fmt.Errorf("keyalg: verify: unexpected key type %T", key)
	}
	return m.alg.Verify(pub, []byte(signingString), sig)
}

// golang-jwt has no ML-DSA methods. Registering them lets
// jwt.Parse find a method for an "ML-DSA-*" header; callers still
// restrict which algs they accept with jwt.WithValidMethods.
func init() {
	for _, a := range mldsaAlgorithms {
		jwt.RegisterSigningMethod(a.JOSE, func() jwt.SigningMethod { return NewJWTMethod(a) })
	}
}
