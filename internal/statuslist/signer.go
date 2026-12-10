package statuslist

import (
	"crypto"
	"fmt"

	"github.com/sirosfoundation/siros-status-service/internal/keyalg"
)

// methodForKey returns the JWS signing method for key, with the
// algorithm the key itself calls for (keyalg.ForSigningKey: ES256 for a
// P-256 key, ES384 for P-384, ES512 for P-521, EdDSA for Ed25519,
// ML-DSA-44/65/87 for ML-DSA), refusing a key this service does not sign
// with.
//
// keyalg.JWTMethod signs through crypto.Signer: golang-jwt's stock
// methods only accept concrete key types, and §26's PKCS#11 signer
// never exposes one.
func methodForKey(key crypto.Signer) (keyalg.JWTMethod, error) {
	alg, err := keyalg.ForSigningKey(key.Public())
	if err != nil {
		return keyalg.JWTMethod{}, fmt.Errorf("statuslist: signing key: %w", err)
	}
	return keyalg.NewJWTMethod(alg), nil
}
