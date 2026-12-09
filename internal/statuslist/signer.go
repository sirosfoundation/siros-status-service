package statuslist

import (
	"crypto"
	"fmt"

	"github.com/sirosfoundation/siros-status-service/internal/keyalg"
)

// cryptoSignerMethod is a jwt.SigningMethod that signs through the
// standard library's crypto.Signer interface, with the algorithm the
// signing key itself calls for (keyalg.ForSigningKey: ES256 for a P-256
// key, ES384 for P-384, ES512 for P-521).
//
// golang-jwt's stock ECDSA methods only accept a concrete
// *ecdsa.PrivateKey; §26's PKCS#11 signer never exposes one, only a
// crypto.Signer. *ecdsa.PrivateKey and *pkcs11pool.Signer both return an
// ASN.1 DER signature from Sign; keyalg converts it to the raw r||s form
// JWS needs (RFC 7518 §3.4). The wire format is what the stock methods
// produce, so any JWS verifier accepts it.
type cryptoSignerMethod struct {
	alg *keyalg.Algorithm
}

// methodForKey returns the signing method for key, refusing a key whose
// algorithm this service does not sign with.
func methodForKey(key crypto.Signer) (cryptoSignerMethod, error) {
	alg, err := keyalg.ForSigningKey(key.Public())
	if err != nil {
		return cryptoSignerMethod{}, fmt.Errorf("statuslist: signing key: %w", err)
	}
	return cryptoSignerMethod{alg: alg}, nil
}

func (m cryptoSignerMethod) Alg() string { return m.alg.JOSE }

func (m cryptoSignerMethod) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("statuslist: sign: key does not implement crypto.Signer (got %T)", key)
	}
	sig, err := m.alg.Sign(signer, []byte(signingString))
	if err != nil {
		return nil, fmt.Errorf("statuslist: sign: %w", err)
	}
	return sig, nil
}

func (m cryptoSignerMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(crypto.PublicKey)
	if !ok {
		return fmt.Errorf("statuslist: verify: unexpected key type %T", key)
	}
	return m.alg.Verify(pub, []byte(signingString), sig)
}
