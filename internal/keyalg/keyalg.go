// Package keyalg is this service's single mapping between a key and the
// signature algorithm it signs or verifies with (siros-wallet-core#270).
//
// The key-to-algorithm table itself comes from go-cryptoutil's
// AlgorithmRegistry (a P-256 key is ES256/-7, P-384 is ES384/-35, P-521
// is ES512/-36, Ed25519 is EdDSA/-8). This package adds two things on
// top of it:
//
//   - Policy: which of those algorithms this service accepts at all
//     (Supported), and which it signs with (Signing). Anything else — an
//     unknown curve, RSA, Brainpool, Ed448 — is refused. Nothing ever
//     falls back to ES256.
//   - Mechanics: Sign and Verify produce and check the raw signature
//     encoding JOSE (RFC 7518 §3.4) and COSE (RFC 9053 §2.1) share —
//     fixed-width r||s for ECDSA — so the JWT and CWT signers use one
//     code path.
//
// COSE values are the polymorphic ones (-7/-35/-36) the status-list
// consumers check, not the RFC 9864 fully-specified ones.
//
// Adding an algorithm (Ed25519 for signing, ML-DSA) means adding it to
// the registry and to the sets below, plus a case in Sign and Verify.
package keyalg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
)

// Algorithm is one signature algorithm, identified by its JOSE name.
type Algorithm struct {
	// JOSE is the RFC 7518 "alg" value, e.g. "ES384".
	JOSE string
	// COSE is the RFC 9053 algorithm value, e.g. -35.
	COSE int
	// hash is the digest the algorithm signs over; 0 for EdDSA, which
	// signs the message itself.
	hash crypto.Hash
	// keyType is the registry's key type: "EC" or "OKP".
	keyType string
}

// The algorithms this service knows how to sign or verify with.
var (
	ES256 = &Algorithm{JOSE: "ES256", COSE: -7, hash: crypto.SHA256, keyType: "EC"}
	ES384 = &Algorithm{JOSE: "ES384", COSE: -35, hash: crypto.SHA384, keyType: "EC"}
	ES512 = &Algorithm{JOSE: "ES512", COSE: -36, hash: crypto.SHA512, keyType: "EC"}
	EdDSA = &Algorithm{JOSE: "EdDSA", COSE: -8, keyType: "OKP"}
)

// Supported lists every algorithm this package can verify, in
// preference order.
var Supported = []*Algorithm{ES256, ES384, ES512, EdDSA}

// Signing lists the algorithms this service signs its own tokens with.
// The status-list and access-token consumers verify ECDSA only.
var Signing = []*Algorithm{ES256, ES384, ES512}

var registry = cryptoutil.NewAlgorithmRegistry()

// ByJOSE returns the supported algorithm with the given JOSE name.
func ByJOSE(name string) (*Algorithm, error) {
	for _, a := range Supported {
		if a.JOSE == name {
			return a, nil
		}
	}
	return nil, fmt.Errorf("keyalg: unsupported algorithm %q", name)
}

// ParseNames resolves JOSE algorithm names, e.g. from a comma-separated
// setting split on ",". Surrounding space is ignored and duplicates are
// dropped. An unknown name, or no names at all, is an error.
func ParseNames(names []string) ([]*Algorithm, error) {
	var out []*Algorithm
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		a, err := ByJOSE(name)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("keyalg: no algorithms given")
	}
	return out, nil
}

// Names returns the JOSE names of algs.
func Names(algs []*Algorithm) []string {
	out := make([]string, len(algs))
	for i, a := range algs {
		out[i] = a.JOSE
	}
	return out
}

// ForPublicKey returns the algorithm pub signs with, provided it is in
// allowed. An unknown key type or curve, or an algorithm outside
// allowed, is an error.
func ForPublicKey(pub crypto.PublicKey, allowed []*Algorithm) (*Algorithm, error) {
	ra, err := registry.ForKey(pub)
	if err != nil {
		return nil, fmt.Errorf("keyalg: %w", err)
	}
	for _, a := range allowed {
		if a.JOSE == ra.JWS && a.COSE == ra.COSE && a.hash == ra.Hash && a.keyType == ra.KeyType {
			return a, nil
		}
	}
	return nil, fmt.Errorf("keyalg: %s key (%s) is not allowed here; allowed: %s",
		ra.Name, ra.JWS, strings.Join(Names(allowed), ", "))
}

// ForSigningKey returns the algorithm a signer's key signs with, from
// Signing.
func ForSigningKey(pub crypto.PublicKey) (*Algorithm, error) {
	return ForPublicKey(pub, Signing)
}

// CheckKey reports whether pub is a key for a: the right key type and,
// for ECDSA, the right curve. JWT libraries check the signature length
// against alg but not the curve, so a P-384 key could otherwise verify
// an "ES256" token.
func (a *Algorithm) CheckKey(pub crypto.PublicKey) error {
	got, err := ForPublicKey(pub, Supported)
	if err != nil {
		return err
	}
	if got != a {
		return fmt.Errorf("keyalg: key is for %s, not %s", got.JOSE, a.JOSE)
	}
	return nil
}

// Sign signs msg with signer and returns the signature in JOSE/COSE
// encoding: raw fixed-width r||s for ECDSA, the plain signature for
// EdDSA. signer's key must be a key for a.
func (a *Algorithm) Sign(signer crypto.Signer, msg []byte) ([]byte, error) {
	pub := signer.Public()
	if err := a.CheckKey(pub); err != nil {
		return nil, err
	}
	if a.keyType == "OKP" {
		return signer.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	h := a.hash.New()
	h.Write(msg)
	der, err := signer.Sign(rand.Reader, h.Sum(nil), a.hash)
	if err != nil {
		return nil, fmt.Errorf("keyalg: sign: %w", err)
	}
	size := cryptoutil.ECDSAComponentSize(pub.(*ecdsa.PublicKey).Curve)
	return cryptoutil.ECDSAASN1ToRaw(der, size)
}

// Verify checks sig, in JOSE/COSE encoding, over msg against pub. pub
// must be a key for a.
func (a *Algorithm) Verify(pub crypto.PublicKey, msg, sig []byte) error {
	if err := a.CheckKey(pub); err != nil {
		return err
	}
	if a.keyType == "OKP" {
		if !ed25519.Verify(pub.(ed25519.PublicKey), msg, sig) {
			return errors.New("keyalg: signature verification failed")
		}
		return nil
	}
	ecPub := pub.(*ecdsa.PublicKey)
	size := cryptoutil.ECDSAComponentSize(ecPub.Curve)
	if len(sig) != 2*size {
		return fmt.Errorf("keyalg: %s signature is %d bytes, want %d", a.JOSE, len(sig), 2*size)
	}
	h := a.hash.New()
	h.Write(msg)
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	if !ecdsa.Verify(ecPub, h.Sum(nil), r, s) {
		return errors.New("keyalg: signature verification failed")
	}
	return nil
}
