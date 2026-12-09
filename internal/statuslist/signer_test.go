package statuslist

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestMethodForKey_PicksAlgFromCurve(t *testing.T) {
	for _, tc := range []struct {
		curve  elliptic.Curve
		alg    string
		sigLen int
		stock  jwt.SigningMethod
	}{
		{elliptic.P256(), "ES256", 64, jwt.SigningMethodES256},
		{elliptic.P384(), "ES384", 96, jwt.SigningMethodES384},
		{elliptic.P521(), "ES512", 132, jwt.SigningMethodES512},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			method, err := methodForKey(key)
			if err != nil {
				t.Fatal(err)
			}
			if method.Alg() != tc.alg {
				t.Fatalf("Alg() = %s, want %s", method.Alg(), tc.alg)
			}
			sig, err := method.Sign("signing-input", key)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != tc.sigLen {
				t.Fatalf("signature length = %d, want %d", len(sig), tc.sigLen)
			}
			// The stock method must accept what this one produces, and
			// the other way round.
			if err := tc.stock.Verify("signing-input", sig, &key.PublicKey); err != nil {
				t.Errorf("stock %s rejected our signature: %v", tc.alg, err)
			}
			stockSig, err := tc.stock.Sign("signing-input", key)
			if err != nil {
				t.Fatal(err)
			}
			if err := method.Verify("signing-input", stockSig, &key.PublicKey); err != nil {
				t.Errorf("our Verify rejected a stock %s signature: %v", tc.alg, err)
			}
		})
	}
}

func TestMethodForKey_RefusesUnsupportedKeys(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := methodForKey(p224); err == nil {
		t.Error("accepted a P-224 key")
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := methodForKey(ed); err == nil {
		t.Error("accepted an Ed25519 key")
	}
}

func TestCryptoSignerMethod_RejectsNonSigner(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	method, err := methodForKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := method.Sign("x", "not-a-signer"); err == nil {
		t.Fatal("expected an error for a key that does not implement crypto.Signer")
	}
}

// A method chosen for one key must not sign with a key on another curve.
func TestCryptoSignerMethod_RefusesKeyOnOtherCurve(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	method, err := methodForKey(p256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := method.Sign("x", p384); err == nil {
		t.Fatal("ES256 method signed with a P-384 key")
	}
}
