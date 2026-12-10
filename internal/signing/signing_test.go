package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

// The PKCS#11 path takes ECDSA keys only; anything else is refused with
// an error pointing at SIGNING_KEY_PEM.
func TestCheckPKCS11Key(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPKCS11Key(ec.Public()); err != nil {
		t.Fatalf("refused an ECDSA key: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]crypto.PublicKey{
		"Ed25519": edPub,
		"ML-DSA":  ml.Public(),
		"RSA":     rsaKey.Public(),
	} {
		if err := checkPKCS11Key(pub); err == nil {
			t.Errorf("accepted a PKCS#11 %s key", name)
		}
	}
}
