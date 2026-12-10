package statuslist

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
)

// Each signing key type gives its own alg in both token forms: JWT
// "alg" per RFC 7518 §3.1 / RFC 8037 / RFC 9964, CWT protected alg per
// RFC 9053 §2.1 (polymorphic -7/-35/-36/-8) and RFC 9964 (-48/-49/-50),
// and each verifies against the signing key.
var keyCases = []struct {
	jose string
	cose int
	gen  func() (crypto.Signer, error)
	// jwk is the embedded JWK's key-type members, other than the key
	// material itself.
	jwk map[string]string
}{
	{"ES256", -7, ecGen(elliptic.P256()), map[string]string{"kty": "EC", "crv": "P-256"}},
	{"ES384", -35, ecGen(elliptic.P384()), map[string]string{"kty": "EC", "crv": "P-384"}},
	{"ES512", -36, ecGen(elliptic.P521()), map[string]string{"kty": "EC", "crv": "P-521"}},
	{"EdDSA", -8, edGen, map[string]string{"kty": "OKP", "crv": "Ed25519"}},
	{"ML-DSA-44", -48, mldsaGen(mldsa.MLDSA44()), map[string]string{"kty": "AKP", "alg": "ML-DSA-44"}},
	{"ML-DSA-65", -49, mldsaGen(mldsa.MLDSA65()), map[string]string{"kty": "AKP", "alg": "ML-DSA-65"}},
	{"ML-DSA-87", -50, mldsaGen(mldsa.MLDSA87()), map[string]string{"kty": "AKP", "alg": "ML-DSA-87"}},
}

func ecGen(c elliptic.Curve) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return ecdsa.GenerateKey(c, rand.Reader) }
}

func edGen() (crypto.Signer, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return k, err
}

func mldsaGen(p mldsa.Parameters) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return mldsa.GenerateKey(p) }
}

func testParams(t *testing.T) TokenParams {
	t.Helper()
	bm, err := NewBitmap(16, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := bm.Set(3, StatusInvalid); err != nil {
		t.Fatal(err)
	}
	return TokenParams{
		ListURL:  "https://status.example.org/lists/alg",
		IssuedAt: time.Now().Truncate(time.Second),
		TTL:      60,
		Bitmap:   bm,
		KeyID:    "k1",
	}
}

func TestBuildToken_AlgFollowsKey(t *testing.T) {
	for _, tc := range keyCases {
		t.Run(tc.jose, func(t *testing.T) {
			key, err := tc.gen()
			if err != nil {
				t.Fatal(err)
			}
			p := testParams(t)
			if p.JWK, err = JWKFromPublicKey(key.Public()); err != nil {
				t.Fatal(err)
			}
			token, err := BuildToken(key, p)
			if err != nil {
				t.Fatalf("BuildToken: %v", err)
			}
			raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(token, ".", 2)[0])
			if err != nil {
				t.Fatal(err)
			}
			var hdr struct {
				Alg string         `json:"alg"`
				Typ string         `json:"typ"`
				JWK map[string]any `json:"jwk"`
			}
			if err := json.Unmarshal(raw, &hdr); err != nil {
				t.Fatal(err)
			}
			if hdr.Alg != tc.jose || hdr.Typ != "statuslist+jwt" {
				t.Fatalf("header alg/typ = %s/%s, want %s/statuslist+jwt", hdr.Alg, hdr.Typ, tc.jose)
			}
			for k, v := range tc.jwk {
				if hdr.JWK[k] != v {
					t.Errorf("jwk %s = %v, want %s", k, hdr.JWK[k], v)
				}
			}
			// The embedded JWK is the signing key.
			embedded, err := cryptoutil.ParsePublicKeyJWK(hdr.JWK)
			if err != nil {
				t.Fatalf("parse embedded jwk: %v", err)
			}
			if !embedded.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.Public()) {
				t.Fatal("embedded jwk is not the signing key")
			}
			if _, err := ParseToken(token, key.Public()); err != nil {
				t.Fatalf("ParseToken: %v", err)
			}
		})
	}
}

func TestBuildCWTToken_AlgFollowsKey(t *testing.T) {
	for _, tc := range keyCases {
		t.Run(tc.jose, func(t *testing.T) {
			key, err := tc.gen()
			if err != nil {
				t.Fatal(err)
			}
			token, err := BuildCWTToken(key, testParams(t))
			if err != nil {
				t.Fatalf("BuildCWTToken: %v", err)
			}
			if got := cwtProtectedAlg(t, token); got != tc.cose {
				t.Fatalf("protected alg = %d, want %d", got, tc.cose)
			}
			if _, err := ParseCWTToken(token, key.Public()); err != nil {
				t.Fatalf("ParseCWTToken: %v", err)
			}
		})
	}
}

// A token is refused under a verification key of another type or
// parameter set, in both forms.
func TestParseTokens_RefuseKeyOfOtherAlg(t *testing.T) {
	keys := make(map[string]crypto.Signer)
	for _, tc := range keyCases {
		k, err := tc.gen()
		if err != nil {
			t.Fatal(err)
		}
		keys[tc.jose] = k
	}
	for _, pair := range [][2]string{
		{"ML-DSA-65", "ML-DSA-44"},
		{"ML-DSA-44", "ML-DSA-87"},
		{"EdDSA", "ML-DSA-44"},
		{"ML-DSA-44", "EdDSA"},
		{"EdDSA", "ES256"},
		{"ES256", "EdDSA"},
	} {
		signer, verifier := keys[pair[0]], keys[pair[1]]
		t.Run(pair[0]+" token, "+pair[1]+" key", func(t *testing.T) {
			jwt, err := BuildToken(signer, testParams(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseToken(jwt, verifier.Public()); err == nil {
				t.Error("ParseToken accepted it")
			}
			cwt, err := BuildCWTToken(signer, testParams(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseCWTToken(cwt, verifier.Public()); err == nil {
				t.Error("ParseCWTToken accepted it")
			}
		})
	}
}

func cwtProtectedAlg(t *testing.T, token []byte) int {
	t.Helper()
	var tag cbor.RawTag
	if err := cbor.Unmarshal(token, &tag); err != nil {
		t.Fatal(err)
	}
	var parts []cbor.RawMessage
	if err := cbor.Unmarshal(tag.Content, &parts); err != nil {
		t.Fatal(err)
	}
	var protected []byte
	if err := cbor.Unmarshal(parts[0], &protected); err != nil {
		t.Fatal(err)
	}
	var hdr map[int]any
	if err := cbor.Unmarshal(protected, &hdr); err != nil {
		t.Fatal(err)
	}
	alg, ok := hdr[1].(int64)
	if !ok {
		t.Fatalf("protected alg is %T", hdr[1])
	}
	return int(alg)
}

// Fail closed: a key outside the signing set is refused by both
// builders, never signed under ES256.
func TestBuildTokens_RefuseUnsupportedKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildToken(key, testParams(t)); err == nil {
		t.Error("BuildToken signed with a P-224 key")
	}
	if _, err := BuildCWTToken(key, testParams(t)); err == nil {
		t.Error("BuildCWTToken signed with a P-224 key")
	}
	if _, err := JWKFromPublicKey(key.Public()); err == nil {
		t.Error("JWKFromPublicKey accepted a P-224 key")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildToken(rsaKey, testParams(t)); err == nil {
		t.Error("BuildToken signed with an RSA key")
	}
	if _, err := BuildCWTToken(rsaKey, testParams(t)); err == nil {
		t.Error("BuildCWTToken signed with an RSA key")
	}
}

// A verification key on another curve is refused even where the
// signature length would fit.
func TestParseTokens_RefuseKeyOnOtherCurve(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := BuildToken(p384, testParams(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseToken(jwt, p256.Public()); err == nil {
		t.Error("ParseToken accepted an ES384 token with a P-256 key")
	}
	cwt, err := BuildCWTToken(p384, testParams(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCWTToken(cwt, p256.Public()); err == nil {
		t.Error("ParseCWTToken accepted a -35 token with a P-256 key")
	}
}
