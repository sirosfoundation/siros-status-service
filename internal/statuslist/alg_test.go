package statuslist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Each signing curve gives its own alg in both token forms: JWT "alg"
// per RFC 7518 §3.1, CWT protected alg per RFC 9053 §2.1 (polymorphic
// values -7/-35/-36), and each verifies against the signing key.
var curveCases = []struct {
	curve elliptic.Curve
	jose  string
	cose  int
}{
	{elliptic.P256(), "ES256", -7},
	{elliptic.P384(), "ES384", -35},
	{elliptic.P521(), "ES512", -36},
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
	for _, tc := range curveCases {
		t.Run(tc.jose, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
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
			if hdr.JWK["crv"] != tc.curve.Params().Name {
				t.Errorf("jwk crv = %v, want %s", hdr.JWK["crv"], tc.curve.Params().Name)
			}
			if _, err := ParseToken(token, key.Public()); err != nil {
				t.Fatalf("ParseToken: %v", err)
			}
		})
	}
}

func TestBuildCWTToken_AlgFollowsKey(t *testing.T) {
	for _, tc := range curveCases {
		t.Run(tc.jose, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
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
