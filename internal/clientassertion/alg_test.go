package clientassertion

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

var defaultAlgs = []string{"ES256", "ES384", "ES512"}

func jwkMapOf(t *testing.T, key any) map[string]any {
	t.Helper()
	raw, err := (&jose.JSONWebKey{Key: key}).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func certB64(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "issuer-a"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func claims() jwt.RegisteredClaims {
	now := time.Now()
	return jwt.RegisteredClaims{
		Issuer:    "issuer-a",
		Subject:   "issuer-a",
		Audience:  jwt.ClaimStrings{testAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}
}

// signWith signs a client assertion with method and key, embedding
// header (jwk or x5c).
func signWith(t *testing.T, method jwt.SigningMethod, key crypto.Signer, header map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims())
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

type algCase struct {
	name   string
	method jwt.SigningMethod
	key    crypto.Signer
}

func algCases(t *testing.T) []algCase {
	t.Helper()
	gen := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return []algCase{
		{"ES256", jwt.SigningMethodES256, gen(elliptic.P256())},
		{"ES384", jwt.SigningMethodES384, gen(elliptic.P384())},
		{"ES512", jwt.SigningMethodES512, gen(elliptic.P521())},
		{"EdDSA", jwt.SigningMethodEdDSA, ed},
	}
}

// Every supported alg verifies with a jwk and with an x5c leaf when it
// is on the allowlist.
func TestVerify_EachAlgWithJWKAndX5C(t *testing.T) {
	all := []string{"ES256", "ES384", "ES512", "EdDSA"}
	for _, tc := range algCases(t) {
		for name, header := range map[string]map[string]any{
			"jwk": {"jwk": jwkMapOf(t, tc.key.Public())},
			"x5c": {"x5c": []any{certB64(t, tc.key)}},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				assertion := signWith(t, tc.method, tc.key, header)
				res, err := Verify(assertion, testAudience, all)
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if res.IssuerID != "issuer-a" {
					t.Errorf("IssuerID = %q", res.IssuerID)
				}
			})
		}
	}
}

// An alg off the allowlist is refused, even with a valid signature.
func TestVerify_AlgNotOnAllowlist(t *testing.T) {
	for _, tc := range algCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			assertion := signWith(t, tc.method, tc.key, map[string]any{"jwk": jwkMapOf(t, tc.key.Public())})
			var others []string
			for _, a := range []string{"ES256", "ES384", "ES512", "EdDSA"} {
				if a != tc.name {
					others = append(others, a)
				}
			}
			if _, err := Verify(assertion, testAudience, others); err == nil {
				t.Fatalf("%s accepted with allowlist %v", tc.name, others)
			}
		})
	}
	// EdDSA is supported but not on the default list.
	ed := algCases(t)[3]
	if _, err := Verify(signWith(t, ed.method, ed.key, map[string]any{"jwk": jwkMapOf(t, ed.key.Public())}), testAudience, defaultAlgs); err == nil {
		t.Fatal("EdDSA accepted with the default allowlist")
	}
}

// golang-jwt's ES384 verifier does not check the curve: a P-256 key
// signing a SHA-384 digest, r and s padded to 48 bytes, passes its
// length check and ecdsa.Verify. Verify must refuse it.
func TestVerify_RefusesKeyOnWrongCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := json.Marshal(map[string]any{"alg": "ES384", "typ": "JWT", "jwk": jwkMapOf(t, key.Public())})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(claims())
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha512.Sum384([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	assertion := input + "." + base64.RawURLEncoding.EncodeToString(sig)

	// The gap is real: golang-jwt alone accepts it.
	if _, err := jwt.Parse(assertion, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }); err != nil {
		t.Fatalf("precondition: golang-jwt rejected the cross-curve token: %v", err)
	}
	if _, err := Verify(assertion, testAudience, defaultAlgs); err == nil {
		t.Fatal("Verify accepted an ES384 assertion signed with a P-256 key")
	}
}

func TestVerify_RefusesJWKAlgMismatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jwkMapOf(t, key.Public())
	jwk["alg"] = "ES384"
	if _, err := Verify(signWith(t, jwt.SigningMethodES256, key, map[string]any{"jwk": jwk}), testAudience, defaultAlgs); err == nil {
		t.Fatal("accepted a jwk whose alg differs from the header alg")
	}
	jwk["alg"] = "ES256"
	if _, err := Verify(signWith(t, jwt.SigningMethodES256, key, map[string]any{"jwk": jwk}), testAudience, defaultAlgs); err != nil {
		t.Fatalf("refused a jwk whose alg matches: %v", err)
	}
}

func TestVerify_RefusesUnsupportedKeysAndAlgs(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privJWK := jwkMapOf(t, ec)
	cases := map[string]string{
		"RS256 jwk":       signWith(t, jwt.SigningMethodRS256, rsaKey, map[string]any{"jwk": jwkMapOf(t, rsaKey.Public())}),
		"RS256 x5c":       signWith(t, jwt.SigningMethodRS256, rsaKey, map[string]any{"x5c": []any{certB64(t, rsaKey)}}),
		"private jwk":     signWith(t, jwt.SigningMethodES256, ec, map[string]any{"jwk": privJWK}),
		"ES256 + RSA x5c": signWith(t, jwt.SigningMethodES256, ec, map[string]any{"x5c": []any{certB64(t, rsaKey)}}),
	}
	for name, assertion := range cases {
		if _, err := Verify(assertion, testAudience, []string{"ES256", "ES384", "ES512", "EdDSA"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := signWith(t, jwt.SigningMethodES256, ec, map[string]any{"jwk": jwkMapOf(t, ec.Public())})
	for _, algs := range [][]string{nil, {""}, {"ES256", "RS256"}} {
		if _, err := Verify(ok, testAudience, algs); err == nil {
			t.Errorf("allowlist %q: accepted", algs)
		}
	}
}
