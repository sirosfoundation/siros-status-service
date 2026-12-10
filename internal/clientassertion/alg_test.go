package clientassertion

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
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
	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
)

var defaultAlgs = []string{"ES256", "ES384", "ES512"}

func jwkMapOf(t *testing.T, key any) map[string]any {
	t.Helper()
	if pub, ok := key.(*mldsa.PublicKey); ok {
		members, err := cryptoutil.PublicKeyToJWK(pub)
		if err != nil {
			t.Fatal(err)
		}
		m := make(map[string]any, len(members))
		for k, v := range members {
			m[k] = v
		}
		return m
	}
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
	genML := func(p mldsa.Parameters) crypto.Signer {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	return []algCase{
		{"ES256", jwt.SigningMethodES256, gen(elliptic.P256())},
		{"ES384", jwt.SigningMethodES384, gen(elliptic.P384())},
		{"ES512", jwt.SigningMethodES512, gen(elliptic.P521())},
		{"EdDSA", jwt.SigningMethodEdDSA, ed},
		{"ML-DSA-44", jwt.GetSigningMethod("ML-DSA-44"), genML(mldsa.MLDSA44())},
		{"ML-DSA-65", jwt.GetSigningMethod("ML-DSA-65"), genML(mldsa.MLDSA65())},
		{"ML-DSA-87", jwt.GetSigningMethod("ML-DSA-87"), genML(mldsa.MLDSA87())},
	}
}

var allAlgs = []string{"ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

// Every supported alg verifies with a jwk and with an x5c leaf when it
// is on the allowlist.
func TestVerify_EachAlgWithJWKAndX5C(t *testing.T) {
	all := allAlgs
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
			for _, a := range allAlgs {
				if a != tc.name {
					others = append(others, a)
				}
			}
			if _, err := Verify(assertion, testAudience, others); err == nil {
				t.Fatalf("%s accepted with allowlist %v", tc.name, others)
			}
		})
	}
	// EdDSA and ML-DSA are supported but not on the default list.
	for _, tc := range algCases(t)[3:] {
		for name, header := range map[string]map[string]any{
			"jwk": {"jwk": jwkMapOf(t, tc.key.Public())},
			"x5c": {"x5c": []any{certB64(t, tc.key)}},
		} {
			if _, err := Verify(signWith(t, tc.method, tc.key, header), testAudience, defaultAlgs); err == nil {
				t.Errorf("%s/%s accepted with the default allowlist", tc.name, name)
			}
		}
	}
}

// signRaw builds a JWS whose header claims alg but whose signature is
// key's own over the signing input, bypassing the signing method's key
// check: what an attacker can send.
func signRaw(t *testing.T, alg string, key crypto.Signer, header map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": alg, "typ": "JWT"}
	for k, v := range header {
		h[k] = v
	}
	hdr, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(claims())
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := key.Sign(rand.Reader, []byte(input), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// An ML-DSA key is only accepted for its own parameter set, as a jwk
// (whose alg must also match) or an x5c leaf; a private AKP jwk is
// refused.
func TestVerify_MLDSAKeyMustMatchAlg(t *testing.T) {
	k44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	jwk44 := jwkMapOf(t, k44.Public())
	relabelled := jwkMapOf(t, k44.Public())
	relabelled["alg"] = "ML-DSA-65"
	noAlg := jwkMapOf(t, k44.Public())
	delete(noAlg, "alg")
	private := jwkMapOf(t, k44.Public())
	private["priv"] = base64.RawURLEncoding.EncodeToString(k44.Bytes())

	// Sanity: the well-formed assertion is accepted.
	if _, err := Verify(signRaw(t, "ML-DSA-44", k44, map[string]any{"jwk": jwk44}), testAudience, allAlgs); err != nil {
		t.Fatalf("refused a well-formed ML-DSA-44 assertion: %v", err)
	}
	for name, assertion := range map[string]string{
		"ML-DSA-65 header, ML-DSA-44 jwk":       signRaw(t, "ML-DSA-65", k44, map[string]any{"jwk": jwk44}),
		"ML-DSA-65 header, relabelled jwk":      signRaw(t, "ML-DSA-65", k44, map[string]any{"jwk": relabelled}),
		"ML-DSA-65 header, ML-DSA-44 x5c leaf":  signRaw(t, "ML-DSA-65", k44, map[string]any{"x5c": []any{certB64(t, k44)}}),
		"EdDSA header, ML-DSA-44 jwk":           signRaw(t, "EdDSA", k44, map[string]any{"jwk": jwk44}),
		"ML-DSA-44 header, AKP jwk without alg": signRaw(t, "ML-DSA-44", k44, map[string]any{"jwk": noAlg}),
		"ML-DSA-44 header, private AKP jwk":     signRaw(t, "ML-DSA-44", k44, map[string]any{"jwk": private}),
	} {
		if _, err := Verify(assertion, testAudience, allAlgs); err == nil {
			t.Errorf("%s: accepted", name)
		}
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
		if _, err := Verify(assertion, testAudience, allAlgs); err == nil {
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
