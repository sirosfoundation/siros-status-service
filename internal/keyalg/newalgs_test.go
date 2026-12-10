package keyalg

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
)

// RFC 8037 Appendix A.1, A.2 and A.4: the Ed25519 key, its public JWK,
// and the JWS over "Example of Ed25519 signing". Ed25519 is
// deterministic, so Sign must reproduce the RFC's signature exactly.
func TestEdDSA_RFC8037AppendixA(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(b64u(t, "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"))
	pub := priv.Public()

	jwk, err := cryptoutil.PublicKeyToJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	if len(jwk) != len(want) {
		t.Fatalf("jwk = %v, want %v", jwk, want)
	}
	for k, v := range want {
		if jwk[k] != v {
			t.Errorf("jwk[%q] = %q, want %q", k, jwk[k], v)
		}
	}

	alg, err := ForSigningKey(pub)
	if err != nil || alg != EdDSA {
		t.Fatalf("ForSigningKey = %v, %v", alg, err)
	}
	if alg.COSE != -8 {
		t.Errorf("COSE = %d, want -8", alg.COSE)
	}

	input := "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
	wantSig := "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	sig, err := NewJWTMethod(EdDSA).Sign(input, priv)
	if err != nil {
		t.Fatal(err)
	}
	if got := jwtB64(sig); got != wantSig {
		t.Fatalf("signature = %s, want %s", got, wantSig)
	}
	if err := EdDSA.Verify(pub, []byte(input), b64u(t, wantSig)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// golang-jwt's stock EdDSA method agrees.
	if err := jwt.SigningMethodEdDSA.Verify(input, sig, pub); err != nil {
		t.Fatalf("stock EdDSA rejected our signature: %v", err)
	}
}

func jwtB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type rfc9964Vectors struct {
	JOSE []struct {
		Alg          string            `json:"alg"`
		Priv         string            `json:"priv"`
		JWK          map[string]string `json:"jwk"`
		JWS          string            `json:"jws"`
		RawPublicKey string            `json:"raw_public_key"`
	} `json:"jose"`
	COSE []struct {
		Alg           string `json:"alg"`
		Priv          string `json:"priv"`
		Sign1         string `json:"sign1"`
		RawToBeSigned string `json:"raw_to_be_signed"`
		RawPublicKey  string `json:"raw_public_key"`
	} `json:"cose"`
}

// loadRFC9964 reads RFC 9964 Appendix A, extracted verbatim into
// testdata (all-zero seeds, JWKs, JWS and COSE_Sign1 examples).
func loadRFC9964(t *testing.T) rfc9964Vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc9964_appendix_a.json")
	if err != nil {
		t.Fatal(err)
	}
	var v rfc9964Vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.JOSE) != 3 || len(v.COSE) != 3 {
		t.Fatalf("want 3 JOSE and 3 COSE vectors, got %d and %d", len(v.JOSE), len(v.COSE))
	}
	return v
}

func mldsaParams(t *testing.T, alg string) mldsa.Parameters {
	t.Helper()
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44()
	case "ML-DSA-65":
		return mldsa.MLDSA65()
	case "ML-DSA-87":
		return mldsa.MLDSA87()
	}
	t.Fatalf("unknown alg %q", alg)
	return mldsa.Parameters{}
}

// RFC 9964 Appendix A.1: the key from the all-zero seed has the RFC's
// public key and AKP JWK, maps to the RFC's alg, and the RFC's JWS
// verifies under it (and fails with a flipped bit).
func TestMLDSA_RFC9964AppendixA1(t *testing.T) {
	for _, v := range loadRFC9964(t).JOSE {
		t.Run(v.Alg, func(t *testing.T) {
			priv, err := mldsa.NewPrivateKey(mldsaParams(t, v.Alg), unhex(t, v.Priv))
			if err != nil {
				t.Fatal(err)
			}
			pub := priv.Public()
			if got := jwtB64(priv.PublicKey().Bytes()); got != v.JWK["pub"] {
				t.Fatal("public key from the RFC seed differs from the RFC's pub")
			}
			if string(priv.PublicKey().Bytes()) != string(unhex(t, v.RawPublicKey)) {
				t.Fatal("public key differs from the RFC's raw_public_key")
			}

			jwk, err := cryptoutil.PublicKeyToJWK(pub)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range []string{"kty", "alg", "pub"} {
				if jwk[m] != v.JWK[m] {
					t.Errorf("jwk[%q] = %q, want the RFC's %q", m, jwk[m], v.JWK[m])
				}
			}
			if len(jwk) != 3 {
				t.Errorf("jwk has members %v, want kty, alg, pub", jwk)
			}

			alg, err := ForSigningKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			if alg.JOSE != v.Alg {
				t.Fatalf("alg = %s, want %s", alg.JOSE, v.Alg)
			}

			i := strings.LastIndex(v.JWS, ".")
			input, sig := v.JWS[:i], b64u(t, v.JWS[i+1:])
			method := jwt.GetSigningMethod(v.Alg)
			if method == nil {
				t.Fatalf("no golang-jwt method registered for %s", v.Alg)
			}
			if err := method.Verify(input, sig, pub); err != nil {
				t.Fatalf("RFC JWS did not verify: %v", err)
			}
			sig[len(sig)/2] ^= 1
			if err := alg.Verify(pub, []byte(input), sig); err == nil {
				t.Fatal("verified a corrupted signature")
			}
		})
	}
}

func TestMLDSA_SignVerifyEachParameterSet(t *testing.T) {
	for _, tc := range []struct {
		params mldsa.Parameters
		alg    *Algorithm
		cose   int
	}{
		{mldsa.MLDSA44(), MLDSA44, -48},
		{mldsa.MLDSA65(), MLDSA65, -49},
		{mldsa.MLDSA87(), MLDSA87, -50},
	} {
		t.Run(tc.alg.JOSE, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			alg, err := ForSigningKey(key.Public())
			if err != nil || alg != tc.alg {
				t.Fatalf("ForSigningKey = %v, %v", alg, err)
			}
			if alg.COSE != tc.cose {
				t.Errorf("COSE = %d, want %d", alg.COSE, tc.cose)
			}
			sig, err := alg.Sign(key, []byte("msg"))
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != tc.params.SignatureSize() {
				t.Errorf("signature is %d bytes, want %d", len(sig), tc.params.SignatureSize())
			}
			// RFC 9964 §5: the context is empty.
			if err := mldsa.Verify(key.PublicKey(), []byte("msg"), sig, &mldsa.Options{}); err != nil {
				t.Fatalf("not a pure ML-DSA signature with empty context: %v", err)
			}
			if err := alg.Verify(key.Public(), []byte("msg"), sig); err != nil {
				t.Fatal(err)
			}
			if err := alg.Verify(key.Public(), []byte("other"), sig); err == nil {
				t.Fatal("verified a signature over another message")
			}
		})
	}
}

// A key is only ever used with its own algorithm: another ML-DSA
// parameter set, EdDSA, or ECDSA is refused both ways.
func TestMLDSA_KeyAlgMismatchRefused(t *testing.T) {
	k44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	k65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		alg  *Algorithm
		key  crypto.Signer
	}{
		{"ML-DSA-65 alg, ML-DSA-44 key", MLDSA65, k44},
		{"ML-DSA-44 alg, ML-DSA-65 key", MLDSA44, k65},
		{"EdDSA alg, ML-DSA-44 key", EdDSA, k44},
		{"ML-DSA-44 alg, Ed25519 key", MLDSA44, ed},
		{"ES256 alg, ML-DSA-44 key", ES256, k44},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.alg.CheckKey(tc.key.Public()); err == nil {
				t.Fatal("CheckKey accepted the key")
			}
			if _, err := tc.alg.Sign(tc.key, []byte("msg")); err == nil {
				t.Fatal("Sign accepted the key")
			}
			if err := tc.alg.Verify(tc.key.Public(), []byte("msg"), make([]byte, 64)); err == nil {
				t.Fatal("Verify accepted the key")
			}
		})
	}
	// Outside the allowed set, an ML-DSA key is refused.
	if _, err := ForPublicKey(k44.Public(), []*Algorithm{ES256, MLDSA65}); err == nil {
		t.Fatal("ForPublicKey accepted an ML-DSA-44 key outside the allowed set")
	}
	var nilKey *mldsa.PublicKey
	if _, err := ForPublicKey(nilKey, Supported); err == nil {
		t.Fatal("ForPublicKey accepted a nil ML-DSA key")
	}
	if _, err := ForPublicKey(ed25519.PublicKey(make([]byte, 31)), Supported); err == nil {
		t.Fatal("ForPublicKey accepted a short Ed25519 key")
	}
}
