package keyalg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/golang-jwt/jwt/v5"
)

func b64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("base64url: %v", err)
	}
	return b
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func ecPub(t *testing.T, curve elliptic.Curve, x, y []byte) *ecdsa.PublicKey {
	t.Helper()
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	return pub
}

// RFC 7515 Appendix A.3 (ES256) and A.4 (ES512): the spec's own JWS
// examples verify, and fail with a flipped bit.
func TestVerify_RFC7515AppendixA(t *testing.T) {
	cases := []struct {
		name string
		alg  *Algorithm
		pub  *ecdsa.PublicKey
		jws  string
	}{
		{
			name: "A.3 ES256",
			alg:  ES256,
			pub: ecPub(t, elliptic.P256(),
				b64u(t, "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
				b64u(t, "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")),
			jws: "eyJhbGciOiJFUzI1NiJ9" +
				".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
				".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
		},
		{
			name: "A.4 ES512",
			alg:  ES512,
			pub: ecPub(t, elliptic.P521(),
				b64u(t, "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk"),
				b64u(t, "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2")),
			jws: "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA." +
				"AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZq" +
				"wqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8Kp" +
				"EHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := strings.LastIndex(tc.jws, ".")
			input, sig := []byte(tc.jws[:i]), b64u(t, tc.jws[i+1:])
			got, err := ForSigningKey(tc.pub)
			if err != nil || got != tc.alg {
				t.Fatalf("ForSigningKey = %v, %v; want %s", got, err, tc.alg.JOSE)
			}
			if err := tc.alg.Verify(tc.pub, input, sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			sig[len(sig)-1] ^= 1
			if err := tc.alg.Verify(tc.pub, input, sig); err == nil {
				t.Fatal("Verify accepted a tampered signature")
			}
		})
	}
}

// RFC 9052 Appendix C.2.1 (COSE_Sign1, alg -7) and C.1.2's second
// signer (COSE_Sign, alg -36, P-521), with keys from Appendix C.7.1.
func TestVerify_RFC9052AppendixC(t *testing.T) {
	payload := []byte("This is the content.")
	key11 := ecPub(t, elliptic.P256(),
		unhex(t, "bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"),
		unhex(t, "20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"))
	bilbo := ecPub(t, elliptic.P521(),
		unhex(t, "0072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad"),
		unhex(t, "01dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475"))

	sign1TBS, err := cbor.Marshal([]any{"Signature1", unhex(t, "a10126"), []byte{}, payload})
	if err != nil {
		t.Fatal(err)
	}
	signTBS, err := cbor.Marshal([]any{"Signature", []byte{}, unhex(t, "a1013823"), []byte{}, payload})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		cose int
		pub  *ecdsa.PublicKey
		tbs  []byte
		sig  string
	}{
		{
			"C.2.1 ES256", -7, key11, sign1TBS,
			"8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36",
		},
		{
			"C.1.2 ES512", -36, bilbo, signTBS,
			"00a2d28a7c2bdb1587877420f65adf7d0b9a06635dd1de64bb62974c863f0b160dd2163734034e6ac003b01e8705524c5c4ca479a952f0247ee8cb0b4fb7397ba08d009e0c8bf482270cc5771aa143966e5a469a09f613488030c5b07ec6d722e3835adb5b2d8c44e95ffb13877dd2582866883535de3bb03d01753f83ab87bb4f7a0297",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alg, err := ForSigningKey(tc.pub)
			if err != nil {
				t.Fatal(err)
			}
			if alg.COSE != tc.cose {
				t.Fatalf("COSE alg = %d, want %d", alg.COSE, tc.cose)
			}
			if err := alg.Verify(tc.pub, tc.tbs, unhex(t, tc.sig)); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// Each curve maps to its own JOSE/COSE pair (RFC 7518 §3.1, RFC 9053
// §2.1), and Sign output verifies with golang-jwt's stock method — an
// independent implementation of the same encoding.
func TestSign_EachCurve(t *testing.T) {
	cases := []struct {
		curve  elliptic.Curve
		alg    *Algorithm
		jose   string
		cose   int
		sigLen int
		stock  jwt.SigningMethod
	}{
		{elliptic.P256(), ES256, "ES256", -7, 64, jwt.SigningMethodES256},
		{elliptic.P384(), ES384, "ES384", -35, 96, jwt.SigningMethodES384},
		{elliptic.P521(), ES512, "ES512", -36, 132, jwt.SigningMethodES512},
	}
	for _, tc := range cases {
		t.Run(tc.jose, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			alg, err := ForSigningKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			if alg != tc.alg || alg.JOSE != tc.jose || alg.COSE != tc.cose {
				t.Fatalf("got %s/%d, want %s/%d", alg.JOSE, alg.COSE, tc.jose, tc.cose)
			}
			sig, err := alg.Sign(key, []byte("msg"))
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != tc.sigLen {
				t.Fatalf("signature is %d bytes, want %d", len(sig), tc.sigLen)
			}
			if err := tc.stock.Verify("msg", sig, &key.PublicKey); err != nil {
				t.Fatalf("stock %s rejected our signature: %v", tc.jose, err)
			}
			if err := alg.Verify(key.Public(), []byte("msg"), sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestEdDSA_SignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alg, err := ForPublicKey(pub, Supported)
	if err != nil || alg != EdDSA {
		t.Fatalf("ForPublicKey = %v, %v", alg, err)
	}
	sig, err := EdDSA.Sign(priv, []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	if err := EdDSA.Verify(pub, []byte("msg"), sig); err != nil {
		t.Fatal(err)
	}
	if alg, err := ForSigningKey(pub); err != nil || alg != EdDSA {
		t.Fatalf("ForSigningKey = %v, %v", alg, err)
	}
}

// Fail closed: no curve or key type outside the table maps to anything,
// and a key never verifies under another curve's alg.
func TestForPublicKey_RefusesUnsupported(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]crypto.PublicKey{
		"P-224": p224.Public(),
		"RSA":   rsaKey.Public(),
		"nil":   nil,
	} {
		if alg, err := ForPublicKey(pub, Supported); err == nil {
			t.Errorf("%s: got %s, want error", name, alg.JOSE)
		}
	}
}

func TestCheckKey_CurveMustMatchAlg(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ES256.CheckKey(p384.Public()); err == nil {
		t.Fatal("ES256 accepted a P-384 key")
	}
	if err := ES384.CheckKey(p384.Public()); err != nil {
		t.Fatalf("ES384 refused a P-384 key: %v", err)
	}
	if _, err := ES256.Sign(p384, []byte("msg")); err == nil {
		t.Fatal("ES256 signed with a P-384 key")
	}
	// A 64-byte signature has the right length for ES256; the curve
	// check is what rejects it.
	if err := ES256.Verify(p384.Public(), []byte("msg"), make([]byte, 64)); err == nil {
		t.Fatal("ES256 verified against a P-384 key")
	}
}

func TestByJOSE(t *testing.T) {
	for _, a := range Supported {
		got, err := ByJOSE(a.JOSE)
		if err != nil || got != a {
			t.Errorf("ByJOSE(%q) = %v, %v", a.JOSE, got, err)
		}
	}
	for _, name := range []string{"", "es256", "RS256", "Ed448", "Ed25519", "ES256K", "none", "ml-dsa-44", "ML-DSA-128", "ML-DSA"} {
		if _, err := ByJOSE(name); err == nil {
			t.Errorf("ByJOSE(%q) succeeded", name)
		}
	}
}

func TestParseNames(t *testing.T) {
	got, err := ParseNames([]string{" ES384", "ES256 ", "ES384", ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != ES384 || got[1] != ES256 {
		t.Fatalf("got %v", Names(got))
	}
	for _, in := range [][]string{nil, {""}, {" "}, {"ES256", "RS256"}, {"Ed448"}} {
		if _, err := ParseNames(in); err == nil {
			t.Errorf("ParseNames(%q) succeeded", in)
		}
	}
}
