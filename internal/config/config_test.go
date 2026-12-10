package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func testECKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func testSelfSignedCertPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "status-list-test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestLoadSigningSource_DefaultsToPEMKey(t *testing.T) {
	t.Setenv("SIGNING_KEY_PEM", testECKeyPEM(t))

	src, err := loadSigningSource("SIGNING_KEY_PEM")
	if err != nil {
		t.Fatalf("loadSigningSource: %v", err)
	}
	if src.Key == nil {
		t.Error("expected Key to be set")
	}
	if src.PKCS11 != nil {
		t.Error("expected PKCS11 to be nil when PKCS11_MODULE_PATH is unset")
	}
}

func TestLoadSigningSource_MissingPEMKeyErrors(t *testing.T) {
	if _, err := loadSigningSource("SIGNING_KEY_PEM"); err == nil {
		t.Fatal("expected an error when neither PKCS11_MODULE_PATH nor the PEM env var is set")
	}
}

func TestLoadSigningSource_RejectsBothConfigured(t *testing.T) {
	t.Setenv("SIGNING_KEY_PEM", testECKeyPEM(t))
	t.Setenv("PKCS11_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
	t.Setenv("PKCS11_TOKEN_LABEL", "test")
	t.Setenv("PKCS11_KEY_LABEL", "test-key")
	t.Setenv("PKCS11_PIN", "1234")

	if _, err := loadSigningSource("SIGNING_KEY_PEM"); err == nil {
		t.Fatal("expected an error when both PKCS11_MODULE_PATH and the PEM env var are set")
	}
}

func TestLoadSigningSource_PKCS11Path(t *testing.T) {
	t.Setenv("PKCS11_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
	t.Setenv("PKCS11_TOKEN_LABEL", "my-token")
	t.Setenv("PKCS11_KEY_LABEL", "my-key")
	t.Setenv("PKCS11_PIN", "1234")
	t.Setenv("PKCS11_POOL_SIZE", "8")

	src, err := loadSigningSource("SIGNING_KEY_PEM")
	if err != nil {
		t.Fatalf("loadSigningSource: %v", err)
	}
	if src.Key != nil {
		t.Error("expected Key to be nil on the PKCS#11 path")
	}
	if src.PKCS11 == nil {
		t.Fatal("expected PKCS11 to be set")
	}
	if src.PKCS11.ModulePath != "/usr/lib/softhsm/libsofthsm2.so" {
		t.Errorf("ModulePath = %q", src.PKCS11.ModulePath)
	}
	if src.PKCS11.TokenLabel != "my-token" {
		t.Errorf("TokenLabel = %q", src.PKCS11.TokenLabel)
	}
	if src.PKCS11.KeyLabel != "my-key" {
		t.Errorf("KeyLabel = %q", src.PKCS11.KeyLabel)
	}
	if src.PKCS11.PIN != "1234" {
		t.Errorf("PIN = %q", src.PKCS11.PIN)
	}
	if src.PKCS11.PoolSize != 8 {
		t.Errorf("PoolSize = %d, want 8", src.PKCS11.PoolSize)
	}
}

func TestLoadSigningSource_PKCS11DefaultsPoolSize(t *testing.T) {
	t.Setenv("PKCS11_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
	t.Setenv("PKCS11_TOKEN_LABEL", "my-token")
	t.Setenv("PKCS11_KEY_LABEL", "my-key")
	t.Setenv("PKCS11_PIN", "1234")

	src, err := loadSigningSource("SIGNING_KEY_PEM")
	if err != nil {
		t.Fatalf("loadSigningSource: %v", err)
	}
	if src.PKCS11.PoolSize != 4 {
		t.Errorf("PoolSize = %d, want default of 4", src.PKCS11.PoolSize)
	}
}

func TestLoadSigningSource_PKCS11RequiresTokenLabel(t *testing.T) {
	t.Setenv("PKCS11_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
	t.Setenv("PKCS11_KEY_LABEL", "my-key")
	t.Setenv("PKCS11_PIN", "1234")

	if _, err := loadSigningSource("SIGNING_KEY_PEM"); err == nil {
		t.Fatal("expected an error when PKCS11_TOKEN_LABEL is missing")
	}
}

func TestLoadSigningSource_PKCS11RequiresKeyLabel(t *testing.T) {
	t.Setenv("PKCS11_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
	t.Setenv("PKCS11_TOKEN_LABEL", "my-token")
	t.Setenv("PKCS11_PIN", "1234")

	if _, err := loadSigningSource("SIGNING_KEY_PEM"); err == nil {
		t.Fatal("expected an error when PKCS11_KEY_LABEL is missing")
	}
}

func TestLoadSigningSource_PKCS11RequiresPIN(t *testing.T) {
	t.Setenv("PKCS11_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
	t.Setenv("PKCS11_TOKEN_LABEL", "my-token")
	t.Setenv("PKCS11_KEY_LABEL", "my-key")

	if _, err := loadSigningSource("SIGNING_KEY_PEM"); err == nil {
		t.Fatal("expected an error when PKCS11_PIN is missing")
	}
}

func TestOptionalCertChainEnv_UnsetReturnsNilNoError(t *testing.T) {
	chain, err := optionalCertChainEnv("SIGNING_CERT_CHAIN_PEM")
	if err != nil {
		t.Fatalf("expected no error when unset, got %v", err)
	}
	if chain != nil {
		t.Errorf("expected nil chain when unset, got %v", chain)
	}
}

func TestOptionalCertChainEnv_SingleCert(t *testing.T) {
	t.Setenv("SIGNING_CERT_CHAIN_PEM", testSelfSignedCertPEM(t))

	chain, err := optionalCertChainEnv("SIGNING_CERT_CHAIN_PEM")
	if err != nil {
		t.Fatalf("optionalCertChainEnv: %v", err)
	}
	if len(chain) != 1 {
		t.Fatalf("chain has %d entries, want 1", len(chain))
	}
	if _, err := x509.ParseCertificate(mustBase64Decode(t, chain[0])); err != nil {
		t.Errorf("chain[0] is not valid DER: %v", err)
	}
}

func TestOptionalCertChainEnv_MultipleCertsLeafFirst(t *testing.T) {
	leaf := testSelfSignedCertPEM(t)
	intermediate := testSelfSignedCertPEM(t)
	t.Setenv("SIGNING_CERT_CHAIN_PEM", leaf+intermediate)

	chain, err := optionalCertChainEnv("SIGNING_CERT_CHAIN_PEM")
	if err != nil {
		t.Fatalf("optionalCertChainEnv: %v", err)
	}
	if len(chain) != 2 {
		t.Fatalf("chain has %d entries, want 2", len(chain))
	}
}

func TestOptionalCertChainEnv_NoPEMBlockErrors(t *testing.T) {
	t.Setenv("SIGNING_CERT_CHAIN_PEM", "not a pem file at all")

	if _, err := optionalCertChainEnv("SIGNING_CERT_CHAIN_PEM"); err == nil {
		t.Fatal("expected an error for a value with no PEM CERTIFICATE block")
	}
}

func mustBase64Decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}

func keyPEM(t *testing.T, key any, pkcs8 bool) string {
	t.Helper()
	if !pkcs8 {
		der, err := x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// SEC1 and PKCS#8 both load, for every curve the service signs with.
func TestRequireSigningKeyEnv_SEC1AndPKCS8(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for _, pkcs8 := range []bool{false, true} {
			t.Setenv("TEST_KEY_PEM", keyPEM(t, key, pkcs8))
			got, err := requireSigningKeyEnv("TEST_KEY_PEM")
			if err != nil {
				t.Fatalf("%s pkcs8=%v: %v", curve.Params().Name, pkcs8, err)
			}
			if !key.PublicKey.Equal(got.Public()) {
				t.Fatalf("%s pkcs8=%v: loaded a different key", curve.Params().Name, pkcs8)
			}
		}
	}
}

// `openssl ecparam -genkey` without -noout puts an EC PARAMETERS block
// first.
func TestRequireSigningKeyEnv_SkipsECParameters(t *testing.T) {
	params := string(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}}))
	t.Setenv("TEST_KEY_PEM", params+testECKeyPEM(t))
	if _, err := requireSigningKeyEnv("TEST_KEY_PEM"); err != nil {
		t.Fatal(err)
	}
}

// Keys whose algorithm the service does not sign with are refused.
func TestRequireSigningKeyEnv_RefusesUnsupportedKeys(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256DER, err := x509.MarshalECPrivateKey(p256)
	if err != nil {
		t.Fatal(err)
	}
	for name, pemStr := range map[string]string{
		"P-224 SEC1":       keyPEM(t, p224, false),
		"P-224 PKCS#8":     keyPEM(t, p224, true),
		"RSA PKCS#8":       keyPEM(t, rsaKey, true),
		"wrong block type": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: p256DER})),
		"not PEM":          "garbage",
	} {
		t.Setenv("TEST_KEY_PEM", pemStr)
		if _, err := requireSigningKeyEnv("TEST_KEY_PEM"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadAS_ClientAssertionAlgs(t *testing.T) {
	t.Setenv("AS_SIGNING_KEY_PEM", testECKeyPEM(t))

	c, err := LoadAS()
	if err != nil {
		t.Fatalf("LoadAS (default): %v", err)
	}
	if got := strings.Join(c.ClientAssertionAlgs, ","); got != "ES256,ES384,ES512" {
		t.Errorf("default = %q", got)
	}

	t.Setenv("CLIENT_ASSERTION_ALGS", "ES384, EdDSA")
	if c, err = LoadAS(); err != nil {
		t.Fatalf("LoadAS (ES384, EdDSA): %v", err)
	}
	if len(c.ClientAssertionAlgs) != 2 {
		t.Errorf("got %q", c.ClientAssertionAlgs)
	}

	for _, bad := range []string{"", " ", ",", "ES256,RS256", "HS256"} {
		t.Setenv("CLIENT_ASSERTION_ALGS", bad)
		if _, err := LoadAS(); err == nil {
			t.Errorf("CLIENT_ASSERTION_ALGS=%q accepted", bad)
		}
	}
}

// Ed25519 keys load from PKCS#8 (RFC 8410).
func TestRequireSigningKeyEnv_Ed25519PKCS8(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_KEY_PEM", keyPEM(t, edKey, true))
	got, err := requireSigningKeyEnv("TEST_KEY_PEM")
	if err != nil {
		t.Fatal(err)
	}
	if !edKey.Public().(ed25519.PublicKey).Equal(got.Public()) {
		t.Fatal("loaded a different key")
	}
}

// RFC 9881 Appendix C.1: the seed-format ML-DSA private keys load and
// match the Appendix C.2 public keys. The expanded and "both" formats
// are refused: Go's PKCS#8 parser takes the seed form only.
func TestRequireSigningKeyEnv_MLDSA_RFC9881AppendixC(t *testing.T) {
	data, err := os.ReadFile("testdata/rfc9881_appendix_c.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys []struct {
			Alg      string `json:"alg"`
			Seed     string `json:"seed"`
			Expanded string `json:"expanded"`
			Both     string `json:"both"`
			Public   string `json:"public"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Keys) != 3 {
		t.Fatalf("want 3 RFC 9881 keys, got %d", len(v.Keys))
	}
	for _, k := range v.Keys {
		t.Run(k.Alg, func(t *testing.T) {
			block, _ := pem.Decode([]byte(k.Public))
			if block == nil {
				t.Fatal("no PEM public key")
			}
			want, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			mlPub, ok := want.(*mldsa.PublicKey)
			if !ok || mlPub.Parameters().String() != k.Alg {
				t.Fatalf("RFC public key is %T, want %s", want, k.Alg)
			}

			t.Setenv("TEST_KEY_PEM", k.Seed)
			got, err := requireSigningKeyEnv("TEST_KEY_PEM")
			if err != nil {
				t.Fatalf("seed format: %v", err)
			}
			if !mlPub.Equal(got.Public()) {
				t.Fatal("seed format loaded a key that differs from the RFC's public key")
			}

			for name, pemStr := range map[string]string{"expanded": k.Expanded, "both": k.Both} {
				t.Setenv("TEST_KEY_PEM", pemStr)
				if _, err := requireSigningKeyEnv("TEST_KEY_PEM"); err == nil {
					t.Errorf("%s format: accepted", name)
				}
			}
		})
	}
}
