package accesstoken

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tokenauthclaims "github.com/sirosfoundation/go-tokenauth/claims"
	"github.com/sirosfoundation/go-tokenauth/validator"
)

// This test proves our issuance is actually consumable by go-tokenauth's
// real validator — not just that our own code parses its own output.
// Any drift between AccessTokenClaims here and what the validator
// expects (a wrong claim type, an unexpected header) would show up as a
// failure here, not silently at runtime in production.

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func testKeyManager(t *testing.T, key crypto.Signer) *KeyManager {
	t.Helper()
	km, err := NewKeyManager(key, "as-key-1")
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	return km
}

func testValidator(t *testing.T, km *KeyManager, issuer string, audiences ...string) *validator.Validator {
	t.Helper()
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(km.JWKS())
	}))
	t.Cleanup(jwksSrv.Close)

	v := validator.New(validator.Config{
		JWKSURL:   jwksSrv.URL,
		Issuer:    issuer,
		Audiences: audiences,
	})
	v.Start(t.Context())
	t.Cleanup(v.Stop)
	return v
}

func TestIssueAndValidate_RoundTripWithRealGoTokenauth(t *testing.T) {
	km := testKeyManager(t, testKey(t))
	v := testValidator(t, km, "https://as.example.org", "siros-status-service")

	token, err := km.Issue(IssueParams{
		Issuer:   "https://as.example.org",
		Audience: "siros-status-service",
		Subject:  "issuer-a",
		TenantID: "shard-a",
		TAC:      "riw",
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	result, err := v.Validate(context.Background(), token)
	if err != nil {
		t.Fatalf("go-tokenauth validator.Validate: %v", err)
	}
	if result.UserID != "issuer-a" {
		t.Errorf("UserID = %q, want issuer-a", result.UserID)
	}
	if result.TenantID != "shard-a" {
		t.Errorf("TenantID = %q, want shard-a", result.TenantID)
	}
	if !result.TAC.HasAll("riw") {
		t.Errorf("TAC = %q, want to contain riw", result.TAC)
	}
	if result.Mode != tokenauthclaims.ModeSession {
		t.Errorf("Mode = %q, want session (new-style asymmetric)", result.Mode)
	}
}

func TestIssue_RejectsInvalidTAC(t *testing.T) {
	km := testKeyManager(t, testKey(t))
	_, err := km.Issue(IssueParams{
		Issuer: "https://as.example.org", Audience: "siros-status-service",
		Subject: "issuer-a", TenantID: "shard-a", TAC: "riwz", TTL: time.Hour, // 'z' is not a valid TAC char
	})
	if err == nil {
		t.Fatal("expected an error for an invalid TAC character")
	}
}

func TestValidate_RejectsWrongAudience(t *testing.T) {
	km := testKeyManager(t, testKey(t))
	v := testValidator(t, km, "https://as.example.org", "siros-status-service")

	token, err := km.Issue(IssueParams{
		Issuer: "https://as.example.org", Audience: "some-other-service",
		Subject: "issuer-a", TenantID: "shard-a", TAC: "r", TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := v.Validate(context.Background(), token); err == nil {
		t.Fatal("expected an error for a token addressed to a different audience")
	}
}

func TestValidate_RejectsExpired(t *testing.T) {
	km := testKeyManager(t, testKey(t))
	v := testValidator(t, km, "https://as.example.org", "siros-status-service")

	token, err := km.Issue(IssueParams{
		Issuer: "https://as.example.org", Audience: "siros-status-service",
		Subject: "issuer-a", TenantID: "shard-a", TAC: "r", TTL: -time.Hour, // already expired
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := v.Validate(context.Background(), token); err == nil {
		t.Fatal("expected an error for an expired token")
	}
}

// The AS signs with its key's own algorithm and publishes that alg in
// the JWKS; go-tokenauth's validator accepts the result for each curve
// it supports.
func TestIssueAndValidate_EachSupportedCurve(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		alg   string
	}{
		{elliptic.P256(), "ES256"},
		{elliptic.P384(), "ES384"},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			km := testKeyManager(t, key)
			jwks := km.JWKS()
			if len(jwks.Keys) != 1 || jwks.Keys[0].Algorithm != tc.alg {
				t.Fatalf("JWKS = %+v, want one key with alg %s", jwks.Keys, tc.alg)
			}
			v := testValidator(t, km, "https://as.example.org", "siros-status-service")
			token, err := km.Issue(IssueParams{
				Issuer: "https://as.example.org", Audience: "siros-status-service",
				Subject: "issuer-a", TenantID: "shard-a", TAC: "r", TTL: time.Hour,
			})
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			parts := strings.SplitN(token, ".", 2)
			hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				t.Fatal(err)
			}
			var h struct {
				Alg string `json:"alg"`
			}
			if err := json.Unmarshal(hdr, &h); err != nil || h.Alg != tc.alg {
				t.Fatalf("token alg = %q (%v), want %s", h.Alg, err, tc.alg)
			}
			if _, err := v.Validate(context.Background(), token); err != nil {
				t.Fatalf("go-tokenauth validator.Validate: %v", err)
			}
		})
	}
}

// go-tokenauth does not accept ES512, and nothing else is a signing
// algorithm: such keys are refused up front, never signed as ES256.
func TestNewKeyManager_RefusesUnsupportedKeys(t *testing.T) {
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"P-521": p521, "P-224": p224, "Ed25519": ed} {
		if _, err := NewKeyManager(key, "k"); err == nil {
			t.Errorf("%s: NewKeyManager accepted the key", name)
		}
	}
}

type wrappedSigner struct{ crypto.Signer }

// A crypto.Signer that is not a concrete *ecdsa.PrivateKey would pass
// the algorithm check but fail every Issue; it is refused up front.
func TestNewKeyManager_RefusesWrappedSigner(t *testing.T) {
	if _, err := NewKeyManager(wrappedSigner{testKey(t)}, "k"); err == nil {
		t.Fatal("NewKeyManager accepted a wrapped signer")
	}
}

// A JWKS that also carries a key the validator cannot use (here an
// Ed448 key, which go-jose does not support) must not stop the AS's own
// key from validating. go-tokenauth < v0.6.1 failed the whole set
// (go-tokenauth#21); this is what makes a multi-type key rollover safe.
func TestValidate_JWKSWithUnsupportedKeyStillValidates(t *testing.T) {
	km := testKeyManager(t, testKey(t))
	own, err := json.Marshal(km.JWKS().Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	ed448 := `{"kty":"OKP","crv":"Ed448","kid":"other","x":"X9dEm1m0Yf0s54fsYWrUah2hNCSFpw4fig6nXYDpZ3jt8SR2m0bHBhvWeD3x5Q9s0foavq_oJWGA"}`
	body := []byte(`{"keys":[` + ed448 + `,` + string(own) + `]}`)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(jwksSrv.Close)

	v := validator.New(validator.Config{
		JWKSURL:   jwksSrv.URL,
		Issuer:    "https://as.example.org",
		Audiences: []string{"siros-status-service"},
	})
	v.Start(t.Context())
	t.Cleanup(v.Stop)

	token, err := km.Issue(IssueParams{
		Issuer: "https://as.example.org", Audience: "siros-status-service",
		Subject: "issuer-a", TenantID: "shard-a", TAC: "r", TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := v.Validate(context.Background(), token); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// A key withdrawn from the AS JWKS stops validating within one refresh
// interval, also for tokens whose tenant_id (the shard) gives them their
// own per-tenant cache slot. go-tokenauth v0.6.0/v0.6.1 never refreshed
// those slots, so a withdrawn key stayed trusted until restart.
func TestValidate_WithdrawnKeyStopsValidating(t *testing.T) {
	km := testKeyManager(t, testKey(t))
	other := testKeyManager(t, testKey(t))
	other.keyID = "as-key-2"
	var withdrawn atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if withdrawn.Load() {
			// Rotated: only a different key is published.
			_ = json.NewEncoder(w).Encode(other.JWKS())
			return
		}
		_ = json.NewEncoder(w).Encode(km.JWKS())
	}))
	t.Cleanup(srv.Close)

	const refresh = 100 * time.Millisecond
	v := validator.New(validator.Config{
		JWKSURL:     srv.URL,
		JWKSRefresh: refresh,
		Issuer:      "https://as.example.org",
		Audiences:   []string{"siros-status-service"},
	})
	v.Start(t.Context())
	t.Cleanup(v.Stop)

	token, err := km.Issue(IssueParams{
		Issuer: "https://as.example.org", Audience: "siros-status-service",
		Subject: "issuer-a", TenantID: "shard-a", TAC: "r", TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(context.Background(), token); err != nil {
		t.Fatalf("before withdrawal: %v", err)
	}

	withdrawn.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		time.Sleep(refresh)
		if _, err := v.Validate(context.Background(), token); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("token still validates 5s after its key was withdrawn (refresh interval 100ms)")
		}
	}
}
