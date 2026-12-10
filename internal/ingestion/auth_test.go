package ingestion

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirosfoundation/go-tokenauth/tokengin"
	tokenauthvalidator "github.com/sirosfoundation/go-tokenauth/validator"

	"github.com/sirosfoundation/siros-status-service/internal/accesstoken"
)

// The ingestion service's auth chain (tokengin.TokenAuth, requireShard,
// tokengin.MustHaveTAC, as wired in server.go) accepts access tokens
// from an AS signing with ES512 or ML-DSA-65 keys (go-tokenauth v0.7.0).
func TestAuthChain_AcceptsES512AndMLDSA65Tokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		alg string
		gen func() (crypto.Signer, error)
	}{
		{"ES512", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P521(), rand.Reader) }},
		{"ML-DSA-65", func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			key, err := tc.gen()
			if err != nil {
				t.Fatal(err)
			}
			km, err := accesstoken.NewKeyManager(key, "as-key-1")
			if err != nil {
				t.Fatal(err)
			}
			jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(km.JWKS())
			}))
			t.Cleanup(jwksSrv.Close)
			v := tokenauthvalidator.New(tokenauthvalidator.Config{
				JWKSURL:   jwksSrv.URL,
				Issuer:    "https://as.example.org",
				Audiences: []string{"siros-status-service"},
			})
			v.Start(t.Context())
			t.Cleanup(v.Stop)

			r := gin.New()
			authed := r.Group("/", tokengin.TokenAuth(v), requireShard("shard-a"))
			authed.POST("/allocate", tokengin.MustHaveTAC(tacAllocate), func(c *gin.Context) {
				c.String(http.StatusOK, issuerFromContext(c))
			})

			token, err := km.Issue(accesstoken.IssueParams{
				Issuer: "https://as.example.org", Audience: "siros-status-service",
				Subject: "issuer-a", TenantID: "shard-a", TAC: "riw", TTL: time.Hour,
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/allocate", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK || w.Body.String() != "issuer-a" {
				t.Fatalf("status %d, body %q; want 200 issuer-a", w.Code, w.Body.String())
			}

			// A tampered token is still refused.
			req = httptest.NewRequest(http.MethodPost, "/allocate", nil)
			req.Header.Set("Authorization", "Bearer "+token[:len(token)-4]+"AAAA")
			w = httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("tampered token: status %d, want 401", w.Code)
			}
		})
	}
}
