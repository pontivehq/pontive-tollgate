package extauthz

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// issuer is a stand-in Pontive issuer: discovery and a JWKS on a local
// server, and tokens signed with its key.
type issuer struct {
	url      string
	key      *rsa.PrivateKey
	jwksDown atomic.Bool
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 is.url,
			"authorization_endpoint": is.url + "/oauth2/authorize",
			"token_endpoint":         is.url + "/oauth2/token",
			"jwks_uri":               is.url + "/oauth2/jwks.json",
		})
	})
	mux.HandleFunc("GET /oauth2/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		if is.jwksDown.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	is.url = srv.URL
	return is
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// token is an access token for aud, typ at+jwt, from user_alice through
// app_123 with scope "openid invoices:read files:read"; extra overrides its
// claims, a nil value deleting one.
func (is *issuer) token(t *testing.T, aud string, extra map[string]any) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"iss":       is.url,
		"sub":       "user_alice",
		"aud":       aud,
		"client_id": "app_123",
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
		"scope":     "openid invoices:read files:read",
	}
	for k, v := range extra {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	return is.sign(t, is.key, "at+jwt", claims)
}

func (is *issuer) sign(t *testing.T, key *rsa.PrivateKey, typ string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithHeader("kid", "k1").WithType(jose.ContentType(typ))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// managementAPI is a stand-in management API serving one registered API,
// GET /v1/apis/{api_id}, to the secret key alone.
type managementAPI struct {
	url   string
	reads atomic.Int32
}

func newManagementAPI(t *testing.T, key, apiID, identifier string, scopes []map[string]any) *managementAPI {
	t.Helper()
	m := &managementAPI{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || strings.TrimSuffix(r.URL.Path, "/") != "/v1/apis/"+apiID {
			http.NotFound(w, r)
			return
		}
		m.reads.Add(1)
		writeJSON(w, map[string]any{"id": apiID, "identifier": identifier, "scopes": scopes})
	}))
	t.Cleanup(srv.Close)
	m.url = srv.URL
	return m
}
