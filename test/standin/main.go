// Command standin is a stand-in Pontive for Tollgate's gateway tests: an
// issuer with its discovery document, its key set and a way to mint
// tokens; a management API serving one registered API's scopes; and the
// decision route, AuthZEN's evaluation and billing's record-only consume
// (decide.go), answering as the shared vectors do. It is for tests only:
// it signs whatever it is asked to.
//
//	ISSUER=http://standin:8080 AUDIENCE=https://api.acme.test/mcp \
//	SECRET_KEY=pontive_sk_us_e2e API_ID=api_e2e standin -listen :8080
//
// Besides Pontive's own paths it answers, for the tests:
//
//	POST /test/token      {"claims": {…}, "typ": "JWT", "kid": "k2", "foreign": true}: a token
//	POST /test/jwks       {"down": true}: the key set answers 500 until set back
//	GET  /test/calls      how many times each Pontive path was called
//	POST /test/decisions  {"down": true}: billing does not answer until set back
//	GET  /test/decisions  every decision, check and record-only consume asked
//	POST /test/approve    {"id": "apr_…"}: the approver approves the request
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func main() {
	listen := flag.String("listen", ":8080", "the address to serve")
	flag.Parse()
	s, err := newStandin(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin:", err)
		os.Exit(1)
	}
	slog.Info("standin is serving", "listen", *listen, "issuer", s.issuer, "api_id", s.apiID)
	srv := &http.Server{Addr: *listen, Handler: s.routes(), ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "standin:", err)
		os.Exit(1)
	}
}

type standin struct {
	issuer, audience, secretKey, apiID string
	// key signs tokens the key set holds; foreign signs ones it does not.
	key, foreign *rsa.PrivateKey
	jwksDown     atomic.Bool

	mu    sync.Mutex
	calls map[string]int

	// The decision route's state (decide.go).
	billingDown atomic.Bool
	dmu         sync.Mutex
	asked       []asked
	txns        map[string]*txn
	approvals   map[string]*approvalRequest
}

func newStandin(getenv func(string) string) (*standin, error) {
	s := &standin{
		issuer:    strings.TrimSuffix(getenv("ISSUER"), "/"),
		audience:  getenv("AUDIENCE"),
		secretKey: getenv("SECRET_KEY"),
		apiID:     getenv("API_ID"),
		calls:     map[string]int{},
		txns:      map[string]*txn{},
		approvals: map[string]*approvalRequest{},
	}
	if s.issuer == "" || s.audience == "" || s.secretKey == "" || s.apiID == "" {
		return nil, errors.New("set ISSUER, AUDIENCE, SECRET_KEY and API_ID")
	}
	var err error
	if s.key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	if s.foreign, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	return s, nil
}

// scopes are the registered API's scopes and the MCP tools each admits, as
// the management API answers them.
var scopes = []map[string]any{
	{"key": "invoices:read", "tools": []map[string]any{{"name": "list_invoices"}, {"name": "get_invoice"}}},
	{"key": "invoices:pay", "tools": []map[string]any{{"name": "pay_invoice"}}},
	{"key": "files:read", "tools": []map[string]any{{"name": "read_file"}, {"name": "list_files"}}},
	{"key": "files:admin", "tools": []map[string]any{{"name": "read_file"}}},
}

func (s *standin) count(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[name]++
}

func (s *standin) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		s.count("discovery")
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                 s.issuer,
			"authorization_endpoint": s.issuer + "/oauth2/authorize",
			"token_endpoint":         s.issuer + "/oauth2/token",
			"jwks_uri":               s.issuer + "/oauth2/jwks.json",
		})
	})
	mux.HandleFunc("GET /oauth2/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		s.count("jwks")
		if s.jwksDown.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: s.key.Public(), KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /v1/apis/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.count("scopes")
		switch {
		case r.Header.Get("Authorization") != "Bearer "+s.secretKey:
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "unauthenticated"}})
		case r.PathValue("id") != s.apiID:
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]string{"code": "not_found"}})
		default:
			writeJSON(w, http.StatusOK, map[string]any{"id": s.apiID, "identifier": s.audience, "scopes": scopes})
		}
	})
	// The decision route, AuthZEN and billing's consume, each counted.
	mux.HandleFunc("POST /v1/transactions/authorize", s.keyed("decisions", s.decide))
	mux.HandleFunc("POST /access/v1/evaluation", s.keyed("checks", s.evaluate))
	mux.HandleFunc("POST /v1/entitlements/consume", s.keyed("consumes", s.consume))
	mux.HandleFunc("POST /test/decisions", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Down bool `json:"down"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.billingDown.Store(body.Down)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /test/decisions", func(w http.ResponseWriter, _ *http.Request) {
		s.dmu.Lock()
		defer s.dmu.Unlock()
		writeJSON(w, http.StatusOK, s.asked)
	})
	mux.HandleFunc("POST /test/approve", s.approve)

	mux.HandleFunc("POST /test/token", s.mint)
	mux.HandleFunc("POST /test/jwks", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Down bool `json:"down"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.jwksDown.Store(body.Down)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /test/calls", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, http.StatusOK, s.calls)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	return mux
}

// mint signs a token for the API: typ at+jwt, from user_alice through
// app_123, scope "openid invoices:read files:read", 15 minutes. claims
// override its claims, a null deleting one; typ, kid and foreign, a key the
// key set does not hold, make bad ones.
func (s *standin) mint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Claims  map[string]any `json:"claims"`
		Typ     string         `json:"typ"`
		Kid     string         `json:"kid"`
		Foreign bool           `json:"foreign"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now()
	claims := map[string]any{
		"iss":       s.issuer,
		"sub":       "user_alice",
		"aud":       s.audience,
		"client_id": "app_123",
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
		"scope":     "openid invoices:read files:read",
	}
	for k, v := range body.Claims {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	typ, kid, key := "at+jwt", "k1", s.key
	if body.Typ != "" {
		typ = body.Typ
	}
	if body.Kid != "" {
		kid = body.Kid
	}
	if body.Foreign {
		key = s.foreign
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", kid).WithType(jose.ContentType(typ)))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	token, err := obj.CompactSerialize()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
