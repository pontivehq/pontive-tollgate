package extauthz

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// testKey is the decision key the tests' servers hold.
const testKey = "pontive_sk_us_test"

// fakePontive is a stand-in Pontive on a local server: the decision route,
// AuthZEN's evaluation, billing's consume route, and, when apiID is set,
// the registered API's scopes. It records each request's body and answers
// as the test says: allowed, by default.
type fakePontive struct {
	t   *testing.T
	url string
	srv *httptest.Server

	apiID, identifier string
	scopes            []map[string]any

	mu        sync.Mutex
	decisions []map[string]any
	checks    []map[string]any
	consumes  []map[string]any
	// decide, evaluate and consume answer their routes; nil answers
	// allowed.
	decide, evaluate, consume func(body map[string]any) fakeAnswer
}

// fakeAnswer is a status, headers and a JSON body.
type fakeAnswer struct {
	status int
	header map[string]string
	body   any
}

func newFakePontive(t *testing.T) *fakePontive {
	t.Helper()
	f := &fakePontive{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.url = f.srv.URL
	return f
}

func (f *fakePontive) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testKey {
		writeAnswer(w, fakeAnswer{status: http.StatusUnauthorized, body: map[string]any{"error": map[string]any{"code": "unauthenticated"}}})
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	if r.Method == http.MethodGet && f.apiID != "" && path == "/v1/apis/"+f.apiID {
		writeJSON(w, map[string]any{"id": f.apiID, "identifier": f.identifier, "scopes": f.scopes})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if r.Method != http.MethodPost || json.Unmarshal(raw, &body) != nil {
		writeAnswer(w, fakeAnswer{status: http.StatusBadRequest, body: map[string]any{"error": map[string]any{"code": "invalid_request"}}})
		return
	}
	f.mu.Lock()
	var answer func(map[string]any) fakeAnswer
	var fallback fakeAnswer
	switch path {
	case "/v1/transactions/authorize":
		f.decisions = append(f.decisions, body)
		answer, fallback = f.decide, fakeAnswer{body: allowedDecision(body, false)}
	case "/access/v1/evaluation":
		f.checks = append(f.checks, body)
		answer, fallback = f.evaluate, fakeAnswer{body: map[string]any{"decision": true}}
	case "/v1/entitlements/consume":
		f.consumes = append(f.consumes, body)
		answer, fallback = f.consume, fakeAnswer{body: map[string]any{"object": "entitlement_consumption", "allowed": true, "replayed": false}}
	default:
		f.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	f.mu.Unlock()
	if answer != nil {
		fallback = answer(body)
	}
	writeAnswer(w, fallback)
}

func writeAnswer(w http.ResponseWriter, a fakeAnswer) {
	w.Header().Set("Content-Type", "application/json")
	for k, v := range a.header {
		w.Header().Set(k, v)
	}
	if a.status == 0 {
		a.status = http.StatusOK
	}
	w.WriteHeader(a.status)
	_ = json.NewEncoder(w).Encode(a.body)
}

// recorded are the bodies a route received.
func (f *fakePontive) recorded(path string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch path {
	case "/v1/transactions/authorize":
		return append([]map[string]any(nil), f.decisions...)
	case "/access/v1/evaluation":
		return append([]map[string]any(nil), f.checks...)
	case "/v1/entitlements/consume":
		return append([]map[string]any(nil), f.consumes...)
	}
	return nil
}

// asked is how many decisions and checks the fake answered.
func (f *fakePontive) asked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.decisions) + len(f.checks)
}

// answers sets the decision route's, AuthZEN's and the consume route's
// answers under the lock the handler reads them under.
func (f *fakePontive) answers(decide, evaluate, consume func(map[string]any) fakeAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decide, f.evaluate, f.consume = decide, evaluate, consume
}

// allowedDecision is the decision route's allow of body, its feature's
// on_unavailable allow.
func allowedDecision(body map[string]any, replayed bool) map[string]any {
	return map[string]any{
		"object": "decision", "allowed": true, "refused_by": nil, "reason": nil,
		"transaction_id": body["transaction_id"],
		"authorization":  map[string]any{"allowed": true},
		"entitlement": map[string]any{
			"object": "entitlement_consumption", "allowed": true, "replayed": replayed,
			"limit": nil, "warnings": []any{}, "on_unavailable": "allow",
		},
	}
}

// refusedDecision is the decision route's refusal of body.
func refusedDecision(body map[string]any, refusedBy, reason string, authorization, entitlement map[string]any) map[string]any {
	d := map[string]any{
		"object": "decision", "allowed": false, "refused_by": refusedBy, "reason": reason,
		"transaction_id": body["transaction_id"],
		"authorization":  authorization,
	}
	if entitlement != nil {
		d["entitlement"] = entitlement
	}
	return d
}

// apiError is the management API's error envelope.
func apiError(status int, typ, code, message string) fakeAnswer {
	return fakeAnswer{status: status, body: map[string]any{"error": map[string]any{"type": typ, "code": code, "message": message}}}
}
