//go:build e2e

// Package e2e proves Tollgate behind a real gateway: Envoy in Docker
// Compose, and Istio on kind, through a sidecar and through an ambient
// waypoint. The gateway fronts traefik/whoami, which echoes the request it
// received, so a test sees what the upstream saw. Tokens come from the
// stand-in issuer, which also serves the API's scopes (test/standin).
//
// These are the cases of pontive-spec 58 §10 a stand-in can prove: the
// decisions come from the stand-in's decision route and AuthZEN, which
// answer as each resource id asks (decisions_test.go). Run with -tags e2e
// and:
//
//	E2E_GATEWAY           the gateway, such as http://localhost:8080
//	E2E_STANDIN           the stand-in, such as http://localhost:18080
//	E2E_TOLLGATE_METRICS  Tollgate's metrics port, to see it was not called
//	E2E_UNMAPPED          the map's unmapped: verify, the default, or deny
//	E2E_TOLLGATE_STOPPED  1 when Tollgate is stopped: only that case runs
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// resource is the API's identifier in the test maps; its metadata is
// served at the gateway's /.well-known/oauth-protected-resource/mcp.
const (
	resource    = "https://api.acme.test/mcp"
	metadataURL = "https://api.acme.test/.well-known/oauth-protected-resource/mcp"
)

var client = &http.Client{Timeout: 20 * time.Second}

// TestMain waits until the gateway asks Tollgate: a mapped route refused
// 401 for want of a token. A mesh applies its policy a moment after the
// workloads are ready.
func TestMain(m *testing.M) {
	gateway := strings.TrimSuffix(os.Getenv("E2E_GATEWAY"), "/")
	if gateway != "" && os.Getenv("E2E_TOLLGATE_STOPPED") != "1" {
		if err := await(gateway+"/v1/invoices", http.StatusUnauthorized, 2*time.Minute); err != nil {
			fmt.Fprintln(os.Stderr, "the gateway does not ask Tollgate:", err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

// await GETs url, with no token, until it answers status.
func await(url string, status int, within time.Duration) error {
	deadline := time.Now().Add(within)
	last := ""
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return err
		}
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == status {
				cancel()
				return nil
			}
			last = res.Status
		} else {
			last = err.Error()
		}
		cancel()
		if time.Now().After(deadline) {
			return fmt.Errorf("%s answered %s, not %d, for %s", url, last, status, within)
		}
		time.Sleep(time.Second)
	}
}

func env(t *testing.T, name string) string {
	t.Helper()
	v := strings.TrimSuffix(os.Getenv(name), "/")
	if v == "" {
		t.Fatalf("set %s", name)
	}
	return v
}

// running skips a test while Tollgate is stopped, and in the mode of the
// map it is not for: "" for either.
func running(t *testing.T, unmapped string) {
	t.Helper()
	if os.Getenv("E2E_TOLLGATE_STOPPED") == "1" {
		t.Skip("Tollgate is stopped")
	}
	mode := os.Getenv("E2E_UNMAPPED")
	if mode == "" {
		mode = "verify"
	}
	if unmapped != "" && unmapped != mode {
		t.Skipf("the map's unmapped is %s", mode)
	}
}

// tokenOptions shape a token the stand-in mints.
type tokenOptions struct {
	Claims  map[string]any `json:"claims,omitempty"`
	Typ     string         `json:"typ,omitempty"`
	Kid     string         `json:"kid,omitempty"`
	Foreign bool           `json:"foreign,omitempty"`
}

// token is a token from the stand-in: for the API, from user_alice through
// app_123, with "openid invoices:read files:read", unless o says otherwise.
func token(t *testing.T, o tokenOptions) string {
	t.Helper()
	var out struct{ Token string }
	standin(t, http.MethodPost, "/test/token", o, &out)
	if out.Token == "" {
		t.Fatal("the stand-in minted no token")
	}
	return out.Token
}

func bearer(t *testing.T, o tokenOptions) map[string]string {
	t.Helper()
	return map[string]string{"Authorization": "Bearer " + token(t, o)}
}

func standin(t *testing.T, method, path string, in, out any) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, env(t, "E2E_STANDIN")+path, body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("stand-in %s %s: %d %s", method, path, res.StatusCode, b)
	}
	if out != nil {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

// calls is how many times the stand-in was asked for a decision or a check.
func calls(t *testing.T) int {
	t.Helper()
	var c map[string]int
	standin(t, http.MethodGet, "/test/calls", nil, &c)
	return c["decisions"] + c["checks"]
}

// answer is the gateway's answer, and what the upstream saw when the
// request reached it.
type answer struct {
	status int
	header http.Header
	body   string
	// upstream is whether the request reached the upstream; seen are the
	// headers it received.
	upstream bool
	seen     http.Header
}

func send(t *testing.T, method, path string, headers map[string]string, body string) answer {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, env(t, "E2E_GATEWAY")+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: res.StatusCode, header: res.Header, body: string(b)}
	a.upstream, a.seen = echoed(a.body, method, path)
	return a
}

// echoed reads traefik/whoami's echo: "Hostname: …", then the request as
// it arrived, its request line and its headers.
func echoed(body, method, path string) (bool, http.Header) {
	if !strings.HasPrefix(body, "Hostname: ") {
		return false, nil
	}
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	seen := http.Header{}
	inRequest := false
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		switch {
		case !inRequest && strings.HasPrefix(line, method+" "+path+" HTTP/"):
			inRequest = true
		case inRequest && line == "":
			return true, seen
		case inRequest:
			if k, v, ok := strings.Cut(line, ": "); ok {
				seen.Add(k, v)
			}
		}
	}
	return inRequest, seen
}

func (a answer) refused(t *testing.T, status int) {
	t.Helper()
	if a.status != status || a.upstream {
		t.Fatalf("status %d, upstream reached %v; want %d, refused at the gateway:\n%s", a.status, a.upstream, status, a.body)
	}
}

func (a answer) passed(t *testing.T) {
	t.Helper()
	if a.status != http.StatusOK || !a.upstream {
		t.Fatalf("status %d, upstream reached %v; want 200 from the upstream:\n%s", a.status, a.upstream, a.body)
	}
}

func (a answer) jsonBody(t *testing.T) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(a.body), &body); err != nil {
		t.Fatalf("body %q: %v", a.body, err)
	}
	return body
}

// toolCall is a JSON-RPC tools/call.
func toolCall(id int, name, arguments string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, name, arguments)
}

func mcp(headers map[string]string) map[string]string {
	out := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	for k, v := range headers {
		out[k] = v
	}
	return out
}

// §10 case 1, the paths that need no token.
func TestPublicPaths(t *testing.T) {
	running(t, "")
	send(t, http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil, "").passed(t)
	a := send(t, http.MethodOptions, "/mcp", map[string]string{
		"Origin": "https://app.example", "Access-Control-Request-Method": "POST", "X-Pontive-Sub": "user_mallory",
	}, "")
	a.passed(t)
	if a.seen.Get("X-Pontive-Sub") != "" {
		t.Errorf("the upstream saw the client's X-Pontive-Sub")
	}
	// Another method on the metadata path is no public path.
	send(t, http.MethodPost, "/.well-known/oauth-protected-resource/mcp", nil, "").refused(t, http.StatusUnauthorized)
}

// §10 case 1: no token, then tokens that fail; case 2, a token for another
// API of the same instance.
func TestTokens(t *testing.T) {
	running(t, "")
	a := send(t, http.MethodGet, "/v1/invoices", nil, "")
	a.refused(t, http.StatusUnauthorized)
	if got, want := a.header.Get("WWW-Authenticate"), `Bearer resource_metadata="`+metadataURL+`", scope="invoices:read"`; got != want {
		t.Errorf("challenge %q; want %q", got, want)
	}
	if a.jsonBody(t)["error"] != "unauthorized" {
		t.Errorf("body %s", a.body)
	}

	for name, o := range map[string]tokenOptions{
		"unknown issuer":    {Claims: map[string]any{"iss": "https://evil.example"}},
		"expired":           {Claims: map[string]any{"exp": 1700000000}},
		"typ not at+jwt":    {Typ: "JWT"},
		"another API":       {Claims: map[string]any{"aud": "https://api.acme.test/other"}},
		"a key not the set": {Foreign: true},
	} {
		t.Run(name, func(t *testing.T) {
			headers := bearer(t, o)
			for _, a := range []answer{
				send(t, http.MethodGet, "/v1/invoices", headers, ""),
				send(t, http.MethodPost, "/mcp", mcp(headers), toolCall(1, "read_file", `{"path":"a"}`)),
			} {
				a.refused(t, http.StatusUnauthorized)
				challenge := a.header.Get("WWW-Authenticate")
				if !strings.Contains(challenge, `error="invalid_token"`) || !strings.Contains(challenge, `resource_metadata="`+metadataURL+`"`) {
					t.Errorf("challenge %q", challenge)
				}
			}
		})
	}
}

// §10 case 4: a scope missing, and a tool no scope lists.
func TestScopes(t *testing.T) {
	running(t, "")
	openid := bearer(t, tokenOptions{Claims: map[string]any{"scope": "openid"}})
	a := send(t, http.MethodGet, "/v1/invoices", openid, "")
	a.refused(t, http.StatusForbidden)
	if got, want := a.header.Get("WWW-Authenticate"), `Bearer error="insufficient_scope", scope="invoices:read", resource_metadata="`+metadataURL+`"`; got != want {
		t.Errorf("challenge %q; want %q", got, want)
	}
	// A paid route's scopes are tested before anything is asked.
	a = send(t, http.MethodPost, "/v1/invoices/inv_1/pay", bearer(t, tokenOptions{}), "")
	a.refused(t, http.StatusForbidden)
	if !strings.Contains(a.header.Get("WWW-Authenticate"), `scope="invoices:pay"`) {
		t.Errorf("challenge %q", a.header.Get("WWW-Authenticate"))
	}
	// A tool: every scope that lists it.
	a = send(t, http.MethodPost, "/mcp", mcp(bearer(t, tokenOptions{Claims: map[string]any{"scope": "invoices:read"}})), toolCall(2, "list_files", `{}`))
	a.refused(t, http.StatusForbidden)
	if !strings.Contains(a.header.Get("WWW-Authenticate"), `error="insufficient_scope", scope="files:read"`) {
		t.Errorf("challenge %q", a.header.Get("WWW-Authenticate"))
	}
	// A tool no scope lists: 403 naming no scope.
	a = send(t, http.MethodPost, "/mcp", mcp(bearer(t, tokenOptions{})), toolCall(3, "drop_tables", `{}`))
	a.refused(t, http.StatusForbidden)
	if got := a.header.Get("WWW-Authenticate"); got != `Bearer resource_metadata="`+metadataURL+`"` {
		t.Errorf("challenge %q", got)
	}
}

// §10 case 3: unmapped calls with a valid token pass, and Pontive is asked
// nothing.
func TestUnmappedVerify(t *testing.T) {
	running(t, "verify")
	before := calls(t)
	headers := bearer(t, tokenOptions{})
	send(t, http.MethodGet, "/v1/reports/2026", headers, "").passed(t)
	send(t, http.MethodPost, "/mcp", mcp(headers), toolCall(4, "read_file", `{"path":"a"}`)).passed(t)
	if after := calls(t); after != before {
		t.Errorf("the stand-in was asked %d times for a decision or a check", after-before)
	}
}

// unmapped: deny refuses unmapped routes and tools; mapped scopes-only ones
// still pass.
func TestUnmappedDeny(t *testing.T) {
	running(t, "deny")
	headers := bearer(t, tokenOptions{})
	a := send(t, http.MethodGet, "/v1/reports/2026", headers, "")
	a.refused(t, http.StatusForbidden)
	if !strings.HasPrefix(a.header.Get("WWW-Authenticate"), `Bearer error="insufficient_permission"`) {
		t.Errorf("challenge %q", a.header.Get("WWW-Authenticate"))
	}
	send(t, http.MethodPost, "/mcp", mcp(headers), toolCall(5, "read_file", `{"path":"a"}`)).refused(t, http.StatusForbidden)
	send(t, http.MethodGet, "/v1/invoices", headers, "").passed(t)
	send(t, http.MethodPost, "/mcp", mcp(headers), toolCall(6, "list_files", `{}`)).passed(t)
}

// §10 case 11: Mcp-Name that disagrees with the body.
func TestMCPHeaderMismatch(t *testing.T) {
	running(t, "")
	headers := mcp(bearer(t, tokenOptions{}))
	headers["Mcp-Method"] = "tools/call"
	headers["Mcp-Name"] = "read_file"
	a := send(t, http.MethodPost, "/mcp", headers, toolCall(7, "list_files", `{"path":"a"}`))
	a.refused(t, http.StatusBadRequest)
	body := a.jsonBody(t)
	if e, _ := body["error"].(map[string]any); e["code"] != float64(-32020) || body["id"] != float64(7) {
		t.Errorf("body %s", a.body)
	}
	// Mcp-Name alone is held to the body too.
	delete(headers, "Mcp-Method")
	send(t, http.MethodPost, "/mcp", headers, toolCall(8, "list_files", `{}`)).refused(t, http.StatusBadRequest)
	headers["Mcp-Name"] = "list_files"
	send(t, http.MethodPost, "/mcp", headers, toolCall(9, "list_files", `{}`)).passed(t)
}

// §10 case 5: the upstream sees Tollgate's x-pontive-* headers, never the
// client's, and the token itself.
func TestHeaderStripping(t *testing.T) {
	running(t, "")
	tok := token(t, tokenOptions{})
	spoofed := map[string]string{
		"Authorization":      "Bearer " + tok,
		"X-Pontive-Sub":      "user_mallory",
		"X-Pontive-Actor":    "agt_mallory",
		"X-Pontive-Decision": "allowed",
	}
	for _, a := range []answer{
		send(t, http.MethodGet, "/v1/invoices", spoofed, ""),
		send(t, http.MethodPost, "/mcp", mcp(spoofed), toolCall(10, "list_files", `{}`)),
	} {
		a.passed(t)
		if got := a.seen.Values("X-Pontive-Sub"); len(got) != 1 || got[0] != "user_alice" {
			t.Errorf("the upstream saw X-Pontive-Sub %q", got)
		}
		if got := a.seen.Get("X-Pontive-Client-Id"); got != "app_123" {
			t.Errorf("the upstream saw X-Pontive-Client-Id %q", got)
		}
		if got := a.seen.Values("X-Pontive-Actor"); len(got) > 0 {
			t.Errorf("the upstream saw the client's X-Pontive-Actor %q", got)
		}
		// A call let through on its token and scopes alone is verified.
		if got := a.seen.Values("X-Pontive-Decision"); len(got) != 1 || got[0] != "verified" {
			t.Errorf("the upstream saw X-Pontive-Decision %q", got)
		}
		if a.seen.Get("Authorization") != "Bearer "+tok {
			t.Error("the token was not forwarded")
		}
	}
}

// §10 case 12: a body over the guide's 1 MiB is refused by the gateway,
// which never calls Tollgate; one under it reaches Tollgate whole.
func TestBodyLimit(t *testing.T) {
	running(t, "")
	headers := mcp(bearer(t, tokenOptions{}))
	before := checks(t)
	over := toolCall(11, "list_files", `{"path":"`+strings.Repeat("a", 1<<20)+`"}`)
	send(t, http.MethodPost, "/mcp", headers, over).refused(t, http.StatusRequestEntityTooLarge)
	if after := checks(t); before >= 0 && after != before {
		t.Errorf("Tollgate answered %v Checks for a body over the limit", after-before)
	}
	under := toolCall(12, "list_files", `{"path":"`+strings.Repeat("a", 512<<10)+`"}`)
	send(t, http.MethodPost, "/mcp", headers, under).passed(t)
	// The body is what Tollgate decides on: a tool the token may not call,
	// at the end of a large body, is refused.
	late := toolCall(13, "drop_tables", `{"path":"`+strings.Repeat("a", 512<<10)+`"}`)
	send(t, http.MethodPost, "/mcp", headers, late).refused(t, http.StatusForbidden)
}

// checks is how many Checks Tollgate has answered, from its metrics; -1
// without E2E_TOLLGATE_METRICS.
func checks(t *testing.T) float64 {
	t.Helper()
	base := strings.TrimSuffix(os.Getenv("E2E_TOLLGATE_METRICS"), "/")
	if base == "" {
		return -1
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	for _, m := range regexp.MustCompile(`(?m)^tollgate_checks_total\{[^}]*\} (\S+)$`).FindAllStringSubmatch(string(b), -1) {
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		sum += v
	}
	return sum
}

// §10 case 14, first half: the key set unreachable after its cache, for a
// token naming a key the cache lacks: 503, never let through.
func TestKeysUnreachable(t *testing.T) {
	running(t, "")
	headers := bearer(t, tokenOptions{})
	send(t, http.MethodGet, "/v1/invoices", headers, "").passed(t)

	standin(t, http.MethodPost, "/test/jwks", map[string]bool{"down": true}, nil)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, os.Getenv("E2E_STANDIN")+"/test/jwks", strings.NewReader(`{"down":false}`))
		if res, err := client.Do(req); err == nil {
			_ = res.Body.Close()
		}
	})
	// A known key still verifies from the cache.
	send(t, http.MethodGet, "/v1/invoices", headers, "").passed(t)
	a := send(t, http.MethodGet, "/v1/invoices", bearer(t, tokenOptions{Kid: "k-rotated"}), "")
	a.refused(t, http.StatusServiceUnavailable)
	if a.jsonBody(t)["error"] != "temporarily_unavailable" {
		t.Errorf("body %s", a.body)
	}
}

// §10 case 14, second half: Tollgate stopped, the gateway fails closed.
func TestTollgateStopped(t *testing.T) {
	if os.Getenv("E2E_TOLLGATE_STOPPED") != "1" {
		t.Skip("set E2E_TOLLGATE_STOPPED=1 once Tollgate is stopped")
	}
	// A mesh drops the stopped Tollgate from its endpoints a moment after.
	if err := await(env(t, "E2E_GATEWAY")+"/v1/invoices", http.StatusForbidden, time.Minute); err != nil {
		t.Fatal(err)
	}
	headers := bearer(t, tokenOptions{})
	send(t, http.MethodGet, "/v1/invoices", headers, "").refused(t, http.StatusForbidden)
	send(t, http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil, "").refused(t, http.StatusForbidden)
	send(t, http.MethodPost, "/mcp", mcp(headers), toolCall(14, "list_files", `{}`)).refused(t, http.StatusForbidden)
}
