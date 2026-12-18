package extauthz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"

	"github.com/pontivehq/tollgate/internal/mapfile"
)

const (
	resource    = "https://api.acme.test/mcp"
	metadataURL = "https://api.acme.test/.well-known/oauth-protected-resource/mcp"
)

// testMap guards resource for the stand-in issuer, its scopes in the file.
// The token's scopes, by default, are openid invoices:read files:read.
const testMap = `version: 1
resource: ` + resource + `
issuers: [%s]
unmapped: %s
scopes:
  - key: invoices:read
    tools: [{name: list_invoices}, {name: get_invoice}]
  - key: invoices:pay
    tools: [{name: pay_invoice}]
  - key: files:read
    tools: [{name: read_file}, {name: list_files}]
  - key: files:admin
    tools: [{name: read_file}]
mcp:
  path: /mcp
  tools:
    pay_invoice:
      permission: invoice_pay
      resource: { type: invoice, id: mcp.tool.arguments.invoice_id }
      feature: ai_credits
      quantity: "12"
    get_invoice:
      permission: invoice_read
      resource: { type: invoice, id: mcp.tool.arguments.invoice_id }
    list_files: {}
routes:
  - match: { method: POST, path: "/v1/invoices/{id}/pay" }
    scopes: [invoices:pay]
    permission: invoice_pay
    resource: { type: invoice, id: route.id }
    feature: ai_credits
  - match: { method: GET, path: /v1/invoices }
    scopes: [invoices:read]
  - match: { method: GET, path: "/v1/invoices/{id}" }
    scopes: [invoices:read]
    permission: invoice_read
    resource: { type: invoice, id: route.id }
    summary: '"Read invoice " + route.id'
  - match: { method: POST, path: "/v1/exports/{id}" }
    permission: export_run
    resource: { type: export, id: route.id }
    feature: ai_credits
    quantity: "2"
    transaction_id: attempt
  - match: { method: POST, path: /v1/settings }
    permission: settings_manage
  - match: { method: POST, path: "/v1/notes/{id}" }
    permission: note_write
    resource: { type: note, id: route.id }
    feature: ai_credits
    quantity: route.id.size()
    summary: '"Write note " + route.id'
    transaction_id: request.headers["x-request-key"]
`

// syncBuffer is a log destination safe for concurrent writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fixture struct {
	is      *issuer
	pontive *fakePontive
	srv     *Server
	logs    *syncBuffer
}

func newFixture(t *testing.T, unmapped string) *fixture {
	t.Helper()
	is := newIssuer(t)
	return newFixtureFor(t, is, fmt.Sprintf(testMap, is.url, unmapped), nil)
}

// newFixtureFor is a fixture for a map, its server asking a fakePontive;
// opts, when not nil, may set the metrics and the tracer.
func newFixtureFor(t *testing.T, is *issuer, mapText string, opts *Options) *fixture {
	t.Helper()
	m, err := mapfile.Parse("tollgate.yaml", []byte(mapText))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{is: is, pontive: newFakePontive(t), logs: &syncBuffer{}}
	o := Options{}
	if opts != nil {
		o = *opts
	}
	o.SecretKey, o.ManagementURL = testKey, f.pontive.url
	o.Logger = slog.New(slog.NewJSONHandler(f.logs, nil))
	if f.srv, err = New(m, o); err != nil {
		t.Fatal(err)
	}
	return f
}

// checkRequest is a Check for a request; body is sent when not "".
func checkRequest(method, path string, headers map[string]string, body string) *authv3.CheckRequest {
	h := map[string]string{":method": method, ":path": path, ":authority": "api.acme.test"}
	for k, v := range headers {
		h[strings.ToLower(k)] = v
	}
	httpReq := &authv3.AttributeContext_HttpRequest{Method: method, Path: path, Headers: h, Size: -1}
	if body != "" {
		httpReq.Body = body
		httpReq.Size = int64(len(body))
	}
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{Http: httpReq}}}
}

func (f *fixture) check(t *testing.T, req *authv3.CheckRequest) *authv3.CheckResponse {
	t.Helper()
	resp, err := f.srv.Check(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (f *fixture) bearer(t *testing.T, extra map[string]any) map[string]string {
	t.Helper()
	return map[string]string{"authorization": "Bearer " + f.is.token(t, resource, extra)}
}

func allowed(t *testing.T, resp *authv3.CheckResponse) *authv3.OkHttpResponse {
	t.Helper()
	ok := resp.GetOkResponse()
	if resp.GetStatus().GetCode() != int32(codes.OK) || ok == nil {
		d := resp.GetDeniedResponse()
		t.Fatalf("refused %d: %s", d.GetStatus().GetCode(), d.GetBody())
	}
	return ok
}

func denied(t *testing.T, resp *authv3.CheckResponse, status int) *authv3.DeniedHttpResponse {
	t.Helper()
	d := resp.GetDeniedResponse()
	if d == nil || resp.GetStatus().GetCode() == int32(codes.OK) {
		t.Fatalf("allowed; want %d", status)
	}
	if int(d.GetStatus().GetCode()) != status {
		t.Fatalf("status %d: %s; want %d", d.GetStatus().GetCode(), d.GetBody(), status)
	}
	return d
}

func headerValue(headers []*corev3.HeaderValueOption, name string) string {
	for _, h := range headers {
		if h.GetHeader().GetKey() == name {
			return h.GetHeader().GetValue()
		}
	}
	return ""
}

// jsonBody is a denial's JSON body.
func jsonBody(t *testing.T, d *authv3.DeniedHttpResponse) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(d.GetBody()), &body); err != nil {
		t.Fatalf("body %q: %v", d.GetBody(), err)
	}
	return body
}

// toolCall is a JSON-RPC tools/call.
func toolCall(id int, name, arguments string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, name, arguments)
}

func TestPublicPathsPass(t *testing.T) {
	f := newFixture(t, "deny")
	for _, req := range []*authv3.CheckRequest{
		checkRequest("GET", "/.well-known/oauth-protected-resource/mcp", nil, ""),
		checkRequest("GET", "/.well-known/oauth-protected-resource", nil, ""),
		checkRequest("HEAD", "/.well-known/oauth-protected-resource/mcp/", nil, ""),
		checkRequest("OPTIONS", "/mcp", map[string]string{"origin": "https://app.example", "access-control-request-method": "POST"}, ""),
		checkRequest("OPTIONS", "/v1/invoices/inv_1/pay", map[string]string{"access-control-request-method": "POST", "x-pontive-sub": "user_mallory"}, ""),
	} {
		ok := allowed(t, f.check(t, req))
		if len(ok.GetHeaders()) != 0 {
			t.Errorf("a public path set %v", ok.GetHeaders())
		}
	}
	ok := allowed(t, f.check(t, checkRequest("OPTIONS", "/mcp", map[string]string{"access-control-request-method": "POST", "X-Pontive-Sub": "user_mallory"}, "")))
	if !slices.Equal(ok.GetHeadersToRemove(), []string{"x-pontive-sub"}) {
		t.Errorf("removed %v", ok.GetHeadersToRemove())
	}
	// Not public: another method on the metadata path, and an OPTIONS that
	// is no preflight.
	denied(t, f.check(t, checkRequest("POST", "/.well-known/oauth-protected-resource/mcp", nil, "")), http.StatusUnauthorized)
	denied(t, f.check(t, checkRequest("OPTIONS", "/v1/invoices", nil, "")), http.StatusUnauthorized)
}

func TestTokens(t *testing.T) {
	f := newFixture(t, "verify")
	other := newIssuer(t)

	// No token: 401, the challenge naming the metadata and the route's scopes.
	d := denied(t, f.check(t, checkRequest("GET", "/v1/invoices", nil, "")), http.StatusUnauthorized)
	want := `Bearer resource_metadata="` + metadataURL + `", scope="invoices:read"`
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != want {
		t.Errorf("challenge %q; want %q", got, want)
	}
	if jsonBody(t, d)["error"] != "unauthorized" {
		t.Errorf("body %s", d.GetBody())
	}
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", nil, toolCall(1, "read_file", "{}"))), http.StatusUnauthorized)
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != `Bearer resource_metadata="`+metadataURL+`"` {
		t.Errorf("MCP challenge %q", got)
	}

	// Each is refused with its cause's own words as the error_description,
	// never a decoder's text.
	bad := map[string]struct{ token, description string }{
		"wrong audience":  {f.is.token(t, "https://api.acme.test/other", nil), "the token is not for this audience"},
		"expired":         {f.is.token(t, resource, map[string]any{"exp": 1700000000}), "the token has expired"},
		"not yet valid":   {f.is.token(t, resource, map[string]any{"nbf": 4102444800}), "the token is not valid yet"},
		"an ID token":     {f.is.sign(t, f.is.key, "JWT", map[string]any{"iss": f.is.url, "sub": "user_alice", "aud": resource, "exp": 4102444800}), "the token's type is not accepted"},
		"unknown issuer":  {other.token(t, resource, nil), "the token's issuer is not accepted"},
		"wrong signature": {f.is.sign(t, other.key, "at+jwt", map[string]any{"iss": f.is.url, "sub": "user_alice", "aud": resource, "exp": 4102444800}), "the token's signature does not verify"},
		"not a JWT":       {"abc.def", "the token is not a JWT"},
	}
	for name, c := range bad {
		token := c.token
		for _, req := range []*authv3.CheckRequest{
			checkRequest("GET", "/v1/invoices", map[string]string{"authorization": "Bearer " + token}, ""),
			checkRequest("POST", "/mcp", map[string]string{"authorization": "Bearer " + token}, toolCall(1, "read_file", "{}")),
		} {
			d := denied(t, f.check(t, req), http.StatusUnauthorized)
			challenge := headerValue(d.GetHeaders(), "www-authenticate")
			if !strings.Contains(challenge, `error="invalid_token"`) || !strings.Contains(challenge, `resource_metadata="`+metadataURL+`"`) {
				t.Errorf("%s: challenge %q", name, challenge)
			}
			if body := jsonBody(t, d); body["error"] != "invalid_token" || body["error_description"] != c.description {
				t.Errorf("%s: body %s; want the error_description %q", name, d.GetBody(), c.description)
			}
		}
		if strings.Contains(f.logs.String(), token) {
			t.Fatalf("%s: the token is in the logs", name)
		}
	}
}

func TestKeysUnavailable(t *testing.T) {
	f := newFixture(t, "verify")
	f.is.jwksDown.Store(true)
	d := denied(t, f.check(t, checkRequest("GET", "/v1/invoices", f.bearer(t, nil), "")), http.StatusServiceUnavailable)
	if jsonBody(t, d)["error"] != "temporarily_unavailable" {
		t.Errorf("body %s", d.GetBody())
	}
	if !strings.Contains(f.logs.String(), "the token could not be checked") {
		t.Errorf("logs: %s", f.logs)
	}
}

func TestRoutes(t *testing.T) {
	f := newFixture(t, "verify")

	// A scope missing: 403 insufficient_scope naming it.
	d := denied(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", f.bearer(t, nil), "")), http.StatusForbidden)
	want := `Bearer error="insufficient_scope", scope="invoices:pay", resource_metadata="` + metadataURL + `"`
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != want {
		t.Errorf("challenge %q; want %q", got, want)
	}
	// Another spelling of the same route is the same route.
	denied(t, f.check(t, checkRequest("POST", "/V1//invoices/inv_1/pay/?x=1", f.bearer(t, nil), "")), http.StatusForbidden)

	// With the scope, the entry is decided by Pontive (decide_test.go).
	paid := f.bearer(t, map[string]any{"scope": "invoices:pay"})
	paid["idempotency-key"] = "k1"
	ok := allowed(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", paid, "")))
	if got := headerValue(ok.GetHeaders(), "x-pontive-decision"); got != "allowed" {
		t.Errorf("x-pontive-decision = %q", got)
	}
	if n := f.pontive.asked(); n != 1 {
		t.Errorf("Pontive was asked %d times", n)
	}

	// A scopes-only entry, and an unmapped route, need only the token.
	allowed(t, f.check(t, checkRequest("GET", "/v1/invoices", f.bearer(t, nil), "")))
	allowed(t, f.check(t, checkRequest("HEAD", "/v1/invoices", f.bearer(t, nil), "")))
	allowed(t, f.check(t, checkRequest("DELETE", "/v1/invoices/inv_1", f.bearer(t, nil), "")))
	allowed(t, f.check(t, checkRequest("GET", "/v1/invoices/inv_1/pay", f.bearer(t, nil), "")))

	// A path read two ways is refused.
	for _, path := range []string{"/v1/invoices/inv_1/../x/pay", "/v1/invoices/inv_1%2Fpay"} {
		d = denied(t, f.check(t, checkRequest("POST", path, f.bearer(t, nil), "")), http.StatusBadRequest)
		if jsonBody(t, d)["error"] != "invalid_request" {
			t.Errorf("%s: body %s", path, d.GetBody())
		}
	}
}

func TestUnmappedDeny(t *testing.T) {
	f := newFixture(t, "deny")
	d := denied(t, f.check(t, checkRequest("GET", "/v1/other", f.bearer(t, nil), "")), http.StatusForbidden)
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != `Bearer error="insufficient_permission", resource_metadata="`+metadataURL+`"` {
		t.Errorf("challenge %q", got)
	}
	if jsonBody(t, d)["error"] != "insufficient_permission" {
		t.Errorf("body %s", d.GetBody())
	}
	// A token is still asked for first.
	denied(t, f.check(t, checkRequest("GET", "/v1/other", nil, "")), http.StatusUnauthorized)
	allowed(t, f.check(t, checkRequest("GET", "/v1/invoices", f.bearer(t, nil), "")))

	// An unmapped tool is refused as a tool no scope lists; a mapped one
	// with its scope alone passes.
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), toolCall(1, "read_file", "{}"))), http.StatusForbidden)
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != `Bearer resource_metadata="`+metadataURL+`"` {
		t.Errorf("challenge %q", got)
	}
	if !strings.Contains(d.GetBody(), "is not mapped") {
		t.Errorf("body %s", d.GetBody())
	}
	allowed(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), toolCall(1, "list_files", "{}"))))
	// Methods other than tools/call still pass.
	allowed(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
}

func TestMCP(t *testing.T) {
	f := newFixture(t, "verify")
	post := func(headers map[string]string, body string) *authv3.CheckResponse {
		t.Helper()
		if headers == nil {
			headers = f.bearer(t, nil)
		}
		return f.check(t, checkRequest("POST", "/mcp", headers, body))
	}

	// Unmapped and scopes-only tools, with a scope that lists them.
	allowed(t, post(nil, toolCall(1, "read_file", `{"path":"a"}`)))
	allowed(t, post(nil, toolCall(2, "list_files", `{}`)))
	allowed(t, post(nil, toolCall(3, "list_invoices", `null`)))

	// No scope that lists the tool: 403 insufficient_scope as HTTP, naming
	// every scope that would do, which an MCP client steps up from.
	d := denied(t, post(f.bearer(t, map[string]any{"scope": "invoices:read"}), toolCall(4, "read_file", `{}`)), http.StatusForbidden)
	want := `Bearer error="insufficient_scope", scope="files:read files:admin", resource_metadata="` + metadataURL + `"`
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != want {
		t.Errorf("challenge %q; want %q", got, want)
	}
	// A mapped tool's scopes are tested before anything is asked.
	d = denied(t, post(nil, toolCall(5, "pay_invoice", `{"invoice_id":"INV-1"}`)), http.StatusForbidden)
	if !strings.Contains(headerValue(d.GetHeaders(), "www-authenticate"), `scope="invoices:pay"`) {
		t.Errorf("challenge %q", headerValue(d.GetHeaders(), "www-authenticate"))
	}
	// A tool no scope lists: 403 naming no scope.
	d = denied(t, post(nil, toolCall(6, "drop_tables", `{}`)), http.StatusForbidden)
	if got := headerValue(d.GetHeaders(), "www-authenticate"); got != `Bearer resource_metadata="`+metadataURL+`"` {
		t.Errorf("challenge %q", got)
	}

	// With its scope, a mapped tool is decided by Pontive (decide_test.go).
	paid := f.bearer(t, map[string]any{"scope": "invoices:pay"})
	paid["mcp-session-id"] = "s1"
	allowed(t, post(paid, toolCall(7, "pay_invoice", `{"invoice_id":"INV-1"}`)))
	// An unmapped call that needs a person's approval asks the approval
	// gate, which needs the API's id: with scopes from the file it cannot
	// ask, and refuses, as the SDK does, with a tool error.
	gated := f.bearer(t, map[string]any{"approval_scopes": "files:read"})
	d = denied(t, post(gated, toolCall(8, "read_file", `{}`)), http.StatusOK)
	if !strings.Contains(d.GetBody(), "approval_unavailable") || !strings.Contains(d.GetBody(), `"isError":true`) {
		t.Errorf("body %s", d.GetBody())
	}
	// A gated scope the call does not reach the tool through changes nothing.
	allowed(t, post(f.bearer(t, map[string]any{"approval_scopes": "invoices:read"}), toolCall(9, "read_file", `{}`)))

	// Other methods pass on the token alone.
	allowed(t, post(nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	allowed(t, post(nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	allowed(t, post(nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	allowed(t, f.check(t, checkRequest("GET", "/mcp", f.bearer(t, nil), "")))
	allowed(t, f.check(t, checkRequest("DELETE", "/mcp", f.bearer(t, nil), "")))
	// The MCP path is matched as routes are.
	denied(t, f.check(t, checkRequest("POST", "/MCP/", f.bearer(t, nil), toolCall(1, "drop_tables", `{}`))), http.StatusForbidden)

	// Mcp-Name and Mcp-Method held to the body.
	headers := f.bearer(t, nil)
	headers["mcp-method"] = "tools/call"
	headers["mcp-name"] = "read_file"
	allowed(t, post(headers, toolCall(10, "read_file", `{}`)))
	headers["mcp-name"] = "list_files"
	d = denied(t, post(headers, toolCall(11, "read_file", `{}`)), http.StatusBadRequest)
	body := jsonBody(t, d)
	if code := body["error"].(map[string]any)["code"]; code != float64(-32020) || body["id"] != float64(11) {
		t.Errorf("body %s", d.GetBody())
	}
	headers["mcp-name"] = "read_file"
	headers["mcp-method"] = "tools/list"
	denied(t, post(headers, toolCall(12, "read_file", `{}`)), http.StatusBadRequest)
	// Mcp-Name sent alone is held to the body too.
	delete(headers, "mcp-method")
	allowed(t, post(headers, toolCall(13, "read_file", `{}`)))
	headers["mcp-name"] = "list_files"
	denied(t, post(headers, toolCall(14, "read_file", `{}`)), http.StatusBadRequest)
	// And on a method that names nothing, it disagrees with the body too.
	denied(t, post(headers, `{"jsonrpc":"2.0","id":15,"method":"tools/list"}`), http.StatusBadRequest)
	// A name that is not header-safe is base64-wrapped.
	headers["mcp-method"] = "tools/call"
	headers["mcp-name"] = "=?base64?cmVhZF9maWxl?="
	allowed(t, post(headers, toolCall(16, "read_file", `{}`)))

	// Bodies no MCP server would read as one thing.
	d = denied(t, post(nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"drop_tables"}}`), http.StatusBadRequest)
	if code := jsonBody(t, d)["error"].(map[string]any)["code"]; code != float64(-32600) {
		t.Errorf("body %s", d.GetBody())
	}
	d = denied(t, post(nil, `not json`), http.StatusBadRequest)
	if code := jsonBody(t, d)["error"].(map[string]any)["code"]; code != float64(-32700) {
		t.Errorf("body %s", d.GetBody())
	}
	denied(t, post(nil, toolCall(1, "read_file", `{}`)+` {}`), http.StatusBadRequest)
}

func TestMCPBatches(t *testing.T) {
	f := newFixture(t, "verify")
	batch := func(calls ...string) string { return "[" + strings.Join(calls, ",") + "]" }
	post := func(headers map[string]string, body string) *authv3.CheckResponse {
		t.Helper()
		if headers == nil {
			headers = f.bearer(t, nil)
		}
		return f.check(t, checkRequest("POST", "/mcp", headers, body))
	}

	allowed(t, post(nil, batch(toolCall(1, "read_file", `{}`), toolCall(2, "list_invoices", `{}`), `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)))

	// A batch holding a mapped call: refused, whatever the token holds.
	paid := f.bearer(t, map[string]any{"scope": "invoices:pay files:read"})
	d := denied(t, post(paid, batch(toolCall(1, "read_file", `{}`), toolCall(2, "pay_invoice", `{"invoice_id":"INV-1"}`))), http.StatusBadRequest)
	if !strings.Contains(d.GetBody(), "pay_invoice") || jsonBody(t, d)["error"].(map[string]any)["code"] != float64(-32600) {
		t.Errorf("body %s", d.GetBody())
	}
	denied(t, post(nil, batch(toolCall(1, "list_files", `{}`))), http.StatusBadRequest)

	// Each unmapped call is held to its scopes.
	denied(t, post(nil, batch(toolCall(1, "read_file", `{}`), toolCall(2, "drop_tables", `{}`))), http.StatusForbidden)

	// A batch carries no MCP headers.
	headers := f.bearer(t, nil)
	headers["mcp-method"] = "tools/call"
	denied(t, post(headers, batch(toolCall(1, "read_file", `{}`))), http.StatusBadRequest)
}

func TestMCPBodies(t *testing.T) {
	f := newFixture(t, "verify")
	call := toolCall(1, "read_file", `{}`)

	// Envoy's word that the body is cut short.
	req := checkRequest("POST", "/mcp", f.bearer(t, map[string]any{}), call)
	req.Attributes.Request.Http.Headers[partialBodyHeader] = "true"
	d := denied(t, f.check(t, req), http.StatusRequestEntityTooLarge)
	if d.GetBody() != "request body too large\n" || headerValue(d.GetHeaders(), "content-type") != "text/plain; charset=utf-8" {
		t.Errorf("body %q, headers %v", d.GetBody(), d.GetHeaders())
	}

	// Fewer bytes than the request holds.
	req = checkRequest("POST", "/mcp", f.bearer(t, nil), call)
	req.Attributes.Request.Http.Size = int64(len(call)) + 10
	denied(t, f.check(t, req), http.StatusRequestEntityTooLarge)

	// No body at all from a gateway not configured to send it.
	req = checkRequest("POST", "/mcp", f.bearer(t, nil), "")
	req.Attributes.Request.Http.Size = 120
	denied(t, f.check(t, req), http.StatusServiceUnavailable)
	if !strings.Contains(f.logs.String(), "with_request_body") {
		t.Errorf("logs: %s", f.logs)
	}

	// Over Tollgate's own limit.
	f.srv.maxBody = 64
	long := toolCall(1, "read_file", `{"path":"`+strings.Repeat("a", 100)+`"}`)
	denied(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), long)), http.StatusRequestEntityTooLarge)
	f.srv.maxBody = DefaultMaxBodyBytes

	// Raw bytes, as pack_as_bytes sends them, and raw headers, as
	// encode_raw_headers sends them.
	req = checkRequest("POST", "/mcp", nil, "")
	req.Attributes.Request.Http.Headers = nil
	req.Attributes.Request.Http.HeaderMap = &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
		{Key: "authorization", RawValue: []byte("Bearer " + f.is.token(t, resource, nil))},
		{Key: "mcp-name", RawValue: []byte("read_file")},
	}}
	req.Attributes.Request.Http.RawBody = []byte(call)
	allowed(t, f.check(t, req))
	// Two Mcp-Name headers, which raw headers keep apart, are refused.
	req.Attributes.Request.Http.HeaderMap.Headers = append(req.Attributes.Request.Http.HeaderMap.Headers,
		&corev3.HeaderValue{Key: "mcp-name", RawValue: []byte("read_file")})
	denied(t, f.check(t, req), http.StatusBadRequest)
}

func TestHeaders(t *testing.T) {
	f := newFixture(t, "verify")
	headers := f.bearer(t, map[string]any{"client_id": "app_123"})
	headers["X-Pontive-Sub"] = "user_mallory"
	headers["x-pontive-actor"] = "agt_mallory"
	headers["x-pontive-decision"] = "allowed"
	headers["x-other"] = "kept"

	resp := f.check(t, checkRequest("GET", "/v1/invoices", headers, ""))
	ok := allowed(t, resp)
	if got := headerValue(ok.GetHeaders(), "x-pontive-sub"); got != "user_alice" {
		t.Errorf("x-pontive-sub = %q", got)
	}
	// The values set go into the dynamic metadata too, the client's not.
	if got := resp.GetDynamicMetadata().AsMap(); !maps.Equal(got, map[string]any{"sub": "user_alice", "client_id": "app_123", "decision": "verified"}) {
		t.Errorf("dynamic metadata %v", got)
	}
	if got := headerValue(ok.GetHeaders(), "x-pontive-client-id"); got != "app_123" {
		t.Errorf("x-pontive-client-id = %q", got)
	}
	for _, h := range ok.GetHeaders() {
		if h.GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
			t.Errorf("%s is not overwritten: %v", h.GetHeader().GetKey(), h.GetAppendAction())
		}
	}
	// The client's are removed, except those Tollgate overwrites: removing
	// them too could take Tollgate's away.
	if got := ok.GetHeadersToRemove(); !slices.Equal(got, []string{"x-pontive-actor"}) {
		t.Errorf("removed %v", got)
	}

	// Without a client id, the client's x-pontive-client-id is removed.
	headers = f.bearer(t, map[string]any{"client_id": nil})
	headers["x-pontive-client-id"] = "app_mallory"
	ok = allowed(t, f.check(t, checkRequest("GET", "/v1/invoices", headers, "")))
	if headerValue(ok.GetHeaders(), "x-pontive-client-id") != "" || !slices.Equal(ok.GetHeadersToRemove(), []string{"x-pontive-client-id"}) {
		t.Errorf("set %v, removed %v", ok.GetHeaders(), ok.GetHeadersToRemove())
	}

	// A denial carries its answer's headers, the first of each overwriting.
	d := denied(t, f.check(t, checkRequest("GET", "/v1/invoices", nil, "")), http.StatusUnauthorized)
	for _, name := range []string{"content-type", "cache-control", "www-authenticate"} {
		if headerValue(d.GetHeaders(), name) == "" {
			t.Errorf("no %s in %v", name, d.GetHeaders())
		}
	}
}

func TestNew(t *testing.T) {
	is := newIssuer(t)
	load := func(extra string) *mapfile.Map {
		t.Helper()
		m, err := mapfile.Parse("tollgate.yaml", fmt.Appendf(nil, "version: 1\nresource: %s\nissuers: [%s]\n%s", resource, is.url, extra))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	cases := []struct {
		name string
		m    *mapfile.Map
		opts Options
		err  string
	}{
		{"verify only", load(""), Options{}, ""},
		{"api_id without a key", load("api_id: api_1\n"), Options{}, "set PONTIVE_SECRET_KEY"},
		{"entries without a key", load("routes:\n  - match: { path: /a }\n    permission: p\n"), Options{}, "set PONTIVE_SECRET_KEY"},
		{"a key naming no region", load("api_id: api_1\n"), Options{SecretKey: "sk_test"}, "names no region"},
		{"a key naming its region", load("api_id: api_1\n"), Options{SecretKey: "pontive_sk_us_abc"}, ""},
		{"a sandbox key", load("api_id: api_1\n"), Options{SecretKey: "pontive_sk_sandbox_eu_abc"}, ""},
		{"a management URL", load("api_id: api_1\n"), Options{SecretKey: "sk_test", ManagementURL: "https://api.example"}, ""},
	}
	for _, c := range cases {
		_, err := New(c.m, c.opts)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: %v; want %q", c.name, err, c.err)
		}
	}
}

func TestScopesFromPontive(t *testing.T) {
	is := newIssuer(t)
	const key = "pontive_sk_us_test"
	mgmt := newManagementAPI(t, key, "api_files", resource, []map[string]any{
		{"key": "files:read", "origin": "tool_import", "tools": []map[string]any{{"name": "read_file"}}},
	})
	m, err := mapfile.Parse("tollgate.yaml", fmt.Appendf(nil, "version: 1\nresource: %s\nissuers: [%s]\napi_id: api_files\nmcp:\n  path: /mcp\n", resource, is.url))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(m, Options{SecretKey: key, ManagementURL: mgmt.url, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Prime(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := &fixture{is: is, srv: srv}
	allowed(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), toolCall(1, "read_file", `{}`))))
	denied(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), toolCall(2, "pay_invoice", `{}`))), http.StatusForbidden)
	if n := mgmt.reads.Load(); n != 1 {
		t.Errorf("the API was read %d times; it is cached", n)
	}

	// An API Pontive will not show: tool calls are refused, as Pontive
	// unavailable, a tool error (D8), and the rest of the API keeps working.
	broken, err := New(m, Options{SecretKey: "pontive_sk_us_other", ManagementURL: mgmt.url, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.Prime(context.Background()); err == nil {
		t.Fatal("primed with a key the API refuses")
	}
	f.srv = broken
	d := denied(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), toolCall(1, "read_file", `{}`))), http.StatusOK)
	if !strings.Contains(d.GetBody(), `The tool \"read_file\" was not run: Pontive could not authorize it right now (authorization_unavailable).`) {
		t.Errorf("body %s", d.GetBody())
	}
	// A batch is answered over HTTP.
	denied(t, f.check(t, checkRequest("POST", "/mcp", f.bearer(t, nil), "["+toolCall(1, "read_file", `{}`)+"]")), http.StatusServiceUnavailable)
	allowed(t, f.check(t, checkRequest("GET", "/v1/anything", f.bearer(t, nil), "")))
}

func TestCanceled(t *testing.T) {
	f := newFixture(t, "verify")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.is.jwksDown.Store(true)
	if _, err := f.srv.Check(ctx, checkRequest("GET", "/v1/invoices", f.bearer(t, nil), "")); err == nil {
		t.Fatal("a canceled Check answered")
	}
}
