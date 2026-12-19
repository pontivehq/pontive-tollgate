package extauthz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/pontivehq/pontive-go/transactions"

	"github.com/pontivehq/tollgate/internal/mapfile"
)

// The shared vectors of pontive-spec 56 §6.1 and 58 §12 finding 1, byte
// for byte the files in pontive-go, pontkit, pontive-python and
// pontive-conformance, run through Server.Check where Tollgate makes the
// call they describe. A vector names the caller's options; here they are
// a map entry, each value a CEL literal, and the call a route or a tool
// call the gateway sends.
const (
	decisionVectorsSHA256   = "959d13d89accf1051beb652156c54ea1b662c1b648293eb7dec4deb1833b9075"
	callDigestVectorsSHA256 = "98fa17b0a7bd3113fc8b3c5f3d4167e7af831c3fff18e803b26419fd906dbf39"
)

func readVectors(t *testing.T, name, sum string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != sum {
		t.Fatalf("testdata/%s is not the shared file: sha256 %x", name, h)
	}
	return raw
}

type decisionVectors struct {
	Principals map[string]vectorPrincipal `json:"principals"`
	Vectors    []decisionVector           `json:"vectors"`
}

type vectorPrincipal struct {
	Token    string         `json:"token"`
	Audience string         `json:"audience"`
	Claims   map[string]any `json:"claims"`
}

type vectorCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type decisionVector struct {
	Name      string      `json:"name"`
	Call      string      `json:"call"`
	Principal string      `json:"principal"`
	Tool      *vectorCall `json:"tool"`
	MCP       *struct {
		SessionID *string         `json:"session_id"`
		RequestID json.RawMessage `json:"request_id"`
	} `json:"mcp"`
	Options struct {
		Permission string `json:"permission"`
		Resource   struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"resource"`
		Feature       string      `json:"feature"`
		Quantity      string      `json:"quantity"`
		TransactionID string      `json:"transaction_id"`
		Call          *vectorCall `json:"call"`
		CustomerID    string      `json:"customer_id"`
		EventType     string      `json:"event_type"`
		Scopes        []string    `json:"scopes"`
		Approval      *struct {
			Summary string `json:"summary"`
		} `json:"approval"`
		DeadlineSeconds int64 `json:"deadline_seconds"`
	} `json:"options"`
	Remembered []vectorMemory    `json:"remembered"`
	Exchanges  []vectorExchange  `json:"exchanges"`
	Background []vectorExchange  `json:"background"`
	Remembers  []vectorMemory    `json:"remembers"`
	Error      map[string]any    `json:"error"`
	HTTP       *vectorHTTPAnswer `json:"http"`
	ToolError  *string           `json:"tool_error"`
}

type vectorMemory struct {
	Payer struct {
		Subject *struct {
			ID string `json:"id"`
		} `json:"subject"`
		CustomerID string `json:"customer_id"`
	} `json:"payer"`
	OnUnavailable map[string]string `json:"on_unavailable"`
}

type vectorExchange struct {
	Request struct {
		Method string          `json:"method"`
		Path   string          `json:"path"`
		Body   json.RawMessage `json:"body"`
	} `json:"request"`
	Response struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    json.RawMessage   `json:"body"`
	} `json:"response"`
}

type vectorHTTPAnswer struct {
	Status  int               `json:"status"`
	Code    string            `json:"code"`
	Headers map[string]string `json:"headers"`
	Limit   map[string]any    `json:"limit"`
}

// inapplicable is why Tollgate does not make a vector's call; "" when it
// does.
func (v *decisionVector) inapplicable() string {
	switch {
	case v.Call == "require_and_hold":
		return "hold mode: Tollgate decides in consume mode only, since a hold needs the upstream to settle it (pontive-spec 58 D10)"
	case v.Options.CustomerID != "":
		return "a caller-named Customer: a map entry names none, and Tollgate's payer is always the token's organization"
	}
	return ""
}

// routeForm is whether options.call is an HTTP route's, "METHOD /template".
func (v *decisionVector) routeForm() bool {
	return v.Options.Call != nil && strings.Contains(v.Options.Call.Name, " ")
}

// cel is s as a CEL string literal in a YAML scalar.
func cel(s string) string {
	q, _ := json.Marshal(s)
	return "'" + strings.ReplaceAll(string(q), "'", "''") + "'"
}

func yamlString(s string) string {
	q, _ := json.Marshal(s)
	return string(q)
}

// vectorRoute is the route a vector's call is made on: its own template
// for a route-form call, else POST /v1/invoices/{id}/pay.
func (v *decisionVector) vectorRoute() (method, template, target string) {
	if !v.routeForm() {
		return http.MethodPost, "/v1/invoices/{id}/pay", "/v1/invoices/" + url.PathEscape(v.Options.Resource.ID) + "/pay"
	}
	method, template, _ = strings.Cut(v.Options.Call.Name, " ")
	var args struct {
		Path  map[string]string   `json:"path"`
		Query map[string][]string `json:"query"`
	}
	_ = json.Unmarshal(v.Options.Call.Arguments, &args)
	target = template
	for name, value := range args.Path {
		target = strings.ReplaceAll(target, "{"+name+"}", url.PathEscape(value))
	}
	if q := url.Values(args.Query).Encode(); q != "" {
		target += "?" + q
	}
	return method, template, target
}

// vectorMap is the map a vector's options make: one route and, for the
// MCP form, the tool pay_invoice.
func vectorMap(is *issuer, v *decisionVector, audience string, tool bool) string {
	o := v.Options
	entry := func(indent string, tool bool) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%spermission: %s\n", indent, o.Permission)
		fmt.Fprintf(&b, "%sresource: {type: %s, id: %s}\n", indent, o.Resource.Type, cel(o.Resource.ID))
		fmt.Fprintf(&b, "%sfeature: %s\n", indent, o.Feature)
		if o.Quantity != "" {
			fmt.Fprintf(&b, "%squantity: %s\n", indent, cel(o.Quantity))
		}
		if o.Approval != nil && o.Approval.Summary != "" {
			fmt.Fprintf(&b, "%ssummary: %s\n", indent, cel(o.Approval.Summary))
		}
		if tool && o.TransactionID != "" {
			fmt.Fprintf(&b, "%stransaction_id: %s\n", indent, cel(o.TransactionID))
		}
		return b.String()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "version: 1\nresource: %s\nissuers: [%s]\nscopes:\n  - key: invoices:pay\n    tools: [{name: pay_invoice}]\n", yamlString(audience), yamlString(is.url))
	for _, s := range o.Scopes {
		if s != "invoices:pay" {
			fmt.Fprintf(&b, "  - key: %s\n", s)
		}
	}
	if tool {
		b.WriteString("mcp:\n  path: /mcp\n  tools:\n    pay_invoice:\n" + entry("      ", true))
	}
	method, template, _ := v.vectorRoute()
	fmt.Fprintf(&b, "routes:\n  - match: {method: %s, path: %s}\n", method, yamlString(template))
	if len(o.Scopes) > 0 {
		fmt.Fprintf(&b, "    scopes: [%s]\n", strings.Join(o.Scopes, ", "))
	}
	b.WriteString(entry("    ", false))
	return b.String()
}

// expectedDecision is a vector request's body as Tollgate sends it: the
// token minted here, the call's digest and approval as the form makes
// them, and no event type or properties, which a map entry cannot name.
func expectedDecision(t *testing.T, raw json.RawMessage, token, callDigest string, approval map[string]any) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["token"]; ok {
		body["token"] = token
	}
	delete(body, "event_type")
	delete(body, "properties")
	if _, ok := body["call_digest"]; ok {
		body["call_digest"] = callDigest
	}
	if _, ok := body["audience"]; ok {
		if approval == nil {
			delete(body, "approval")
		} else {
			body["approval"] = approval
		}
	}
	return body
}

// vectorRun is one form of a vector run against a fixture.
type vectorRun struct {
	t        *testing.T
	v        *decisionVector
	p        vectorPrincipal
	f        *fixture
	tool     bool
	token    string
	digest   string
	approval map[string]any
}

func TestDecisionVectors(t *testing.T) {
	var file decisionVectors
	if err := json.Unmarshal(readVectors(t, "decision-vectors.json", decisionVectorsSHA256), &file); err != nil {
		t.Fatal(err)
	}
	is := newIssuer(t)
	ran := 0
	for i := range file.Vectors {
		v := &file.Vectors[i]
		t.Run(fmt.Sprintf("%02d %s", i, v.Name), func(t *testing.T) {
			if why := v.inapplicable(); why != "" {
				t.Skip(why)
			}
			p := file.Principals[v.Principal]
			if v.Call != "mcp_tool_call" {
				t.Run("route", func(t *testing.T) { runVector(t, is, v, p, false) })
				ran++
			}
			switch {
			case v.routeForm():
			case len(v.Options.Scopes) > 0:
				// A tool's scopes are those that list it, not its entry's.
				t.Log("not as a tool call: a tool's scopes are the API's scopes that list it")
			default:
				t.Run("tool", func(t *testing.T) { runVector(t, is, v, p, true) })
				ran++
			}
		})
	}
	if ran < 30 {
		t.Errorf("%d vector runs", ran)
	}
}

func runVector(t *testing.T, is *issuer, v *decisionVector, p vectorPrincipal, tool bool) {
	f := newFixtureFor(t, is, vectorMap(is, v, p.Audience, tool), nil)
	r := &vectorRun{t: t, v: v, p: p, f: f, tool: tool, token: is.token(t, p.Audience, maps.Clone(p.Claims))}

	// The call and its digest, its approval as the form makes it.
	var args json.RawMessage
	switch {
	case v.Tool != nil:
		args = v.Tool.Arguments
	case v.Options.Call != nil:
		args = v.Options.Call.Arguments
	}
	if tool {
		r.digest = digestOf(t, transactions.Call{Name: "pay_invoice", Arguments: args})
		summary := "Call pay_invoice"
		if v.Options.Approval != nil && v.Options.Approval.Summary != "" {
			summary = v.Options.Approval.Summary
		}
		r.approval = map[string]any{"summary": summary, "details_digest": argumentsDigest(t, string(args))}
	} else {
		method, template, target := v.vectorRoute()
		req, err := http.NewRequest(method, "http://api.acme.test"+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Pattern = method + " " + template
		segments, err := mapfile.SplitPath(target)
		if err != nil {
			t.Fatal(err)
		}
		_, params := f.srv.m.MatchRoute(method, segments)
		for name, value := range params {
			req.SetPathValue(name, value)
		}
		call, err := transactions.RouteCall(req)
		if err != nil {
			t.Fatal(err)
		}
		r.digest = digestOf(t, call)
		if v.Options.Approval != nil && v.Options.Approval.Summary != "" {
			r.approval = map[string]any{"summary": v.Options.Approval.Summary}
		}
	}

	for _, m := range v.Remembered {
		r.seed(m)
	}

	// The vector's exchanges, answered in order, then its background's.
	before := len(f.pontive.recorded("/v1/transactions/authorize"))
	exchanges := 0
	f.pontive.answers(func(map[string]any) fakeAnswer {
		if exchanges == len(v.Exchanges) {
			t.Errorf("an unexpected decision request")
			return fakeAnswer{status: http.StatusTeapot, body: map[string]any{}}
		}
		x := v.Exchanges[exchanges]
		exchanges++
		return fakeAnswer{status: x.Response.Status, header: x.Response.Headers, body: x.Response.Body}
	}, nil, nil)
	resp := r.check()
	if exchanges != len(v.Exchanges) {
		t.Errorf("%d decision requests; want %d", exchanges, len(v.Exchanges))
	}
	sent := f.pontive.recorded("/v1/transactions/authorize")[before:]
	for i, x := range v.Exchanges {
		if i < len(sent) {
			sameDecision(t, sent[i], expectedDecision(t, x.Request.Body, r.token, r.digest, r.approval))
		}
	}
	r.answered(resp)

	// What the transactions client remembers of each payer it was told about.
	for _, m := range v.Remembers {
		r.remembers(m)
	}

	if len(v.Background) > 0 {
		answered := 0
		f.pontive.answers(nil, nil, func(map[string]any) fakeAnswer {
			if answered >= len(v.Background) {
				return fakeAnswer{body: map[string]any{"object": "entitlement_consumption", "allowed": true}}
			}
			x := v.Background[answered]
			answered++
			return fakeAnswer{status: x.Response.Status, header: x.Response.Headers, body: x.Response.Body}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	// The record-only consumes of the vector's call, not of the calls
	// remembers made.
	var consumes []map[string]any
	for _, c := range f.pontive.recorded("/v1/entitlements/consume") {
		if txn, _ := c["transaction_id"].(string); !strings.HasPrefix(txn, "remembers-") {
			consumes = append(consumes, c)
		}
	}
	if len(consumes) != len(v.Background) {
		t.Fatalf("%d record-only consumes; want %d", len(consumes), len(v.Background))
	}
	for i, x := range v.Background {
		sameDecision(t, consumes[i], expectedDecision(t, x.Request.Body, r.token, r.digest, nil))
	}
}

func sameDecision(t *testing.T, got, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		t.Errorf("sent\n%s\nwant\n%s", g, w)
	}
}

// check makes the vector's call, within its deadline.
func (r *vectorRun) check() *authv3.CheckResponse {
	t := r.t
	deadline := 10 * time.Second
	if r.v.Options.DeadlineSeconds > 0 {
		deadline = time.Duration(r.v.Options.DeadlineSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	resp, err := r.f.srv.Check(ctx, r.request(r.token, r.v.Options.TransactionID))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// request is the vector's call with token, its transaction id txn on a
// route; on MCP the map's, or the vector's session and request ids.
func (r *vectorRun) request(token, txn string) *authv3.CheckRequest {
	headers := map[string]string{"authorization": "Bearer " + token}
	if !r.tool {
		_, _, target := r.v.vectorRoute()
		if txn != "" {
			headers["idempotency-key"] = txn
		}
		method, _, _ := r.v.vectorRoute()
		return checkRequest(method, target, headers, "")
	}
	id := json.RawMessage("1")
	args := json.RawMessage("{}")
	switch {
	case r.v.Tool != nil:
		args = r.v.Tool.Arguments
	case r.v.Options.Call != nil:
		args = r.v.Options.Call.Arguments
	}
	if m := r.v.MCP; m != nil {
		id = m.RequestID
		if m.SessionID != nil {
			headers["mcp-session-id"] = *m.SessionID
		}
	}
	return checkRequest("POST", "/mcp", headers,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"pay_invoice","arguments":%s}}`, id, args))
}

// answered holds the Check's answer to what the vector returns or throws:
// on a route its http answer, or for one the middleware passes on, the
// error's own status and code; on MCP its tool error, or the HTTP answer
// for a 401 or a 403 insufficient_scope (D8).
func (r *vectorRun) answered(resp *authv3.CheckResponse) {
	t, v := r.t, r.v
	if v.Error == nil {
		ok := allowed(t, resp)
		var first struct {
			TransactionID string `json:"transaction_id"`
		}
		_ = json.Unmarshal(v.Exchanges[0].Request.Body, &first)
		if got := headerValue(ok.GetHeaders(), "x-pontive-transaction-id"); got != first.TransactionID {
			t.Errorf("x-pontive-transaction-id = %q; want %q", got, first.TransactionID)
		}
		var last struct {
			Entitlement *struct {
				Replayed bool `json:"replayed"`
			} `json:"entitlement"`
		}
		_ = json.Unmarshal(v.Exchanges[len(v.Exchanges)-1].Response.Body, &last)
		want := "allowed"
		if last.Entitlement != nil && last.Entitlement.Replayed {
			want = "replayed"
		}
		if got := headerValue(ok.GetHeaders(), "x-pontive-decision"); got != want {
			t.Errorf("x-pontive-decision = %q; want %q", got, want)
		}
		return
	}
	want := v.HTTP
	if want == nil {
		status, _ := v.Error["status"].(float64)
		code, _ := v.Error["code"].(string)
		want = &vectorHTTPAnswer{Status: int(status), Code: code}
		if want.Status == 0 {
			want = nil
		}
	}
	if r.tool && (want == nil || want.Status != http.StatusUnauthorized && want.Code != "insufficient_scope") {
		d := denied(t, resp, http.StatusOK)
		text := toolText(t, d)
		if v.ToolError != nil && text != *v.ToolError {
			t.Errorf("tool error\n%s\nwant\n%s", text, *v.ToolError)
		}
		return
	}
	if want == nil {
		t.Fatalf("the vector names no answer: %v", v.Error)
	}
	d := denied(t, resp, want.Status)
	if got := errorCode(t, d); got != want.Code {
		t.Errorf("code %q; want %q: %s", got, want.Code, d.GetBody())
	}
	for name, value := range want.Headers {
		if got := headerValue(d.GetHeaders(), name); got != value {
			t.Errorf("%s: %q; want %q", name, got, value)
		}
	}
	if want.Limit != nil {
		if got := jsonBody(t, d)["error"].(map[string]any)["limit"]; !reflect.DeepEqual(got, want.Limit) {
			t.Errorf("limit %v; want %v", got, want.Limit)
		}
	}
}

// payerToken is a token for the vector's principal in another
// organization.
func (r *vectorRun) payerToken(org string) string {
	claims := maps.Clone(r.p.Claims)
	claims["org_id"] = org
	return r.f.is.token(r.t, r.p.Audience, claims)
}

// seed makes the transactions client remember m, as a decision answered
// for its payer does. A Customer the caller names is never Tollgate's
// payer, so it is not seeded.
func (r *vectorRun) seed(m vectorMemory) {
	if m.Payer.Subject == nil {
		return
	}
	token := r.payerToken(m.Payer.Subject.ID)
	for feature, value := range m.OnUnavailable {
		if feature != r.v.Options.Feature {
			continue
		}
		r.f.pontive.answers(func(body map[string]any) fakeAnswer {
			d := allowedDecision(body, false)
			d["entitlement"].(map[string]any)["on_unavailable"] = value
			return fakeAnswer{body: d}
		}, nil, nil)
		allowed(r.t, r.f.check(r.t, r.request(token, "seed-"+m.Payer.Subject.ID)))
	}
}

// remembers holds that the transactions client remembers m: a call for its
// payer while billing does not answer is let through for allow and
// refused for deny.
func (r *vectorRun) remembers(m vectorMemory) {
	t := r.t
	// On a route, where the call's transaction id is the caller's: a tool
	// entry's is the map's, one for every call.
	if m.Payer.Subject == nil || r.tool {
		return
	}
	token := r.payerToken(m.Payer.Subject.ID)
	for feature, value := range m.OnUnavailable {
		if feature != r.v.Options.Feature {
			continue
		}
		r.f.pontive.answers(func(map[string]any) fakeAnswer { return entitlementUnavailable() }, nil, nil)
		resp := r.f.check(t, r.request(token, "remembers-"+m.Payer.Subject.ID))
		switch {
		case value == "allow":
			allowed(t, resp)
		case r.tool:
			if got := toolText(t, denied(t, resp, http.StatusOK)); !strings.Contains(got, "entitlement_unavailable") {
				t.Errorf("tool error %q", got)
			}
		default:
			denied(t, resp, http.StatusServiceUnavailable)
		}
	}
}

type callDigestVectors struct {
	Vectors []callDigestVector `json:"vectors"`
}

type callDigestVector struct {
	Name       string          `json:"name"`
	Call       string          `json:"call"`
	Arguments  json.RawMessage `json:"arguments"`
	CallDigest string          `json:"call_digest"`
	Route      *struct {
		Method   string `json:"method"`
		Template string `json:"template"`
		Target   string `json:"target"`
	} `json:"route"`
}

// Each call-digest vector as Tollgate sends it: a tool's on a tools/call
// carrying the vector's arguments as written, a route's on a request to
// its target through the map's template.
func TestCallDigestVectors(t *testing.T) {
	var file callDigestVectors
	if err := json.Unmarshal(readVectors(t, "call-digest-vectors.json", callDigestVectorsSHA256), &file); err != nil {
		t.Fatal(err)
	}
	is := newIssuer(t)
	for i, v := range file.Vectors {
		t.Run(fmt.Sprintf("%02d %s", i, v.Name), func(t *testing.T) {
			entry := func(indent string) string {
				return indent + "permission: p\n" + indent + "resource: {type: r, id: '\"r_1\"'}\n" + indent + "feature: ai_credits\n"
			}
			var mapText string
			var req *authv3.CheckRequest
			if v.Route != nil {
				mapText = fmt.Sprintf("version: 1\nresource: %s\nissuers: [%s]\nroutes:\n  - match: {method: %s, path: %s}\n%s",
					resource, yamlString(is.url), v.Route.Method, yamlString(v.Route.Template), entry("    "))
				headers := map[string]string{"authorization": "Bearer " + is.token(t, resource, map[string]any{"org_id": "org_acme"}), "idempotency-key": "k1"}
				req = checkRequest(v.Route.Method, v.Route.Target, headers, "")
			} else {
				mapText = fmt.Sprintf("version: 1\nresource: %s\nissuers: [%s]\nscopes:\n  - key: s\n    tools: [{name: %s}]\nmcp:\n  path: /mcp\n  tools:\n    %s:\n%s      transaction_id: '\"t1\"'\n",
					resource, yamlString(is.url), yamlString(v.Call), yamlString(v.Call), entry("      "))
				headers := map[string]string{"authorization": "Bearer " + is.token(t, resource, map[string]any{"org_id": "org_acme", "scope": "s"})}
				body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%s,"arguments":%s}}`, yamlString(v.Call), v.Arguments)
				req = checkRequest("POST", "/mcp", headers, body)
			}
			f := newFixtureFor(t, is, mapText, nil)
			allowed(t, f.check(t, req))
			got := f.pontive.recorded("/v1/transactions/authorize")
			if len(got) != 1 || got[0]["call_digest"] != v.CallDigest {
				t.Errorf("decisions %v; want call_digest %s", got, v.CallDigest)
			}
		})
	}
	if len(file.Vectors) == 0 || slices.ContainsFunc(file.Vectors, func(v callDigestVector) bool { return v.CallDigest == "" }) {
		t.Error("the call-digest vectors did not load")
	}
}
