package extauthz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/transactions"

	"github.com/pontivehq/tollgate/internal/observe"
)

// The tests of the decisions (pontive-spec 58 §6.1 steps 6 to 8), and of
// each row of §6.4's answers that a decision or a check gives, against a
// fakePontive.

// delegated are the claims of an agent's token for a user, in an
// organization, with the scopes the paid entries need.
func delegated() map[string]any {
	return map[string]any{
		"scope":  "invoices:pay invoices:read",
		"org_id": "org_acme",
		"act":    map[string]any{"sub": "agt_research", "agent_instance": "pod-7f3"},
	}
}

// toolText is an MCP tool error's text, from a 200 denial.
func toolText(t *testing.T, d *authv3.DeniedHttpResponse) string {
	t.Helper()
	var body struct {
		ID     json.RawMessage `json:"id"`
		Result struct {
			Content []struct {
				Type, Text string
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(d.GetBody()), &body); err != nil || !body.Result.IsError || len(body.Result.Content) != 1 {
		t.Fatalf("not a tool error: %s", d.GetBody())
	}
	return body.Result.Content[0].Text
}

// errorCode is the code of a denial's {"error": {"code"}} or {"error"}.
func errorCode(t *testing.T, d *authv3.DeniedHttpResponse) string {
	t.Helper()
	switch e := jsonBody(t, d)["error"].(type) {
	case string:
		return e
	case map[string]any:
		s, _ := e["code"].(string)
		return s
	}
	return ""
}

func digestOf(t *testing.T, c transactions.Call) string {
	t.Helper()
	d, err := c.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func argumentsDigest(t *testing.T, args string) string {
	t.Helper()
	d, err := resourceserver.ArgumentsDigest(json.RawMessage(args))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// sameJSON compares a recorded body with what it should be.
func sameJSON(t *testing.T, got map[string]any, want string) {
	t.Helper()
	var w map[string]any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, w) {
		g, _ := json.Marshal(got)
		t.Errorf("sent\n%s\nwant\n%s", g, want)
	}
}

// A paid route: the decision's body is the SDK's route middleware's, the
// call named by the route's method and template, and an allow tells the
// upstream who called and what was decided (D9).
func TestDecisionOnARoute(t *testing.T) {
	f := newFixture(t, "verify")
	token := f.is.token(t, resource, delegated())
	headers := map[string]string{"authorization": "Bearer " + token, "idempotency-key": "pay-inv_1-1"}
	resp := f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay?expand=lines&expand=customer", headers, ""))
	ok := allowed(t, resp)

	call := digestOf(t, transactions.Call{Name: "POST /v1/invoices/{id}/pay", Arguments: map[string]any{
		"path": map[string]string{"id": "inv_1"}, "query": map[string][]string{"expand": {"lines", "customer"}},
	}})
	got := f.pontive.recorded("/v1/transactions/authorize")
	if len(got) != 1 {
		t.Fatalf("%d decisions", len(got))
	}
	sameJSON(t, got[0], `{"token":"`+token+`","audience":"`+resource+`","permission":"invoice_pay",
		"resource":{"type":"invoice","id":"inv_1"},"mode":"consume","feature":"ai_credits",
		"transaction_id":"pay-inv_1-1","call_digest":"`+call+`"}`)

	want := map[string]string{
		"x-pontive-sub": "user_alice", "x-pontive-actor": "agt_research", "x-pontive-agent-instance": "pod-7f3",
		"x-pontive-org-id": "org_acme", "x-pontive-client-id": "app_123",
		"x-pontive-transaction-id": "pay-inv_1-1", "x-pontive-decision": "allowed",
	}
	for name, value := range want {
		if got := headerValue(ok.GetHeaders(), name); got != value {
			t.Errorf("%s = %q; want %q", name, got, value)
		}
	}
	meta := resp.GetDynamicMetadata().AsMap()
	if !maps.Equal(meta, map[string]any{
		"sub": "user_alice", "actor": "agt_research", "agent_instance": "pod-7f3", "org_id": "org_acme",
		"client_id": "app_123", "transaction_id": "pay-inv_1-1", "decision": "allowed",
	}) {
		t.Errorf("dynamic metadata %v", meta)
	}

	// A replay of the transaction id: replayed.
	f.pontive.answers(func(body map[string]any) fakeAnswer { return fakeAnswer{body: allowedDecision(body, true)} }, nil, nil)
	ok = allowed(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")))
	if got := headerValue(ok.GetHeaders(), "x-pontive-decision"); got != "replayed" {
		t.Errorf("x-pontive-decision = %q", got)
	}

	// No transaction id: 400 transaction_id_required, and nothing asked.
	before := f.pontive.asked()
	delete(headers, "idempotency-key")
	d := denied(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")), http.StatusBadRequest)
	if errorCode(t, d) != "transaction_id_required" {
		t.Errorf("body %s", d.GetBody())
	}
	// One the decision route would refuse: 400 invalid_request.
	headers["idempotency-key"] = strings.Repeat("k", 129)
	d = denied(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")), http.StatusBadRequest)
	if errorCode(t, d) != "invalid_request" {
		t.Errorf("body %s", d.GetBody())
	}
	// A query that does not decode, too.
	headers["idempotency-key"] = "k2"
	denied(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay?a=%zz", headers, "")), http.StatusBadRequest)
	if f.pontive.asked() != before {
		t.Error("Pontive was asked about a call with no usable transaction id")
	}
}

// A paid tool: the decision's body is the SDK's MCP adapter's, its call
// the tool's name and arguments, its approval "Call {tool}" bound to the
// arguments, and its transaction id in the SDK's order (D7).
func TestDecisionOnATool(t *testing.T) {
	f := newFixture(t, "verify")
	token := f.is.token(t, resource, delegated())
	headers := map[string]string{"authorization": "Bearer " + token, "mcp-session-id": "s81Hq2"}
	post := func(id int, args string) *authv3.CheckResponse {
		t.Helper()
		return f.check(t, checkRequest("POST", "/mcp", headers, toolCall(id, "pay_invoice", args)))
	}

	// With neither the map's nor an idempotency_key argument: the first 32
	// hex characters of the SHA-256 of the session id, and the request id.
	args := `{"invoice_id":"INV-0042"}`
	ok := allowed(t, post(17, args))
	if got := headerValue(ok.GetHeaders(), "x-pontive-transaction-id"); got != "923eea59b0961ff10b5218f5cebc54a2:17" {
		t.Errorf("x-pontive-transaction-id = %q", got)
	}
	got := f.pontive.recorded("/v1/transactions/authorize")
	sameJSON(t, got[0], `{"token":"`+token+`","audience":"`+resource+`","permission":"invoice_pay",
		"resource":{"type":"invoice","id":"INV-0042"},"mode":"consume","feature":"ai_credits","quantity":"12",
		"transaction_id":"923eea59b0961ff10b5218f5cebc54a2:17","call_digest":"`+digestOf(t, transactions.Call{Name: "pay_invoice", Arguments: json.RawMessage(args)})+`",
		"approval":{"summary":"Call pay_invoice","details_digest":"`+argumentsDigest(t, args)+`"}}`)

	// A session id of any length, agentgateway's 228 characters say, is
	// hashed to the same 32 characters: within the 128 a transaction id holds.
	headers["mcp-session-id"] = strings.Repeat("aB3-_", 45) + "xyz"
	ok = allowed(t, post(16, args))
	if got := headerValue(ok.GetHeaders(), "x-pontive-transaction-id"); got != "2ad257654a59022685446fcf18fdd214:16" {
		t.Errorf("x-pontive-transaction-id = %q", got)
	}
	headers["mcp-session-id"] = "s81Hq2"

	// The idempotency_key argument is the transaction id, before the
	// session's.
	ok = allowed(t, post(18, `{"invoice_id":"INV-0042","idempotency_key":"pay-0042"}`))
	if got := headerValue(ok.GetHeaders(), "x-pontive-transaction-id"); got != "pay-0042" {
		t.Errorf("x-pontive-transaction-id = %q", got)
	}
	// Neither, on a stateless server: a tool error, nothing asked.
	delete(headers, "mcp-session-id")
	before := f.pontive.asked()
	d := denied(t, post(19, args), http.StatusOK)
	if got, want := toolText(t, d), `The tool "pay_invoice" was not run: it has no transaction id (transaction_id_required); call again with an idempotency_key argument.`; got != want {
		t.Errorf("tool error %q", got)
	}
	// Arguments naming a member twice are refused before anything reads them.
	headers["mcp-session-id"] = "s81Hq2"
	d = denied(t, post(20, `{"invoice_id":"INV-1","invoice_id":"INV-2"}`), http.StatusOK)
	if got := toolText(t, d); !strings.HasPrefix(got, `The tool "pay_invoice" was not run: the arguments of the call to the tool "pay_invoice" cannot be digested`) {
		t.Errorf("tool error %q", got)
	}
	// An expression that cannot be evaluated: the call is not run.
	d = denied(t, post(21, `{"amount":3}`), http.StatusOK)
	if got, want := toolText(t, d), `The tool "pay_invoice" was not run: it could not be decided: the gateway could not read the call's resource.id from it.`; got != want {
		t.Errorf("tool error %q", got)
	}
	if f.pontive.asked() != before {
		t.Error("Pontive was asked about a call it should not decide")
	}
	if strings.Contains(f.logs.String(), "INV-2") {
		t.Errorf("the logs hold an argument: %s", f.logs)
	}
	// A notification, which has no id to answer, is refused over HTTP.
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", headers,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay_invoice","arguments":{}}}`)), http.StatusBadRequest)
	if errorCode(t, d) != "invalid_request" {
		t.Errorf("body %s", d.GetBody())
	}
}

// transaction_id: attempt takes a new id for each Check; an entry's own
// expression replaces the Idempotency-Key header, and one naming a header
// the call lacks gives none.
func TestTransactionIDs(t *testing.T) {
	f := newFixture(t, "verify")
	headers := f.bearer(t, delegated())
	headers["idempotency-key"] = "ignored"
	var ids []string
	for range 2 {
		ok := allowed(t, f.check(t, checkRequest("POST", "/v1/exports/exp_1", headers, "")))
		ids = append(ids, headerValue(ok.GetHeaders(), "x-pontive-transaction-id"))
	}
	if ids[0] == ids[1] || !strings.HasPrefix(ids[0], "attempt_") || len(ids[0]) != len("attempt_")+32 {
		t.Errorf("attempt ids %q", ids)
	}

	d := denied(t, f.check(t, checkRequest("POST", "/v1/notes/n_1", headers, "")), http.StatusBadRequest)
	if errorCode(t, d) != "transaction_id_required" {
		t.Errorf("body %s", d.GetBody())
	}
	headers["x-request-key"] = "note-1"
	ok := allowed(t, f.check(t, checkRequest("POST", "/v1/notes/n_12", headers, "")))
	if got := headerValue(ok.GetHeaders(), "x-pontive-transaction-id"); got != "note-1" {
		t.Errorf("x-pontive-transaction-id = %q", got)
	}
	got := f.pontive.recorded("/v1/transactions/authorize")
	last := got[len(got)-1]
	// The quantity and the summary the entry's expressions computed.
	if last["quantity"] != "4" || !reflect.DeepEqual(last["approval"], map[string]any{"summary": "Write note n_12"}) {
		t.Errorf("decision %v", last)
	}
}

// A permission alone: an action check by token on AuthZEN, with the API's
// identifier as audience and the approval context, on every call; one with
// no resource is decided on the token's organization.
func TestPermissionCheck(t *testing.T) {
	f := newFixture(t, "verify")
	token := f.is.token(t, resource, delegated())
	auth := map[string]string{"authorization": "Bearer " + token}

	ok := allowed(t, f.check(t, checkRequest("GET", "/v1/invoices/inv_9", auth, "")))
	if got := headerValue(ok.GetHeaders(), "x-pontive-decision"); got != "allowed" {
		t.Errorf("x-pontive-decision = %q", got)
	}
	if headerValue(ok.GetHeaders(), "x-pontive-transaction-id") != "" {
		t.Error("a check set a transaction id")
	}
	allowed(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(3, "get_invoice", `{"invoice_id":"inv_9"}`))))
	allowed(t, f.check(t, checkRequest("POST", "/v1/settings", auth, "")))
	got := f.pontive.recorded("/access/v1/evaluation")
	if len(got) != 3 {
		t.Fatalf("%d checks", len(got))
	}
	subject := `"subject":{"type":"token","id":"` + token + `","properties":{"audience":"` + resource + `"}}`
	sameJSON(t, got[0], `{`+subject+`,"action":{"name":"invoice_read"},"resource":{"type":"invoice","id":"inv_9"},
		"context":{"approval":{"summary":"Read invoice inv_9"}}}`)
	sameJSON(t, got[1], `{`+subject+`,"action":{"name":"invoice_read"},"resource":{"type":"invoice","id":"inv_9"},
		"context":{"approval":{"summary":"Call get_invoice","details_digest":"`+argumentsDigest(t, `{"invoice_id":"inv_9"}`)+`"}}}`)
	sameJSON(t, got[2], `{`+subject+`,"action":{"name":"settings_manage"},"resource":{"type":"org","id":"org_acme"},
		"context":{"approval":{}}}`)
	if len(f.pontive.recorded("/v1/transactions/authorize")) != 0 {
		t.Error("a permission alone made a decision")
	}

	// Refused, with the reason and the side AuthZEN names.
	for _, c := range []struct {
		context map[string]any
		text    string
	}{
		{map[string]any{"reason": "not_permitted", "refused_side": "actor"}, "the agent does not hold the permission"},
		{map[string]any{"reason": "not_permitted"}, "the caller does not hold the permission"},
		{map[string]any{"reason": "delegation_inactive"}, "the user's delegation to the agent is no longer active"},
		{map[string]any{"reason": "outside_organization"}, "the resource is outside the token's organization"},
		{nil, "the caller does not hold the permission"},
	} {
		f.pontive.answers(nil, func(map[string]any) fakeAnswer {
			return fakeAnswer{body: map[string]any{"decision": false, "context": c.context}}
		}, nil)
		d := denied(t, f.check(t, checkRequest("GET", "/v1/invoices/inv_9", auth, "")), http.StatusForbidden)
		if challenge := headerValue(d.GetHeaders(), "www-authenticate"); challenge != `Bearer error="insufficient_permission"` {
			t.Errorf("challenge %q", challenge)
		}
		if body := jsonBody(t, d); body["error"] != "insufficient_permission" || body["error_description"] != c.text {
			t.Errorf("body %s", d.GetBody())
		}
		d = denied(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(4, "get_invoice", `{"invoice_id":"inv_9"}`))), http.StatusOK)
		if got, want := toolText(t, d), `The tool "get_invoice" was not run: `+c.text+"."; got != want {
			t.Errorf("tool error %q; want %q", got, want)
		}
	}

	// A token without an organization or an instance has nothing to decide
	// a permission with no resource on.
	d := denied(t, f.check(t, checkRequest("POST", "/v1/settings", f.bearer(t, nil), "")), http.StatusForbidden)
	if errorCode(t, d) != "insufficient_permission" {
		t.Errorf("body %s", d.GetBody())
	}

	// Pontive unreachable: authorization unavailable, never let through.
	f.pontive.srv.Close()
	d = denied(t, f.check(t, checkRequest("GET", "/v1/invoices/inv_9", auth, "")), http.StatusServiceUnavailable)
	if errorCode(t, d) != "authorization_unavailable" {
		t.Errorf("body %s", d.GetBody())
	}
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(5, "get_invoice", `{"invoice_id":"inv_9"}`))), http.StatusOK)
	if got := toolText(t, d); got != `The tool "get_invoice" was not run: Pontive could not authorize it right now (authorization_unavailable).` {
		t.Errorf("tool error %q", got)
	}
	if !strings.Contains(f.logs.String(), `"level":"ERROR"`) {
		t.Errorf("logs: %s", f.logs)
	}
}

// The approval answers of an action check: 403 with the approval's id,
// URL and Retry-After on a route; on MCP a tool error naming the URL.
func TestPermissionApproval(t *testing.T) {
	f := newFixture(t, "verify")
	auth := f.bearer(t, delegated())
	url := "https://acme.auth.us.pontive.app/approve?approval_request=apr_1"
	f.pontive.answers(nil, func(map[string]any) fakeAnswer {
		return fakeAnswer{body: map[string]any{"decision": false, "context": map[string]any{
			"reason":           "approval_required",
			"approval_request": map[string]any{"id": "apr_1", "status": "pending", "url": url, "retry_after": 30},
		}}}
	}, nil)
	d := denied(t, f.check(t, checkRequest("GET", "/v1/invoices/inv_9", auth, "")), http.StatusForbidden)
	if headerValue(d.GetHeaders(), "retry-after") != "30" {
		t.Errorf("headers %v", d.GetHeaders())
	}
	e := jsonBody(t, d)["error"].(map[string]any)
	if e["code"] != "approval_required" || e["approval_request_id"] != "apr_1" || e["approval_url"] != url || e["retry_after"] != float64(30) {
		t.Errorf("body %s", d.GetBody())
	}
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(6, "get_invoice", `{"invoice_id":"inv_9"}`))), http.StatusOK)
	if got, want := toolText(t, d), "This call needs a person's approval. Ask them to open "+url+" and approve it, then make the same call again."; got != want {
		t.Errorf("tool error %q", got)
	}
	// Pontive refusing the token it verified here: 401, on MCP too (D8).
	f.pontive.answers(nil, func(map[string]any) fakeAnswer {
		return apiError(http.StatusBadRequest, "validation_error", "invalid_token", "the token is revoked")
	}, nil)
	denied(t, f.check(t, checkRequest("GET", "/v1/invoices/inv_9", auth, "")), http.StatusUnauthorized)
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(7, "get_invoice", `{"invoice_id":"inv_9"}`))), http.StatusUnauthorized)
	if !strings.Contains(headerValue(d.GetHeaders(), "www-authenticate"), `error="invalid_token"`) {
		t.Errorf("headers %v", d.GetHeaders())
	}
}

// Each refusal of a decision, §6.4's rows: on a route the SDK's status,
// headers and body; on MCP a 200 tool error in the SDK's words, but for a
// 401.
func TestDecisionRefusals(t *testing.T) {
	url := "https://acme.auth.us.pontive.app/approve?approval_request=apr_2"
	actorLimit := map[string]any{
		"target": map[string]any{"type": "actor_type", "actor_type": "agent"}, "allowance": "500", "used": "496",
		"measure": map[string]any{"feature": "ai_credits"},
	}
	cases := []struct {
		name    string
		answer  func(body map[string]any) fakeAnswer
		status  int
		code    string
		headers map[string]string
		// text is the tool error's; "" when MCP gets the HTTP answer too.
		text string
		// refusedBy and reason are the Check's metric labels.
		refusedBy, reason string
	}{
		{
			name: "not_permitted, by the actor",
			answer: func(body map[string]any) fakeAnswer {
				return fakeAnswer{body: refusedDecision(body, "authorization", "not_permitted", map[string]any{"allowed": false, "reason": "not_permitted", "refused_side": "actor"}, nil)}
			},
			status: 403, code: "insufficient_permission", headers: map[string]string{"www-authenticate": `Bearer error="insufficient_permission"`},
			text:      `The tool "pay_invoice" was not run: the agent does not hold the permission.`,
			refusedBy: "authorization", reason: "not_permitted",
		},
		{
			name: "delegation_inactive",
			answer: func(body map[string]any) fakeAnswer {
				return fakeAnswer{body: refusedDecision(body, "authorization", "delegation_inactive", map[string]any{"allowed": false, "reason": "delegation_inactive"}, nil)}
			},
			status: 403, code: "insufficient_permission",
			text:      `The tool "pay_invoice" was not run: the user's delegation to the agent is no longer active.`,
			refusedBy: "authorization", reason: "delegation_inactive",
		},
		{
			name: "approval_required",
			answer: func(body map[string]any) fakeAnswer {
				return fakeAnswer{body: refusedDecision(body, "approval", "approval_required", map[string]any{
					"allowed": false, "reason": "approval_required",
					"approval_request": map[string]any{"id": "apr_2", "status": "pending", "url": url, "retry_after": 30}, "retry_after": 30,
				}, map[string]any{"object": "entitlement_check", "allowed": true, "on_unavailable": "allow"})}
			},
			status: 403, code: "approval_required", headers: map[string]string{"retry-after": "30"},
			text:      "This call needs a person's approval. Ask them to open " + url + " and approve it, then make the same call again.",
			refusedBy: "approval", reason: "approval_required",
		},
		{
			name: "approval_denied",
			answer: func(body map[string]any) fakeAnswer {
				return fakeAnswer{body: refusedDecision(body, "approval", "approval_denied", map[string]any{"allowed": false, "reason": "approval_denied"}, nil)}
			},
			status: 403, code: "approval_denied",
			text:      "This call was denied by its approver. Making it again asks for a new approval.",
			refusedBy: "approval", reason: "approval_denied",
		},
		{
			name: "an actor limit",
			answer: func(body map[string]any) fakeAnswer {
				return fakeAnswer{body: refusedDecision(body, "entitlement", "actor_limit_reached", map[string]any{"allowed": true},
					map[string]any{"object": "entitlement_consumption", "allowed": false, "reason": "actor_limit_reached", "limit": actorLimit, "on_unavailable": "allow"})}
			},
			status: 402, code: "actor_limit_reached",
			text:      `The tool "pay_invoice" was not run: limit reached for this agent (496 of 500 ai_credits).`,
			refusedBy: "entitlement", reason: "actor_limit_reached",
		},
		{
			name: "the payer's allowance",
			answer: func(body map[string]any) fakeAnswer {
				return fakeAnswer{body: refusedDecision(body, "entitlement", "allowance_exhausted", map[string]any{"allowed": true},
					map[string]any{"object": "entitlement_consumption", "allowed": false, "reason": "allowance_exhausted",
						"limit": map[string]any{"allowance": "500", "used": "500", "remaining": "0"}, "on_unavailable": "allow"})}
			},
			status: 402, code: "allowance_exhausted",
			text:      `The tool "pay_invoice" was not run: allowance used up (500 of 500 ai_credits).`,
			refusedBy: "entitlement", reason: "allowance_exhausted",
		},
		{
			name:   "consume_busy past the retries",
			answer: func(map[string]any) fakeAnswer { return busy("30") },
			status: 429, code: "consume_busy", headers: map[string]string{"retry-after": "30"},
			text:   `The tool "pay_invoice" was not run: Pontive is busy (consume_busy); make the same call again shortly.`,
			reason: "consume_busy",
		},
		{
			name: "idempotency_key_reused",
			answer: func(map[string]any) fakeAnswer {
				return apiError(422, "validation_error", "idempotency_key_reused", "the transaction id was decided for another call")
			},
			status: 422, code: "idempotency_key_reused",
			text:   `The tool "pay_invoice" was not run: its idempotency key was already used for a different call (idempotency_key_reused); call again with a new key.`,
			reason: "idempotency_key_reused",
		},
		{
			name: "idempotency_key_exhausted",
			answer: func(map[string]any) fakeAnswer {
				return apiError(422, "validation_error", "idempotency_key_exhausted", "the transaction id cannot be replayed again")
			},
			status: 422, code: "idempotency_key_exhausted",
			text:   `The tool "pay_invoice" was not run: its idempotency key can no longer be replayed (idempotency_key_exhausted); call again with a new key.`,
			reason: "idempotency_key_exhausted",
		},
		{
			name: "customer_unresolved",
			answer: func(map[string]any) fakeAnswer {
				return apiError(422, "validation_error", "customer_unresolved", "no Customer for org_acme")
			},
			status: 422, code: "customer_unresolved",
			text:   `The tool "pay_invoice" was not run: no billing account pays for this caller (customer_unresolved).`,
			reason: "customer_unresolved",
		},
		{
			name: "authorization_unavailable",
			answer: func(map[string]any) fakeAnswer {
				return apiError(503, "internal_error", "authorization_unavailable", "identity did not answer")
			},
			status: 503, code: "authorization_unavailable",
			text:   `The tool "pay_invoice" was not run: Pontive could not authorize it right now (authorization_unavailable).`,
			reason: "authorization_unavailable",
		},
		{
			name: "entitlement_unavailable, the feature never seen",
			answer: func(map[string]any) fakeAnswer {
				return entitlementUnavailable()
			},
			status: 503, code: "entitlement_unavailable",
			text:   `The tool "pay_invoice" was not run: Pontive could not reach billing to pay for it (entitlement_unavailable).`,
			reason: "entitlement_unavailable",
		},
		{
			name:   "a failure the decision route does not name",
			answer: func(map[string]any) fakeAnswer { return fakeAnswer{status: 502, body: "bad gateway"} },
			status: 503, code: "authorization_unavailable",
			text:   `The tool "pay_invoice" was not run: Pontive could not authorize it right now (authorization_unavailable).`,
			reason: "authorization_unavailable",
		},
		{
			name: "the decision key refused",
			answer: func(map[string]any) fakeAnswer {
				return apiError(403, "authorization_error", "permission_denied", "the key lacks sys:billing:check")
			},
			status: 503, code: "authorization_unavailable",
			text:   `The tool "pay_invoice" was not run: Pontive could not authorize it right now (authorization_unavailable).`,
			reason: "authorization_unavailable",
		},
		{
			name: "a request Pontive finds malformed",
			answer: func(map[string]any) fakeAnswer {
				return apiError(400, "validation_error", "feature_unknown", "no feature ai_credits")
			},
			status: 500, code: "internal_error",
			text:   `The tool "pay_invoice" was not run: it could not be decided.`,
			reason: "internal",
		},
		{
			name: "Pontive refuses the token",
			answer: func(map[string]any) fakeAnswer {
				return apiError(401, "authentication_error", "invalid_token", "the token is revoked")
			},
			status: 401, code: "invalid_token", headers: map[string]string{"www-authenticate": `Bearer error="invalid_token"`},
			reason: "invalid_token",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := newObserved(t, "verify")
			o.pontive.answers(c.answer, nil, nil)
			headers := o.bearer(t, delegated())
			headers["idempotency-key"] = "k1"
			headers["mcp-session-id"] = "s1"

			d := denied(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")), c.status)
			if got := errorCode(t, d); got != c.code {
				t.Errorf("code %q; want %q: %s", got, c.code, d.GetBody())
			}
			for name, value := range c.headers {
				if got := headerValue(d.GetHeaders(), name); got != value {
					t.Errorf("%s %q; want %q", name, got, value)
				}
			}
			if c.code == "actor_limit_reached" || c.code == "allowance_exhausted" {
				if _, ok := jsonBody(t, d)["error"].(map[string]any)["limit"].(map[string]any); !ok {
					t.Errorf("no limit: %s", d.GetBody())
				}
			}

			mcp := o.check(t, checkRequest("POST", "/mcp", headers, toolCall(9, "pay_invoice", `{"invoice_id":"INV-9"}`)))
			if c.text == "" {
				denied(t, mcp, c.status)
			} else if got := toolText(t, denied(t, mcp, http.StatusOK)); got != c.text {
				t.Errorf("tool error\n%s\nwant\n%s", got, c.text)
			}

			outcome := observe.OutcomeRefused
			if c.status >= 500 {
				outcome = observe.OutcomeError
			}
			labels := map[string]string{"outcome": outcome, "reason": c.reason, "refused_by": c.refusedBy}
			if got := o.value(t, "tollgate_checks_total", labels); got != 2 {
				t.Errorf("tollgate_checks_total%v = %v; want 2", labels, got)
			}
		})
	}
}

func busy(retryAfter string) fakeAnswer {
	a := apiError(http.StatusTooManyRequests, "rate_limit_error", "consume_busy", "consume_busy: retry with the same transaction_id")
	a.header = map[string]string{"Retry-After": retryAfter}
	return a
}

// entitlementUnavailable is the decision route's 503 when billing did not
// answer after authorization allowed.
func entitlementUnavailable() fakeAnswer {
	a := apiError(http.StatusServiceUnavailable, "internal_error", "entitlement_unavailable", "billing did not answer")
	a.body.(map[string]any)["error"].(map[string]any)["details"] = []any{map[string]any{"field": "authorization.allowed", "message": "true"}}
	return a
}

// consume_busy is retried with the same request while the gateway's
// deadline allows, then answered 429.
func TestConsumeBusy(t *testing.T) {
	f := newFixture(t, "verify")
	headers := f.bearer(t, delegated())
	headers["idempotency-key"] = "k1"
	n := 0
	f.pontive.answers(func(body map[string]any) fakeAnswer {
		n++
		if n == 1 {
			return busy("0")
		}
		return fakeAnswer{body: allowedDecision(body, false)}
	}, nil, nil)
	allowed(t, f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")))
	got := f.pontive.recorded("/v1/transactions/authorize")
	if len(got) != 2 || !reflect.DeepEqual(got[0], got[1]) {
		t.Errorf("decisions %v", got)
	}

	// A Retry-After past the gateway's deadline is not waited for.
	f.pontive.answers(func(map[string]any) fakeAnswer { return busy("2") }, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	resp, err := f.srv.Check(ctx, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, ""))
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("took %v", took)
	}
	d := denied(t, resp, http.StatusTooManyRequests)
	if headerValue(d.GetHeaders(), "retry-after") != "2" {
		t.Errorf("headers %v", d.GetHeaders())
	}
}

// timedCheck is a Check with no deadline, as agentgateway sends it, and how
// long it took.
func timedCheck(t *testing.T, f *fixture, req *authv3.CheckRequest) (*authv3.CheckResponse, time.Duration) {
	t.Helper()
	start := time.Now()
	resp, err := f.srv.Check(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp, time.Since(start)
}

// A Check the gateway sends no deadline with, as agentgateway sends none,
// is answered within the decision timeout, the gateway's own (D12): a
// consume_busy Retry-After that would end past it is not waited for but
// answered, 429 with the Retry-After, and no retry is sent once it is.
func TestNoDeadline(t *testing.T) {
	f := newFixture(t, "verify")
	headers := f.bearer(t, delegated())
	headers["idempotency-key"] = "k1"
	headers["mcp-session-id"] = "s1"
	f.pontive.answers(func(map[string]any) fakeAnswer { return busy("5") }, nil, nil)

	resp, took := timedCheck(t, f, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, ""))
	d := denied(t, resp, http.StatusTooManyRequests)
	if errorCode(t, d) != "consume_busy" || headerValue(d.GetHeaders(), "retry-after") != "5" {
		t.Errorf("answer %v %s", d.GetHeaders(), d.GetBody())
	}
	if took >= DefaultDecisionTimeout-answerMargin {
		t.Errorf("answered in %v; want within %v", took, DefaultDecisionTimeout-answerMargin)
	}
	resp, took = timedCheck(t, f, checkRequest("POST", "/mcp", headers, toolCall(1, "pay_invoice", `{"invoice_id":"INV-1"}`)))
	if got, want := toolText(t, denied(t, resp, http.StatusOK)), `The tool "pay_invoice" was not run: Pontive is busy (consume_busy); make the same call again shortly.`; got != want {
		t.Errorf("tool error %q", got)
	}
	if took >= DefaultDecisionTimeout-answerMargin {
		t.Errorf("answered in %v", took)
	}
	if n := len(f.pontive.recorded("/v1/transactions/authorize")); n != 2 {
		t.Errorf("%d decisions; want one per Check, no retry", n)
	}
}

// A retry starts only when its wait and an attempt both end before the
// deadline; then the busy answer is the gateway's, and nothing is still
// being sent to Pontive after it.
func TestBusyRetriesEndInTime(t *testing.T) {
	is := newIssuer(t)
	timeout := 1500 * time.Millisecond
	f := newFixtureFor(t, is, fmt.Sprintf(testMap, is.url, "verify"), &Options{DecisionTimeout: timeout})
	headers := f.bearer(t, delegated())
	headers["idempotency-key"] = "k1"
	f.pontive.answers(func(map[string]any) fakeAnswer { return busy("1") }, nil, nil)

	resp, took := timedCheck(t, f, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, ""))
	d := denied(t, resp, http.StatusTooManyRequests)
	if headerValue(d.GetHeaders(), "retry-after") != "1" {
		t.Errorf("headers %v", d.GetHeaders())
	}
	// Asked at once, then after a second; a second wait would end past the
	// deadline, so it was answered then.
	if took < time.Second || took >= timeout-answerMargin {
		t.Errorf("answered in %v; want after the one retry, within %v", took, timeout-answerMargin)
	}
	if n := len(f.pontive.recorded("/v1/transactions/authorize")); n != 2 {
		t.Errorf("%d decisions; want 2", n)
	}
	time.Sleep(1200 * time.Millisecond)
	if n := len(f.pontive.recorded("/v1/transactions/authorize")); n != 2 {
		t.Errorf("%d decisions after the answer; want 2", n)
	}

	// A retry the deadline cuts short is answered as the busy answer before
	// it, not as Pontive unavailable.
	n := 0
	f.pontive.answers(func(body map[string]any) fakeAnswer {
		n++
		if n == 1 {
			return busy("0")
		}
		time.Sleep(timeout)
		return fakeAnswer{body: allowedDecision(body, false)}
	}, nil, nil)
	resp, took = timedCheck(t, f, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, ""))
	if errorCode(t, denied(t, resp, http.StatusTooManyRequests)) != "consume_busy" {
		t.Errorf("answer %s", resp.GetDeniedResponse().GetBody())
	}
	if took >= timeout {
		t.Errorf("answered in %v", took)
	}
}

// With no deadline from the gateway, a Pontive that does not answer is
// answered as unavailable within the decision timeout: the decision and the
// action check on AuthZEN alike (D12).
func TestNoDeadlineSlowPontive(t *testing.T) {
	is := newIssuer(t)
	timeout := 400 * time.Millisecond
	f := newFixtureFor(t, is, fmt.Sprintf(testMap, is.url, "verify"), &Options{DecisionTimeout: timeout})
	slow := func(body map[string]any) fakeAnswer {
		time.Sleep(2 * timeout)
		return fakeAnswer{body: allowedDecision(body, false)}
	}
	f.pontive.answers(slow, func(map[string]any) fakeAnswer {
		time.Sleep(2 * timeout)
		return fakeAnswer{body: map[string]any{"decision": true}}
	}, nil)
	headers := f.bearer(t, delegated())
	headers["idempotency-key"] = "k1"
	headers["mcp-session-id"] = "s1"
	for _, c := range []struct {
		name string
		req  *authv3.CheckRequest
	}{
		{"a decision on a route", checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")},
		{"an action check on a route", checkRequest("GET", "/v1/invoices/inv_9", headers, "")},
		{"a decision on MCP", checkRequest("POST", "/mcp", headers, toolCall(1, "pay_invoice", `{"invoice_id":"INV-1"}`))},
		{"an action check on MCP", checkRequest("POST", "/mcp", headers, toolCall(2, "get_invoice", `{"invoice_id":"INV-1"}`))},
	} {
		resp, took := timedCheck(t, f, c.req)
		if took >= timeout {
			t.Errorf("%s: answered in %v; want within %v", c.name, took, timeout)
		}
		d := resp.GetDeniedResponse()
		if d == nil {
			t.Errorf("%s: allowed", c.name)
			continue
		}
		if !strings.Contains(d.GetBody(), "authorization_unavailable") {
			t.Errorf("%s: answer %d %s", c.name, d.GetStatus().GetCode(), d.GetBody())
		}
	}
}

// Billing unreachable after authorization allowed (D12): a feature last
// seen on_unavailable allow for the payer lets the call through, and its
// usage is written once billing answers, counted by LateWritesPending and
// flushed by Drain; one never seen for the payer is refused.
func TestLateWrites(t *testing.T) {
	o := newObserved(t, "verify")
	headers := o.bearer(t, delegated())
	headers["idempotency-key"] = "k1"
	// Seen: the payer's feature answers on_unavailable allow.
	allowed(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")))

	consumes := 0
	o.pontive.answers(func(map[string]any) fakeAnswer { return entitlementUnavailable() }, nil, func(map[string]any) fakeAnswer {
		consumes++
		if consumes == 1 {
			return apiError(http.StatusServiceUnavailable, "internal_error", "unavailable", "billing is down")
		}
		return fakeAnswer{body: map[string]any{"object": "entitlement_consumption", "allowed": true, "replayed": false}}
	})
	headers["idempotency-key"] = "k2"
	ok := allowed(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_2/pay", headers, "")))
	if got := headerValue(ok.GetHeaders(), "x-pontive-decision"); got != "allowed" {
		t.Errorf("x-pontive-decision = %q", got)
	}
	if !strings.Contains(o.logs.String(), "billing did not answer") {
		t.Errorf("logs: %s", o.logs)
	}

	// Never seen for this payer: refused.
	other := o.bearer(t, map[string]any{"scope": "invoices:pay", "org_id": "org_new"})
	other["idempotency-key"] = "k3"
	d := denied(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_3/pay", other, "")), http.StatusServiceUnavailable)
	if errorCode(t, d) != "entitlement_unavailable" {
		t.Errorf("body %s", d.GetBody())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := o.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := o.value(t, "tollgate_late_writes_pending", nil); got != 0 {
		t.Errorf("late writes pending %v", got)
	}
	got := o.pontive.recorded("/v1/entitlements/consume")
	if len(got) != 2 {
		t.Fatalf("%d consumes", len(got))
	}
	call := digestOf(t, transactions.Call{Name: "POST /v1/invoices/{id}/pay", Arguments: map[string]any{"path": map[string]string{"id": "inv_2"}, "query": map[string][]string{}}})
	sameJSON(t, got[1], `{"subject":{"type":"organization","id":"org_acme"},"feature":"ai_credits","transaction_id":"k2",
		"actor":{"type":"agent","id":"agt_research","instance":"pod-7f3"},"on_behalf_of":{"type":"user","id":"user_alice"},
		"record_only":true,"call_digest":"`+call+`"}`)
}

// LateWritesPending counts the late writes held, and a drain that runs out
// of time gives up those left, each logged.
func TestLateWritesGivenUp(t *testing.T) {
	o := newObserved(t, "verify")
	headers := o.bearer(t, delegated())
	headers["idempotency-key"] = "k1"
	allowed(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")))
	o.pontive.answers(func(map[string]any) fakeAnswer { return entitlementUnavailable() }, nil, func(map[string]any) fakeAnswer {
		return apiError(http.StatusServiceUnavailable, "internal_error", "unavailable", "billing is down")
	})
	for i := range 2 {
		headers["idempotency-key"] = fmt.Sprintf("late-%d", i)
		allowed(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_2/pay", headers, "")))
	}
	if got := o.value(t, "tollgate_late_writes_pending", nil); got != 2 {
		t.Errorf("late writes pending %v; want 2", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := o.srv.Drain(ctx); err == nil {
		t.Fatal("a drain that ran out of time succeeded")
	}
	if got := o.value(t, "tollgate_late_writes_pending", nil); got != 0 {
		t.Errorf("late writes pending %v", got)
	}
	if n := strings.Count(o.logs.String(), "a late write was given up"); n != 2 {
		t.Errorf("%d given up: %s", n, o.logs)
	}
}

// The approval gate of an unmapped tool reached through an approval scope:
// one action check on the API, with the arguments' digest (51 §10.2).
func TestApprovalGate(t *testing.T) {
	is := newIssuer(t)
	f := newFixtureFor(t, is, fmt.Sprintf("version: 1\nresource: %s\nissuers: [%s]\napi_id: api_files\nmcp:\n  path: /mcp\n", resource, is.url), nil)
	f.pontive.apiID, f.pontive.identifier = "api_files", resource
	f.pontive.scopes = []map[string]any{{"key": "files:read", "origin": "tool_import", "tools": []map[string]any{{"name": "read_file", "title": "Read a file"}}}}
	token := f.is.token(t, resource, map[string]any{"approval_scopes": "files:read"})
	auth := map[string]string{"authorization": "Bearer " + token}

	ok := allowed(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(1, "read_file", `{"path":"a"}`))))
	if got := headerValue(ok.GetHeaders(), "x-pontive-decision"); got != "allowed" {
		t.Errorf("x-pontive-decision = %q", got)
	}
	got := f.pontive.recorded("/access/v1/evaluation")
	if len(got) != 1 {
		t.Fatalf("%d checks", len(got))
	}
	sameJSON(t, got[0], `{"subject":{"type":"token","id":"`+token+`","properties":{"audience":"`+resource+`"}},
		"action":{"name":"files:read"},"resource":{"type":"sys_api","id":"api_files"},
		"context":{"approval":{"summary":"Call Read a file","details_digest":"`+argumentsDigest(t, `{"path":"a"}`)+`"},"tool":"read_file"}}`)

	url := "https://acme.auth.us.pontive.app/approve?approval_request=apr_3"
	f.pontive.answers(nil, func(map[string]any) fakeAnswer {
		return fakeAnswer{body: map[string]any{"decision": false, "context": map[string]any{
			"reason": "approval_required", "approval_request": map[string]any{"id": "apr_3", "status": "pending", "url": url},
		}}}
	}, nil)
	d := denied(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(2, "read_file", `{"path":"a"}`))), http.StatusOK)
	if got := toolText(t, d); !strings.Contains(got, "The call to read_file needs a person's approval. Ask them to open "+url) {
		t.Errorf("tool error %q", got)
	}
	// In a batch, over HTTP: 403 with the approval.
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", auth, "["+toolCall(3, "read_file", `{"path":"a"}`)+"]")), http.StatusForbidden)
	if errorCode(t, d) != "approval_required" {
		t.Errorf("body %s", d.GetBody())
	}
	// Pontive refusing the call outright.
	f.pontive.answers(nil, func(map[string]any) fakeAnswer {
		return fakeAnswer{body: map[string]any{"decision": false, "context": map[string]any{"reason": "not_permitted"}}}
	}, nil)
	d = denied(t, f.check(t, checkRequest("POST", "/mcp", auth, toolCall(4, "read_file", `{"path":"a"}`))), http.StatusOK)
	if got := toolText(t, d); got != `The tool "read_file" was not run: Pontive refused the call to the tool "read_file".` {
		t.Errorf("tool error %q", got)
	}
}

// errorTextMarks are what an error chain's text, or Pontive's own words to
// Tollgate, would show in an answer: Go package prefixes, a request field's
// Go name, the decoders' words, and the stand-in's error messages.
var errorTextMarks = []string{
	"decisions:", "invalid request:", "pontive:", "approval:", "resourceserver:", "authz:", "management:",
	"TransactionID", "canonical JSON", "invalid URL escape", "duplicate member",
	"the token is revoked", "no feature", "the key lacks", "did not answer", "no Customer",
}

// noErrorText fails when an answer's body carries an error chain's text.
func noErrorText(t *testing.T, name string, resp *authv3.CheckResponse) {
	t.Helper()
	d := resp.GetDeniedResponse()
	if d == nil {
		t.Errorf("%s: allowed", name)
		return
	}
	for _, mark := range errorTextMarks {
		if strings.Contains(d.GetBody(), mark) {
			t.Errorf("%s: the answer holds %q: %s", name, mark, d.GetBody())
		}
	}
}

// No refusal tells the client an error chain's text: what the caller can
// fix is said in words of its own, the rest as the SDK says it (D8).
func TestRefusalsHoldNoErrorText(t *testing.T) {
	f := newFixture(t, "verify")
	headers := f.bearer(t, delegated())
	long := strings.Repeat("k", 129)
	with := func(name, value string) map[string]string {
		h := maps.Clone(headers)
		h[name] = value
		return h
	}
	tool := func(id int, args string) *authv3.CheckRequest {
		return checkRequest("POST", "/mcp", headers, toolCall(id, "pay_invoice", args))
	}
	cases := []struct {
		name string
		req  *authv3.CheckRequest
		// status is the answer's; text the tool error's or the HTTP body's
		// error message, when the case names one.
		status int
		text   string
	}{
		{
			name: "a transaction id too long, on a route", status: http.StatusBadRequest,
			req:  checkRequest("POST", "/v1/invoices/inv_1/pay", with("idempotency-key", long), ""),
			text: "the call's transaction id is invalid; send the call again with an Idempotency-Key header of 1 to 128 printable ASCII characters",
		},
		{
			name: "a transaction id not ASCII, on a route", status: http.StatusBadRequest,
			req:  checkRequest("POST", "/v1/invoices/inv_1/pay", with("idempotency-key", "pay-é"), ""),
			text: "the call's transaction id is invalid; send the call again with an Idempotency-Key header of 1 to 128 printable ASCII characters",
		},
		{
			name: "a transaction id the map reads, too long", status: http.StatusBadRequest,
			req:  checkRequest("POST", "/v1/notes/n_1", with("x-request-key", long), ""),
			text: "the call's transaction id, as the gateway reads it from the call, is not 1 to 128 printable ASCII characters",
		},
		{
			name: "a query that does not decode", status: http.StatusBadRequest,
			req:  checkRequest("POST", "/v1/invoices/inv_1/pay?a=%zz", with("idempotency-key", "k1"), ""),
			text: "the call's query string does not decode",
		},
		{
			name: "a path that does not decode", status: http.StatusBadRequest,
			req: checkRequest("GET", "/v1/%zz", headers, ""),
		},
		{
			name: "an idempotency_key too long, on MCP", status: http.StatusOK,
			req:  tool(1, `{"invoice_id":"INV-1","idempotency_key":"`+long+`"}`),
			text: `The tool "pay_invoice" was not run: it could not be decided: the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters.`,
		},
		{
			name: "an expression that cannot be evaluated, on MCP", status: http.StatusOK,
			req:  tool(2, `{"amount":3,"idempotency_key":"k2"}`),
			text: `The tool "pay_invoice" was not run: it could not be decided: the gateway could not read the call's resource.id from it.`,
		},
		{
			name: "arguments that name a member twice, on MCP", status: http.StatusOK,
			req: tool(3, `{"invoice_id":"INV-1","invoice_id":"INV-2","idempotency_key":"k3"}`),
			text: `The tool "pay_invoice" was not run: the arguments of the call to the tool "pay_invoice" cannot be digested: ` +
				`a member is named twice, a number is out of range, or a string is not UTF-8.`,
		},
		{
			name: "a notification with a transaction id too long, on MCP", status: http.StatusBadRequest,
			req: checkRequest("POST", "/mcp", headers,
				`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay_invoice","arguments":{"invoice_id":"INV-1","idempotency_key":"`+long+`"}}}`),
			text: "the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable ASCII characters",
		},
	}
	for _, c := range cases {
		resp := f.check(t, c.req)
		noErrorText(t, c.name, resp)
		d := denied(t, resp, c.status)
		if c.text == "" {
			continue
		}
		got := ""
		if c.status == http.StatusOK {
			got = toolText(t, d)
		} else if e, ok := jsonBody(t, d)["error"].(map[string]any); ok {
			got, _ = e["message"].(string)
			if e["code"] != "invalid_request" {
				t.Errorf("%s: code %v", c.name, e["code"])
			}
		}
		if got != c.text {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, got, c.text)
		}
	}
	if n := f.pontive.asked(); n != 0 {
		t.Errorf("Pontive was asked %d times about calls that cannot be decided", n)
	}
	if strings.Contains(f.logs.String(), "INV-2") {
		t.Errorf("the logs hold an argument: %s", f.logs)
	}

	// Pontive's own words to Tollgate are not passed on either.
	headers["idempotency-key"], headers["mcp-session-id"] = "k4", "s1"
	for _, answer := range []fakeAnswer{
		apiError(http.StatusUnauthorized, "authentication_error", "invalid_token", "the token is revoked"),
		apiError(http.StatusBadRequest, "validation_error", "invalid_request", "the transaction id is invalid"),
		apiError(http.StatusBadRequest, "validation_error", "feature_unknown", "no feature ai_credits"),
		apiError(http.StatusForbidden, "authorization_error", "permission_denied", "the key lacks sys:billing:check"),
		apiError(http.StatusUnprocessableEntity, "validation_error", "customer_unresolved", "no Customer for org_acme"),
		apiError(http.StatusServiceUnavailable, "internal_error", "authorization_unavailable", "identity did not answer"),
		apiError(http.StatusServiceUnavailable, "internal_error", "entitlement_unavailable", "billing did not answer"),
	} {
		f.pontive.answers(func(map[string]any) fakeAnswer { return answer }, func(map[string]any) fakeAnswer { return answer }, nil)
		name := fmt.Sprintf("Pontive's %d %v", answer.status, answer.body)
		noErrorText(t, name+", a decision on a route", f.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", headers, "")))
		noErrorText(t, name+", a decision on MCP", f.check(t, tool(5, `{"invoice_id":"INV-1"}`)))
		noErrorText(t, name+", an action check on a route", f.check(t, checkRequest("GET", "/v1/invoices/inv_9", headers, "")))
		noErrorText(t, name+", an action check on MCP", f.check(t, checkRequest("POST", "/mcp", headers, toolCall(6, "get_invoice", `{"invoice_id":"INV-1"}`))))
	}
}

// An error found reading a call, a CEL evaluation's or a decoder's, may
// quote what the caller sent: no answer carries its text, on a route, on
// MCP or to a notification, whatever wraps it. The caller is told what to
// change in Tollgate's words, or the SDK's (D8).
func TestHostileInnerErrorsNeverAnswered(t *testing.T) {
	const hostile = "HOSTILE<b>x</b>"
	is := newIssuer(t)
	f := newFixtureFor(t, is, fmt.Sprintf(`version: 1
resource: %s
issuers: [%s]
scopes:
  - key: invoices:pay
    tools: [{name: pay_invoice}]
mcp:
  path: /mcp
  tools:
    pay_invoice:
      permission: invoice_pay
      resource: { type: invoice, id: 'mcp.tool.arguments.ids[mcp.tool.arguments.pick]' }
      feature: ai_credits
      quantity: mcp.tool.arguments.amount
routes:
  - match: { method: POST, path: "/v1/invoices/{id}/pay" }
    scopes: [invoices:pay]
    permission: invoice_pay
    resource: { type: invoice, id: route.id }
    feature: ai_credits
    quantity: request.headers["x-amount"]
`, resource, is.url), nil)
	headers := f.bearer(t, delegated())
	headers["mcp-session-id"], headers["idempotency-key"] = "s1", "k1"
	with := func(name, value string) map[string]string {
		h := maps.Clone(headers)
		h[name] = value
		return h
	}
	// Each evaluation error below quotes the hostile value: CEL's "no such
	// key: …", and the quantity's `produced "…", not a decimal above zero`.
	badID := `{"ids":{"a":"INV-1"},"pick":"` + hostile + `"}`
	badAmount := `{"ids":{"a":"INV-1"},"pick":"a","amount":"` + hostile + `"}`
	notification := func(args string) *authv3.CheckRequest {
		return checkRequest("POST", "/mcp", headers, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay_invoice","arguments":`+args+`}}`)
	}
	cases := []struct {
		name   string
		req    *authv3.CheckRequest
		status int
		text   string
		// logged is whether the log may hold the inner error: a decoder's
		// quotes no more than the escape it refused; an evaluation's is
		// never logged, since it may quote any value the expression read.
		logged bool
	}{
		{
			name: "a resource.id CEL cannot read, on MCP", status: http.StatusOK,
			req:  checkRequest("POST", "/mcp", headers, toolCall(1, "pay_invoice", badID)),
			text: `The tool "pay_invoice" was not run: it could not be decided: the gateway could not read the call's resource.id from it.`,
		},
		{
			name: "a quantity that is no decimal, on MCP", status: http.StatusOK,
			req:  checkRequest("POST", "/mcp", headers, toolCall(2, "pay_invoice", badAmount)),
			text: `The tool "pay_invoice" was not run: it could not be decided: the gateway could not read the call's quantity from it.`,
		},
		{
			name: "a resource.id CEL cannot read, in a notification", status: http.StatusBadRequest,
			req:  notification(badID),
			text: "the gateway could not read the call's resource.id from it",
		},
		{
			name: "a quantity that is no decimal, in a notification", status: http.StatusBadRequest,
			req:  notification(badAmount),
			text: "the gateway could not read the call's quantity from it",
		},
		{
			name: "a quantity that is no decimal, on a route", status: http.StatusBadRequest,
			req:  checkRequest("POST", "/v1/invoices/inv_1/pay", with("x-amount", hostile), ""),
			text: "the gateway could not read the call's quantity from it",
		},
		{
			name: "a query that does not decode, on a route", status: http.StatusBadRequest,
			req:  checkRequest("POST", "/v1/invoices/inv_1/pay?q=%zq&"+hostile, with("x-amount", "1"), ""),
			text: "the call's query string does not decode", logged: true,
		},
	}
	marks := []string{"HOSTILE", "%zq", "no such key", "not a decimal", "invalid URL escape", "mcp.tool.arguments", "request.headers"}
	for _, c := range cases {
		d := denied(t, f.check(t, c.req), c.status)
		for _, mark := range marks {
			if strings.Contains(d.GetBody(), mark) {
				t.Errorf("%s: the answer holds %q: %s", c.name, mark, d.GetBody())
			}
		}
		got := ""
		if c.status == http.StatusOK {
			got = toolText(t, d)
		} else {
			e, _ := jsonBody(t, d)["error"].(map[string]any)
			if e["code"] != "invalid_request" {
				t.Errorf("%s: %s", c.name, d.GetBody())
			}
			got, _ = e["message"].(string)
		}
		if got != c.text {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, got, c.text)
		}
		if !c.logged && strings.Contains(f.logs.String(), "HOSTILE") {
			t.Errorf("%s: the log holds the value the expression read: %s", c.name, f.logs)
		}
	}
	if n := f.pontive.asked(); n != 0 {
		t.Errorf("Pontive was asked %d times about calls that cannot be decided", n)
	}

	// Whatever wraps the inner error, every kind of call that cannot be
	// decided as sent is answered in words of Tollgate's own or the SDK's,
	// over HTTP and as a tool error.
	inner := errors.New(hostile)
	for _, c := range []struct {
		name string
		err  error
		text string
	}{
		{"an evaluation", &evalError{field: "summary", src: "mcp.tool.arguments.s", err: inner},
			"the gateway could not read the call's summary from it"},
		{"a caller error", &transactions.CallerError{Message: "the call's query string does not decode", Err: inner},
			"the call's query string does not decode"},
		{"a wrapped caller error", fmt.Errorf("%w: %w", inner, &transactions.CallerError{Message: "the call's arguments do not decode", Err: inner}),
			"the call's arguments do not decode"},
		{"an invalid request the SDK did not word", fmt.Errorf("%w: %w", transactions.ErrInvalidRequest, inner),
			"the gateway could not build a decision from the call"},
	} {
		for _, tool := range []string{"", "pay_invoice"} {
			for _, id := range []json.RawMessage{json.RawMessage("7"), nil} {
				r := &request{method: http.MethodPost, path: "/mcp"}
				d := f.srv.answerRefusal(r, nil, "pay_invoice", tool, id, refusalOf(c.err)).GetDeniedResponse()
				if strings.Contains(d.GetBody(), "HOSTILE") {
					t.Errorf("%s, tool %q, id %s: the answer holds the inner error: %s", c.name, tool, id, d.GetBody())
				}
				got, want := "", c.text
				if tool != "" && id != nil {
					got, want = toolText(t, d), `The tool "pay_invoice" was not run: it could not be decided: `+c.text+"."
				} else if e, ok := jsonBody(t, d)["error"].(map[string]any); ok && e["code"] == "invalid_request" {
					got, _ = e["message"].(string)
				}
				if got != want {
					t.Errorf("%s, tool %q, id %s: %s; want %q", c.name, tool, id, d.GetBody(), want)
				}
			}
		}
	}
}

// The approval gate's refusals are answered in Tollgate's words where the
// SDK's gate would name an error: a token Pontive refused, and arguments
// that cannot be digested.
func TestApprovalGateHoldsNoErrorText(t *testing.T) {
	is := newIssuer(t)
	f := newFixtureFor(t, is, fmt.Sprintf("version: 1\nresource: %s\nissuers: [%s]\napi_id: api_files\nmcp:\n  path: /mcp\n", resource, is.url), nil)
	f.pontive.apiID, f.pontive.identifier = "api_files", resource
	f.pontive.scopes = []map[string]any{{"key": "files:read", "origin": "tool_import", "tools": []map[string]any{{"name": "read_file"}}}}
	auth := f.bearer(t, map[string]any{"approval_scopes": "files:read"})

	f.pontive.answers(nil, func(map[string]any) fakeAnswer {
		return apiError(http.StatusBadRequest, "validation_error", "invalid_token", "the token is revoked")
	}, nil)
	resp := f.check(t, checkRequest("POST", "/mcp", auth, toolCall(1, "read_file", `{"path":"a"}`)))
	noErrorText(t, "Pontive refusing the token", resp)
	d := denied(t, resp, http.StatusUnauthorized)
	if body := jsonBody(t, d); body["error"] != "invalid_token" || body["error_description"] != "Pontive did not accept the token" {
		t.Errorf("body %s", d.GetBody())
	}
	if challenge := headerValue(d.GetHeaders(), "www-authenticate"); !strings.Contains(challenge, `error="invalid_token"`) {
		t.Errorf("challenge %q", challenge)
	}
	if !strings.Contains(f.logs.String(), "the token is revoked") {
		t.Errorf("the log does not say why: %s", f.logs)
	}

	resp = f.check(t, checkRequest("POST", "/mcp", auth, toolCall(2, "read_file", `{"path":"a","path":"b"}`)))
	noErrorText(t, "arguments that name a member twice", resp)
	if got, want := toolText(t, denied(t, resp, http.StatusOK)), `The tool "read_file" was not run: the arguments of the call to the tool "read_file" cannot be digested: `+
		`a member is named twice, a number is out of range, or a string is not UTF-8.`; got != want {
		t.Errorf("tool error %q", got)
	}
}
