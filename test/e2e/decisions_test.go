//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	pontivedecisions "github.com/pontivehq/pontive-go/transactions"
)

// The cases of pontive-spec 58 §10 that need a decision: the stand-in
// decides each call as its resource id asks (test/standin/decide.go). The
// stand-in keeps its transaction ids and approvals across the suite's
// runs, so every id here carries run.
var run = strconv.FormatInt(time.Now().UnixNano(), 36)

// paying is a token that may pay invoices, in an organization that pays.
func paying(t *testing.T, org string) map[string]string {
	t.Helper()
	return bearer(t, tokenOptions{Claims: map[string]any{
		"scope":  "openid invoices:read invoices:pay files:read",
		"org_id": org,
	}})
}

func with(headers map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range headers {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// toolError is the text of the MCP tool error the gateway passed on: a
// 200 JSON-RPC result with isError, which never reached the upstream.
func (a answer) toolError(t *testing.T, id int) string {
	t.Helper()
	if a.status != http.StatusOK || a.upstream {
		t.Fatalf("status %d, upstream reached %v; want a 200 tool error from the gateway:\n%s", a.status, a.upstream, a.body)
	}
	if ct := a.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type %q", ct)
	}
	var body struct {
		ID     int `json:"id"`
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(a.body), &body); err != nil || !body.Result.IsError || len(body.Result.Content) != 1 || body.ID != id {
		t.Fatalf("not a tool error for id %d: %s", id, a.body)
	}
	return body.Result.Content[0].Text
}

// code is the error code of a JSON refusal: body.error, or body.error.code.
func (a answer) code(t *testing.T) string {
	t.Helper()
	switch e := a.jsonBody(t)["error"].(type) {
	case string:
		return e
	case map[string]any:
		c, _ := e["code"].(string)
		return c
	}
	return ""
}

// asked is a request the stand-in answered.
type asked struct {
	Route         string `json:"route"`
	Status        int    `json:"status"`
	Audience      string `json:"audience"`
	CallDigest    string `json:"call_digest"`
	TransactionID string `json:"transaction_id"`
	RecordOnly    bool   `json:"record_only"`
}

func decisions(t *testing.T) []asked {
	t.Helper()
	var out []asked
	standin(t, http.MethodGet, "/test/decisions", nil, &out)
	return out
}

func approve(t *testing.T, id string) {
	t.Helper()
	standin(t, http.MethodPost, "/test/approve", map[string]string{"id": id}, nil)
}

func pay(id string) string { return "/v1/invoices/" + id + "/pay" }

func payInvoice(id int, invoice string, more string) string {
	return toolCall(id, "pay_invoice", `{"invoice_id":"`+invoice+`"`+more+`}`)
}

// §10 case 6: not_permitted on a paid route, on a route and a tool checked
// by permission alone, and on a paid tool: 403 insufficient_permission on
// HTTP; on MCP a 200 tool error, passed through by the gateway.
func TestNotPermitted(t *testing.T) {
	running(t, "")
	h := paying(t, "org_e2e")
	invoice := "inv_denied_" + run
	a := send(t, http.MethodPost, pay(invoice), with(h, "Idempotency-Key", "denied-"+run), "")
	a.refused(t, http.StatusForbidden)
	if !strings.HasPrefix(a.header.Get("WWW-Authenticate"), `Bearer error="insufficient_permission"`) || a.code(t) != "insufficient_permission" {
		t.Errorf("challenge %q, body %s", a.header.Get("WWW-Authenticate"), a.body)
	}
	a = send(t, http.MethodGet, "/v1/invoices/"+invoice, h, "")
	a.refused(t, http.StatusForbidden)
	if a.code(t) != "insufficient_permission" {
		t.Errorf("body %s", a.body)
	}

	session := with(mcp(h), "Mcp-Session-Id", "s-denied-"+run)
	if got, want := send(t, http.MethodPost, "/mcp", session, payInvoice(20, invoice, "")).toolError(t, 20),
		`The tool "pay_invoice" was not run: the user does not hold the permission.`; got != want {
		t.Errorf("tool error %q; want %q", got, want)
	}
	if got, want := send(t, http.MethodPost, "/mcp", session, toolCall(21, "get_invoice", `{"invoice_id":"`+invoice+`"}`)).toolError(t, 21),
		`The tool "get_invoice" was not run: the user does not hold the permission.`; got != want {
		t.Errorf("tool error %q; want %q", got, want)
	}
	// Allowed, the upstream told what was decided.
	a = send(t, http.MethodGet, "/v1/invoices/inv_open_"+run, h, "")
	a.passed(t)
	if got := a.seen.Get("X-Pontive-Decision"); got != "allowed" {
		t.Errorf("X-Pontive-Decision %q", got)
	}
	if got := a.seen.Get("X-Pontive-Org-Id"); got != "org_e2e" {
		t.Errorf("X-Pontive-Org-Id %q", got)
	}
}

// §10 case 7: approval_required, then the same call allowed once the
// person approved.
func TestApprovalRequired(t *testing.T) {
	running(t, "")
	h := paying(t, "org_e2e")
	route := with(h, "Idempotency-Key", "approval-r-"+run)
	a := send(t, http.MethodPost, pay("inv_approval_r_"+run), route, "")
	a.refused(t, http.StatusForbidden)
	e, _ := a.jsonBody(t)["error"].(map[string]any)
	id, _ := e["approval_request_id"].(string)
	url, _ := e["approval_url"].(string)
	if e["code"] != "approval_required" || id == "" || !strings.Contains(url, id) || a.header.Get("Retry-After") != "30" {
		t.Fatalf("headers %v, body %s", a.header, a.body)
	}
	approve(t, id)
	a = send(t, http.MethodPost, pay("inv_approval_r_"+run), route, "")
	a.passed(t)
	if got := a.seen.Get("X-Pontive-Transaction-Id"); got != "approval-r-"+run {
		t.Errorf("X-Pontive-Transaction-Id %q", got)
	}

	// A tool: the tool error names the URL.
	call := payInvoice(22, "inv_approval_t_"+run, `,"idempotency_key":"approval-t-`+run+`"`)
	text := send(t, http.MethodPost, "/mcp", mcp(h), call).toolError(t, 22)
	const prefix = "This call needs a person's approval. Ask them to open "
	if !strings.HasPrefix(text, prefix) {
		t.Fatalf("tool error %q", text)
	}
	url, _, _ = strings.Cut(strings.TrimPrefix(text, prefix), " ")
	_, id, _ = strings.Cut(url, "approval_request=")
	approve(t, id)
	send(t, http.MethodPost, "/mcp", mcp(h), call).passed(t)

	// A permission alone, checked on AuthZEN.
	a = send(t, http.MethodGet, "/v1/invoices/inv_approval_c_"+run, h, "")
	a.refused(t, http.StatusForbidden)
	e, _ = a.jsonBody(t)["error"].(map[string]any)
	id, _ = e["approval_request_id"].(string)
	approve(t, id)
	send(t, http.MethodGet, "/v1/invoices/inv_approval_c_"+run, h, "").passed(t)
}

// §10 case 8: an actor limit and a payer's limit, 402 with the limit; on
// MCP a tool error naming it.
func TestLimits(t *testing.T) {
	running(t, "")
	h := paying(t, "org_e2e")
	for _, c := range []struct {
		invoice, code, text string
	}{
		{"inv_actorlimit_" + run, "actor_limit_reached", `The tool "pay_invoice" was not run: limit reached for this agent (496 of 500 ai_credits).`},
		{"inv_payerlimit_" + run, "allowance_exhausted", `The tool "pay_invoice" was not run: allowance used up (500 of 500 ai_credits).`},
	} {
		a := send(t, http.MethodPost, pay(c.invoice), with(h, "Idempotency-Key", c.invoice), "")
		a.refused(t, http.StatusPaymentRequired)
		e, _ := a.jsonBody(t)["error"].(map[string]any)
		if limit, _ := e["limit"].(map[string]any); e["code"] != c.code || limit["allowance"] != "500" {
			t.Errorf("body %s", a.body)
		}
		call := payInvoice(23, c.invoice, `,"idempotency_key":"`+c.invoice+`-t"`)
		if got := send(t, http.MethodPost, "/mcp", mcp(h), call).toolError(t, 23); got != c.text {
			t.Errorf("tool error %q; want %q", got, c.text)
		}
	}
}

// §10 case 9: consume_busy once, then allowed; past the retries, 429 with
// Retry-After.
func TestConsumeBusy(t *testing.T) {
	running(t, "")
	h := paying(t, "org_e2e")
	key := "busy-" + run
	send(t, http.MethodPost, pay("inv_busy_"+run), with(h, "Idempotency-Key", key), "").passed(t)
	n := 0
	for _, d := range decisions(t) {
		if d.Route == "decision" && d.TransactionID == key {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the stand-in decided %s %d times; want 2, the busy one and its retry", key, n)
	}
	a := send(t, http.MethodPost, pay("inv_busylong_"+run), with(h, "Idempotency-Key", "busylong-"+run), "")
	a.refused(t, http.StatusTooManyRequests)
	if a.header.Get("Retry-After") != "30" || a.code(t) != "consume_busy" {
		t.Errorf("headers %v, body %s", a.header, a.body)
	}
}

// §10 case 10: Idempotency-Key sent twice, then missing; an entry with
// transaction_id: attempt; a tool call's idempotency_key argument.
func TestTransactionIDs(t *testing.T) {
	running(t, "")
	h := paying(t, "org_e2e")
	key := with(h, "Idempotency-Key", "twice-"+run)
	for i, want := range []string{"allowed", "replayed"} {
		a := send(t, http.MethodPost, pay("inv_twice_"+run), key, "")
		a.passed(t)
		if got := a.seen.Get("X-Pontive-Decision"); got != want {
			t.Errorf("call %d: X-Pontive-Decision %q; want %q", i+1, got, want)
		}
		if got := a.seen.Get("X-Pontive-Transaction-Id"); got != "twice-"+run {
			t.Errorf("call %d: X-Pontive-Transaction-Id %q", i+1, got)
		}
	}
	a := send(t, http.MethodPost, pay("inv_twice_"+run), h, "")
	a.refused(t, http.StatusBadRequest)
	if a.code(t) != "transaction_id_required" {
		t.Errorf("body %s", a.body)
	}

	var ids []string
	for range 2 {
		a := send(t, http.MethodPost, "/v1/exports/exp_"+run, h, "")
		a.passed(t)
		ids = append(ids, a.seen.Get("X-Pontive-Transaction-Id"))
	}
	if ids[0] == ids[1] || !strings.HasPrefix(ids[0], "attempt_") || !strings.HasPrefix(ids[1], "attempt_") {
		t.Errorf("attempt transaction ids %q", ids)
	}

	a = send(t, http.MethodPost, "/mcp", mcp(h), payInvoice(24, "inv_arg_"+run, `,"idempotency_key":"arg-`+run+`"`))
	a.passed(t)
	if got := a.seen.Get("X-Pontive-Transaction-Id"); got != "arg-"+run {
		t.Errorf("X-Pontive-Transaction-Id %q", got)
	}
	// Without the argument, the session's id hashed and the request's id.
	session := "s-" + run
	a = send(t, http.MethodPost, "/mcp", with(mcp(h), "Mcp-Session-Id", session), payInvoice(25, "inv_session_"+run, ""))
	a.passed(t)
	if got, want := a.seen.Get("X-Pontive-Transaction-Id"), sessionTransactionID(t, session, 25); got != want {
		t.Errorf("X-Pontive-Transaction-Id %q; want %q", got, want)
	}

	// A session id longer than the 128 characters a transaction id holds,
	// as agentgateway's 228 are, is charged with its hash all the same.
	session = (strings.Repeat("agw-"+run+"-", 228))[:228]
	a = send(t, http.MethodPost, "/mcp", with(mcp(h), "Mcp-Session-Id", session), payInvoice(26, "inv_longsession_"+run, ""))
	a.passed(t)
	want := sessionTransactionID(t, session, 26)
	if got := a.seen.Get("X-Pontive-Transaction-Id"); got != want || len(got) > 128 {
		t.Errorf("X-Pontive-Transaction-Id %q; want %q", got, want)
	}
	charged := false
	for _, d := range decisions(t) {
		charged = charged || d.Route == "decision" && d.TransactionID == want && d.Status == http.StatusOK
	}
	if !charged {
		t.Errorf("the stand-in decided no call with the transaction id %q", want)
	}
}

// sessionTransactionID is the transaction id of a paid tool call with
// neither the map's nor an idempotency_key argument, as every Pontive SDK
// makes it from the MCP session id and the JSON-RPC request id.
func sessionTransactionID(t *testing.T, session string, id int) string {
	t.Helper()
	txn, err := pontivedecisions.SessionTransactionID(session, json.RawMessage(strconv.Itoa(id)))
	if err != nil {
		t.Fatal(err)
	}
	return txn
}

// §10 case 10a: a transaction id replayed for another call, then past its
// third replay; and every decision named the audience and the call.
func TestReplayRefused(t *testing.T) {
	running(t, "")
	h := paying(t, "org_e2e")
	key := with(h, "Idempotency-Key", "replay-"+run)
	send(t, http.MethodPost, pay("inv_r1_"+run), key, "").passed(t)
	a := send(t, http.MethodPost, pay("inv_r2_"+run), key, "")
	a.refused(t, http.StatusUnprocessableEntity)
	if a.code(t) != "idempotency_key_reused" {
		t.Errorf("body %s", a.body)
	}
	for range 3 {
		send(t, http.MethodPost, pay("inv_r1_"+run), key, "").passed(t)
	}
	a = send(t, http.MethodPost, pay("inv_r1_"+run), key, "")
	a.refused(t, http.StatusUnprocessableEntity)
	if a.code(t) != "idempotency_key_exhausted" {
		t.Errorf("body %s", a.body)
	}

	arg := `,"idempotency_key":"replay-t-` + run + `"`
	send(t, http.MethodPost, "/mcp", mcp(h), payInvoice(26, "inv_t1_"+run, arg)).passed(t)
	if got, want := send(t, http.MethodPost, "/mcp", mcp(h), payInvoice(27, "inv_t2_"+run, arg)).toolError(t, 27),
		`The tool "pay_invoice" was not run: its idempotency key was already used for a different call (idempotency_key_reused); call again with a new key.`; got != want {
		t.Errorf("tool error %q; want %q", got, want)
	}
	for range 3 {
		send(t, http.MethodPost, "/mcp", mcp(h), payInvoice(28, "inv_t1_"+run, arg)).passed(t)
	}
	if got, want := send(t, http.MethodPost, "/mcp", mcp(h), payInvoice(29, "inv_t1_"+run, arg)).toolError(t, 29),
		`The tool "pay_invoice" was not run: its idempotency key can no longer be replayed (idempotency_key_exhausted); call again with a new key.`; got != want {
		t.Errorf("tool error %q; want %q", got, want)
	}

	all := decisions(t)
	if len(all) == 0 {
		t.Fatal("the stand-in decided nothing")
	}
	for _, d := range all {
		switch {
		case d.Route == "consume":
		case d.Audience != resource:
			t.Errorf("a %s named audience %q: %+v", d.Route, d.Audience, d)
		case d.Route == "decision" && !strings.HasPrefix(d.CallDigest, "sha256:"):
			t.Errorf("a decision named no call_digest: %+v", d)
		}
	}
}

// §10 case 11, second half: a 2025-03-26 batch holding a mapped call is
// refused.
func TestMCPBatch(t *testing.T) {
	running(t, "")
	h := mcp(paying(t, "org_e2e"))
	a := send(t, http.MethodPost, "/mcp", h, "["+payInvoice(30, "inv_batch_"+run, `,"idempotency_key":"batch-`+run+`"`)+","+toolCall(31, "list_files", `{}`)+"]")
	a.refused(t, http.StatusBadRequest)
	if e, _ := a.jsonBody(t)["error"].(map[string]any); e["code"] != float64(-32600) {
		t.Errorf("body %s", a.body)
	}
}

// §10 case 13: billing down. A payer whose feature was seen with
// on_unavailable allow is let through, and its usage is written once
// billing answers; one never seen is refused 503 entitlement_unavailable.
func TestBillingUnavailable(t *testing.T) {
	running(t, "")
	seen := paying(t, "org_seen_"+run)
	send(t, http.MethodPost, pay("inv_seen_"+run), with(seen, "Idempotency-Key", "seen-"+run), "").passed(t)

	billing := func(down bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		body := `{"down":` + strconv.FormatBool(down) + `}`
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(os.Getenv("E2E_STANDIN"), "/")+"/test/decisions", strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return
		}
		res, err := client.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		_ = res.Body.Close()
	}
	billing(true)
	t.Cleanup(func() { billing(false) })

	late := "late-" + run
	a := send(t, http.MethodPost, pay("inv_late_"+run), with(seen, "Idempotency-Key", late), "")
	a.passed(t)
	if got := a.seen.Get("X-Pontive-Decision"); got != "allowed" {
		t.Errorf("X-Pontive-Decision %q", got)
	}

	never := paying(t, "org_never_"+run)
	a = send(t, http.MethodPost, pay("inv_never_"+run), with(never, "Idempotency-Key", "never-"+run), "")
	a.refused(t, http.StatusServiceUnavailable)
	if a.code(t) != "entitlement_unavailable" {
		t.Errorf("body %s", a.body)
	}
	if got, want := send(t, http.MethodPost, "/mcp", mcp(never), payInvoice(32, "inv_never_"+run, `,"idempotency_key":"never-t-`+run+`"`)).toolError(t, 32),
		`The tool "pay_invoice" was not run: Pontive could not reach billing to pay for it (entitlement_unavailable).`; got != want {
		t.Errorf("tool error %q; want %q", got, want)
	}

	// The late write lands once billing answers.
	billing(false)
	deadline := time.Now().Add(45 * time.Second)
	for {
		for _, d := range decisions(t) {
			if d.Route == "consume" && d.TransactionID == late && d.RecordOnly && d.Status == http.StatusOK {
				if !strings.HasPrefix(d.CallDigest, "sha256:") {
					t.Errorf("the late write named no call_digest: %+v", d)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the late write did not land within 45 seconds of billing answering")
		}
		time.Sleep(time.Second)
	}
}
