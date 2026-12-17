package extauthz

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	dto "github.com/prometheus/client_model/go"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc/metadata"

	"github.com/pontivehq/tollgate/internal/mapfile"
	"github.com/pontivehq/tollgate/internal/observe"
)

// observed is a fixture whose server counts and traces.
type observed struct {
	*fixture
	metrics *observe.Metrics
	spans   *tracetest.InMemoryExporter
}

func newObserved(t *testing.T, unmapped string) *observed {
	t.Helper()
	is := newIssuer(t)
	return newObservedFor(t, is, fmt.Sprintf(testMap, is.url, unmapped))
}

func newObservedFor(t *testing.T, is *issuer, mapText string) *observed {
	t.Helper()
	o := &observed{metrics: observe.NewMetrics("test"), spans: tracetest.NewInMemoryExporter()}
	o.fixture = newFixtureFor(t, is, mapText, &Options{
		Metrics:        o.metrics,
		TracerProvider: sdktrace.NewTracerProvider(sdktrace.WithSyncer(o.spans)),
	})
	return o
}

// value is the value of the series of name whose labels include labels;
// 0 when there is none.
func (o *observed) value(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := o.metrics.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, metric := range f.GetMetric() {
			if !hasLabels(metric, labels) {
				continue
			}
			switch {
			case metric.GetCounter() != nil:
				sum += metric.GetCounter().GetValue()
			case metric.GetHistogram() != nil:
				sum += float64(metric.GetHistogram().GetSampleCount())
			case metric.GetGauge() != nil:
				sum += metric.GetGauge().GetValue()
			}
		}
	}
	return sum
}

func hasLabels(metric *dto.Metric, labels map[string]string) bool {
	have := map[string]string{}
	for _, l := range metric.GetLabel() {
		have[l.GetName()] = l.GetValue()
	}
	for k, v := range labels {
		if have[k] != v {
			return false
		}
	}
	return true
}

func TestCheckMetrics(t *testing.T) {
	o := newObserved(t, "verify")
	post := func(headers map[string]string, body string) *authv3.CheckResponse {
		t.Helper()
		return o.check(t, checkRequest("POST", "/mcp", headers, body))
	}

	allowed(t, o.check(t, checkRequest("GET", "/.well-known/oauth-protected-resource/mcp", nil, "")))
	allowed(t, o.check(t, checkRequest("GET", "/v1/invoices", o.bearer(t, nil), "")))
	allowed(t, o.check(t, checkRequest("GET", "/v1/unmapped", o.bearer(t, nil), "")))
	allowed(t, post(o.bearer(t, nil), toolCall(1, "list_files", `{}`)))
	denied(t, o.check(t, checkRequest("GET", "/v1/invoices", nil, "")), http.StatusUnauthorized)
	denied(t, o.check(t, checkRequest("GET", "/v1/invoices", map[string]string{"authorization": "Bearer x"}, "")), http.StatusUnauthorized)
	denied(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", o.bearer(t, nil), "")), http.StatusForbidden)
	denied(t, post(o.bearer(t, nil), toolCall(2, "pay_invoice", `{}`)), http.StatusForbidden)
	headers := o.bearer(t, nil)
	headers["mcp-name"] = "list_files"
	denied(t, post(headers, toolCall(3, "read_file", `{}`)), http.StatusBadRequest)
	paid := o.bearer(t, map[string]any{"scope": "invoices:pay", "org_id": "org_acme"})
	paid["mcp-session-id"] = "s1"
	denied(t, post(paid, toolCall(4, "pay_invoice", `{}`)), http.StatusOK)
	paid["idempotency-key"] = "k1"
	allowed(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_1/pay", paid, "")))
	allowed(t, o.check(t, checkRequest("GET", "/v1/invoices/inv_1", o.bearer(t, nil), "")))
	o.pontive.answers(func(body map[string]any) fakeAnswer {
		return fakeAnswer{body: refusedDecision(body, "authorization", "not_permitted", map[string]any{"allowed": false, "reason": "not_permitted"}, nil)}
	}, nil, nil)
	denied(t, o.check(t, checkRequest("POST", "/v1/invoices/inv_2/pay", paid, "")), http.StatusForbidden)
	o.pontive.answers(func(map[string]any) fakeAnswer {
		return apiError(http.StatusServiceUnavailable, "internal_error", "authorization_unavailable", "identity did not answer")
	}, nil, nil)
	denied(t, post(paid, toolCall(5, "pay_invoice", `{"invoice_id":"INV-5"}`)), http.StatusOK)

	for _, c := range []struct {
		labels map[string]string
		want   float64
	}{
		{map[string]string{"outcome": "public", "entry": ""}, 1},
		{map[string]string{"outcome": "verified", "entry": "routes[1] GET /v1/invoices"}, 1},
		{map[string]string{"outcome": "verified", "entry": "mcp.tools.list_files"}, 1},
		{map[string]string{"outcome": "verified", "entry": ""}, 1},
		{map[string]string{"outcome": "refused", "reason": "unauthorized", "entry": "routes[1] GET /v1/invoices"}, 1},
		{map[string]string{"outcome": "refused", "reason": "invalid_token"}, 1},
		{map[string]string{"outcome": "refused", "reason": "insufficient_scope", "entry": "routes[0] POST /v1/invoices/{id}/pay"}, 1},
		{map[string]string{"outcome": "refused", "reason": "insufficient_scope", "entry": "mcp.tools.pay_invoice"}, 1},
		{map[string]string{"outcome": "refused", "reason": "header_mismatch", "entry": ""}, 1},
		{map[string]string{"outcome": "refused", "reason": "invalid_request", "refused_by": "", "entry": "mcp.tools.pay_invoice"}, 1},
		{map[string]string{"outcome": "allowed", "entry": "routes[0] POST /v1/invoices/{id}/pay"}, 1},
		{map[string]string{"outcome": "allowed", "entry": "routes[2] GET /v1/invoices/{id}"}, 1},
		{map[string]string{"outcome": "refused", "reason": "not_permitted", "refused_by": "authorization", "entry": "routes[0] POST /v1/invoices/{id}/pay"}, 1},
		// Pontive failing is an error, though an MCP call gets it as a tool error.
		{map[string]string{"outcome": "error", "reason": "authorization_unavailable", "entry": "mcp.tools.pay_invoice"}, 1},
		{map[string]string{}, 14},
	} {
		if got := o.value(t, "tollgate_checks_total", c.labels); got != c.want {
			t.Errorf("tollgate_checks_total%v = %v; want %v", c.labels, got, c.want)
		}
	}
	if got := o.value(t, "tollgate_check_duration_seconds", map[string]string{"outcome": "refused"}); got != 7 {
		t.Errorf("refused latencies %v", got)
	}
	// The decisions and the check, each counted under its call.
	for call, want := range map[string]float64{"decision": 3, "check": 1} {
		if got := o.value(t, "tollgate_pontive_requests_total", map[string]string{"call": call}); got != want {
			t.Errorf("%s requests %v; want %v", call, got, want)
		}
	}
	if got := o.value(t, "tollgate_pontive_requests_total", map[string]string{"call": "decision", "result": "5xx"}); got != 1 {
		t.Errorf("failed decisions %v", got)
	}
	if got := o.value(t, "tollgate_checks_in_flight", nil); got != 0 {
		t.Errorf("in flight %v", got)
	}
	// The issuer's discovery document and key set, read once and cached.
	if got := o.value(t, "tollgate_pontive_requests_total", map[string]string{"call": "keys", "result": "2xx"}); got != 2 {
		t.Errorf("key requests %v", got)
	}

	// A Check the gateway gave up on, before the keys were read, is an
	// error.
	fresh := newObserved(t, "verify")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fresh.srv.Check(canceled, checkRequest("GET", "/v1/invoices", fresh.bearer(t, nil), "")); err == nil {
		t.Fatal("a canceled Check answered")
	}
	if got := fresh.value(t, "tollgate_checks_total", map[string]string{"outcome": "error", "reason": "canceled"}); got != 1 {
		t.Errorf("canceled %v", got)
	}
}

func TestCheckSpans(t *testing.T) {
	o := newObserved(t, "verify")
	const (
		traceID      = "4bf92f3577b34da6a3ce929d0e0e4736"
		parentSpanID = "00f067aa0ba902b7"
		traceparent  = "00-" + traceID + "-" + parentSpanID + "-01"
	)

	// The trace context the gateway sends with the Check.
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("traceparent", traceparent))
	if _, err := o.srv.Check(ctx, checkRequest("GET", "/v1/invoices", nil, "")); err != nil {
		t.Fatal(err)
	}
	// Else the one on the request.
	headers := o.bearer(t, nil)
	headers["traceparent"] = traceparent
	if _, err := o.srv.Check(context.Background(), checkRequest("GET", "/v1/invoices", headers, "")); err != nil {
		t.Fatal(err)
	}

	var checks []tracetest.SpanStub
	var keys int
	for _, s := range o.spans.GetSpans() {
		switch s.Name {
		case "Check":
			checks = append(checks, s)
		case "pontive keys":
			keys++
			if s.Parent.SpanID() != checks[len(checks)-1].SpanContext.SpanID() && len(checks) == 2 {
				t.Errorf("a key request outside its Check: %v", s.Parent)
			}
		}
	}
	if len(checks) != 2 || keys != 2 {
		t.Fatalf("spans: %d Checks, %d key requests", len(checks), keys)
	}
	for i, s := range checks {
		if s.SpanContext.TraceID().String() != traceID || s.Parent.SpanID().String() != parentSpanID {
			t.Errorf("Check %d: trace %s, parent %s", i, s.SpanContext.TraceID(), s.Parent.SpanID())
		}
	}
	attrs := map[string]string{}
	for _, a := range checks[0].Attributes {
		attrs[string(a.Key)] = a.Value.String()
	}
	if attrs["tollgate.outcome"] != "refused" || attrs["tollgate.reason"] != "unauthorized" || attrs["http.response.status_code"] != "401" ||
		attrs["tollgate.entry"] != "routes[1] GET /v1/invoices" || attrs["url.path"] != "/v1/invoices" {
		t.Errorf("attributes %v", attrs)
	}
	for _, s := range o.spans.GetSpans() {
		for _, a := range s.Attributes {
			if strings.Contains(a.Value.String(), "Bearer") {
				t.Errorf("span %s holds the token in %s", s.Name, a.Key)
			}
		}
	}
}

// TestLogsHoldNoSecrets: no refusal's log line holds the token or a tool's
// arguments (pontive-spec 58 D14).
func TestLogsHoldNoSecrets(t *testing.T) {
	o := newObserved(t, "deny")
	const secret = "s3cr3t-argument-value"
	args := `{"path":"` + secret + `","invoice_id":"` + secret + `"}`
	token := o.is.token(t, resource, map[string]any{"scope": "invoices:read"})
	auth := map[string]string{"authorization": "Bearer " + token}
	expired := map[string]string{"authorization": "Bearer " + o.is.token(t, resource, map[string]any{"exp": 1700000000})}
	mismatch := map[string]string{"authorization": "Bearer " + token, "mcp-name": "list_files"}
	gated := map[string]string{"authorization": "Bearer " + o.is.token(t, resource, map[string]any{"approval_scopes": "files:read"})}

	for _, c := range []struct {
		headers map[string]string
		body    string
	}{
		{auth, toolCall(1, "read_file", args)},
		{auth, toolCall(2, "drop_tables", args)},
		{auth, toolCall(3, "pay_invoice", args)},
		{expired, toolCall(4, "read_file", args)},
		{mismatch, toolCall(5, "read_file", args)},
		{gated, toolCall(6, "read_file", args)},
		{auth, "[" + toolCall(7, "pay_invoice", args) + "]"},
		{auth, toolCall(8, "read_file", args) + `,"x":`},
		{auth, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_file","arguments":` + args + `,"arguments":{}}}`},
	} {
		if resp := o.check(t, checkRequest("POST", "/mcp", c.headers, c.body)); resp.GetDeniedResponse() == nil {
			t.Errorf("allowed: %s", c.body)
		}
	}
	denied(t, o.check(t, checkRequest("GET", "/v1/reports/r_7", auth, "")), http.StatusForbidden)

	logs := o.logs.String()
	if n := strings.Count(logs, `"msg":"refused"`); n != 10 {
		t.Fatalf("%d refusals logged: %s", n, logs)
	}
	for _, s := range []string{token, "Bearer", secret} {
		if strings.Contains(logs, s) {
			t.Errorf("the logs hold %q: %s", s, logs)
		}
	}
	// The path is logged, without its query.
	if !strings.Contains(logs, `"path":"/v1/reports/r_7"`) {
		t.Errorf("logs: %s", logs)
	}
}

func TestReasonOf(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{401, `{"error":"invalid_token","error_description":"expired"}`, "invalid_token"},
		{402, `{"error":{"code":"limit_reached","message":"…","limit":{}}}`, "limit_reached"},
		{400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"Header mismatch"}}`, "header_mismatch"},
		{400, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}`, "parse_error"},
		{400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"?"}}`, "jsonrpc_error"},
		{200, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}`, "tool_error"},
		{403, `{"error":"Not A Code, but prose"}`, "other"},
		{413, "request body too large\n", "body_too_large"},
		{503, "upstream connect error", "status_503"},
		{403, `{"error":null}`, "status_403"},
	} {
		if got := reasonOf(c.status, c.body); got != c.want {
			t.Errorf("%d %s: %q; want %q", c.status, c.body, got, c.want)
		}
	}
}

func TestScopesMetrics(t *testing.T) {
	is := newIssuer(t)
	const key = "pontive_sk_us_test"
	mgmt := newManagementAPI(t, key, "api_files", resource, []map[string]any{
		{"key": "files:read", "tools": []map[string]any{{"name": "read_file"}}},
	})
	m, err := mapfile.Parse("tollgate.yaml", fmt.Appendf(nil, "version: 1\nresource: %s\nissuers: [%s]\napi_id: api_files\nmcp:\n  path: /mcp\n", resource, is.url))
	if err != nil {
		t.Fatal(err)
	}
	o := &observed{metrics: observe.NewMetrics("test")}
	for _, c := range []struct {
		key    string
		result string
	}{{"pontive_sk_us_other", "failed"}, {key, "ok"}} {
		srv, err := New(m, Options{SecretKey: c.key, ManagementURL: mgmt.url, Logger: slog.New(slog.DiscardHandler), Metrics: o.metrics})
		if err != nil {
			t.Fatal(err)
		}
		if !srv.ReadsScopes() {
			t.Fatal("an MCP endpoint with api_id reads no scopes")
		}
		_ = srv.Prime(context.Background())
		if got := o.value(t, "tollgate_scopes_refreshes_total", map[string]string{"result": c.result}); got != 1 {
			t.Errorf("%s refreshes: %v", c.result, got)
		}
	}
	if got := o.value(t, "tollgate_pontive_requests_total", map[string]string{"call": "scopes", "result": "4xx"}); got != 1 {
		t.Errorf("refused scope reads: %v", got)
	}
	if got := o.value(t, "tollgate_scopes_last_refresh_timestamp_seconds", nil); got == 0 {
		t.Error("no refresh time")
	}

	// File-only mode reads nothing.
	f := newFixture(t, "verify")
	if f.srv.ReadsScopes() {
		t.Error("file-only mode reads scopes")
	}
}
