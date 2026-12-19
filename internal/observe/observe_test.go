package observe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"
)

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.String()
}

func TestHealth(t *testing.T) {
	m := NewMetrics("1.2.3")
	h := &Health{}
	handler := Handler(m, h)

	if code, _ := get(t, handler, "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz %d", code)
	}
	if code, body := get(t, handler, "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "not serving") {
		t.Errorf("/readyz before serving: %d %q", code, body)
	}
	h.NeedScopes()
	h.Serving()
	if code, body := get(t, handler, "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "scopes") {
		t.Errorf("/readyz before the scopes: %d %q", code, body)
	}
	h.ScopesRead()
	if code, body := get(t, handler, "/readyz"); code != http.StatusOK || body != "ready\n" {
		t.Errorf("/readyz: %d %q", code, body)
	}
	h.Draining()
	if code, body := get(t, handler, "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "stopping") {
		t.Errorf("/readyz draining: %d %q", code, body)
	}
	if code, _ := get(t, handler, "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz draining %d", code)
	}

	code, body := get(t, handler, "/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics %d", code)
	}
	for _, want := range []string{`tollgate_build_info{go_version="go`, `version="1.2.3"} 1`, "tollgate_checks_in_flight 0", "go_goroutines", "tollgate_late_writes_pending 0"} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if code, _ := get(t, handler, "/"); code != http.StatusNotFound {
		t.Errorf("/ %d", code)
	}
}

func TestChecks(t *testing.T) {
	m := NewMetrics("dev")
	done := m.CheckStarted()
	if got := testutil.ToFloat64(m.inFlight); got != 1 {
		t.Errorf("in flight %v", got)
	}
	done(OutcomeRefused, "insufficient_scope", "", "routes[0] GET /v1/invoices", 3*time.Millisecond)
	if got := testutil.ToFloat64(m.inFlight); got != 0 {
		t.Errorf("in flight %v", got)
	}
	if got := testutil.ToFloat64(m.checks.WithLabelValues(OutcomeRefused, "insufficient_scope", "", "routes[0] GET /v1/invoices")); got != 1 {
		t.Errorf("checks %v", got)
	}
	if got := testutil.CollectAndCount(m.checkSeconds); got != 1 {
		t.Errorf("latency series %d", got)
	}

	// A nil *Metrics records nothing, and does not fail.
	var none *Metrics
	none.CheckStarted()(OutcomeVerified, "", "", "", time.Millisecond)
	none.PontiveRequest(CallKeys, "2xx", time.Millisecond, time.Now())
}

func TestTLSMetrics(t *testing.T) {
	m := NewMetrics("dev")
	handler := Handler(m, &Health{})
	if _, body := get(t, handler, "/metrics"); strings.Contains(body, "tollgate_tls_") {
		t.Errorf("TLS metrics without TLS:\n%s", body)
	}

	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	m.ServingTLS(expires)
	m.ServingTLS(expires) // registered once
	if got := testutil.ToFloat64(m.tlsExpiry); got != float64(expires.Unix()) {
		t.Errorf("expiry %v", got)
	}
	renewed := expires.Add(60 * 24 * time.Hour)
	m.TLSReloaded(renewed, nil)
	m.TLSReloaded(time.Time{}, io.ErrUnexpectedEOF)
	if got := testutil.ToFloat64(m.tlsExpiry); got != float64(renewed.Unix()) {
		t.Errorf("expiry after a reload %v", got)
	}
	_, body := get(t, handler, "/metrics")
	for _, want := range []string{
		`tollgate_tls_reloads_total{result="ok"} 1`,
		`tollgate_tls_reloads_total{result="failed"} 1`,
		"tollgate_tls_certificate_expiration_timestamp_seconds 1.8",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}

	var none *Metrics
	none.ServingTLS(expires)
	none.TLSReloaded(expires, nil)
}

func TestTransport(t *testing.T) {
	var traceparent string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceparent = r.Header.Get("traceparent")
		switch r.URL.Path {
		case "/v1/apis/api_1":
			_, _ = io.WriteString(w, "{}")
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer upstream.Close()

	m := NewMetrics("dev")
	spans := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans))
	client := &http.Client{Transport: Transport(nil, m, tp.Tracer("test"), func(r *http.Request) string {
		if r.URL.Path == "/v1/apis/api_1" {
			return CallScopes
		}
		return CallDecision
	})}

	ctx, parent := tp.Tracer("test").Start(context.Background(), "Check")
	for _, path := range []string{"/v1/apis/api_1", "/v1/transactions/authorize"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+path, nil)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	parent.End()
	// No answer at all.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:1/v1/transactions/authorize", nil)
	if res, err := client.Do(req); err == nil {
		_ = res.Body.Close()
		t.Fatal("a closed port answered")
	}

	for _, c := range []struct {
		call, result string
		want         float64
	}{
		{CallScopes, "2xx", 1},
		{CallDecision, "5xx", 1},
		{CallDecision, "error", 1},
	} {
		if got := testutil.ToFloat64(m.pontive.WithLabelValues(c.call, c.result)); got != c.want {
			t.Errorf("%s %s: %v", c.call, c.result, got)
		}
	}
	if got := testutil.ToFloat64(m.scopes.WithLabelValues("ok")); got != 1 {
		t.Errorf("scopes refreshes %v", got)
	}
	if got := testutil.ToFloat64(m.scopesAt); got < float64(time.Now().Add(-time.Minute).Unix()) {
		t.Errorf("scopes refreshed at %v", got)
	}

	// Each request is a child span of the Check, and carries its trace.
	got := spans.GetSpans()
	if len(got) != 4 {
		t.Fatalf("%d spans", len(got))
	}
	if got[0].Name != "pontive scopes" || got[0].Parent.SpanID() != parent.SpanContext().SpanID() {
		t.Errorf("span %s, parent %v", got[0].Name, got[0].Parent)
	}
	if !strings.Contains(traceparent, parent.SpanContext().TraceID().String()) {
		t.Errorf("traceparent %q", traceparent)
	}
}

func TestTracing(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(name string) string { return vars[name] }
	}
	for _, c := range []struct {
		vars map[string]string
		want bool
	}{
		{nil, false},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318"}, true},
		{map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector:4318/v1/traces"}, true},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318", "OTEL_SDK_DISABLED": "true"}, false},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318", "OTEL_TRACES_EXPORTER": "none"}, false},
	} {
		if got := TracingEnabled(env(c.vars)); got != c.want {
			t.Errorf("%v: %v", c.vars, got)
		}
	}

	tp, shutdown, err := Tracing(context.Background(), env(nil), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tp.(noop.TracerProvider); !ok {
		t.Errorf("no endpoint: %T", tp)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Error(err)
	}

	// An endpoint: an SDK provider, which connects only when it exports.
	for _, protocol := range []string{"", "grpc", "http/protobuf"} {
		tp, shutdown, err := Tracing(context.Background(), env(map[string]string{
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:1", "OTEL_EXPORTER_OTLP_PROTOCOL": protocol,
		}), "dev")
		if err != nil {
			t.Fatalf("%q: %v", protocol, err)
		}
		if _, ok := tp.(*sdktrace.TracerProvider); !ok {
			t.Errorf("%q: %T", protocol, tp)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = shutdown(ctx)
		cancel()
	}
	if _, _, err := Tracing(context.Background(), env(map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:1", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
	}), "dev"); err == nil {
		t.Error("http/json accepted")
	}
}
