package observe

import (
	"fmt"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Transport wraps base so each request to Pontive is counted, timed and
// traced: a client span, child of the Check that made it, whose
// traceparent goes with the request. call names each request's call, one
// of the Call* constants. A nil base is http.DefaultTransport.
func Transport(base http.RoundTripper, m *Metrics, tracer trace.Tracer, call func(*http.Request) string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{base: base, m: m, tracer: tracer, call: call}
}

type transport struct {
	base   http.RoundTripper
	m      *Metrics
	tracer trace.Tracer
	call   func(*http.Request) string
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	call := t.call(req)
	ctx, span := t.tracer.Start(req.Context(), "pontive "+call,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("tollgate.call", call),
			attribute.String("http.request.method", req.Method),
			attribute.String("server.address", req.URL.Hostname()),
			attribute.String("url.path", req.URL.Path),
		))
	defer span.End()
	// A RoundTripper may not change the request it is given.
	req = req.Clone(ctx)
	Propagator.Inject(ctx, propagation.HeaderCarrier(req.Header))

	start := time.Now()
	resp, err := t.base.RoundTrip(req)
	took := time.Since(start)
	result := "error"
	switch {
	case err != nil:
		span.SetStatus(codes.Error, "no answer")
	default:
		result = fmt.Sprintf("%dxx", resp.StatusCode/100)
		span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
		if resp.StatusCode >= http.StatusInternalServerError {
			span.SetStatus(codes.Error, http.StatusText(resp.StatusCode))
		}
	}
	t.m.PontiveRequest(call, result, took, start.Add(took))
	return resp, err
}
