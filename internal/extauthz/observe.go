package extauthz

// What the operator sees of each Check (pontive-spec 58 D14): its span,
// joined to the gateway's trace, and its metrics: the outcome, the
// refusal's reason and refused_by, and the map entry. Nothing here holds
// the token or a tool's arguments.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"github.com/pontivehq/tollgate/internal/mapfile"
	"github.com/pontivehq/tollgate/internal/observe"
)

// headerDecision is the decision an allow names on the upstream request:
// verified, allowed or replayed (pontive-spec 58 D9).
const headerDecision = "x-pontive-decision"

// defaultHTTPTimeout bounds a request to Pontive when Options.HTTPClient is
// nil, as the resource server's own client does.
const defaultHTTPTimeout = 10 * time.Second

// observe starts a Check's span, joined to the gateway's trace, and counts
// it in flight. The function it returns records the answer.
func (s *Server) observe(ctx context.Context, r *request) (context.Context, func(*authv3.CheckResponse, error)) {
	ctx = gatewayTrace(ctx, r)
	ctx, span := s.tracer.Start(ctx, "Check",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("http.request.method", r.method),
			attribute.String("url.path", r.path),
		))
	start := time.Now()
	record := s.metrics.CheckStarted()
	return ctx, func(resp *authv3.CheckResponse, err error) {
		v := verdictOf(r, resp, err)
		record(v.outcome, v.reason, v.refusedBy, r.entry, time.Since(start))
		span.SetAttributes(
			attribute.String("tollgate.outcome", v.outcome),
			attribute.String("tollgate.entry", r.entry),
		)
		if v.status != 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", v.status))
		}
		if v.reason != "" {
			span.SetAttributes(attribute.String("tollgate.reason", v.reason))
		}
		if v.refusedBy != "" {
			span.SetAttributes(attribute.String("tollgate.refused_by", v.refusedBy))
		}
		if v.outcome == observe.OutcomeError {
			span.SetStatus(otelcodes.Error, v.reason)
		}
		span.End()
	}
}

// gatewayTrace is ctx joined to the gateway's trace: the traceparent the
// gateway sent with the Check, else the one on the request it asks about.
func gatewayTrace(ctx context.Context, r *request) context.Context {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if joined := observe.Propagator.Extract(ctx, metadataCarrier(md)); trace.SpanContextFromContext(joined).IsValid() {
			return joined
		}
	}
	return observe.Propagator.Extract(ctx, propagation.HeaderCarrier(r.header))
}

// metadataCarrier reads a trace context from gRPC metadata.
type metadataCarrier metadata.MD

func (c metadataCarrier) Get(key string) string {
	if v := metadata.MD(c).Get(key); len(v) > 0 {
		return v[0]
	}
	return ""
}

func (c metadataCarrier) Set(key, value string) { metadata.MD(c).Set(key, value) }

func (c metadataCarrier) Keys() []string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	return keys
}

// verdict is what a Check's answer was, for its metrics and span.
type verdict struct {
	outcome, reason, refusedBy string
	// status is the HTTP status of a refusal; 0 for an allow.
	status int
}

// verdictOf reads the verdict from the answer. A refusal's reason is the
// one its path named on the request, else the error code of its body.
func verdictOf(r *request, resp *authv3.CheckResponse, err error) verdict {
	if err != nil {
		reason := "internal"
		switch {
		case errors.Is(err, context.Canceled):
			reason = "canceled"
		case errors.Is(err, context.DeadlineExceeded):
			reason = "deadline_exceeded"
		}
		return verdict{outcome: observe.OutcomeError, reason: reason}
	}
	if resp.GetStatus().GetCode() == int32(codes.OK) {
		ok := resp.GetOkResponse()
		switch decision := headerValueOf(ok, headerDecision); decision {
		case observe.OutcomeAllowed, observe.OutcomeReplayed, observe.OutcomeVerified:
			return verdict{outcome: decision}
		}
		if headerValueOf(ok, headerSub) != "" {
			return verdict{outcome: observe.OutcomeVerified}
		}
		return verdict{outcome: observe.OutcomePublic}
	}
	d := resp.GetDeniedResponse()
	v := verdict{outcome: observe.OutcomeRefused, reason: r.reason, refusedBy: r.refusedBy, status: int(d.GetStatus().GetCode())}
	if v.status >= http.StatusInternalServerError || r.failed {
		v.outcome = observe.OutcomeError
	}
	if v.reason == "" {
		v.reason = reasonOf(v.status, d.GetBody())
	}
	return v
}

func headerValueOf(ok *authv3.OkHttpResponse, name string) string {
	for _, h := range ok.GetHeaders() {
		if h.GetHeader().GetKey() == name {
			return h.GetHeader().GetValue()
		}
	}
	return ""
}

// labelValue is a reason as a metric label: a short code, never free text.
var labelValue = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// jsonrpcReasons name the JSON-RPC errors Tollgate answers with.
var jsonrpcReasons = map[float64]string{
	-32700:             "parse_error",
	codeInvalidRequest: "invalid_request",
	codeHeaderMismatch: "header_mismatch",
}

// reasonOf is a refusal's reason as its body says it: an OAuth error, the
// code of a Pontive error object or of a JSON-RPC error, or an MCP tool
// error; else the status.
func reasonOf(status int, body string) string {
	if status == http.StatusRequestEntityTooLarge {
		return "body_too_large"
	}
	var b struct {
		Error  json.RawMessage `json:"error"`
		Result *struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if json.Unmarshal([]byte(body), &b) == nil {
		var code string
		var object struct {
			Code any `json:"code"`
		}
		switch {
		case json.Unmarshal(b.Error, &code) == nil:
		case json.Unmarshal(b.Error, &object) == nil:
			switch c := object.Code.(type) {
			case string:
				code = c
			case float64:
				code = jsonrpcReasons[c]
				if code == "" {
					code = "jsonrpc_error"
				}
			}
		case b.Result != nil && b.Result.IsError:
			code = "tool_error"
		}
		if code != "" {
			if !labelValue.MatchString(code) {
				return "other"
			}
			return code
		}
	}
	return fmt.Sprintf("status_%d", status)
}

// httpClient is the client every request to Pontive goes through, counted,
// timed and traced: the issuers' keys, the API's scopes, the checks, the
// decisions, and the late writes of calls let through while billing did
// not answer, which count as decisions.
func httpClient(base *http.Client, m *mapfile.Map, metrics *observe.Metrics, tracer trace.Tracer) *http.Client {
	c := &http.Client{Timeout: defaultHTTPTimeout}
	if base != nil {
		clone := *base
		c = &clone
	}
	issuers := map[string]bool{}
	for _, iss := range m.Issuers {
		if host := hostOf(iss); host != "" {
			issuers[host] = true
		}
	}
	scopesPath := "/v1/apis/" + m.APIID
	c.Transport = observe.Transport(c.Transport, metrics, tracer, func(req *http.Request) string {
		path := strings.TrimSuffix(req.URL.Path, "/")
		switch {
		case path == "/v1/decisions" || strings.HasPrefix(path, "/v1/decisions/") ||
			strings.HasPrefix(path, "/v1/entitlements/"):
			return observe.CallDecision
		case strings.HasPrefix(path, "/access/v1/"):
			return observe.CallCheck
		case m.APIID != "" && path == scopesPath:
			return observe.CallScopes
		case m.APIID != "" && path == scopesPath+"/resource-metadata":
			return observe.CallMetadata
		case issuers[strings.ToLower(req.URL.Host)]:
			return observe.CallKeys
		}
		return observe.CallOther
	})
	return c
}

func hostOf(rawURL string) string {
	_, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	return strings.ToLower(host)
}
