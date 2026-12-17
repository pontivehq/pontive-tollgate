// Package extauthz is Tollgate's answer to a gateway: Envoy's external
// authorization gRPC service, envoy.service.auth.v3.Authorization/Check,
// which Envoy, Istio and agentgateway all call (pontive-spec 58 D2).
//
// Per request (§6.1): public paths pass; the token is verified locally;
// on the MCP path the JSON-RPC body is read and a tools/call held to the
// scopes that list its tool; elsewhere the route is matched by method and
// path template. An unmapped call needs only that, unless the map says
// unmapped: deny. A mapped entry that asks Pontive, a permission or a
// feature, is not decided by this build yet: it is refused 503.
package extauthz

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/pontivehq/pontive-tollgate/internal/mapfile"
	"github.com/pontivehq/pontive-tollgate/internal/observe"
)

// DefaultMaxBodyBytes bounds the MCP body Tollgate reads: 1 MiB, the limit
// the gateway guides set (pontive-spec 58 D6).
const DefaultMaxBodyBytes = 1 << 20

// Options configure a Server beyond its map.
type Options struct {
	// SecretKey is the decision key, from PONTIVE_SECRET_KEY, never the
	// map. It reads the API's scopes when the map names api_id, and is
	// required then, and for any entry that asks Pontive.
	SecretKey string
	// ManagementURL is the management API's origin, such as
	// https://api.us.pontive.com. Default: the region the secret key names.
	ManagementURL string
	// MaxBodyBytes bounds the MCP body; DefaultMaxBodyBytes when zero.
	MaxBodyBytes int64
	// HTTPClient makes every request to Pontive: the issuers' keys, the
	// API's scopes, checks and decisions. Each is counted and traced. Default:
	// a client with a 10-second timeout.
	HTTPClient *http.Client
	// Logger receives refusals and failures. slog.Default() when nil.
	Logger *slog.Logger
	// Metrics count Checks and requests to Pontive; nil counts nothing.
	Metrics *observe.Metrics
	// TracerProvider traces Checks and requests to Pontive; nil traces
	// nothing.
	TracerProvider trace.TracerProvider
}

// Server answers Authorization/Check for one map.
type Server struct {
	authv3.UnimplementedAuthorizationServer

	m       *mapfile.Map
	rs      *resourceserver.ResourceServer
	logger  *slog.Logger
	maxBody int64

	// client makes every request to Pontive, counted and traced.
	client  *http.Client
	metrics *observe.Metrics
	tracer  trace.Tracer
}

// New returns the server for a map.
func New(m *mapfile.Map, opts Options) (*Server, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	tp := opts.TracerProvider
	if tp == nil {
		tp = noop.NewTracerProvider()
	}
	tracer := tp.Tracer("github.com/pontivehq/pontive-tollgate")
	client := httpClient(opts.HTTPClient, m, opts.Metrics, tracer)
	cfg := resourceserver.Config{
		Issuers:       m.Issuers,
		Resource:      m.Resource,
		Scopes:        m.Scopes,
		UnlistedTools: resourceserver.UnlistedToolsDeny,
		HTTPClient:    client,
		Logger:        logger,
	}
	key := strings.TrimSpace(opts.SecretKey)
	switch {
	case key == "" && m.APIID != "":
		return nil, fmt.Errorf("the map names api_id, whose scopes are read with the decision key: set %s", pontive.EnvSecretKey)
	case key == "" && m.Decides():
		return nil, fmt.Errorf("the map has entries that ask Pontive, with the decision key: set %s", pontive.EnvSecretKey)
	}
	if key != "" {
		managementURL := strings.TrimSpace(opts.ManagementURL)
		if managementURL == "" {
			if region := management.SecretKeyRegion(key); region != "" {
				managementURL = "https://api." + region + ".pontive.com"
			}
		}
		if managementURL == "" {
			return nil, fmt.Errorf("the secret key names no region: set the management URL, such as https://api.us.pontive.com")
		}
		credential := pontive.SecretKey(key)
		if m.APIID != "" {
			cfg.MetadataFetch = &resourceserver.MetadataFetch{APIID: m.APIID, Credential: credential, ManagementURL: managementURL}
		}
		cfg.Approvals = &resourceserver.Approvals{Credential: credential, ManagementURL: managementURL, APIID: m.APIID}
	}
	rs, err := resourceserver.New(cfg)
	if err != nil {
		return nil, err
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	return &Server{m: m, rs: rs, logger: logger, maxBody: maxBody, client: client, metrics: opts.Metrics, tracer: tracer}, nil
}

// Register registers the server's Authorization service.
func (s *Server) Register(g *grpc.Server) {
	authv3.RegisterAuthorizationServer(g, s)
}

// Prime reads the API's scopes and their tools, for an MCP endpoint whose
// scopes come from Pontive, so the first tool call need not wait for them.
// A failure is not kept: every tool call reads them again until one read
// succeeds, and is refused 503 meanwhile.
func (s *Server) Prime(ctx context.Context) error {
	if s.m.MCP == nil || s.m.APIID == "" {
		return nil
	}
	_, err := s.rs.ScopesByTool(ctx)
	return err
}

// Check answers the gateway. Its error is only the gateway's own: the call
// ended before it was answered.
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	r := readRequest(req)
	ctx, done := s.observe(ctx, r)
	resp, err := s.check(ctx, r)
	done(resp, err)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	return resp, nil
}

// check answers one request, or returns ctx's error.
func (s *Server) check(ctx context.Context, r *request) (*authv3.CheckResponse, error) {
	if r.badPath != "" {
		return s.refuse(r, nil, "", jsonResponse(http.StatusBadRequest, map[string]string{
			"error": "invalid_request", "error_description": r.badPath,
		}), r.badPath), nil
	}
	if s.public(r) {
		return allow(r, nil), nil
	}
	if s.m.IsMCPPath(r.segments) {
		return s.checkMCP(ctx, r)
	}
	return s.checkRoute(ctx, r)
}

// public is a request that passes with no token: the protected resource
// metadata, and a CORS preflight (pontive-spec 58 §6.1 step 2).
func (s *Server) public(r *request) bool {
	if r.method == http.MethodOptions && r.get("Access-Control-Request-Method") != "" {
		return true
	}
	switch r.method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return slices.Contains(s.rs.MetadataPaths(), "/"+strings.Join(r.segments, "/"))
	}
	return false
}

// verify verifies the request's token, with a route's scopes. A refusal is
// its answer; err is ctx's.
func (s *Server) verify(ctx context.Context, r *request, scopes []string) (*resourceserver.Principal, *authv3.CheckResponse, error) {
	p, err := s.rs.VerifyAuthorization(ctx, r.get("Authorization"), resourceserver.BearerOptions{Scopes: scopes})
	if err == nil {
		return p, nil, nil
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	why := err.Error()
	var be *resourceserver.BearerError
	if !errors.As(err, &be) {
		why = "the token could not be checked: " + why
	}
	return nil, s.refuse(r, nil, "", resourceserver.ErrorResponse(err), why), nil
}

func (s *Server) checkRoute(ctx context.Context, r *request) (*authv3.CheckResponse, error) {
	route, _ := s.m.MatchRoute(r.method, r.segments)
	var scopes []string
	if route != nil {
		scopes = route.Scopes
		r.entry = route.Name
	}
	p, refused, err := s.verify(ctx, r, scopes)
	if refused != nil || err != nil {
		return refused, err
	}
	switch {
	case route == nil && s.m.Unmapped == mapfile.UnmappedDeny:
		return s.refuse(r, p, "", s.unmappedRoute(), "unmapped route"), nil
	case route == nil:
		return allow(r, p), nil
	case route.Decides():
		return s.notYet(r, p, &route.Entry), nil
	}
	return allow(r, p), nil
}

func (s *Server) checkMCP(ctx context.Context, r *request) (*authv3.CheckResponse, error) {
	p, refused, err := s.verify(ctx, r, nil)
	if refused != nil || err != nil {
		return refused, err
	}
	// Only a POST carries a JSON-RPC request; a GET stream or a DELETE
	// ending a session calls no tool.
	if r.method != http.MethodPost {
		return allow(r, p), nil
	}
	if resp, why := s.body(r); resp != nil {
		return s.refuse(r, p, "", resp, why), nil
	}
	msgs, err := resourceserver.ReadMCPMessages(r.body)
	if err != nil {
		why := err.Error()
		if len(r.body) == 0 {
			why += "; if the client sent a body, the gateway is not sending bodies to Tollgate"
		}
		return s.refuse(r, p, "", resourceserver.ErrorResponse(err), why), nil
	}
	if msgs.Batch {
		return s.checkBatch(ctx, r, p, msgs)
	}
	msg := msgs.Messages[0]
	if err := resourceserver.CheckMCPHeaders(mcpHeaders(r.header, msg), msg); err != nil {
		return s.refuse(r, p, "", resourceserver.ErrorResponse(err), err.Error()), nil
	}
	// Methods other than tools/call pass on the token alone.
	if msg.ToolCall == nil {
		return allow(r, p), nil
	}
	if resp, entry, why, err := s.checkTool(ctx, p, msg.ToolCall.Name); resp != nil || err != nil {
		if err != nil {
			return nil, err
		}
		return s.refuse(r, p, entry, resp, why), nil
	}
	if e := s.m.MCP.Tools[msg.ToolCall.Name]; e != nil {
		r.entry = e.Name
		if e.Decides() {
			return s.notYet(r, p, e), nil
		}
	}
	return allow(r, p), nil
}

// mcpHeaders are the headers CheckMCPHeaders holds to the body. It checks
// Mcp-Name only beside Mcp-Method, as MCP 2026-07-28 clients send them; an
// Mcp-Name sent alone is held to the body too, as if Mcp-Method named the
// body's method, so no header a later reader might trust disagrees with
// the call Tollgate decided (pontive-spec 58 D6).
func mcpHeaders(h http.Header, msg resourceserver.MCPMessage) http.Header {
	if len(h.Values("Mcp-Method")) > 0 || len(h.Values("Mcp-Name")) == 0 {
		return h
	}
	h = h.Clone()
	h.Set("Mcp-Method", msg.Method)
	return h
}

// body refuses an MCP body Tollgate cannot read whole: over the limit, or
// cut short by the gateway.
func (s *Server) body(r *request) (*pontive.Response, string) {
	switch {
	case len(r.body) == 0 && r.size > 0:
		return jsonResponse(http.StatusServiceUnavailable, map[string]string{
				"error": "temporarily_unavailable", "error_description": "the call could not be read",
			}), "the gateway sent the MCP request without its body: configure it to send bodies to Tollgate, " +
				"such as Envoy's with_request_body or agentgateway's includeRequestBody"
	case r.partial, r.size > 0 && int64(len(r.body)) < r.size:
		return textResponse(http.StatusRequestEntityTooLarge, "request body too large"), "a partial body"
	case int64(len(r.body)) > s.maxBody:
		return textResponse(http.StatusRequestEntityTooLarge, "request body too large"), "a body over the limit"
	}
	return nil, ""
}

// checkBatch holds a 2025-03-26 batch's tool calls to their scopes. One
// answer cannot carry a decision per call, so a batch holding a call the
// map decides is refused (pontive-spec 58 D6).
func (s *Server) checkBatch(ctx context.Context, r *request, p *resourceserver.Principal, msgs resourceserver.MCPMessages) (*authv3.CheckResponse, error) {
	if len(r.header.Values("Mcp-Method")) > 0 || len(r.header.Values("Mcp-Name")) > 0 {
		return s.refuse(r, p, "", jsonrpcError(http.StatusBadRequest, codeHeaderMismatch,
			"Header mismatch: a batch carries no Mcp-Method or Mcp-Name header"), "MCP headers on a batch"), nil
	}
	for _, m := range msgs.ToolCalls() {
		if e := s.m.MCP.Tools[m.ToolCall.Name]; e != nil {
			return s.refuse(r, p, e.Name, jsonrpcError(http.StatusBadRequest, codeInvalidRequest,
				"Invalid Request: a batch holding a call to the tool "+m.ToolCall.Name+", which this gateway decides, is refused; send each call on its own"), "a batch holding a mapped call"), nil
		}
		if resp, entry, why, err := s.checkTool(ctx, p, m.ToolCall.Name); resp != nil || err != nil {
			if err != nil {
				return nil, err
			}
			return s.refuse(r, p, entry, resp, why), nil
		}
	}
	return allow(r, p), nil
}

// JSON-RPC error codes, and MCP's for a header that disagrees with the body.
const (
	codeInvalidRequest = -32600
	codeHeaderMismatch = -32020
)

// checkTool holds a tool call to the scopes that list the tool (pontive-spec
// 58 §6.1 step 5) and to unmapped: deny: a refusal, nil when it passes; err
// is ctx's. A refusal of scope is an HTTP 401 or 403, which MCP clients act
// on (D8).
func (s *Server) checkTool(ctx context.Context, p *resourceserver.Principal, name string) (resp *pontive.Response, entry, why string, err error) {
	e := s.m.MCP.Tools[name]
	if e != nil {
		entry = e.Name
	}
	if e == nil && s.m.Unmapped == mapfile.UnmappedDeny {
		return s.unmappedTool(name), "", "unmapped tool", nil
	}
	byTool, err := s.rs.ScopesByTool(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", "", ctx.Err()
		}
		return resourceserver.ErrorResponse(err), entry, "the API's scopes could not be read, and tool calls are refused until they are: " + err.Error(), nil
	}
	// A call that reaches the tool through a scope in the token's
	// approval_scopes needs the approval gate's action check with Pontive
	// (pontive-spec 51 §10.2), which this build does not make yet.
	for _, scope := range byTool[name] {
		if p.HasScope(scope) && slices.Contains(p.ApprovalScopes, scope) {
			return notYetResponse(), entry, notYetWhy + ": the call needs the approval gate's check", nil
		}
	}
	// No approval scope is held, so CheckToolCall tests scopes only and
	// asks Pontive nothing.
	check, err := s.rs.CheckToolCall(ctx, p, name, nil)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", "", ctx.Err()
		}
		return resourceserver.ErrorResponse(err), entry, "the tool call could not be checked: " + err.Error(), nil
	}
	// A refusal of scope, or, were an approval asked, the approval's.
	if refusal := check.Err(); refusal != nil {
		return resourceserver.ErrorResponse(refusal), entry, refusal.Error(), nil
	}
	return nil, "", "", nil
}

// unmappedRoute is unmapped: deny's answer to a route: 403
// insufficient_permission, since no scope would let it through.
func (s *Server) unmappedRoute() *pontive.Response {
	challenge := `Bearer error="insufficient_permission"`
	if u := s.rs.MetadataURL(); u != "" {
		challenge += ", resource_metadata=" + quote(u)
	}
	return (&resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientPermission,
		WWWAuthenticate: challenge,
		Description:     "this route is not mapped, and the gateway refuses routes it does not map",
	}).Response()
}

// unmappedTool is unmapped: deny's answer to a tool: a 403 naming no scope,
// as the SDK refuses a tool no scope lists, since no token could call it.
func (s *Server) unmappedTool(name string) *pontive.Response {
	challenge := "Bearer"
	if u := s.rs.MetadataURL(); u != "" {
		challenge += " resource_metadata=" + quote(u)
	}
	return (&resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientScope,
		WWWAuthenticate: challenge,
		Description:     fmt.Sprintf("the tool %q is not mapped, and the gateway refuses tools it does not map", name),
	}).Response()
}

// quote is an auth-param's quoted-string.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// notYet refuses a call whose entry asks Pontive, a permission or a
// feature: this build does not ask yet, and a call it cannot decide is
// never let through.
func (s *Server) notYet(r *request, p *resourceserver.Principal, e *mapfile.Entry) *authv3.CheckResponse {
	return s.refuse(r, p, e.Name, notYetResponse(), fmt.Sprintf("%s: the entry at line %d asks Pontive for a permission or a feature", notYetWhy, e.Line))
}

// notYetWhy starts the log line of a call refused because this build does
// not ask Pontive yet.
const notYetWhy = "not implemented yet, so the call is refused"

func notYetResponse() *pontive.Response {
	return jsonResponse(http.StatusServiceUnavailable, map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "this call is decided by Pontive, which this build of Tollgate does not ask yet",
	})
}

// refuse is a denial with resp, logged: one line per refusal, an error for
// a 5xx, which is the operator's to fix or to watch. Never the token or a
// tool's arguments.
func (s *Server) refuse(r *request, p *resourceserver.Principal, entry string, resp *pontive.Response, why string) *authv3.CheckResponse {
	level := slog.LevelInfo
	if resp.Status >= http.StatusInternalServerError {
		level = slog.LevelError
	}
	attrs := []any{"method", r.method, "path", r.path, "status", resp.Status, "reason", why}
	if entry != "" {
		attrs = append(attrs, "entry", entry)
		r.entry = entry
	}
	if p != nil {
		attrs = append(attrs, "sub", p.Sub)
		if p.Actor != nil {
			attrs = append(attrs, "actor", p.Actor.Sub)
		}
	}
	s.logger.Log(context.Background(), level, "refused", attrs...)
	return deny(resp)
}
