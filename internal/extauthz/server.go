// Package extauthz is Tollgate's answer to a gateway: Envoy's external
// authorization gRPC service, envoy.service.auth.v3.Authorization/Check,
// which Envoy, Istio and agentgateway all call (pontive-spec 58 D2).
//
// Per request (§6.1): public paths pass; the token is verified locally;
// on the MCP path the JSON-RPC body is read and a tools/call held to the
// scopes that list its tool, and to the approval gate when the token
// reaches it through an approval scope; elsewhere the route is matched by
// method and path template. An unmapped call needs only that, unless the
// map says unmapped: deny. An entry with a permission is asked of Pontive
// on every call, and one with a feature is decided and charged (decide.go).
package extauthz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/decisions"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/pontivehq/tollgate/internal/mapfile"
	"github.com/pontivehq/tollgate/internal/observe"
)

// DefaultMaxBodyBytes bounds the MCP body Tollgate reads: 1 MiB, the limit
// the gateway guides set (pontive-spec 58 D6).
const DefaultMaxBodyBytes = 1 << 20

// DefaultDecisionTimeout is the deadline of a Check the gateway sends none
// with: 3 seconds, the timeout the gateway guides set (pontive-spec 58 D12).
const DefaultDecisionTimeout = 3 * time.Second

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
	// DecisionTimeout is the deadline of a Check the gateway sends none
	// with, as agentgateway sends none: set it to the gateway's own timeout
	// for Tollgate's answer. Tollgate answers within it, every call to
	// Pontive and every consume_busy retry ending answerMargin before it, so
	// the gateway gets Tollgate's answer rather than its own failure. A
	// Check with a deadline is bounded by that one instead.
	// DefaultDecisionTimeout when zero.
	DecisionTimeout time.Duration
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
	// timeout is the deadline of a Check that has none.
	timeout time.Duration
	// d decides the map's entries with Pontive; nil for a map whose entries
	// need only the token.
	d *decider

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
	tracer := tp.Tracer("github.com/pontivehq/tollgate")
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
	var d *decider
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
		if m.Decides() {
			var err error
			if d, err = newDecider(credential, managementURL, client, logger, opts.Metrics); err != nil {
				return nil, err
			}
		}
	}
	rs, err := resourceserver.New(cfg)
	if err != nil {
		return nil, err
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	timeout := opts.DecisionTimeout
	if timeout <= 0 {
		timeout = DefaultDecisionTimeout
	}
	return &Server{
		m: m, rs: rs, logger: logger, maxBody: maxBody, timeout: timeout, d: d,
		client: client, metrics: opts.Metrics, tracer: tracer,
	}, nil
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
	ctx, cancel := s.inTime(ctx)
	defer cancel()
	resp, err := s.check(ctx, r)
	done(resp, err)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	return resp, nil
}

// inTime is a Check's ctx with a deadline: the gateway's, else the decision
// timeout's. A gateway that sends none, as agentgateway sends none, still
// stops waiting at its own timeout; without one here, a consume_busy
// Retry-After would be waited out after it had, and a retry sent to
// Pontive for a call the gateway already refused.
func (s *Server) inTime(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, s.timeout)
}

// check answers one request, or returns ctx's error.
func (s *Server) check(ctx context.Context, r *request) (*authv3.CheckResponse, error) {
	if r.badPath != "" {
		return s.refuse(r, nil, "", jsonResponse(http.StatusBadRequest, map[string]string{
			"error": "invalid_request", "error_description": r.badPath,
		}), r.badPath), nil
	}
	if s.public(r) {
		return allow(r, nil, nil), nil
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
	// The issuer's keys may be fetched: in time for the answer.
	callCtx, cancel := answerInTime(ctx)
	p, err := s.rs.VerifyAuthorization(callCtx, r.get("Authorization"), resourceserver.BearerOptions{Scopes: scopes})
	cancel()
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
	route, params := s.m.MatchRoute(r.method, r.segments)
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
	case route == nil || !route.Decides():
		return allow(r, p, nil), nil
	}
	c := &call{entry: &route.Entry, vars: varsOf(r, p)}
	c.vars.Route = params
	if c.what, err = routeCall(r, route, params); err != nil {
		if errors.Is(err, decisions.ErrInvalidRequest) {
			err = &invalidCall{text: "the call's query string does not decode", cause: err}
		}
		return s.refuseCall(r, p, c, err), nil
	}
	return s.decide(ctx, r, p, c)
}

func (s *Server) checkMCP(ctx context.Context, r *request) (*authv3.CheckResponse, error) {
	p, refused, err := s.verify(ctx, r, nil)
	if refused != nil || err != nil {
		return refused, err
	}
	// Only a POST carries a JSON-RPC request; a GET stream or a DELETE
	// ending a session calls no tool.
	if r.method != http.MethodPost {
		return allow(r, p, nil), nil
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
	// Mcp-Method and Mcp-Name, each whenever the client sent it, are held
	// to the body, so no header a later reader might trust disagrees with
	// the call Tollgate decided (pontive-spec 58 D6).
	if err := resourceserver.CheckMCPHeaders(r.header, msg); err != nil {
		return s.refuse(r, p, "", resourceserver.ErrorResponse(err), err.Error()), nil
	}
	// Methods other than tools/call pass on the token alone.
	if msg.ToolCall == nil {
		return allow(r, p, nil), nil
	}
	return s.checkTool(ctx, r, p, msg)
}

// checkTool decides one tools/call: its scopes and the approval gate, then
// its entry. A refusal other than 401 and 403 insufficient_scope is a 200
// tool error, in the SDK's words (D8).
func (s *Server) checkTool(ctx context.Context, r *request, p *resourceserver.Principal, msg resourceserver.MCPMessage) (*authv3.CheckResponse, error) {
	tc := msg.ToolCall
	e := s.m.MCP.Tools[tc.Name]
	entry := ""
	if e != nil {
		entry = e.Name
		r.entry = entry
	}
	gated, ref, err := s.gateTool(ctx, p, tc.Name, tc.Arguments)
	if err != nil {
		return nil, err
	}
	if ref != nil {
		return s.answerRefusal(r, p, entry, tc.Name, msg.ID, *ref), nil
	}
	if e == nil || !e.Decides() {
		var d *decided
		if gated {
			d = &decided{outcome: observe.OutcomeAllowed}
		}
		return allow(r, p, d), nil
	}
	c := &call{
		entry:   e,
		vars:    varsOf(r, p),
		what:    decisions.Call{Name: tc.Name, Arguments: tc.Arguments},
		tool:    tc.Name,
		args:    tc.Arguments,
		id:      msg.ID,
		session: r.get("Mcp-Session-Id"),
	}
	c.vars.ToolName, c.vars.Arguments = tc.Name, tc.Arguments
	// Arguments that name a member twice are read one way here and maybe
	// another by the tool: refused before any expression reads them.
	if !digestible(tc.Arguments) {
		return s.answerRefusal(r, p, entry, tc.Name, msg.ID, refusalOf(s.undigestable(tc.Name))), nil
	}
	return s.decide(ctx, r, p, c)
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

// checkBatch holds a 2025-03-26 batch's tool calls to their scopes, and to
// the approval gate. One answer cannot carry a decision per call, so a
// batch holding a mapped call is refused (pontive-spec 58 D6), and a
// refusal is an HTTP answer, as the SDK answers a batch.
func (s *Server) checkBatch(ctx context.Context, r *request, p *resourceserver.Principal, msgs resourceserver.MCPMessages) (*authv3.CheckResponse, error) {
	if len(r.header.Values("Mcp-Method")) > 0 || len(r.header.Values("Mcp-Name")) > 0 {
		return s.refuse(r, p, "", jsonrpcError(http.StatusBadRequest, codeHeaderMismatch,
			"Header mismatch: a batch carries no Mcp-Method or Mcp-Name header"), "MCP headers on a batch"), nil
	}
	gated := false
	for _, m := range msgs.ToolCalls() {
		if e := s.m.MCP.Tools[m.ToolCall.Name]; e != nil {
			return s.refuse(r, p, e.Name, jsonrpcError(http.StatusBadRequest, codeInvalidRequest,
				"Invalid Request: a batch holding a call to the tool "+m.ToolCall.Name+", which this gateway decides, is refused; send each call on its own"), "a batch holding a mapped call"), nil
		}
		passed, ref, err := s.gateTool(ctx, p, m.ToolCall.Name, m.ToolCall.Arguments)
		if err != nil {
			return nil, err
		}
		if ref != nil {
			return s.answerRefusal(r, p, "", "", nil, *ref), nil
		}
		gated = gated || passed
	}
	var d *decided
	if gated {
		d = &decided{outcome: observe.OutcomeAllowed}
	}
	return allow(r, p, d), nil
}

// JSON-RPC error codes, and MCP's for a header that disagrees with the body.
const (
	codeInvalidRequest = -32600
	codeHeaderMismatch = -32020
)

// gateTool holds a tool call to the scopes that list the tool (pontive-spec
// 58 §6.1 step 5) and to unmapped: deny; and when the token reaches the
// tool through a scope in its approval_scopes, to the approval gate's
// action check, with the arguments' digest (51 §10.2, §6.1 step 6). gated
// is whether Pontive was asked and allowed it; ref is the refusal, nil when
// it passes; err is ctx's.
func (s *Server) gateTool(ctx context.Context, p *resourceserver.Principal, name string, arguments json.RawMessage) (gated bool, ref *refusal, err error) {
	if s.m.MCP.Tools[name] == nil && s.m.Unmapped == mapfile.UnmappedDeny {
		return false, &refusal{err: s.unmappedTool(name), reason: resourceserver.CodeInsufficientScope, http: true, why: "unmapped tool"}, nil
	}
	scopesCtx, cancel := answerInTime(ctx)
	_, err = s.rs.ScopesByTool(scopesCtx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return false, nil, ctx.Err()
		}
		u := &decisions.UnavailableError{Half: decisions.HalfAuthorization, Err: err}
		return false, &refusal{err: u, reason: "authorization_unavailable", failed: true,
			why: "the API's scopes could not be read, and tool calls are refused until they are: " + err.Error()}, nil
	}
	callCtx, cancel := answerInTime(ctx)
	check, err := s.rs.CheckToolCall(callCtx, p, name, arguments)
	cancel()
	if ctx.Err() != nil {
		return false, nil, ctx.Err()
	}
	if err != nil {
		r := refusalOf(err)
		r.why = "the tool call could not be checked: " + err.Error()
		return false, &r, nil
	}
	// A refusal of scope, or the approval gate's.
	if refused := s.gateRefusal(check, name, arguments); refused != nil {
		r := refusalOf(refused)
		if check.Refusal != nil && check.Refusal.Status == http.StatusUnauthorized {
			// The log keeps what Pontive said; the client is not told.
			r.why = check.Refusal.Error()
		}
		return false, &r, nil
	}
	return check.ApprovalScope != "", nil, nil
}

// gateRefusal is the tool gate's refusal as Tollgate answers it, nil when it
// let the call through: the SDK's, but in words of Tollgate's own where the
// SDK's would carry an error's text to the client: a token Pontive refused,
// and arguments that cannot be digested.
func (s *Server) gateRefusal(check *resourceserver.ToolCheck, name string, arguments json.RawMessage) error {
	be := check.Refusal
	switch {
	case be == nil:
		return check.Err()
	case be.Status == http.StatusUnauthorized:
		// The token was verified here, so only Pontive refuses it at the
		// gate. The challenge is the gate's.
		return &resourceserver.BearerError{
			Status: be.Status, Code: resourceserver.CodeInvalidToken, WWWAuthenticate: be.WWWAuthenticate,
			Description: pontiveRefusedToken().Description,
		}
	case be.Code == resourceserver.CodeInsufficientPermission:
		// The gate refuses arguments it cannot digest before it asks
		// Pontive anything.
		if !digestible(arguments) {
			return s.undigestable(name)
		}
	}
	return be
}

// digestible is whether a tool call's arguments can be digested. Why not
// is never said: the error may quote an argument.
func digestible(arguments json.RawMessage) bool {
	_, err := resourceserver.ArgumentsDigest(arguments)
	return err == nil
}

// undigestable is the refusal of a tool call whose arguments cannot be
// digested, 403 insufficient_permission as the SDK's tool gate refuses one:
// arguments read two ways must not bind one decision or one approval.
func (s *Server) undigestable(tool string) *resourceserver.BearerError {
	return s.insufficientPermission(fmt.Sprintf("the arguments of the call to the tool %q cannot be digested: "+
		"a member is named twice, a number is out of range, or a string is not UTF-8", tool))
}

// insufficientPermission is the 403 of a call Tollgate refuses as the
// SDK's tool gate refuses one: insufficient_permission, naming why.
func (s *Server) insufficientPermission(why string) *resourceserver.BearerError {
	challenge := `Bearer error="insufficient_permission"`
	if u := s.rs.MetadataURL(); u != "" {
		challenge += ", resource_metadata=" + quote(u)
	}
	return &resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientPermission,
		WWWAuthenticate: challenge,
		Description:     why,
	}
}

// unmappedRoute is unmapped: deny's answer to a route: 403
// insufficient_permission, since no scope would let it through.
func (s *Server) unmappedRoute() *pontive.Response {
	return s.insufficientPermission("this route is not mapped, and the gateway refuses routes it does not map").Response()
}

// unmappedTool is unmapped: deny's answer to a tool: a 403 naming no scope,
// as the SDK refuses a tool no scope lists, since no token could call it.
func (s *Server) unmappedTool(name string) *resourceserver.BearerError {
	challenge := "Bearer"
	if u := s.rs.MetadataURL(); u != "" {
		challenge += " resource_metadata=" + quote(u)
	}
	return &resourceserver.BearerError{
		Status:          http.StatusForbidden,
		Code:            resourceserver.CodeInsufficientScope,
		WWWAuthenticate: challenge,
		Description:     fmt.Sprintf("the tool %q is not mapped, and the gateway refuses tools it does not map", name),
	}
}

// quote is an auth-param's quoted-string.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// refuse is a denial with resp, logged: one line per refusal, an error for
// a 5xx or a failure answered as a tool error, which is the operator's to
// fix or to watch. Never the token or a tool's arguments.
func (s *Server) refuse(r *request, p *resourceserver.Principal, entry string, resp *pontive.Response, why string) *authv3.CheckResponse {
	level := slog.LevelInfo
	if resp.Status >= http.StatusInternalServerError || r.failed {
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
