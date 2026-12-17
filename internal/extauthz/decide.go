package extauthz

// The calls Pontive decides (pontive-spec 58 §6.1 steps 7 and 8): an entry
// with a permission and no feature is an action check by token on AuthZEN,
// asked on every call; an entry with a feature is a decision in consume
// mode. Both are made with pontive-go's clients, so the bodies Tollgate
// sends are the SDKs' own: the token, the API's identifier as audience,
// the approval context, and for a decision the transaction id and the
// call's digest.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/authz"
	"github.com/pontivehq/pontive-go/decisions"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"

	"github.com/pontivehq/tollgate/internal/expr"
	"github.com/pontivehq/tollgate/internal/mapfile"
	"github.com/pontivehq/tollgate/internal/observe"
)

// decider asks Pontive about the calls the map's entries decide.
type decider struct {
	decisions *decisions.Client
	authz     *authz.Client
	late      *lateWrites
}

func newDecider(credential pontive.Credential, managementURL string, client *http.Client, logger *slog.Logger, metrics *observe.Metrics) (*decider, error) {
	late := newLateWrites(metrics, logger)
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	decide := *client
	decide.Transport = late.transport(base)
	api, err := management.New(management.Config{
		Credential:    credential,
		ManagementURL: managementURL,
		HTTPClient:    &decide,
		Logger:        logger,
		// A decision is retried only while consume_busy, by the decisions
		// client; a late write by its queue.
		MaxRetries: -1,
	})
	if err != nil {
		return nil, err
	}
	d, err := decisions.New(decisions.Config{Management: api, Logger: logger, OnError: late.failed})
	if err != nil {
		return nil, err
	}
	check := *client
	check.Transport = checkReader{next: base}
	az, err := authz.New(authz.Config{ManagementURL: managementURL, Credential: credential, HTTPClient: &check, Logger: logger})
	if err != nil {
		return nil, err
	}
	return &decider{decisions: d, authz: az, late: late}, nil
}

// call is a call an entry decides, as Tollgate read it.
type call struct {
	entry *mapfile.Entry
	vars  *expr.Vars
	// what is the call a decision pays for: the tool's name and arguments,
	// or the route's method and template with its path parameters and
	// query. Its digest is the decision's call_digest.
	what decisions.Call
	// tool is the MCP tool called, args its arguments as sent, id the
	// call's JSON-RPC id and session the MCP session it was sent in; all
	// empty for a route.
	tool    string
	args    json.RawMessage
	id      json.RawMessage
	session string
}

// routeCall is a route's call, as pontive-go's ConsumeMiddleware names it
// from the http.ServeMux pattern a request matched: the request's method in
// upper case and the route's path template, its path parameters decoded and
// its query (decisions.RouteCall).
func routeCall(r *request, route *mapfile.Route, params map[string]string) (decisions.Call, error) {
	_, rawQuery, _ := strings.Cut(r.target, "?")
	// The pattern always names the method, so a template holding a space
	// keeps it: RouteCall drops what comes before the first one.
	req := &http.Request{
		Method:  r.method,
		URL:     &url.URL{RawQuery: rawQuery},
		Pattern: strings.ToUpper(r.method) + " " + route.Path.String(),
	}
	for name, value := range params {
		req.SetPathValue(name, value)
	}
	return decisions.RouteCall(req)
}

// varsOf is what an entry's expressions read of a request.
func varsOf(r *request, p *resourceserver.Principal) *expr.Vars {
	headers := make(map[string]string, len(r.header))
	for name := range r.header {
		headers[strings.ToLower(name)] = r.get(name)
	}
	return &expr.Vars{Method: r.method, Path: r.path, Headers: headers, Claims: p.Claims}
}

// decide asks Pontive about a call its entry decides, and answers the
// gateway: allowed, with the decision on the upstream request, or refused
// in the call's own terms. err is ctx's.
func (s *Server) decide(ctx context.Context, r *request, p *resourceserver.Principal, c *call) (*authv3.CheckResponse, error) {
	e := c.entry
	in, err := evaluate(p, c)
	if err != nil {
		return s.refuseCall(r, p, c, err), nil
	}
	if e.Feature == "" {
		err := s.checkPermission(ctx, p, c, in)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return s.refuseCall(r, p, c, err), nil
		}
		return allow(r, p, &decided{outcome: observe.OutcomeAllowed}), nil
	}
	txn, err := transactionID(r, c)
	if err != nil {
		return s.refuseCall(r, p, c, err), nil
	}
	req := decisions.ConsumeRequest{
		Permission:    e.Permission,
		Resource:      in.resource,
		Feature:       e.Feature,
		Quantity:      in.quantity,
		TransactionID: txn,
		Call:          c.what,
		Approval:      decisionApproval(c, in),
	}
	callCtx, cancel := answerInTime(ctx)
	d, err := s.d.decisions.RequireAndConsume(callCtx, p, req)
	cancel()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return s.refuseCall(r, p, c, err), nil
	}
	outcome := observe.OutcomeAllowed
	if consumption := d.EntitlementConsumption(); consumption != nil && consumption.Replayed {
		outcome = observe.OutcomeReplayed
	}
	if d.Unavailable {
		// Billing did not answer, and the feature's on_unavailable, as last
		// seen for the payer, is allow: the usage is written once it
		// answers (D12).
		s.d.late.add()
		s.logger.Warn("billing did not answer; the call is let through by its feature's on_unavailable, and its usage written later",
			"method", r.method, "path", r.path, "entry", e.Name, "transaction_id", txn)
	}
	if d.TransactionID != "" {
		txn = d.TransactionID
	}
	return allow(r, p, &decided{outcome: outcome, transactionID: txn}), nil
}

// checkPermission is an entry's permission, asked live: an action check
// by token on AuthZEN, as the SDK's approval gate makes it (pontive-spec 58
// §6.1 step 7, D4). Nil when it is held; else the refusal, as a decision's
// error.
func (s *Server) checkPermission(ctx context.Context, p *resourceserver.Principal, c *call, in inputs) error {
	ctx, cancel := answerInTime(ctx)
	defer cancel()
	ans := &checkAnswer{}
	ctx = context.WithValue(ctx, checkAnswerKey{}, ans)
	res := authz.Resource{Type: in.resource.Type, ID: in.resource.ID}
	ac := checkApproval(c, in)
	ok, err := s.d.authz.Check(ctx, p, c.entry.Permission, res, authz.CheckOptions{Approval: &ac})
	var ae *approval.RequiredError
	switch {
	case errors.As(err, &ae) && ae.Reason == approval.ReasonUnavailable:
		// The check did not answer, which authz.Check, built for the
		// approval gate, says as approval_unavailable: the permission is
		// not decided, so the call is refused authorization unavailable.
		// Its cause only: the error wrapped would read as the approval's.
		return &decisions.UnavailableError{Half: decisions.HalfAuthorization, Err: errors.New(ae.Message)}
	case err != nil:
		return err
	case ok:
		return nil
	}
	reason := ans.reason
	if reason == "" {
		reason = management.ReasonNotPermitted
	}
	return &decisions.AuthorizationRefusedError{Reason: reason, RefusedSide: ans.refusedSide, Permission: c.entry.Permission, Resource: in.resource}
}

// inputs are what an entry's expressions compute for a call.
type inputs struct {
	resource decisions.Resource
	quantity string
	summary  string
}

// evaluate computes the entry's resource, quantity and summary. A
// permission with no resource is decided on the token's organization, or
// the instance for a token with none, as the SDK's permission check
// decides one.
func evaluate(p *resourceserver.Principal, c *call) (inputs, error) {
	e := c.entry
	var in inputs
	if e.Resource != nil {
		id, err := e.Resource.ID.EvalString(c.vars)
		if err == nil && id == "" {
			err = errors.New("produced an empty id")
		}
		if err != nil {
			return in, &evalError{field: "resource.id", src: e.Resource.ID.Source(), err: err}
		}
		in.resource = decisions.Resource{Type: e.Resource.Type, ID: id}
	} else {
		in.resource.Type, in.resource.ID = permissionObject(p)
		if in.resource.Type == "" {
			return in, &decisions.AuthorizationRefusedError{Reason: management.ReasonNotPermitted, Permission: e.Permission}
		}
	}
	if e.Quantity != nil {
		q, err := e.Quantity.EvalQuantity(c.vars)
		if err != nil {
			return in, &evalError{field: "quantity", src: e.Quantity.Source(), err: err}
		}
		in.quantity = q
	}
	if e.Summary != nil {
		summary, err := e.Summary.EvalString(c.vars)
		if err != nil {
			return in, &evalError{field: "summary", src: e.Summary.Source(), err: err}
		}
		in.summary = truncate(summary, maxSummary)
	}
	return in, nil
}

// maxSummary is the longest summary an approver is shown, in characters
// (pontive-spec 51 §7.1).
const maxSummary = 200

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[:n-1]) + "…"
}

// permissionObject is what a permission with no resource is decided on:
// the token's organization, else its instance; "" for neither.
func permissionObject(p *resourceserver.Principal) (resourceType, resourceID string) {
	if p.OrgID != "" {
		return resourceserver.ResourceTypeOrganization, p.OrgID
	}
	if s, ok := p.ClaimString("instance"); ok && s != "" {
		return resourceserver.ResourceTypeRoot, s
	}
	return "", ""
}

// decisionApproval is a decision's approval context: on a tool call, as
// the SDK's MCP adapter sends it, the entry's summary or "Call {tool}",
// bound to the call's arguments by their digest; on a route, as the SDK's
// route middleware sends it, the entry's summary alone, and none without
// one.
func decisionApproval(c *call, in inputs) *decisions.Approval {
	if c.tool == "" {
		if in.summary == "" {
			return nil
		}
		return &decisions.Approval{Summary: in.summary}
	}
	ac := checkApproval(c, in)
	return &decisions.Approval{Summary: ac.Summary, DetailsDigest: ac.DetailsDigest}
}

// checkApproval is an action check's approval context, as decisionApproval
// makes a decision's.
func checkApproval(c *call, in inputs) approval.Context {
	if c.tool == "" {
		return approval.Context{Summary: in.summary}
	}
	ac := approval.Context{Summary: in.summary}
	if ac.Summary == "" {
		ac.Summary = "Call " + c.tool
	}
	// The arguments were digested before any expression read them.
	ac.DetailsDigest, _ = resourceserver.ArgumentsDigest(c.args)
	return ac
}

// transactionID is a paid call's transaction id (D7): attempt's random one;
// else on MCP, in the SDK's order, the entry's expression, the call's
// idempotency_key argument, then the session's call id; on a route the
// entry's expression, else the Idempotency-Key header. With none the call
// is not run, transaction_id_required. An expression naming what the call
// does not carry gives none.
func transactionID(r *request, c *call) (string, error) {
	e := c.entry
	if e.Attempt {
		return attemptID()
	}
	mapped := ""
	if e.TransactionID != nil {
		v, err := e.TransactionID.EvalString(c.vars)
		switch {
		case expr.IsMissing(err):
		case err != nil:
			return "", &evalError{field: "transaction_id", src: e.TransactionID.Source(), err: err}
		default:
			mapped = v
		}
	}
	if c.tool != "" {
		return decisions.ToolTransactionID(mapped, c.args, c.session, c.id)
	}
	if e.TransactionID == nil {
		mapped = r.get("Idempotency-Key")
	}
	if mapped == "" {
		return "", fmt.Errorf("%w: the route's call carries no Idempotency-Key header, and its entry gives none", decisions.ErrTransactionIDRequired)
	}
	return mapped, nil
}

// attemptID is transaction_id: attempt's id, new for each Check, so a retry
// may be charged twice and is never free (D7).
func attemptID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "attempt_" + hex.EncodeToString(b), nil
}

// answerMargin is kept of the gateway's deadline to answer it in: a call to
// Pontive, and consume_busy's retries, end that much before it.
const answerMargin = 100 * time.Millisecond

// answerInTime is ctx for a call to Pontive, ending before the gateway's
// deadline by answerMargin, or a quarter of what is left when less is.
func answerInTime(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	margin := min(answerMargin, time.Until(deadline)/4)
	return context.WithDeadline(ctx, deadline.Add(-margin))
}

// evalError is an entry's expression that could not be evaluated for a
// call: the call is not run, 400 on a route and a tool error on MCP.
type evalError struct {
	field, src string
	err        error
}

func (e *evalError) Error() string { return e.field + ": " + e.err.Error() }

func (e *evalError) Unwrap() error { return e.err }

// refusal is a decision's or a check's error as Tollgate answers it: the
// error pontive-go's ErrorResponse and ToolResultText read, and the reason
// and refused_by it is counted under.
type refusal struct {
	err               error
	reason, refusedBy string
	// failed is a failure rather than a refusal: Pontive did not answer.
	failed bool
	// http answers an MCP client over HTTP, as for 401 and 403
	// insufficient_scope, which it acts on (D8).
	http bool
	// invalid is a call that cannot be decided as sent: 400
	// invalid_request on a route, as the SDK's middleware answers a call it
	// cannot build, and a tool error saying why on MCP.
	invalid bool
	// why is the log line's reason; err's text when "".
	why string
}

// refusalOf reads a decision's or a check's error. What says Pontive did
// not answer, the decision route's own words aside, is authorization
// unavailable: Tollgate fails closed (D12).
func refusalOf(err error) refusal {
	var (
		bearer  *resourceserver.BearerError
		appr    *approval.RequiredError
		authzR  *decisions.AuthorizationRefusedError
		ent     *decisions.EntitlementRefusedError
		unavail *decisions.UnavailableError
		apiErr  *management.APIError
		authzE  *authz.Error
	)
	var ev *evalError
	switch {
	case errors.As(err, &ev):
		// The log names the expression, never the value it read.
		return refusal{err: err, reason: "invalid_request", invalid: true,
			why: fmt.Sprintf("the entry's %s, %s, could not be evaluated for the call", ev.field, ev.src)}
	case errors.Is(err, decisions.ErrTransactionIDRequired):
		return refusal{err: err, reason: "transaction_id_required"}
	case errors.As(err, &bearer):
		return refusal{err: err, reason: bearer.Code, refusedBy: refusedByOf(bearer),
			http: bearer.Status == http.StatusUnauthorized || bearer.Code == resourceserver.CodeInsufficientScope}
	case errors.As(err, &appr):
		// The approval gate's approval_unavailable, which it answers when
		// Pontive does not, is a failure.
		return refusal{err: err, reason: appr.Reason, refusedBy: management.RefusedByApproval, failed: appr.Reason == approval.ReasonUnavailable}
	case errors.As(err, &authzR):
		return refusal{err: err, reason: authzR.Reason, refusedBy: management.RefusedByAuthorization}
	case errors.As(err, &ent):
		return refusal{err: err, reason: ent.Reason, refusedBy: management.RefusedByEntitlement}
	case errors.As(err, &unavail):
		reason := "authorization_unavailable"
		if unavail.Half == decisions.HalfEntitlement {
			reason = "entitlement_unavailable"
		}
		return refusal{err: err, reason: reason, failed: true}
	case errors.Is(err, decisions.ErrCustomerUnresolved):
		return refusal{err: err, reason: "customer_unresolved"}
	case errors.Is(err, decisions.ErrIdempotencyKeyReused):
		return refusal{err: err, reason: management.CodeIdempotencyKeyReused}
	case errors.Is(err, decisions.ErrIdempotencyKeyExhausted):
		return refusal{err: err, reason: management.CodeIdempotencyKeyExhausted}
	case errors.As(err, &authzE) && errors.Is(err, authz.ErrInvalidToken):
		return refusalOf(pontiveRefusedToken())
	case errors.As(err, &authzE) && (errors.Is(err, authz.ErrActorInvalid) || errors.Is(err, authz.ErrActorRefused)):
		return refusal{err: &decisions.AuthorizationRefusedError{Reason: authzE.Code}, reason: authzE.Code, refusedBy: management.RefusedByAuthorization}
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests:
		return refusal{err: err, reason: label(apiErr.Code, "rate_limited")}
	case errors.As(err, &apiErr) && apiErr.Code == resourceserver.CodeInvalidToken:
		return refusalOf(pontiveRefusedToken())
	case errors.Is(err, decisions.ErrInvalidRequest):
		return refusal{err: err, reason: "invalid_request", invalid: true}
	case errors.As(err, &apiErr) && apiErr.StatusCode < http.StatusInternalServerError &&
		apiErr.StatusCode != http.StatusUnauthorized && apiErr.StatusCode != http.StatusForbidden:
		// A request Pontive refused as malformed: this build's or the map's
		// to fix. 500, as the SDK answers it.
		return refusal{err: err, reason: "internal", failed: true}
	}
	// Not answered: a network failure, a timeout, a 5xx, or the decision
	// key refused.
	return refusal{err: &decisions.UnavailableError{Half: decisions.HalfAuthorization, Err: err}, reason: "authorization_unavailable", failed: true}
}

// pontiveRefusedToken is the 401 of a token Pontive would not accept,
// though it verified here, as the SDK answers it.
func pontiveRefusedToken() *resourceserver.BearerError {
	return &resourceserver.BearerError{
		Status:          http.StatusUnauthorized,
		Code:            resourceserver.CodeInvalidToken,
		WWWAuthenticate: `Bearer error="invalid_token"`,
		Description:     "Pontive did not accept the token",
	}
}

// refusedByOf is what refused a bearer error: the approval gate's
// insufficient_permission is Pontive's authorization.
func refusedByOf(be *resourceserver.BearerError) string {
	if be.Code == resourceserver.CodeInsufficientPermission {
		return management.RefusedByAuthorization
	}
	return ""
}

// label is a code as a metric label, or fallback.
func label(code, fallback string) string {
	if labelValue.MatchString(code) {
		return code
	}
	return fallback
}

// refuseCall answers a call its entry decides, refused: on a route the
// SDK's HTTP answer; on MCP a 200 tool error in the SDK's words, except a
// 401 or 403 insufficient_scope, which the client acts on (D8).
func (s *Server) refuseCall(r *request, p *resourceserver.Principal, c *call, err error) *authv3.CheckResponse {
	return s.answerRefusal(r, p, c.entry.Name, c.tool, c.id, refusalOf(err))
}

// answerRefusal answers a refusal, as refuseCall does; tool is "" for a
// route.
func (s *Server) answerRefusal(r *request, p *resourceserver.Principal, entry, tool string, id json.RawMessage, ref refusal) *authv3.CheckResponse {
	r.reason, r.refusedBy, r.failed = label(ref.reason, "other"), ref.refusedBy, ref.failed
	resp := decisions.ErrorResponse(ref.err)
	if ref.invalid {
		resp = jsonResponse(http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": ref.err.Error()}})
	}
	if tool != "" && !ref.http && hasID(id) {
		text := decisions.ToolResultText(tool, ref.err)
		if ref.invalid {
			text = fmt.Sprintf("The tool %q was not run: it could not be decided: %v.", tool, ref.err)
		}
		resp = resourceserver.ToolErrorResponse(id, text)
	}
	why := ref.why
	if why == "" {
		why = ref.err.Error()
	}
	return s.refuse(r, p, entry, resp, why)
}

// hasID is whether a JSON-RPC message has an id to answer: a notification
// has none, and gets an HTTP answer instead.
func hasID(id json.RawMessage) bool {
	id = bytes.TrimSpace(id)
	return len(id) > 0 && !bytes.Equal(id, []byte("null"))
}

// checkAnswerKey keys the checkAnswer a permission check's request reads
// its answer into.
type checkAnswerKey struct{}

// checkAnswer is why an action check refused: context.reason and
// context.refused_side of AuthZEN's answer, which pontive-go's authz.Check
// reads into its bool and drops.
type checkAnswer struct {
	reason, refusedSide string
}

// checkReader reads the reason of an action check's answer into the
// request's checkAnswer, and hands the answer on unchanged.
type checkReader struct {
	next http.RoundTripper
}

// maxCheckAnswer bounds the AuthZEN answer checkReader reads.
const maxCheckAnswer = 1 << 20

func (t checkReader) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.next.RoundTrip(req)
	ans, _ := req.Context().Value(checkAnswerKey{}).(*checkAnswer)
	if err != nil || ans == nil || res.StatusCode/100 != 2 || !strings.HasSuffix(req.URL.Path, "/evaluation") {
		return res, err
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxCheckAnswer))
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	var answer struct {
		Context struct {
			Reason      string `json:"reason"`
			RefusedSide string `json:"refused_side"`
		} `json:"context"`
	}
	if json.Unmarshal(body, &answer) == nil {
		ans.reason, ans.refusedSide = answer.Context.Reason, answer.Context.RefusedSide
	}
	return res, nil
}
