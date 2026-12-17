package extauthz

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/resourceserver"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pontivehq/tollgate/internal/observe"
)

// The headers an allow sets on the upstream request (pontive-spec 58 D9,
// §6.4), with headerDecision.
const (
	headerSub           = "x-pontive-sub"
	headerActor         = "x-pontive-actor"
	headerAgentInstance = "x-pontive-agent-instance"
	headerOrgID         = "x-pontive-org-id"
	headerClientID      = "x-pontive-client-id"
	headerTransactionID = "x-pontive-transaction-id"
)

// decided is what Pontive decided of a call it let through.
type decided struct {
	// outcome is x-pontive-decision: allowed, or replayed for a paid call
	// whose transaction id answered an earlier decision.
	outcome string
	// transactionID is a paid call's; "" for a permission check or the
	// approval gate.
	transactionID string
}

// allow is an OK answer: the principal's headers set, every other
// x-pontive-* header the client sent removed. x-pontive-decision is
// verified for a call let through on its token and scopes alone, else
// what Pontive decided, d. A header Tollgate sets overwrites the client's,
// so it is not also listed for removal: a gateway that applies removals
// after it sets headers would take Tollgate's away. The values set go into
// the dynamic metadata as well (D9).
func allow(r *request, p *resourceserver.Principal, d *decided) *authv3.CheckResponse {
	var set []*corev3.HeaderValueOption
	var names []string
	add := func(name, value string) {
		if value == "" {
			return
		}
		set = append(set, header(name, value, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD))
		names = append(names, name)
	}
	if p != nil {
		add(headerSub, p.Sub)
		actor, instance := agentOf(p)
		add(headerActor, actor)
		add(headerAgentInstance, instance)
		add(headerOrgID, p.OrgID)
		add(headerClientID, p.ClientID)
		decision := observe.OutcomeVerified
		if d != nil {
			add(headerTransactionID, d.transactionID)
			decision = d.outcome
		}
		add(headerDecision, decision)
	}
	var remove []string
	for _, name := range r.clientPontiveHeaders() {
		if !slices.Contains(names, name) {
			remove = append(remove, name)
		}
	}
	slices.Sort(remove)
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{
			Headers:         set,
			HeadersToRemove: remove,
		}},
		DynamicMetadata: dynamicMetadata(set),
	}
}

// agentOf is the agent behind a call and its running copy: a delegated
// token's actor, or a token whose subject is itself an agent; "" for a
// call no agent makes.
func agentOf(p *resourceserver.Principal) (actor, instance string) {
	switch {
	case p.Actor != nil && p.Actor.Kind == resourceserver.KindAgent:
		return p.Actor.Sub, p.Actor.AgentInstance
	case p.Kind == resourceserver.KindAgent:
		return p.Sub, p.AgentInstance
	}
	return "", ""
}

// dynamicMetadata holds the x-pontive-* values an allow sets, for the
// gateway's access log and its rate limits per caller: Envoy keeps them
// under envoy.filters.http.ext_authz. Each is named as its header without
// the prefix, in snake case: x-pontive-client-id is client_id.
func dynamicMetadata(set []*corev3.HeaderValueOption) *structpb.Struct {
	if len(set) == 0 {
		return nil
	}
	fields := make(map[string]*structpb.Value, len(set))
	for _, h := range set {
		name, ok := strings.CutPrefix(h.GetHeader().GetKey(), pontiveHeaderPrefix)
		if !ok {
			continue
		}
		fields[strings.ReplaceAll(name, "-", "_")] = structpb.NewStringValue(h.GetHeader().GetValue())
	}
	return &structpb.Struct{Fields: fields}
}

// deny is a denial carrying resp: its status, headers and body go to the
// client as they are, a 200 MCP tool error included.
func deny(resp *pontive.Response) *authv3.CheckResponse {
	code := codes.PermissionDenied
	if resp.Status == http.StatusUnauthorized {
		code = codes.Unauthenticated
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	if _, defined := typev3.StatusCode_name[int32(status)]; !defined { //nolint:gosec // an HTTP status fits
		status = http.StatusForbidden
	}
	names := make([]string, 0, len(resp.Header))
	for name := range resp.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	var headers []*corev3.HeaderValueOption
	for _, name := range names {
		for i, v := range resp.Header[name] {
			action := corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD
			if i > 0 {
				action = corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD
			}
			headers = append(headers, header(strings.ToLower(name), v, action))
		}
	}
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(code)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(status)}, //nolint:gosec // an HTTP status fits
			Headers: headers,
			Body:    string(resp.Body),
		}},
	}
}

func header(name, value string, action corev3.HeaderValueOption_HeaderAppendAction) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: name, Value: value},
		AppendAction: action,
	}
}

// jsonResponse is an answer with a JSON body, as the SDK writes its own:
// Content-Type application/json, Cache-Control no-store, a closing newline.
func jsonResponse(status int, body any) *pontive.Response {
	b, err := json.Marshal(body)
	if err == nil {
		b = append(b, '\n')
	}
	return &pontive.Response{
		Status: status,
		Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
		Body:   b,
	}
}

// jsonrpcError is an answer with a JSON-RPC error for no one message: a
// batch's, or a body's as a whole.
func jsonrpcError(status, code int, message string) *pontive.Response {
	return jsonResponse(status, map[string]any{
		"jsonrpc": "2.0", "id": nil,
		"error": map[string]any{"code": code, "message": message},
	})
}

// textResponse is an answer as net/http's http.Error writes it, the SDK's
// middleware's for a body it cannot read.
func textResponse(status int, text string) *pontive.Response {
	return &pontive.Response{
		Status: status,
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}},
		Body:   []byte(text + "\n"),
	}
}
