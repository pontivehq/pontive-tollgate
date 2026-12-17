package extauthz

import (
	"net/http"
	"strings"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"github.com/pontivehq/tollgate/internal/mapfile"
)

// partialBodyHeader is set by Envoy on a Check whose body it cut at
// max_request_bytes, when allow_partial_message lets it send part of one.
const partialBodyHeader = "x-envoy-auth-partial-body"

// pontiveHeaderPrefix starts every header Tollgate sets on an allow; a
// client's are removed (pontive-spec 58 D9).
const pontiveHeaderPrefix = "x-pontive-"

// request is what Tollgate reads of a Check.
type request struct {
	method string
	// target is the request target as sent, the query included.
	target string
	// path is target without its query.
	path string
	// segments are path's, decoded (mapfile.SplitPath); nil with badPath.
	segments []string
	// badPath says why the path cannot be matched; "" when it can.
	badPath string
	header  http.Header
	body    []byte
	// size is the request's size as the gateway saw it; 0 or -1 when
	// unknown.
	size int64
	// partial is the gateway's word that body is cut short.
	partial bool

	// What the Check found, for its metrics and span (observe.go). entry is
	// the map entry the call matched, "" for none. reason and refusedBy name
	// a refusal, a decision's reason and refused_by; when reason is "" it is
	// read from the refusal's body. failed is a refusal because Pontive did
	// not answer, which an MCP call gets as a 200 tool error.
	entry, reason, refusedBy string
	failed                   bool
}

func readRequest(req *authv3.CheckRequest) *request {
	h := req.GetAttributes().GetRequest().GetHttp()
	r := &request{
		method: h.GetMethod(),
		target: h.GetPath(),
		header: http.Header{},
		body:   h.GetRawBody(),
		size:   h.GetSize(),
	}
	if len(r.body) == 0 && h.GetBody() != "" {
		r.body = []byte(h.GetBody())
	}
	if raw := h.GetHeaderMap().GetHeaders(); len(raw) > 0 {
		// encode_raw_headers: repeated headers stay apart.
		for _, kv := range raw {
			v := string(kv.GetRawValue())
			if v == "" {
				v = kv.GetValue()
			}
			r.header.Add(kv.GetKey(), v)
		}
	} else {
		for k, v := range h.GetHeaders() {
			r.header.Add(k, v)
		}
	}
	r.path, _, _ = strings.Cut(r.target, "?")
	var err error
	if r.segments, err = mapfile.SplitPath(r.target); err != nil {
		r.badPath = err.Error()
	}
	r.partial = strings.EqualFold(r.get(partialBodyHeader), "true")
	return r
}

// get is a header's value, repeated ones joined by "," as Envoy joins them.
func (r *request) get(name string) string {
	return strings.Join(r.header.Values(name), ",")
}

// clientPontiveHeaders are the x-pontive-* headers the client sent, by
// lower-case name.
func (r *request) clientPontiveHeaders() []string {
	var out []string
	for k := range r.header {
		if name := strings.ToLower(k); strings.HasPrefix(name, pontiveHeaderPrefix) {
			out = append(out, name)
		}
	}
	return out
}
