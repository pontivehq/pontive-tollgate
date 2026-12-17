// Package mapfile loads Tollgate's map, tollgate.yaml (pontive-spec 58
// §6.2): the API it guards, its issuers, where its scopes come from, and per
// HTTP route or MCP tool what a call needs. Every error names the file and
// line, and every expression is compiled and type-checked at load.
package mapfile

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/pontivehq/pontive-go/resourceserver"

	"github.com/pontivehq/pontive-tollgate/internal/expr"
)

// Version is the map format this build reads.
const Version = 1

// Unmapped is what a route or tool with no entry gets.
type Unmapped string

const (
	// UnmappedVerify, the default: a valid token for the API, and for a tool
	// a scope that lists it.
	UnmappedVerify Unmapped = "verify"
	// UnmappedDeny: refused.
	UnmappedDeny Unmapped = "deny"
)

// Map is a loaded tollgate.yaml.
type Map struct {
	// Resource is the API's identifier: tokens must carry it in aud.
	Resource string
	// Issuers are the accepted issuers.
	Issuers []string
	// APIID is the registered API whose scopes and their tools are read from
	// Pontive; "" in file-only mode.
	APIID string
	// Scopes are the API's scopes and the tools each admits, in file-only
	// mode; nil when APIID is set.
	Scopes []resourceserver.Scope
	// Unmapped is what a route or tool with no entry gets.
	Unmapped Unmapped
	// MCP is the MCP endpoint, or nil.
	MCP *MCP
	// Routes are the HTTP routes, matched in order: the first that matches
	// decides.
	Routes []*Route
}

// MCP is the MCP endpoint and its tools' entries.
type MCP struct {
	// Path is the endpoint's path, as written.
	Path string
	// Tools are the entries by tool name.
	Tools map[string]*Entry

	segments []string
}

// Route is an HTTP route's entry.
type Route struct {
	// Method is the method it matches, upper case; "" for any. A GET route
	// matches HEAD too, which backends serve with the GET handler.
	Method string
	// Path is the path template.
	Path *Template
	Entry
}

// Matches is whether the route matches a request.
func (r *Route) Matches(method string, segments []string) (map[string]string, bool) {
	if !methodMatches(r.Method, method) {
		return nil, false
	}
	return r.Path.Match(segments)
}

// methodMatches is whether a route's method, "" for any, matches a
// request's.
func methodMatches(route, request string) bool {
	return route == "" || route == request || (route == http.MethodGet && request == http.MethodHead)
}

// Entry is what one route or tool needs (pontive-spec 58 D4): its scopes, a
// permission asked live, a feature consumed.
type Entry struct {
	// Name names the entry in logs: "mcp.tools.pay_invoice" or
	// "routes[0] POST /v1/invoices/{id}/pay".
	Name string
	// Line is where the entry starts in the file.
	Line int
	// Scopes are the scopes a route needs, every one; nil for a tool, whose
	// scopes are those that list it.
	Scopes []string
	// Permission is asked of Pontive on every call; "" for none.
	Permission string
	// Resource is what the permission is decided on; nil for none.
	Resource *Resource
	// Feature is consumed by a decision; "" for an unpaid entry.
	Feature string
	// Quantity is how much of the feature, a Quantity expression; nil for 1.
	Quantity *expr.Program
	// Summary is what an approver is shown, a String expression; nil for the
	// default.
	Summary *expr.Program
	// TransactionID is the paid call's transaction id, a String expression;
	// nil for the default: the Idempotency-Key header on a route, the
	// idempotency_key argument or the session's call id on MCP.
	TransactionID *expr.Program
	// Attempt is transaction_id: attempt, a random id per Check: a retry
	// may then be charged twice (pontive-spec 58 D7).
	Attempt bool
}

// Decides is whether the entry asks Pontive: it names a permission or a
// feature. An entry that does not is decided by the token and its scopes
// alone.
func (e *Entry) Decides() bool { return e.Permission != "" || e.Feature != "" }

// Resource is the object a permission is decided on.
type Resource struct {
	// Type is the resource type, such as invoice.
	Type string
	// ID is a String expression, such as route.id.
	ID *expr.Program
}

// IsMCPPath is whether a request path's segments, as SplitPath returns them,
// are the MCP endpoint's.
func (m *Map) IsMCPPath(segments []string) bool {
	return m.MCP != nil && slices.EqualFunc(m.MCP.segments, segments, strings.EqualFold)
}

// MatchRoute is the first route matching a request, with its path
// parameters; nil when none does.
func (m *Map) MatchRoute(method string, segments []string) (*Route, map[string]string) {
	for _, r := range m.Routes {
		if params, ok := r.Matches(method, segments); ok {
			return r, params
		}
	}
	return nil, nil
}

// Decides is whether any entry asks Pontive.
func (m *Map) Decides() bool {
	for _, r := range m.Routes {
		if r.Decides() {
			return true
		}
	}
	if m.MCP != nil {
		for _, e := range m.MCP.Tools {
			if e.Decides() {
				return true
			}
		}
	}
	return false
}

// Error is one thing wrong in the map, at a line.
type Error struct {
	File string
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
	}
	return e.File + ": " + e.Msg
}

// Load reads and checks the map at path.
func Load(path string) (*Map, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the map's path is the operator's own configuration
	if err != nil {
		return nil, fmt.Errorf("the map: %w", err)
	}
	return Parse(path, data)
}

// Parse reads and checks a map; name names it in errors. Its error joins
// every *Error found, each naming its line.
func Parse(name string, data []byte) (*Map, error) {
	p := &parser{file: name}
	m := p.document(data)
	if len(p.errs) > 0 {
		return nil, errors.Join(p.errs...)
	}
	return m, nil
}
