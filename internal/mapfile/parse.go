package mapfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/pontivehq/pontive-go/resourceserver"
	"go.yaml.in/yaml/v3"

	"github.com/pontivehq/pontive-tollgate/internal/expr"
)

// parser walks the YAML node tree, so every error can name its line, and
// collects the errors instead of stopping at the first.
type parser struct {
	file string
	errs []error
}

func (p *parser) errorf(n *yaml.Node, format string, args ...any) {
	line := 0
	if n != nil {
		line = n.Line
	}
	p.errs = append(p.errs, &Error{File: p.file, Line: line, Msg: fmt.Sprintf(format, args...)})
}

// pair is a mapping's key and value.
type pair struct {
	key   string
	at    *yaml.Node // the key, for its line
	value *yaml.Node
}

func resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// mapping is a mapping's pairs in order; false, reported, when n is not a
// mapping or names a key twice.
func (p *parser) mapping(n *yaml.Node, where string) ([]pair, bool) {
	n = resolve(n)
	if n.Kind != yaml.MappingNode {
		p.errorf(n, "%s is a mapping of keys to values", where)
		return nil, false
	}
	pairs := make([]pair, 0, len(n.Content)/2)
	seen := map[string]bool{}
	ok := true
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := resolve(n.Content[i]), n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			p.errorf(k, "%s: a key is a plain name", where)
			ok = false
			continue
		}
		if seen[k.Value] {
			p.errorf(k, "%s: the key %q is named twice", where, k.Value)
			ok = false
			continue
		}
		seen[k.Value] = true
		pairs = append(pairs, pair{key: k.Value, at: k, value: resolve(v)})
	}
	return pairs, ok
}

func (p *parser) unknown(kv pair, where string, keys ...string) {
	p.errorf(kv.at, "%s: unknown key %q; the keys are %s", where, kv.key, strings.Join(keys, ", "))
}

// isNull is an empty value: nothing, ~ or null.
func isNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

// str is a scalar's text; false, reported, when n is not a scalar or is
// empty.
func (p *parser) str(n *yaml.Node, where string) (string, bool) {
	if n.Kind != yaml.ScalarNode {
		p.errorf(n, "%s is a single value", where)
		return "", false
	}
	if isNull(n) || strings.TrimSpace(n.Value) == "" {
		p.errorf(n, "%s is empty", where)
		return "", false
	}
	return n.Value, true
}

// name is a str with no whitespace: a key, a permission, a feature.
func (p *parser) name(n *yaml.Node, where string) (string, bool) {
	s, ok := p.str(n, where)
	if ok && strings.ContainsFunc(s, isSpace) {
		p.errorf(n, "%s: %q holds whitespace", where, s)
		return "", false
	}
	return s, ok
}

func isSpace(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }

// names is a sequence of names, at least one.
func (p *parser) names(n *yaml.Node, where string) ([]string, bool) {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "%s is a list, such as [a, b]", where)
		return nil, false
	}
	if len(n.Content) == 0 {
		p.errorf(n, "%s is empty", where)
		return nil, false
	}
	out := make([]string, 0, len(n.Content))
	ok := true
	for i, item := range n.Content {
		s, good := p.name(resolve(item), fmt.Sprintf("%s[%d]", where, i))
		ok = ok && good
		out = append(out, s)
	}
	return out, ok
}

// document is the whole map.
func (p *parser) document(data []byte) *Map {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			p.errorf(nil, "the map is empty")
		} else {
			p.errorf(nil, "%v", err)
		}
		return nil
	}
	var next yaml.Node
	switch err := dec.Decode(&next); {
	case err == nil:
		p.errorf(&next, "the map is one YAML document, and a second starts here")
	case !errors.Is(err, io.EOF):
		p.errorf(nil, "%v", err)
	}
	if len(doc.Content) == 0 || isNull(resolve(doc.Content[0])) {
		p.errorf(nil, "the map is empty")
		return nil
	}
	root := resolve(doc.Content[0])
	pairs, _ := p.mapping(root, "the map")

	m := &Map{Unmapped: UnmappedVerify}
	var version, resource, issuers, scopes, mcp, routes *pair
	for i := range pairs {
		kv := &pairs[i]
		switch kv.key {
		case "version":
			version = kv
			if kv.value.Kind != yaml.ScalarNode || kv.value.Tag != "!!int" {
				p.errorf(kv.value, "version is a number: %d", Version)
			} else if kv.value.Value != fmt.Sprint(Version) {
				p.errorf(kv.value, "version: this Tollgate reads map version %d, and the map is version %s", Version, kv.value.Value)
			}
		case "resource":
			resource = kv
			if s, ok := p.name(kv.value, "resource"); ok {
				m.Resource = s
			}
		case "issuers":
			issuers = kv
			m.Issuers = p.issuers(kv.value)
		case "api_id":
			if s, ok := p.name(kv.value, "api_id"); ok {
				if !strings.HasPrefix(s, "api_") {
					p.errorf(kv.value, "api_id is a registered API's id, api_…; %q is not one", s)
				}
				m.APIID = s
			}
		case "scopes":
			scopes = kv
			m.Scopes = p.scopes(kv.value)
		case "unmapped":
			if s, ok := p.str(kv.value, "unmapped"); ok {
				switch Unmapped(s) {
				case UnmappedVerify, UnmappedDeny:
					m.Unmapped = Unmapped(s)
				default:
					p.errorf(kv.value, "unmapped is verify or deny, not %q", s)
				}
			}
		case "mcp":
			mcp = kv
		case "routes":
			routes = kv
		case "lines":
			p.refuseLines(kv, "lines")
		default:
			p.unknown(*kv, "the map", "version", "resource", "issuers", "api_id", "scopes", "unmapped", "mcp", "routes")
		}
	}
	if version == nil {
		p.errorf(root, "version is required: version: %d", Version)
	}
	if resource == nil {
		p.errorf(root, "resource is required: the API's identifier, which tokens carry in aud")
	}
	if issuers == nil {
		p.errorf(root, "issuers is required: the instance's issuers, such as [https://acme.auth.us.pontive.app]")
	}
	if scopes != nil && m.APIID != "" {
		p.errorf(scopes.at, "scopes and api_id are two sources of the same scopes: keep api_id to read them from Pontive, or scopes alone for file-only mode")
		m.Scopes = nil
	}
	if mcp != nil {
		m.MCP = p.mcp(mcp)
		if m.MCP != nil && m.APIID == "" && scopes == nil {
			p.errorf(mcp.at, "mcp: a tool is called with a scope that lists it, and no scope is known: set api_id to read the API's scopes from Pontive, or list them under scopes")
		}
	}
	if routes != nil {
		m.Routes = p.routes(routes.value)
	}
	p.crossCheck(m, root, routes)
	return m
}

// crossCheck finds what no one key shows: routes that can never match.
func (p *parser) crossCheck(m *Map, root *yaml.Node, routes *pair) {
	for i, r := range m.Routes {
		if m.MCP != nil && m.MCP.segments != nil {
			if _, ok := r.Path.Match(m.MCP.segments); ok {
				p.errorf(lineNode(r.Line), "%s matches the MCP path %s, which Tollgate reads as MCP: no route can match it", r.Name, m.MCP.Path)
			}
		}
		for _, earlier := range m.Routes[:i] {
			if methodMatches(earlier.Method, r.Method) && earlier.Path.covers(r.Path) {
				p.errorf(lineNode(r.Line), "%s can never match: %s, before it, matches every request it does", r.Name, earlier.Name)
				break
			}
		}
	}
	if m.Unmapped == UnmappedDeny && len(m.Routes) == 0 && (m.MCP == nil || len(m.MCP.Tools) == 0) {
		at := root
		if routes != nil {
			at = routes.at
		}
		p.errorf(at, "unmapped: deny with nothing mapped refuses every call: map a route or a tool")
	}
}

func lineNode(line int) *yaml.Node { return &yaml.Node{Line: line} }

func (p *parser) refuseLines(kv *pair, where string) {
	p.errorf(kv.at, "%s: a call priced after it runs cannot be charged at the gateway, which sees only the request; an entry consumes a quantity known before the call, and a call priced by its lines keeps the SDK's hold in the backend (requireAndHold)", where)
}

func (p *parser) issuers(n *yaml.Node) []string {
	list, ok := p.names(n, "issuers")
	if !ok {
		return nil
	}
	for i, iss := range list {
		u, err := url.Parse(iss)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			p.errorf(resolve(n.Content[i]), "issuers[%d]: %q is not an issuer URL, such as https://acme.auth.us.pontive.app", i, iss)
		}
	}
	return list
}

// toolName is an MCP tool's name: 1 to 128 of A-Z, a-z, 0-9, _, - and .
var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// scopes are file-only mode's scopes, in the management API's shape.
func (p *parser) scopes(n *yaml.Node) []resourceserver.Scope {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "scopes is a list of the API's scopes, in the management API's shape: - key: invoices:pay")
		return nil
	}
	out := []resourceserver.Scope{}
	seen := map[string]bool{}
	for i, item := range n.Content {
		where := fmt.Sprintf("scopes[%d]", i)
		pairs, ok := p.mapping(item, where)
		if !ok {
			continue
		}
		var s resourceserver.Scope
		for _, kv := range pairs {
			switch kv.key {
			case "key":
				s.Key, _ = p.name(kv.value, where+".key")
			case "description":
				s.Description, _ = p.str(kv.value, where+".description")
			case "display_name":
				s.DisplayName, _ = p.str(kv.value, where+".display_name")
			case "origin":
				s.Origin, _ = p.str(kv.value, where+".origin")
			case "tools":
				s.Tools = p.scopeTools(kv.value, where+".tools")
			default:
				p.unknown(kv, where, "key", "description", "display_name", "origin", "tools")
			}
		}
		switch {
		case s.Key == "":
			p.errorf(resolve(item), "%s: key is required", where)
		case seen[s.Key]:
			p.errorf(resolve(item), "%s: the scope %q is listed twice", where, s.Key)
		}
		seen[s.Key] = true
		out = append(out, s)
	}
	return out
}

func (p *parser) scopeTools(n *yaml.Node, where string) []resourceserver.Tool {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "%s is a list of tools: - name: pay_invoice", where)
		return nil
	}
	var out []resourceserver.Tool
	for i, item := range n.Content {
		at := fmt.Sprintf("%s[%d]", where, i)
		pairs, ok := p.mapping(item, at)
		if !ok {
			continue
		}
		var t resourceserver.Tool
		for _, kv := range pairs {
			switch kv.key {
			case "name":
				if s, ok := p.str(kv.value, at+".name"); ok {
					if !toolName.MatchString(s) {
						p.errorf(kv.value, "%s.name: %q is not an MCP tool name: 1 to 128 of A-Z, a-z, 0-9, _, - and .", at, s)
					}
					t.Name = s
				}
			case "title":
				t.Title, _ = p.str(kv.value, at+".title")
			case "read_only":
				t.ReadOnly = p.boolean(kv.value, at+".read_only")
			case "destructive":
				t.Destructive = p.boolean(kv.value, at+".destructive")
			default:
				p.unknown(kv, at, "name", "title", "read_only", "destructive")
			}
		}
		if t.Name == "" {
			p.errorf(resolve(item), "%s: name is required", at)
		}
		out = append(out, t)
	}
	return out
}

func (p *parser) boolean(n *yaml.Node, where string) bool {
	var b bool
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" || n.Decode(&b) != nil {
		p.errorf(n, "%s is true or false", where)
	}
	return b
}

func (p *parser) mcp(kv *pair) *MCP {
	n := kv.value
	pairs, ok := p.mapping(n, "mcp")
	if !ok {
		return nil
	}
	m := &MCP{Tools: map[string]*Entry{}}
	env, err := expr.NewMCPEnv()
	if err != nil {
		p.errorf(n, "mcp: %v", err)
		return nil
	}
	var path *pair
	for i := range pairs {
		kv := &pairs[i]
		switch kv.key {
		case "path":
			path = kv
			s, ok := p.str(kv.value, "mcp.path")
			if !ok {
				continue
			}
			segments, err := SplitPath(s)
			if err != nil || strings.ContainsAny(s, "?#{}") {
				p.errorf(kv.value, "mcp.path is the MCP endpoint's path, such as /mcp; %q is not one", s)
				continue
			}
			m.Path, m.segments = s, segments
		case "tools":
			p.tools(kv.value, env, m)
		default:
			p.unknown(*kv, "mcp", "path", "tools")
		}
	}
	if path == nil {
		p.errorf(kv.at, "mcp.path is required: the MCP endpoint's path, such as /mcp")
	}
	return m
}

func (p *parser) tools(n *yaml.Node, env *expr.Env, m *MCP) {
	if isNull(n) {
		return
	}
	pairs, ok := p.mapping(n, "mcp.tools")
	if !ok {
		return
	}
	for _, kv := range pairs {
		where := "mcp.tools." + kv.key
		if !toolName.MatchString(kv.key) {
			p.errorf(kv.at, "%s: %q is not an MCP tool name: 1 to 128 of A-Z, a-z, 0-9, _, - and .", where, kv.key)
			continue
		}
		e := &Entry{Name: where, Line: kv.at.Line}
		if !isNull(kv.value) {
			fields, ok := p.mapping(kv.value, where)
			if !ok {
				continue
			}
			p.entry(e, fields, where, env, true)
		}
		m.Tools[kv.key] = e
	}
}

func (p *parser) routes(n *yaml.Node) []*Route {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "routes is a list of routes: - match: { method: POST, path: /v1/invoices/{id}/pay }")
		return nil
	}
	var out []*Route
	for i, item := range n.Content {
		where := fmt.Sprintf("routes[%d]", i)
		pairs, ok := p.mapping(item, where)
		if !ok {
			continue
		}
		var match *pair
		rest := make([]pair, 0, len(pairs))
		for j := range pairs {
			if pairs[j].key == "match" {
				match = &pairs[j]
			} else {
				rest = append(rest, pairs[j])
			}
		}
		if match == nil {
			p.errorf(resolve(item), "%s: match is required: match: { method: POST, path: /v1/invoices/{id}/pay }", where)
			continue
		}
		r := p.match(match.value, where+".match")
		if r == nil {
			continue
		}
		method := r.Method
		if method == "" {
			method = "*"
		}
		r.Name = fmt.Sprintf("%s %s %s", where, method, r.Path)
		r.Line = match.at.Line
		env, err := expr.NewRouteEnv(r.Path.Params())
		if err != nil {
			p.errorf(match.value, "%s: %v", where, err)
			continue
		}
		p.entry(&r.Entry, rest, where, env, false)
		out = append(out, r)
	}
	return out
}

// method is an HTTP method's name.
var method = regexp.MustCompile(`^[A-Z]+$`)

func (p *parser) match(n *yaml.Node, where string) *Route {
	pairs, ok := p.mapping(n, where)
	if !ok {
		return nil
	}
	r := &Route{}
	var path *pair
	for i := range pairs {
		kv := &pairs[i]
		switch kv.key {
		case "method":
			if s, ok := p.name(kv.value, where+".method"); ok {
				s = strings.ToUpper(s)
				if !method.MatchString(s) {
					p.errorf(kv.value, "%s.method: %q is not an HTTP method", where, s)
				}
				r.Method = s
			}
		case "path":
			path = kv
			if s, ok := p.str(kv.value, where+".path"); ok {
				t, err := ParseTemplate(s)
				if err != nil {
					p.errorf(kv.value, "%s.path: %v", where, err)
					return nil
				}
				r.Path = t
			}
		default:
			p.unknown(*kv, where, "method", "path")
		}
	}
	if path == nil {
		p.errorf(n, "%s.path is required: a path template, such as /v1/invoices/{id}/pay", where)
	}
	if r.Path == nil {
		return nil
	}
	return r
}

// entryKeys are an entry's keys; a route's add match.
var entryKeys = []string{"scopes", "permission", "resource", "feature", "quantity", "summary", "transaction_id"}

// entry reads an entry's fields, compiling each expression in env.
func (p *parser) entry(e *Entry, fields []pair, where string, env *expr.Env, tool bool) {
	lines := map[string]*yaml.Node{}
	for _, kv := range fields {
		lines[kv.key] = kv.at
		field := where + "." + kv.key
		switch kv.key {
		case "scopes":
			if tool {
				p.errorf(kv.at, "%s: a tool's scopes are the API's scopes that list it, read from api_id or scopes; an entry's scopes are for routes", field)
				continue
			}
			e.Scopes, _ = p.names(kv.value, field)
		case "permission":
			e.Permission, _ = p.name(kv.value, field)
		case "feature":
			e.Feature, _ = p.name(kv.value, field)
		case "resource":
			e.Resource = p.resource(kv.value, field, env)
		case "quantity":
			e.Quantity = p.expression(kv.value, field, env, expr.Quantity)
		case "summary":
			e.Summary = p.expression(kv.value, field, env, expr.String)
		case "transaction_id":
			if kv.value.Kind == yaml.ScalarNode && kv.value.Value == "attempt" {
				e.Attempt = true
				continue
			}
			e.TransactionID = p.expression(kv.value, field, env, expr.String)
		case "lines":
			p.refuseLines(&kv, field)
		default:
			if tool {
				p.unknown(kv, where, slices.DeleteFunc(slices.Clone(entryKeys), func(k string) bool { return k == "scopes" })...)
			} else {
				p.unknown(kv, where, append([]string{"match"}, entryKeys...)...)
			}
		}
	}
	needs := func(field, needed, why string) {
		if at := lines[field]; at != nil {
			p.errorf(at, "%s.%s needs %s: %s", where, field, needed, why)
		}
	}
	if e.Permission == "" {
		needs("resource", "permission", "the resource is what the permission is decided on")
		needs("feature", "permission", "a paid call is decided on a permission and a resource")
		needs("summary", "permission", "the summary is what an approver of the permission is shown")
	} else if lines["resource"] == nil {
		needs("feature", "resource", "a paid call is decided on a permission and a resource")
	}
	if e.Feature == "" {
		needs("quantity", "feature", "the quantity is how much of the feature a call consumes")
		needs("transaction_id", "feature", "only a paid call has a transaction id")
	}
}

func (p *parser) resource(n *yaml.Node, where string, env *expr.Env) *Resource {
	pairs, ok := p.mapping(n, where)
	if !ok {
		return nil
	}
	r := &Resource{}
	var typ, id bool
	for _, kv := range pairs {
		switch kv.key {
		case "type":
			typ = true
			r.Type, _ = p.name(kv.value, where+".type")
		case "id":
			id = true
			r.ID = p.expression(kv.value, where+".id", env, expr.String)
		default:
			p.unknown(kv, where, "type", "id")
		}
	}
	if !typ {
		p.errorf(n, "%s.type is required: the resource type, such as invoice", where)
	}
	if !id {
		p.errorf(n, "%s.id is required: an expression for its id, such as route.id", where)
	}
	if r.Type == "" || r.ID == nil {
		return nil
	}
	return r
}

func (p *parser) expression(n *yaml.Node, where string, env *expr.Env, kind expr.Kind) *expr.Program {
	src, ok := p.str(n, where)
	if !ok {
		return nil
	}
	prg, err := env.Compile(src, kind)
	if err != nil {
		p.errorf(n, "%s: %v", where, err)
		return nil
	}
	return prg
}
