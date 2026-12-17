// Package expr is the map's expression language: CEL, compiled and
// type-checked when the map loads, with agentgateway's vocabulary
// (pontive-spec 58 D4):
//
//	request.method       the HTTP method, "POST"
//	request.path         the path as sent, without the query
//	request.headers      the headers, by lower-case name; repeated ones joined by ","
//	route.<param>        a route's path parameter, decoded: route.id for /v1/invoices/{id}/pay
//	mcp.tool.name        the MCP tool called
//	mcp.tool.arguments   its arguments, a map: mcp.tool.arguments.invoice_id
//	jwt.<claim>          a claim of the verified token: jwt.sub, jwt.org_id
//
// route.<param> exists only in a route's entries, and only for the template's
// parameters; mcp.tool.* only in a tool's. The strings extension
// (lowerAscii, split, format, …) is available.
package expr

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
)

// The variables' names.
const (
	varMethod    = "request.method"
	varPath      = "request.path"
	varHeaders   = "request.headers"
	varJWT       = "jwt"
	varToolName  = "mcp.tool.name"
	varArguments = "mcp.tool.arguments"
	routePrefix  = "route."
)

// costLimit bounds one evaluation, so an expression over a large argument
// cannot hold a Check: far above what a resource id, a quantity or a summary
// costs.
const costLimit = 100_000

// Kind is what an expression must produce.
type Kind int

const (
	// String is a string: a resource id, a summary, a transaction id.
	String Kind = iota + 1
	// Quantity is a number, or a string holding a decimal: a quantity
	// consumed.
	Quantity
)

func (k Kind) String() string {
	switch k {
	case String:
		return "a string"
	case Quantity:
		return "a number or a decimal string"
	}
	return "unknown"
}

// Env is where an expression is compiled: a route's, with its template's
// parameters, or an MCP tool's.
type Env struct {
	cel *cel.Env
	// params are a route's template parameters; mcp is true for a tool's.
	params []string
	mcp    bool
}

// base are the variables every entry has.
func base() []cel.EnvOption {
	return []cel.EnvOption{
		cel.Variable(varMethod, cel.StringType),
		cel.Variable(varPath, cel.StringType),
		cel.Variable(varHeaders, cel.MapType(cel.StringType, cel.StringType)),
		cel.Variable(varJWT, cel.MapType(cel.StringType, cel.DynType)),
		ext.Strings(),
	}
}

// NewRouteEnv is the environment of a route's entry: route.<param> for each
// of params, the template's parameters.
func NewRouteEnv(params []string) (*Env, error) {
	opts := base()
	for _, p := range params {
		opts = append(opts, cel.Variable(routePrefix+p, cel.StringType))
	}
	env, err := cel.NewEnv(opts...)
	if err != nil {
		return nil, err
	}
	return &Env{cel: env, params: params}, nil
}

// NewMCPEnv is the environment of an MCP tool's entry.
func NewMCPEnv() (*Env, error) {
	opts := append(base(),
		cel.Variable(varToolName, cel.StringType),
		cel.Variable(varArguments, cel.MapType(cel.StringType, cel.DynType)),
	)
	env, err := cel.NewEnv(opts...)
	if err != nil {
		return nil, err
	}
	return &Env{cel: env, mcp: true}, nil
}

// Program is a compiled, type-checked expression.
type Program struct {
	src  string
	kind Kind
	prg  cel.Program
}

// Compile parses and type-checks src, which must produce kind. Its error is
// CEL's, with the position in src.
func (e *Env) Compile(src string, kind Kind) (*Program, error) {
	if strings.TrimSpace(src) == "" {
		return nil, errors.New("the expression is empty")
	}
	ast, iss := e.cel.Compile(src)
	if iss.Err() != nil {
		if hint := e.hint(src); hint != "" {
			return nil, fmt.Errorf("%w\n%s", iss.Err(), hint)
		}
		return nil, iss.Err()
	}
	if !produces(ast.OutputType(), kind) {
		return nil, fmt.Errorf("the expression is %s, which is not %s", ast.OutputType(), kind)
	}
	prg, err := e.cel.Program(ast, cel.CostLimit(costLimit))
	if err != nil {
		return nil, err
	}
	return &Program{src: src, kind: kind, prg: prg}, nil
}

// hint says which variables an entry has, for an expression that reads
// another kind of entry's.
func (e *Env) hint(src string) string {
	switch {
	case e.mcp && strings.Contains(src, "route"):
		return "route.<param> is a route's path parameter; a tool's entry reads mcp.tool.name and mcp.tool.arguments"
	case !e.mcp && strings.Contains(src, "mcp."):
		return "mcp.tool.* is an MCP tool's; a route's entry reads route.<param>, a parameter of its path template"
	case !e.mcp && strings.Contains(src, "route") && len(e.params) == 0:
		return "the route's path template has no parameters"
	case !e.mcp && strings.Contains(src, "route"):
		return "the route's path template's parameters are route." + strings.Join(e.params, ", route.")
	}
	return ""
}

// produces is whether an expression of type t can produce kind. dyn can:
// an argument's type is known only when the call is made.
func produces(t *cel.Type, kind Kind) bool {
	if t.Kind() == types.DynKind {
		return true
	}
	switch kind {
	case String:
		return t.IsExactType(cel.StringType)
	case Quantity:
		return t.IsExactType(cel.IntType) || t.IsExactType(cel.UintType) ||
			t.IsExactType(cel.DoubleType) || t.IsExactType(cel.StringType)
	}
	return false
}

// Source is the expression as written.
func (p *Program) Source() string { return p.src }

// Vars are what an expression reads of one call.
type Vars struct {
	// Method is the HTTP method.
	Method string
	// Path is the path as sent, without the query.
	Path string
	// Headers are the headers by lower-case name, repeated ones joined by ",".
	Headers map[string]string
	// Claims are the verified token's claims.
	Claims map[string]any
	// Route are a route's path parameters, decoded.
	Route map[string]string
	// ToolName is the MCP tool called.
	ToolName string
	// Arguments are the tool's arguments as sent, a JSON object; {} when
	// empty.
	Arguments json.RawMessage

	// act is the activation, read once for every expression of the call.
	act    map[string]any
	actErr error
}

// activation is vars as CEL reads them, read on the first call.
func (v *Vars) activation() (map[string]any, error) {
	if v.act == nil && v.actErr == nil {
		v.act, v.actErr = v.read()
	}
	return v.act, v.actErr
}

func (v *Vars) read() (map[string]any, error) {
	headers := v.Headers
	if headers == nil {
		headers = map[string]string{}
	}
	claims := v.Claims
	if claims == nil {
		claims = map[string]any{}
	}
	act := map[string]any{
		varMethod:   v.Method,
		varPath:     v.Path,
		varHeaders:  headers,
		varJWT:      claims,
		varToolName: v.ToolName,
	}
	args := map[string]any{}
	if len(v.Arguments) > 0 {
		if err := json.Unmarshal(v.Arguments, &args); err != nil {
			return nil, fmt.Errorf("the tool's arguments are not a JSON object: %w", err)
		}
		if args == nil {
			args = map[string]any{}
		}
	}
	act[varArguments] = args
	for name, value := range v.Route {
		act[routePrefix+name] = value
	}
	return act, nil
}

func (p *Program) eval(vars *Vars) (ref.Val, error) {
	act, err := vars.activation()
	if err != nil {
		return nil, err
	}
	out, _, err := p.prg.Eval(act)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.src, err)
	}
	return out, nil
}

// EvalString evaluates a String expression. A value that is not a string,
// which an argument may be, is an error.
func (p *Program) EvalString(vars *Vars) (string, error) {
	out, err := p.eval(vars)
	if err != nil {
		return "", err
	}
	s, ok := out.Value().(string)
	if !ok {
		return "", fmt.Errorf("%s: produced %s, not a string", p.src, out.Type().TypeName())
	}
	return s, nil
}

// IsMissing is whether err is an evaluation that read something the call
// does not carry: a header, an argument or a claim, which CEL answers "no
// such key".
func IsMissing(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such key")
}

// decimal is a quantity as the decision route takes it.
var decimal = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// EvalQuantity evaluates a Quantity expression to the decimal the decision
// route takes, such as "12" or "0.5". A value that is not above zero, or not
// a number or a decimal string, is an error.
func (p *Program) EvalQuantity(vars *Vars) (string, error) {
	out, err := p.eval(vars)
	if err != nil {
		return "", err
	}
	var q string
	switch v := out.Value().(type) {
	case int64:
		q = strconv.FormatInt(v, 10)
	case uint64:
		q = strconv.FormatUint(v, 10)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", fmt.Errorf("%s: produced %v, not a quantity", p.src, v)
		}
		q = strconv.FormatFloat(v, 'f', -1, 64)
	case string:
		q = v
	default:
		return "", fmt.Errorf("%s: produced %s, not a quantity", p.src, out.Type().TypeName())
	}
	if !decimal.MatchString(q) || strings.Trim(q, "0.") == "" {
		return "", fmt.Errorf("%s: produced %q, not a decimal above zero", p.src, q)
	}
	return q, nil
}
