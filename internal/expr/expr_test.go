package expr

import (
	"strings"
	"testing"
)

func TestCompileTypes(t *testing.T) {
	route, err := NewRouteEnv([]string{"id"})
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := NewMCPEnv()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		env  *Env
		src  string
		kind Kind
		err  string
	}{
		{route, "route.id", String, ""},
		{route, `request.headers["idempotency-key"]`, String, ""},
		{route, `request.method + " " + request.path`, String, ""},
		{route, "jwt.sub", String, ""},
		{route, `"12"`, Quantity, ""},
		{route, "12", Quantity, ""},
		{route, "12u", Quantity, ""},
		{route, "0.5", Quantity, ""},
		{route, "size(route.id) * 2", Quantity, ""},
		{route, `route.id.lowerAscii()`, String, ""},
		{route, "12", String, "the expression is int, which is not a string"},
		{route, "true", Quantity, "the expression is bool, which is not a number or a decimal string"},
		{route, "route.ix", String, "undeclared reference to 'route.ix'"},
		{route, "mcp.tool.name", String, "mcp.tool.* is an MCP tool's"},
		{route, "", String, "the expression is empty"},
		{route, "1 +", Quantity, "Syntax error"},
		{mcp, "mcp.tool.arguments.invoice_id", String, ""},
		{mcp, "mcp.tool.name", String, ""},
		{mcp, `mcp.tool.arguments.amount * 2.0`, Quantity, ""},
		{mcp, "route.id", String, "route.<param> is a route's path parameter"},
	}
	for _, c := range cases {
		_, err := c.env.Compile(c.src, c.kind)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("Compile(%q): %v", c.src, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("Compile(%q) = %v; want %q", c.src, err, c.err)
		}
	}

	bare, err := NewRouteEnv(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.Compile("route.id", String); err == nil || !strings.Contains(err.Error(), "has no parameters") {
		t.Errorf("a template without parameters: %v", err)
	}
}

func TestEval(t *testing.T) {
	route, _ := NewRouteEnv([]string{"id"})
	mcp, _ := NewMCPEnv()
	vars := &Vars{
		Method:    "POST",
		Path:      "/v1/invoices/inv_1/pay",
		Headers:   map[string]string{"idempotency-key": "k-1"},
		Claims:    map[string]any{"sub": "user_alice", "act": map[string]any{"sub": "agt_research"}},
		Route:     map[string]string{"id": "inv_1"},
		ToolName:  "pay_invoice",
		Arguments: []byte(`{"invoice_id":"INV-42","amount":2.5,"count":3,"name":"x","list":[1]}`),
	}
	strs := []struct {
		env       *Env
		src, want string
	}{
		{route, "route.id", "inv_1"},
		{route, `request.method + " " + request.path`, "POST /v1/invoices/inv_1/pay"},
		{route, `request.headers["idempotency-key"]`, "k-1"},
		{route, "jwt.act.sub", "agt_research"},
		{mcp, `"Pay invoice " + mcp.tool.arguments.invoice_id`, "Pay invoice INV-42"},
		{mcp, "mcp.tool.name", "pay_invoice"},
	}
	for _, c := range strs {
		p, err := c.env.Compile(c.src, String)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := p.EvalString(vars); err != nil || got != c.want {
			t.Errorf("%s = %q, %v; want %q", c.src, got, err, c.want)
		}
		if p.Source() != c.src {
			t.Errorf("Source() = %q", p.Source())
		}
	}

	quantities := []struct {
		src, want, err string
	}{
		{"12", "12", ""},
		{"12u", "12", ""},
		{`"0.5"`, "0.5", ""},
		{"mcp.tool.arguments.amount * 2.0", "5", ""},
		{"mcp.tool.arguments.count", "3", ""},
		{"mcp.tool.arguments.amount", "2.5", ""},
		{"0", "", "not a decimal above zero"},
		{"-1", "", "not a decimal above zero"},
		{`"0.0"`, "", "not a decimal above zero"},
		{`"1e3"`, "", "not a decimal above zero"},
		{`mcp.tool.arguments.name`, "", `produced "x"`},
		{"mcp.tool.arguments.missing", "", "no such key"},
		{"mcp.tool.arguments.list", "", "not a quantity"},
	}
	for _, c := range quantities {
		p, err := mcp.Compile(c.src, Quantity)
		if err != nil {
			t.Fatalf("%s: %v", c.src, err)
		}
		got, err := p.EvalQuantity(vars)
		switch {
		case c.err == "" && (err != nil || got != c.want):
			t.Errorf("%s = %q, %v; want %q", c.src, got, err, c.want)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s = %q, %v; want an error with %q", c.src, got, err, c.err)
		}
	}

	notString, _ := mcp.Compile("mcp.tool.arguments.count", String)
	if _, err := notString.EvalString(vars); err == nil || !strings.Contains(err.Error(), "not a string") {
		t.Errorf("a number as a string: %v", err)
	}
	args, _ := mcp.Compile("mcp.tool.name", String)
	if _, err := args.EvalString(&Vars{Arguments: []byte(`[1]`)}); err == nil {
		t.Error("arguments that are not an object evaluated")
	}
	if got, err := args.EvalString(&Vars{ToolName: "t", Arguments: []byte(`null`)}); err != nil || got != "t" {
		t.Errorf("null arguments: %q, %v", got, err)
	}
}
