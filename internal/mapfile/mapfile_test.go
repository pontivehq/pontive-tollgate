package mapfile

import (
	"errors"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-tollgate/internal/expr"
)

func TestLoadTheExample(t *testing.T) {
	m, err := Load("testdata/tollgate.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if m.Resource != "https://mcp.acme.com/mcp" || m.APIID != "api_7Hc2" || m.Unmapped != UnmappedVerify {
		t.Fatalf("map = %+v", m)
	}
	if len(m.Issuers) != 1 || m.Issuers[0] != "https://acme.auth.us.pontive.app" {
		t.Fatalf("issuers = %v", m.Issuers)
	}
	if m.MCP == nil || m.MCP.Path != "/mcp" || len(m.MCP.Tools) != 3 {
		t.Fatalf("mcp = %+v", m.MCP)
	}

	pay := m.MCP.Tools["pay_invoice"]
	if pay.Permission != "invoice_pay" || pay.Feature != "ai_credits" || pay.Resource.Type != "invoice" || !pay.Decides() {
		t.Fatalf("pay_invoice = %+v", pay)
	}
	if pay.Line != 11 || pay.Name != "mcp.tools.pay_invoice" {
		t.Fatalf("pay_invoice is %s at line %d", pay.Name, pay.Line)
	}
	vars := &expr.Vars{Arguments: []byte(`{"invoice_id":"INV-42"}`)}
	if id, err := pay.Resource.ID.EvalString(vars); err != nil || id != "INV-42" {
		t.Fatalf("resource id = %q, %v", id, err)
	}
	if q, err := pay.Quantity.EvalQuantity(vars); err != nil || q != "12" {
		t.Fatalf("quantity = %q, %v", q, err)
	}
	if s, err := pay.Summary.EvalString(vars); err != nil || s != "Pay invoice INV-42" {
		t.Fatalf("summary = %q, %v", s, err)
	}
	if pay.TransactionID != nil || pay.Attempt {
		t.Fatal("pay_invoice's transaction id is the default")
	}
	if search := m.MCP.Tools["search_docs"]; search.Feature != "" || !search.Decides() {
		t.Fatalf("search_docs = %+v", search)
	}
	if files := m.MCP.Tools["list_files"]; files == nil || files.Decides() {
		t.Fatalf("list_files = %+v", files)
	}

	if len(m.Routes) != 3 {
		t.Fatalf("routes = %d", len(m.Routes))
	}
	r, params := m.MatchRoute("POST", []string{"v1", "invoices", "inv_1", "pay"})
	if r != m.Routes[0] || params["id"] != "inv_1" {
		t.Fatalf("matched %v %v", r, params)
	}
	if r.Name != "routes[0] POST /v1/invoices/{id}/pay" || len(r.Scopes) != 1 || r.Scopes[0] != "invoices:pay" {
		t.Fatalf("route = %s %v", r.Name, r.Scopes)
	}
	tx, err := r.TransactionID.EvalString(&expr.Vars{Headers: map[string]string{"idempotency-key": "k-1"}, Route: params})
	if err != nil || tx != "k-1" {
		t.Fatalf("transaction id = %q, %v", tx, err)
	}
	if id, err := r.Resource.ID.EvalString(&expr.Vars{Route: params}); err != nil || id != "inv_1" {
		t.Fatalf("resource id = %q, %v", id, err)
	}
	if refund := m.Routes[1]; !refund.Attempt || refund.TransactionID != nil || refund.Quantity != nil {
		t.Fatalf("refund = %+v", refund)
	}
	if read := m.Routes[2]; read.Decides() || read.Method != "GET" {
		t.Fatalf("read = %+v", read)
	}
	if r, _ := m.MatchRoute("HEAD", []string{"v1", "invoices"}); r != m.Routes[2] {
		t.Fatal("a GET route matches HEAD")
	}
	if r, _ := m.MatchRoute("DELETE", []string{"v1", "invoices"}); r != nil {
		t.Fatal("a GET route matched DELETE")
	}
	if !m.Decides() {
		t.Fatal("the map has entries that ask Pontive")
	}
	if !m.IsMCPPath([]string{"MCP"}) || m.IsMCPPath([]string{"mcp", "x"}) {
		t.Fatal("IsMCPPath")
	}
}

func TestFileOnlyScopes(t *testing.T) {
	m, err := Parse("tollgate.yaml", []byte(`
version: 1
resource: https://api.acme.com
issuers: [https://acme.auth.us.pontive.app, https://auth.acme.com]
scopes:
  - key: files:read
    description: Read your files
    display_name: Files
    origin: tool_import
    tools:
      - { name: read_file, title: Read a file, read_only: true, destructive: false }
      - name: list_files
  - key: files:write
mcp:
  path: /mcp
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Scopes) != 2 || m.Scopes[0].Key != "files:read" || len(m.Scopes[0].Tools) != 2 || !m.Scopes[0].Tools[0].ReadOnly {
		t.Fatalf("scopes = %+v", m.Scopes)
	}
	if m.APIID != "" || m.Decides() || len(m.MCP.Tools) != 0 {
		t.Fatalf("map = %+v", m)
	}
}

// head is a valid start of a map, four lines long.
const head = `version: 1
resource: https://api.acme.com/mcp
issuers: [https://acme.auth.us.pontive.app]
scopes: [{key: files:read, tools: [{name: read_file}]}]
`

func TestRefusals(t *testing.T) {
	cases := []struct {
		name, yaml string
		// want are substrings of the error, each with its line.
		want []string
	}{
		{"empty", ``, []string{"tollgate.yaml: the map is empty"}},
		{"null", "~\n", []string{"the map is empty"}},
		{"not YAML", "version: [1\n", []string{"tollgate.yaml: yaml:"}},
		{"two documents", head + "---\nversion: 1\n", []string{":5: the map is one YAML document"}},
		{"not a mapping", "- 1\n", []string{":1: the map is a mapping"}},
		{"version missing", "resource: x\nissuers: [https://a.example]\n", []string{":1: version is required"}},
		{"version 2", "version: 2\nresource: x\nissuers: [https://a.example]\n", []string{":1: version: this Tollgate reads map version 1, and the map is version 2"}},
		{"version a string", "version: \"1\"\nresource: x\nissuers: [https://a.example]\n", []string{":1: version is a number"}},
		{"resource missing", "version: 1\nissuers: [https://a.example]\n", []string{":1: resource is required"}},
		{"resource empty", "version: 1\nresource:\nissuers: [https://a.example]\n", []string{":2: resource is empty"}},
		{"issuers missing", "version: 1\nresource: x\n", []string{":1: issuers is required"}},
		{"issuers not a list", "version: 1\nresource: x\nissuers: https://a.example\n", []string{":3: issuers is a list"}},
		{"issuer not a URL", "version: 1\nresource: x\nissuers: [https://a.example, acme]\n", []string{`:3: issuers[1]: "acme" is not an issuer URL`}},
		{"unknown key", head + "colour: blue\n", []string{`:5: the map: unknown key "colour"; the keys are version, resource`}},
		{"key twice", head + "resource: y\n", []string{`:5: the map: the key "resource" is named twice`}},
		{"unmapped", head + "unmapped: maybe\n", []string{`:5: unmapped is verify or deny, not "maybe"`}},
		{"api_id and scopes", head + "api_id: api_1\n", []string{":4: scopes and api_id are two sources of the same scopes"}},
		{"api_id", "version: 1\nresource: x\nissuers: [https://a.example]\napi_id: 7Hc2\n", []string{`:4: api_id is a registered API's id, api_…; "7Hc2" is not one`}},
		{"scope without key", "version: 1\nresource: x\nissuers: [https://a.example]\nscopes:\n  - description: d\n", []string{":5: scopes[0]: key is required"}},
		{"scope twice", "version: 1\nresource: x\nissuers: [https://a.example]\nscopes: [{key: a}, {key: a}]\n", []string{`:4: scopes[1]: the scope "a" is listed twice`}},
		{"scope unknown key", "version: 1\nresource: x\nissuers: [https://a.example]\nscopes:\n  - key: a\n    tool: [x]\n", []string{`:6: scopes[0]: unknown key "tool"`}},
		{"scope tool without name", "version: 1\nresource: x\nissuers: [https://a.example]\nscopes:\n  - key: a\n    tools: [{title: T}]\n", []string{":6: scopes[0].tools[0]: name is required"}},
		{"scope tool name", "version: 1\nresource: x\nissuers: [https://a.example]\nscopes:\n  - key: a\n    tools: [{name: pay invoice}]\n", []string{`:6: scopes[0].tools[0].name: "pay invoice" is not an MCP tool name`}},
		{"scope tool read_only", "version: 1\nresource: x\nissuers: [https://a.example]\nscopes:\n  - key: a\n    tools: [{name: t, read_only: maybe}]\n", []string{":6: scopes[0].tools[0].read_only is true or false"}},

		{"mcp without path", head + "mcp:\n  tools: {}\n", []string{":5: mcp.path is required"}},
		{"mcp path", head + "mcp:\n  path: mcp\n", []string{`:6: mcp.path is the MCP endpoint's path, such as /mcp; "mcp" is not one`}},
		{"mcp without scopes", "version: 1\nresource: x\nissuers: [https://a.example]\nmcp:\n  path: /mcp\n", []string{":4: mcp: a tool is called with a scope that lists it, and no scope is known"}},
		{"mcp unknown key", head + "mcp:\n  path: /mcp\n  tool: {}\n", []string{`:7: mcp: unknown key "tool"; the keys are path, tools`}},
		{"tool name", head + "mcp:\n  path: /mcp\n  tools:\n    pay invoice: {}\n", []string{`:8: mcp.tools.pay invoice: "pay invoice" is not an MCP tool name`}},
		{"tool scopes", head + "mcp:\n  path: /mcp\n  tools:\n    read_file:\n      scopes: [files:read]\n", []string{":9: mcp.tools.read_file.scopes: a tool's scopes are the API's scopes that list it"}},
		{"tool lines", head + "mcp:\n  path: /mcp\n  tools:\n    chat:\n      lines: []\n", []string{":9: mcp.tools.chat.lines: a call priced after it runs cannot be charged at the gateway"}},
		{"tool unknown key", head + "mcp:\n  path: /mcp\n  tools:\n    chat:\n      match: {}\n", []string{`:9: mcp.tools.chat: unknown key "match"; the keys are permission, resource, feature, quantity, summary, transaction_id`}},
		{"tool route variable", head + "mcp:\n  path: /mcp\n  tools:\n    pay:\n      permission: p\n      resource: { type: invoice, id: route.id }\n", []string{":10: mcp.tools.pay.resource.id: ERROR: <input>:1:1: undeclared reference to 'route'", "route.<param> is a route's path parameter; a tool's entry reads mcp.tool.name and mcp.tool.arguments"}},
		{"tool expression syntax", head + "mcp:\n  path: /mcp\n  tools:\n    pay:\n      permission: p\n      summary: '\"Pay \" +'\n", []string{":10: mcp.tools.pay.summary: ERROR: <input>:1:9: Syntax error"}},

		{"routes not a list", head + "routes: {}\n", []string{":5: routes is a list of routes"}},
		{"route without match", head + "routes:\n  - scopes: [a]\n", []string{":6: routes[0]: match is required"}},
		{"route without path", head + "routes:\n  - match: { method: GET }\n", []string{":6: routes[0].match.path is required"}},
		{"route method", head + "routes:\n  - match: { method: P0ST, path: /a }\n", []string{`:6: routes[0].match.method: "P0ST" is not an HTTP method`}},
		{"route partial parameter", head + "routes:\n  - match: { path: \"/files/{id}.json\" }\n", []string{`:6: routes[0].match.path: the segment "{id}.json": a parameter is a whole segment`}},
		{"route parameter twice", head + "routes:\n  - match: { path: \"/a/{id}/b/{id}\" }\n", []string{":6: routes[0].match.path: the parameter {id} is named twice"}},
		{"route trailing slash", head + "routes:\n  - match: { path: /a/ }\n", []string{":6: routes[0].match.path: a path template has no empty segment"}},
		{"route dot segment", head + "routes:\n  - match: { path: /a/../b }\n", []string{`:6: routes[0].match.path: a path template has no ".." segment`}},
		{"route parameter name", head + "routes:\n  - match: { path: \"/a/{in-voice}\" }\n", []string{`:6: routes[0].match.path: the parameter "{in-voice}" is not a name`}},
		{"route lines", head + "routes:\n  - match: { path: /chat }\n    lines: []\n", []string{":7: routes[0].lines: a call priced after it runs cannot be charged at the gateway"}},
		{"route unknown key", head + "routes:\n  - match: { path: /a }\n    price: 1\n", []string{`:7: routes[0]: unknown key "price"; the keys are match, scopes, permission`}},
		{"route scopes empty", head + "routes:\n  - match: { path: /a }\n    scopes: []\n", []string{":7: routes[0].scopes is empty"}},
		{"route unknown parameter", head + "routes:\n  - match: { path: \"/v1/invoices/{id}/pay\" }\n    permission: invoice_pay\n    resource: { type: invoice, id: route.ix }\n", []string{":8: routes[0].resource.id: ERROR: <input>:1:6: undeclared reference to 'route.ix' (did you mean 'route.id'?)", "the route's path template's parameters are route.id"}},
		{"route MCP variable", head + "routes:\n  - match: { path: /a }\n    permission: p\n    summary: mcp.tool.name\n", []string{":8: routes[0].summary: ERROR: <input>:1:1: undeclared reference to 'mcp'", "mcp.tool.* is an MCP tool's; a route's entry reads route.<param>"}},
		{"resource id not a string", head + "routes:\n  - match: { path: /a }\n    permission: p\n    resource: { type: invoice, id: 12 }\n", []string{":8: routes[0].resource.id: the expression is int, which is not a string"}},
		{"quantity not a number", head + "routes:\n  - match: { path: /a }\n    permission: p\n    resource: { type: t, id: '\"x\"' }\n    feature: f\n    quantity: \"true\"\n", []string{":10: routes[0].quantity: the expression is bool, which is not a number or a decimal string"}},
		{"transaction id not a string", head + "routes:\n  - match: { path: /a }\n    permission: p\n    resource: { type: t, id: '\"x\"' }\n    feature: f\n    transaction_id: 1 + 1\n", []string{":10: routes[0].transaction_id: the expression is int, which is not a string"}},
		{"resource without type", head + "routes:\n  - match: { path: /a }\n    permission: p\n    resource: { id: '\"x\"' }\n", []string{":8: routes[0].resource.type is required"}},
		{"resource without id", head + "routes:\n  - match: { path: /a }\n    permission: p\n    resource: { type: t }\n", []string{":8: routes[0].resource.id is required"}},

		{"resource without permission", head + "routes:\n  - match: { path: \"/a/{id}\" }\n    resource: { type: t, id: route.id }\n", []string{":7: routes[0].resource needs permission"}},
		{"feature without permission", head + "routes:\n  - match: { path: /a }\n    feature: f\n", []string{":7: routes[0].feature needs permission"}},
		{"feature without resource", head + "routes:\n  - match: { path: /a }\n    permission: p\n    feature: f\n", []string{":8: routes[0].feature needs resource"}},
		{"quantity without feature", head + "routes:\n  - match: { path: /a }\n    quantity: \"2\"\n", []string{":7: routes[0].quantity needs feature"}},
		{"transaction id without feature", head + "routes:\n  - match: { path: /a }\n    transaction_id: attempt\n", []string{":7: routes[0].transaction_id needs feature: only a paid call has a transaction id"}},
		{"summary without permission", head + "routes:\n  - match: { path: /a }\n    summary: '\"s\"'\n", []string{":7: routes[0].summary needs permission"}},

		{"route shadowed", head + "routes:\n  - match: { path: \"/v1/items/{id}\" }\n  - match: { method: GET, path: /v1/items/special }\n", []string{":7: routes[1] GET /v1/items/special can never match: routes[0] * /v1/items/{id}, before it, matches every request it does"}},
		{"route on the MCP path", head + "mcp:\n  path: /mcp\nroutes:\n  - match: { method: POST, path: \"/{any}\" }\n", []string{":8: routes[0] POST /{any} matches the MCP path /mcp"}},
		{"deny with nothing mapped", head + "unmapped: deny\nmcp:\n  path: /mcp\n", []string{":1: unmapped: deny with nothing mapped refuses every call"}},
		{"several at once", "version: 3\nresource: x\nissuers: [nope]\nroutes:\n  - match: { path: a }\n", []string{":1: version: this Tollgate reads map version 1", `:3: issuers[0]: "nope" is not an issuer URL`, ":5: routes[0].match.path: a path template starts with /"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse("tollgate.yaml", []byte(c.yaml))
			if err == nil {
				t.Fatal("the map loaded")
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error\n%v\ndoes not hold\n%s", err, want)
				}
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Errorf("%T is not an *Error", err)
			}
		})
	}
}
