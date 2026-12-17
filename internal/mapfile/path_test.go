package mapfile

import (
	"errors"
	"slices"
	"testing"
)

func TestSplitPath(t *testing.T) {
	good := map[string][]string{
		"/":                          {},
		"/mcp":                       {"mcp"},
		"/mcp/":                      {"mcp"},
		"//v1///invoices/":           {"v1", "invoices"},
		"/v1/invoices/inv_1/pay?x=1": {"v1", "invoices", "inv_1", "pay"},
		"/v1/%69nvoices/a%20b":       {"v1", "invoices", "a b"},
		"/v1/files/a.b":              {"v1", "files", "a.b"},
		"/v1/q?path=/../x%2F":        {"v1", "q"},
	}
	for target, want := range good {
		got, err := SplitPath(target)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("SplitPath(%q) = %q, %v; want %q", target, got, err, want)
		}
	}
	bad := []string{
		"", "*", "mcp", "http://x/mcp",
		"/v1/../admin", "/v1/./x", "/v1/%2e%2e/admin", "/v1/%2E/x",
		"/v1/invoices/1%2Fpay", "/v1/invoices/1%2fpay", "/v1/a%5Cb", `/v1\admin`,
		"/v1/%zz",
	}
	for _, target := range bad {
		if got, err := SplitPath(target); !errors.Is(err, ErrPath) {
			t.Errorf("SplitPath(%q) = %q, %v; want ErrPath", target, got, err)
		}
	}
}

func TestTemplateMatch(t *testing.T) {
	tpl, err := ParseTemplate("/v1/invoices/{id}/pay")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tpl.Params(), []string{"id"}) || tpl.String() != "/v1/invoices/{id}/pay" {
		t.Fatalf("template = %s %v", tpl, tpl.Params())
	}
	cases := map[string]string{
		"/v1/invoices/inv_1/pay":       "inv_1",
		"/V1/Invoices/inv_1/PAY":       "inv_1",
		"/v1/invoices/inv%201/pay/":    "inv 1",
		"/v1//invoices/inv_1/pay?x=y":  "inv_1",
		"/v1/invoices/inv_1":           "",
		"/v1/invoices/inv_1/pay/extra": "",
		"/v1/invoices//pay":            "",
		"/v2/invoices/inv_1/pay":       "",
	}
	for target, want := range cases {
		segments, err := SplitPath(target)
		if err != nil {
			t.Fatal(err)
		}
		params, ok := tpl.Match(segments)
		if ok != (want != "") || params["id"] != want {
			t.Errorf("%q matched %v with %v; want %q", target, ok, params, want)
		}
	}

	root, err := ParseTemplate("/")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := root.Match([]string{}); !ok {
		t.Error("/ matches /")
	}
	if _, ok := root.Match([]string{"a"}); ok {
		t.Error("/ matched /a")
	}
}

func TestTemplateRefusals(t *testing.T) {
	for _, raw := range []string{"", "v1", "/v1//x", "/v1/", "/v1/{id", "/v1/{}", "/v1/{1d}", "/v1/x{id}", "/v1/{a}/{a}", "/v1/..", "/v1/a%20b", "/v1/a?b"} {
		if _, err := ParseTemplate(raw); err == nil {
			t.Errorf("ParseTemplate(%q) parsed", raw)
		}
	}
}

func TestRouteMethods(t *testing.T) {
	tpl, _ := ParseTemplate("/a")
	cases := []struct {
		route, request string
		want           bool
	}{
		{"", "DELETE", true},
		{"POST", "POST", true},
		{"POST", "GET", false},
		{"GET", "HEAD", true},
		{"HEAD", "GET", false},
	}
	for _, c := range cases {
		r := &Route{Method: c.route, Path: tpl}
		if _, ok := r.Matches(c.request, []string{"a"}); ok != c.want {
			t.Errorf("a %q route matched %s: %v", c.route, c.request, ok)
		}
	}
}
