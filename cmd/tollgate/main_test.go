package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func env(vars map[string]string) func(string) string {
	return func(name string) string { return vars[name] }
}

func TestFlags(t *testing.T) {
	c, err := parseFlags(nil, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "tollgate.yaml" || c.listen != ":9001" || c.metricsListen != ":9090" || c.maxBodyBytes != 1<<20 || c.managementURL != "" ||
		c.decisionTimeout != 3*time.Second {
		t.Errorf("defaults: %+v", c)
	}

	c, err = parseFlags(nil, env(map[string]string{
		envMap: "/etc/tollgate/map.yaml", envListen: ":7000", envMetricsListen: ":7001", envMaxBodyBytes: "2048",
		"PONTIVE_MANAGEMENT_URL": "https://api.eu.pontive.com", envDecisionTimeout: "5s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "/etc/tollgate/map.yaml" || c.listen != ":7000" || c.metricsListen != ":7001" || c.maxBodyBytes != 2048 ||
		c.managementURL != "https://api.eu.pontive.com" || c.decisionTimeout != 5*time.Second {
		t.Errorf("from the environment: %+v", c)
	}

	c, err = parseFlags([]string{"-map", "a.yaml", "-listen", ":1", "-decision-timeout", "1500ms", "-check"},
		env(map[string]string{envMap: "b.yaml", envDecisionTimeout: "5s"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "a.yaml" || c.listen != ":1" || c.decisionTimeout != 1500*time.Millisecond || !c.check {
		t.Errorf("a flag wins: %+v", c)
	}

	for _, bad := range []struct {
		args []string
		env  map[string]string
	}{
		{nil, map[string]string{envMaxBodyBytes: "lots"}},
		{[]string{"-max-body-bytes", "0"}, nil},
		{nil, map[string]string{envDecisionTimeout: "3"}},
		{nil, map[string]string{envDecisionTimeout: "-1s"}},
		{[]string{"-decision-timeout", "0s"}, nil},
		{[]string{"extra"}, nil},
		{[]string{"-secret-key", "x"}, nil},
	} {
		if _, err := parseFlags(bad.args, env(bad.env)); err == nil {
			t.Errorf("%v %v parsed", bad.args, bad.env)
		}
	}
}

func TestCheck(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-check", "-map", "../../internal/mapfile/testdata/tollgate.yaml"}, &out, env(nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the map is good") {
		t.Errorf("output %q", out.String())
	}
	if err := run([]string{"-check", "-map", "testdata/missing.yaml"}, &out, env(nil)); err == nil {
		t.Error("a missing map checked")
	}
	// Serving needs the key for the example's api_id.
	err := run([]string{"-map", "../../internal/mapfile/testdata/tollgate.yaml"}, &out, env(nil))
	if err == nil || !strings.Contains(err.Error(), "PONTIVE_SECRET_KEY") {
		t.Errorf("serving without a key: %v", err)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-version"}, &out, env(nil)); err != nil {
		t.Fatal(err)
	}
	if out.String() != "tollgate dev\n" {
		t.Errorf("output %q", out.String())
	}
}

// syncBuffer is stdout, written by the server while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestServeAndDrain serves a file-only map, answers a Check, shows its
// metrics and health, and stops on SIGTERM.
func TestServeAndDrain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tollgate.yaml")
	m := "version: 1\nresource: https://api.acme.test\nissuers: [https://acme.auth.us.pontive.app]\n" +
		"routes:\n  - match: { method: GET, path: /v1/invoices }\n    scopes: [invoices:read]\n"
	if err := os.WriteFile(path, []byte(m), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &syncBuffer{}
	ran := make(chan error, 1)
	go func() {
		ran <- run([]string{"-map", path, "-listen", "127.0.0.1:0", "-metrics-listen", "127.0.0.1:0"}, out, env(nil))
	}()

	var serving struct{ Listen, Metrics string }
	deadline := time.Now().Add(10 * time.Second)
	for serving.Listen == "" {
		select {
		case err := <-ran:
			t.Fatalf("stopped: %v: %s", err, out)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("not serving: %s", out)
		}
		for line := range strings.Lines(out.String()) {
			if strings.Contains(line, "tollgate is serving") {
				if err := json.Unmarshal([]byte(line), &serving); err != nil {
					t.Fatal(err)
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	get := func(path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+serving.Metrics+path, nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	if code, body := get("/readyz"); code != http.StatusOK {
		t.Errorf("/readyz %d %s", code, body)
	}
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Errorf("/healthz %d", code)
	}

	conn, err := grpc.NewClient(serving.Listen, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Path: "/v1/invoices", Headers: map[string]string{":path": "/v1/invoices"}},
	}}}
	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetDeniedResponse().GetStatus().GetCode() != http.StatusUnauthorized {
		t.Errorf("Check: %v", resp)
	}
	_, metrics := get("/metrics")
	want := `tollgate_checks_total{entry="routes[0] GET /v1/invoices",outcome="refused",reason="unauthorized",refused_by=""} 1`
	if !strings.Contains(metrics, want) {
		t.Errorf("/metrics lacks %s:\n%s", want, metrics)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ran:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still running after SIGTERM")
	}
	if !strings.Contains(out.String(), "tollgate stopped") {
		t.Errorf("logs: %s", out)
	}
	if _, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), req); err == nil {
		t.Error("a Check answered after the stop")
	}
}
