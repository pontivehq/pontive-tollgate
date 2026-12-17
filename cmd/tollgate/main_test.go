package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/pontivehq/tollgate/internal/tlsfiles"
	"github.com/pontivehq/tollgate/internal/tlsfiles/pkitest"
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
		c.decisionTimeout != 3*time.Second || c.tls != (tlsfiles.Files{}) {
		t.Errorf("defaults: %+v", c)
	}

	c, err = parseFlags(nil, env(map[string]string{
		envMap: "/etc/tollgate/map.yaml", envListen: ":7000", envMetricsListen: ":7001", envMaxBodyBytes: "2048",
		"PONTIVE_MANAGEMENT_URL": "https://api.eu.pontive.com", envDecisionTimeout: "5s",
		envTLSCert: "/tls/tls.crt", envTLSKey: "/tls/tls.key", envTLSClientCA: "/tls/ca.crt",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "/etc/tollgate/map.yaml" || c.listen != ":7000" || c.metricsListen != ":7001" || c.maxBodyBytes != 2048 ||
		c.managementURL != "https://api.eu.pontive.com" || c.decisionTimeout != 5*time.Second ||
		c.tls != (tlsfiles.Files{Cert: "/tls/tls.crt", Key: "/tls/tls.key", ClientCA: "/tls/ca.crt"}) {
		t.Errorf("from the environment: %+v", c)
	}

	c, err = parseFlags([]string{"-map", "a.yaml", "-listen", ":1", "-decision-timeout", "1500ms", "-check",
		"-tls-cert", "a.crt", "-tls-key", "a.key"},
		env(map[string]string{envMap: "b.yaml", envDecisionTimeout: "5s", envTLSCert: "b.crt", envTLSKey: "b.key"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "a.yaml" || c.listen != ":1" || c.decisionTimeout != 1500*time.Millisecond || !c.check ||
		c.tls != (tlsfiles.Files{Cert: "a.crt", Key: "a.key"}) {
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

	// The TLS files: a certificate and its key together, or neither, and a
	// client CA only with both.
	for _, half := range []struct {
		args []string
		env  map[string]string
		want string
	}{
		{[]string{"-tls-cert", "a.crt"}, nil, "-tls-cert and -tls-key are set together"},
		{[]string{"-tls-key", "a.key"}, nil, "-tls-cert and -tls-key are set together"},
		{nil, map[string]string{envTLSCert: "a.crt"}, "-tls-cert and -tls-key are set together"},
		{[]string{"-tls-key", "a.key", "-tls-client-ca", "ca.crt"}, nil, "-tls-cert and -tls-key are set together"},
		{[]string{"-tls-client-ca", "ca.crt"}, nil, "-tls-client-ca needs -tls-cert and -tls-key"},
		{nil, map[string]string{envTLSClientCA: "ca.crt"}, "-tls-client-ca needs -tls-cert and -tls-key"},
	} {
		_, err := parseFlags(half.args, env(half.env))
		if err == nil || !strings.Contains(err.Error(), half.want) {
			t.Errorf("%v %v: %v, want %q", half.args, half.env, err, half.want)
		}
		// Refused at start, before the map is read.
		if err := run(half.args, io.Discard, env(half.env)); err == nil || !strings.Contains(err.Error(), half.want) {
			t.Errorf("run %v %v: %v, want %q", half.args, half.env, err, half.want)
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

// tlsFiles writes a server certificate for localhost from a new CA, and a
// client CA bundle, and returns the server's CA and the client CA.
func tlsFiles(t *testing.T, dir string) (tlsfiles.Files, *pkitest.CA, *pkitest.CA) {
	t.Helper()
	ca, gateways := pkitest.NewCA(t, "Tollgate CA"), pkitest.NewCA(t, "Gateway CA")
	pair := ca.Server(t)
	return tlsfiles.Files{
		Cert:     pkitest.Write(t, dir, "tls.crt", pair.Cert),
		Key:      pkitest.Write(t, dir, "tls.key", pair.Key),
		ClientCA: pkitest.Write(t, dir, "ca.crt", gateways.PEM),
	}, ca, gateways
}

func TestCheckTLS(t *testing.T) {
	dir := t.TempDir()
	files, _, _ := tlsFiles(t, dir)
	m := "../../internal/mapfile/testdata/tollgate.yaml"
	var out bytes.Buffer
	if err := run([]string{"-check", "-map", m, "-tls-cert", files.Cert, "-tls-key", files.Key}, &out, env(nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the map is good") || !strings.Contains(out.String(), "tls.crt: the certificate and its key are good, until 20") ||
		strings.Contains(out.String(), "client CA") {
		t.Errorf("output %q", out.String())
	}
	out.Reset()
	if err := run([]string{"-check", "-map", m}, &out, env(map[string]string{
		envTLSCert: files.Cert, envTLSKey: files.Key, envTLSClientCA: files.ClientCA,
	})); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ca.crt: the client CA bundle is good") {
		t.Errorf("output with a client CA %q", out.String())
	}

	other := pkitest.NewCA(t, "Another CA").Server(t)
	expired := pkitest.NewCA(t, "Old CA").Expired(t)
	for _, bad := range []struct {
		files tlsfiles.Files
		want  string
	}{
		{tlsfiles.Files{Cert: files.Cert, Key: pkitest.Write(t, dir, "other.key", other.Key)}, "does not match"},
		{tlsfiles.Files{Cert: filepath.Join(dir, "missing.crt"), Key: files.Key}, "missing.crt"},
		{tlsfiles.Files{Cert: pkitest.Write(t, dir, "expired.crt", expired.Cert), Key: pkitest.Write(t, dir, "expired.key", expired.Key)}, "expired.crt: the certificate expired at"},
		{tlsfiles.Files{Cert: files.Cert, Key: files.Key, ClientCA: pkitest.Write(t, dir, "empty.crt", []byte("\n"))}, "no PEM certificate"},
	} {
		args := []string{"-check", "-map", m, "-tls-cert", bad.files.Cert, "-tls-key", bad.files.Key}
		if bad.files.ClientCA != "" {
			args = append(args, "-tls-client-ca", bad.files.ClientCA)
		}
		if err := run(args, io.Discard, env(nil)); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%+v: %v, want %q", bad.files, err, bad.want)
		}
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

// serving is a Tollgate that run serves for a test.
type serving struct {
	Listen, Metrics, TLS string
	out                  *syncBuffer
	ran                  chan error
}

// serve runs Tollgate with a file-only map and args, and waits until it
// serves.
func serve(t *testing.T, args ...string) *serving {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tollgate.yaml")
	m := "version: 1\nresource: https://api.acme.test\nissuers: [https://acme.auth.us.pontive.app]\n" +
		"routes:\n  - match: { method: GET, path: /v1/invoices }\n    scopes: [invoices:read]\n"
	if err := os.WriteFile(path, []byte(m), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &serving{out: &syncBuffer{}, ran: make(chan error, 1)}
	go func() {
		s.ran <- run(append([]string{"-map", path, "-listen", "127.0.0.1:0", "-metrics-listen", "127.0.0.1:0"}, args...), s.out, env(nil))
	}()
	deadline := time.Now().Add(10 * time.Second)
	for s.Listen == "" {
		select {
		case err := <-s.ran:
			t.Fatalf("stopped: %v: %s", err, s.out)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("not serving: %s", s.out)
		}
		for line := range strings.Lines(s.out.String()) {
			if strings.Contains(line, "tollgate is serving") {
				if err := json.Unmarshal([]byte(line), s); err != nil {
					t.Fatal(err)
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s
}

// get GETs path on the metrics port, plain HTTP whether or not the gRPC
// port serves TLS.
func (s *serving) get(t *testing.T, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+s.Metrics+path, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// stop sends SIGTERM and waits for run to return.
func (s *serving) stop(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-s.ran:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still running after SIGTERM")
	}
	if !strings.Contains(s.out.String(), "tollgate stopped") {
		t.Errorf("logs: %s", s.out)
	}
}

// unauthorized is a Check of the mapped route with no token: Tollgate
// answers it 401 without asking Pontive.
var unauthorized = &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
	Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Path: "/v1/invoices", Headers: map[string]string{":path": "/v1/invoices"}},
}}}

// check sends the unauthorized Check over a new connection.
func check(t *testing.T, addr string, creds credentials.TransportCredentials) (*authv3.CheckResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return authv3.NewAuthorizationClient(conn).Check(ctx, unauthorized)
}

// TestServeAndDrain serves a file-only map, answers a Check, shows its
// metrics and health, and stops on SIGTERM.
func TestServeAndDrain(t *testing.T) {
	s := serve(t)
	if s.TLS != "off" {
		t.Errorf("tls %q", s.TLS)
	}
	if code, body := s.get(t, "/readyz"); code != http.StatusOK {
		t.Errorf("/readyz %d %s", code, body)
	}
	if code, _ := s.get(t, "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz %d", code)
	}

	conn, err := grpc.NewClient(s.Listen, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), unauthorized)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetDeniedResponse().GetStatus().GetCode() != http.StatusUnauthorized {
		t.Errorf("Check: %v", resp)
	}
	_, metrics := s.get(t, "/metrics")
	want := `tollgate_checks_total{entry="routes[0] GET /v1/invoices",outcome="refused",reason="unauthorized",refused_by=""} 1`
	if !strings.Contains(metrics, want) {
		t.Errorf("/metrics lacks %s:\n%s", want, metrics)
	}
	if strings.Contains(metrics, "tollgate_tls_") {
		t.Errorf("TLS metrics without TLS:\n%s", metrics)
	}

	s.stop(t)
	if _, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), unauthorized); err == nil {
		t.Error("a Check answered after the stop")
	}
}

// TestServeMutualTLS serves the gRPC port with mTLS: the gateway's
// certificate is answered, a client with none or another CA's is not, and
// the metrics port stays plain HTTP.
func TestServeMutualTLS(t *testing.T) {
	files, ca, gateways := tlsFiles(t, t.TempDir())
	s := serve(t, "-tls-cert", files.Cert, "-tls-key", files.Key, "-tls-client-ca", files.ClientCA)
	if s.TLS != "mtls" {
		t.Errorf("tls %q", s.TLS)
	}
	if code, body := s.get(t, "/readyz"); code != http.StatusOK {
		t.Errorf("/readyz over plain HTTP: %d %s", code, body)
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	gateway := func(pair *pkitest.Pair) credentials.TransportCredentials {
		config := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
		if pair != nil {
			cert, err := tls.X509KeyPair(pair.Cert, pair.Key)
			if err != nil {
				t.Fatal(err)
			}
			config.Certificates = []tls.Certificate{cert}
		}
		return credentials.NewTLS(config)
	}
	envoy := gateways.Client(t, "envoy")
	resp, err := check(t, s.Listen, gateway(&envoy))
	if err != nil {
		t.Fatalf("the gateway's certificate: %v", err)
	}
	if resp.GetDeniedResponse().GetStatus().GetCode() != http.StatusUnauthorized {
		t.Errorf("Check: %v", resp)
	}
	if _, err := check(t, s.Listen, gateway(nil)); err == nil {
		t.Error("a client with no certificate was answered")
	}
	stranger := pkitest.NewCA(t, "Another CA").Client(t, "envoy")
	if _, err := check(t, s.Listen, gateway(&stranger)); err == nil {
		t.Error("a client certificate from another CA was answered")
	}
	if _, err := check(t, s.Listen, insecure.NewCredentials()); err == nil {
		t.Error("a plaintext client was answered")
	}

	_, metrics := s.get(t, "/metrics")
	for _, want := range []string{"tollgate_tls_certificate_expiration_timestamp_seconds 1.", `tollgate_checks_total{entry="routes[0] GET /v1/invoices",outcome="refused",reason="unauthorized",refused_by=""} 1`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s:\n%s", want, metrics)
		}
	}
	s.stop(t)
}
