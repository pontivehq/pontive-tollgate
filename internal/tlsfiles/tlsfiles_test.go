package tlsfiles

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"

	"github.com/pontivehq/tollgate/internal/tlsfiles/pkitest"
)

// serve serves gRPC's health service with s's TLS on a local port, and
// returns its address.
func serve(t *testing.T, s *Server) string {
	t.Helper()
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(s.Config())))
	healthpb.RegisterHealthServer(g, health.NewServer())
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)
	return lis.Addr().String()
}

// call makes one call on a new connection, and returns the serial number
// of the certificate the server presented.
func call(t *testing.T, addr string, creds credentials.TransportCredentials) (*big.Int, error) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var p peer.Peer
	if _, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{}, grpc.Peer(&p)); err != nil {
		return nil, err
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		t.Fatalf("not TLS: %#v", p.AuthInfo)
	}
	if info.State.NegotiatedProtocol != "h2" {
		t.Errorf("ALPN %q", info.State.NegotiatedProtocol)
	}
	return info.State.PeerCertificates[0].SerialNumber, nil
}

// client is a gateway that trusts roots and presents pair, if any.
func client(t *testing.T, roots []byte, pair *pkitest.Pair) credentials.TransportCredentials {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roots) {
		t.Fatal("no roots")
	}
	config := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	if pair != nil {
		cert, err := tls.X509KeyPair(pair.Cert, pair.Key)
		if err != nil {
			t.Fatal(err)
		}
		config.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(config)
}

func TestTLS(t *testing.T) {
	ca := pkitest.NewCA(t, "Tollgate CA")
	srv := ca.Server(t)
	dir := t.TempDir()
	s, err := Load(Files{Cert: pkitest.Write(t, dir, "tls.crt", srv.Cert), Key: pkitest.Write(t, dir, "tls.key", srv.Key)})
	if err != nil {
		t.Fatal(err)
	}
	if s.Mutual() {
		t.Error("mutual without a client CA")
	}
	if until := time.Until(s.NotAfter()); until < 50*time.Minute || until > time.Hour {
		t.Errorf("NotAfter %v", s.NotAfter())
	}
	addr := serve(t, s)

	got, err := call(t, addr, client(t, ca.PEM, nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Cmp(srv.Serial) != 0 {
		t.Errorf("served %v, want %v", got, srv.Serial)
	}
	if _, err := call(t, addr, insecure.NewCredentials()); err == nil {
		t.Error("a plaintext client was answered")
	}
	other := pkitest.NewCA(t, "Another CA")
	if _, err := call(t, addr, client(t, other.PEM, nil)); err == nil {
		t.Error("a client that does not trust the CA was answered")
	}

	// TLS 1.1 and earlier are refused by the server.
	old := &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, InsecureSkipVerify: true, NextProtos: []string{"h2"}}
	conn, err := (&tls.Dialer{Config: old}).DialContext(t.Context(), "tcp", addr)
	if err == nil {
		_ = conn.Close()
		t.Error("a TLS 1.1 handshake succeeded")
	} else if !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("a TLS 1.1 handshake: %v", err)
	}
}

func TestMutualTLS(t *testing.T) {
	ca := pkitest.NewCA(t, "Tollgate CA")
	gateways := pkitest.NewCA(t, "Gateway CA")
	srv := ca.Server(t)
	dir := t.TempDir()
	s, err := Load(Files{
		Cert:     pkitest.Write(t, dir, "tls.crt", srv.Cert),
		Key:      pkitest.Write(t, dir, "tls.key", srv.Key),
		ClientCA: pkitest.Write(t, dir, "ca.crt", gateways.PEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Mutual() {
		t.Error("not mutual with a client CA")
	}
	addr := serve(t, s)

	envoy := gateways.Client(t, "envoy")
	if _, err := call(t, addr, client(t, ca.PEM, &envoy)); err != nil {
		t.Fatalf("the gateway's certificate was refused: %v", err)
	}
	if _, err := call(t, addr, client(t, ca.PEM, nil)); err == nil {
		t.Error("a client with no certificate was answered")
	}
	stranger := pkitest.NewCA(t, "Another CA").Client(t, "envoy")
	if _, err := call(t, addr, client(t, ca.PEM, &stranger)); err == nil {
		t.Error("a client certificate from another CA was answered")
	}
	// A server certificate from the right CA is not a client certificate.
	server := gateways.Server(t)
	if _, err := call(t, addr, client(t, ca.PEM, &server)); err == nil {
		t.Error("a certificate without the client auth usage was answered")
	}
}

// secretVolume lays files out as Kubernetes does a Secret's volume: each
// name a symlink through ..data to a timestamped directory, which a change
// replaces by swapping ..data.
type secretVolume struct {
	t   *testing.T
	dir string
	n   int
}

func (v *secretVolume) path(name string) string { return filepath.Join(v.dir, name) }

func (v *secretVolume) write(files map[string][]byte) {
	v.t.Helper()
	v.n++
	ts := filepath.Join(v.dir, fmt.Sprintf("..2026_12_18_00_00_%02d", v.n))
	if err := os.Mkdir(ts, 0o700); err != nil {
		v.t.Fatal(err)
	}
	for name, data := range files {
		pkitest.Write(v.t, ts, name, data)
		link := v.path(name)
		if _, err := os.Lstat(link); errors.Is(err, os.ErrNotExist) {
			if err := os.Symlink(filepath.Join("..data", name), link); err != nil {
				v.t.Fatal(err)
			}
		}
	}
	tmp := v.path("..data_tmp")
	if err := os.Symlink(filepath.Base(ts), tmp); err != nil {
		v.t.Fatal(err)
	}
	if err := os.Rename(tmp, v.path("..data")); err != nil {
		v.t.Fatal(err)
	}
}

func TestReload(t *testing.T) {
	ca := pkitest.NewCA(t, "Tollgate CA")
	gateways := pkitest.NewCA(t, "Gateway CA")
	first := ca.Server(t)
	vol := &secretVolume{t: t, dir: t.TempDir()}
	vol.write(map[string][]byte{"tls.crt": first.Cert, "tls.key": first.Key, "ca.crt": gateways.PEM})
	s, err := Load(Files{Cert: vol.path("tls.crt"), Key: vol.path("tls.key"), ClientCA: vol.path("ca.crt")})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, s)
	envoy := gateways.Client(t, "envoy")
	gateway := client(t, ca.PEM, &envoy)
	served := func() *big.Int {
		t.Helper()
		got, err := call(t, addr, gateway)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	if ok, err := s.Reload(); ok || err != nil {
		t.Fatalf("nothing changed, yet Reload: %v %v", ok, err)
	}

	// A renewal: a new key pair, swapped in through ..data.
	second := ca.Server(t)
	vol.write(map[string][]byte{"tls.crt": second.Cert, "tls.key": second.Key, "ca.crt": gateways.PEM})
	if ok, err := s.Reload(); !ok || err != nil {
		t.Fatalf("a renewal: %v %v", ok, err)
	}
	if got := served(); got.Cmp(second.Serial) != 0 {
		t.Errorf("served %v after the renewal, want %v", got, second.Serial)
	}

	// A key that does not match is refused, reported once, and the last
	// good pair served.
	third := ca.Server(t)
	vol.write(map[string][]byte{"tls.crt": third.Cert, "tls.key": second.Key, "ca.crt": gateways.PEM})
	if ok, err := s.Reload(); ok || err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a mismatched key: %v %v", ok, err)
	}
	if ok, err := s.Reload(); ok || err != nil {
		t.Fatalf("the same refused change reported again: %v %v", ok, err)
	}
	if got := served(); got.Cmp(second.Serial) != 0 {
		t.Errorf("served %v after a refused change, want the last good %v", got, second.Serial)
	}

	// A file that vanishes is refused the same way.
	if err := os.Remove(vol.path("ca.crt")); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Reload(); ok || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing client CA: %v %v", ok, err)
	}
	if got := served(); got.Cmp(second.Serial) != 0 {
		t.Errorf("served %v with a file missing, want the last good %v", got, second.Serial)
	}

	// A new client CA: the old gateway certificate is refused, one from
	// the new CA admitted, with the pair fixed in the same change.
	rotated := pkitest.NewCA(t, "Gateway CA 2")
	vol.write(map[string][]byte{"tls.crt": third.Cert, "tls.key": third.Key, "ca.crt": rotated.PEM})
	if ok, err := s.Reload(); !ok || err != nil {
		t.Fatalf("a new client CA: %v %v", ok, err)
	}
	if _, err := call(t, addr, gateway); err == nil {
		t.Error("a certificate from the replaced client CA was answered")
	}
	envoy2 := rotated.Client(t, "envoy")
	got, err := call(t, addr, client(t, ca.PEM, &envoy2))
	if err != nil {
		t.Fatalf("a certificate from the new client CA: %v", err)
	}
	if got.Cmp(third.Serial) != 0 {
		t.Errorf("served %v, want %v", got, third.Serial)
	}
}

func TestWatch(t *testing.T) {
	ca := pkitest.NewCA(t, "Tollgate CA")
	first, second := ca.Server(t), ca.Server(t)
	dir := t.TempDir()
	files := Files{Cert: pkitest.Write(t, dir, "tls.crt", first.Cert), Key: pkitest.Write(t, dir, "tls.key", first.Key)}
	s, err := Load(files)
	if err != nil {
		t.Fatal(err)
	}
	changes := make(chan error, 10)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Watch(ctx, 10*time.Millisecond, func(err error) { changes <- err }); close(done) }()

	// Written in place, one file then the other: the moment between is a
	// pair that does not match, which may be refused before the key lands.
	pkitest.Write(t, dir, "tls.crt", second.Cert)
	pkitest.Write(t, dir, "tls.key", second.Key)
	deadline := time.After(5 * time.Second)
	for loaded := false; !loaded; {
		select {
		case err := <-changes:
			loaded = err == nil
		case <-deadline:
			t.Fatal("the change was not loaded")
		}
	}
	if s.NotAfter().IsZero() {
		t.Error("no expiry")
	}
	cert, err := s.Config().GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf.SerialNumber.Cmp(second.Serial) != 0 {
		t.Errorf("serves %v, want %v", cert.Leaf.SerialNumber, second.Serial)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch did not stop")
	}
}

func TestLoadRefuses(t *testing.T) {
	ca := pkitest.NewCA(t, "Tollgate CA")
	pair, other := ca.Server(t), ca.Server(t)
	dir := t.TempDir()
	cert := pkitest.Write(t, dir, "tls.crt", pair.Cert)
	key := pkitest.Write(t, dir, "tls.key", pair.Key)
	for _, c := range []struct {
		name  string
		files Files
		want  string
	}{
		{"no key", Files{Cert: cert}, "a certificate and its key"},
		{"a missing certificate", Files{Cert: filepath.Join(dir, "missing.crt"), Key: key}, "missing.crt"},
		{"a missing key", Files{Cert: cert, Key: filepath.Join(dir, "missing.key")}, "missing.key"},
		{"a key that does not match", Files{Cert: cert, Key: pkitest.Write(t, dir, "other.key", other.Key)}, "does not match"},
		{"a certificate that is not PEM", Files{Cert: pkitest.Write(t, dir, "junk.crt", []byte("junk")), Key: key}, "junk.crt"},
		{"a missing client CA", Files{Cert: cert, Key: key, ClientCA: filepath.Join(dir, "missing-ca.crt")}, "missing-ca.crt"},
		{"an empty client CA", Files{Cert: cert, Key: key, ClientCA: pkitest.Write(t, dir, "empty.crt", nil)}, "no PEM certificate"},
		{"a client CA bundle holding a key", Files{Cert: cert, Key: key, ClientCA: pkitest.Write(t, dir, "mixed.crt", append(append([]byte{}, ca.PEM...), pair.Key...))}, `"PRIVATE KEY" block`},
		{"a client CA that does not parse", Files{Cert: cert, Key: key, ClientCA: pkitest.Write(t, dir, "bad.crt", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))}, "certificate 1 of the client CA bundle"},
	} {
		if _, err := Load(c.files); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}

	// Text around the blocks is ignored, and every certificate kept.
	gateways, more := pkitest.NewCA(t, "Gateway CA"), pkitest.NewCA(t, "Gateway CA 2")
	bundle := append(append([]byte("# the gateways' CAs\n"), gateways.PEM...), more.PEM...)
	if _, err := Load(Files{Cert: cert, Key: key, ClientCA: pkitest.Write(t, dir, "bundle.crt", bundle)}); err != nil {
		t.Errorf("a bundle with a comment: %v", err)
	}
}
