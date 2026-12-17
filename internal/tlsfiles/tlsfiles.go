// Package tlsfiles is the TLS of Tollgate's gRPC port, which is optional:
// a certificate chain and its key, and for mTLS the CAs a gateway's client
// certificate must chain to, each a PEM file (pontive-spec 58 D1).
//
// The files are read again every few seconds, and a change is served from
// the next handshake, so a certificate cert-manager renews, or a
// Kubernetes Secret volume that swaps its files through a symlink, needs
// no restart. A change that does not load is refused, and the last good
// files are served until one does.
package tlsfiles

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Files are the PEM files of the gRPC port's TLS.
type Files struct {
	// Cert is the certificate chain, the leaf first.
	Cert string
	// Key is the leaf's private key.
	Key string
	// ClientCA, when set, is a bundle of the CAs a client certificate must
	// chain to: a client without one is refused at the handshake.
	ClientCA string
}

// Server serves the files' certificate, and for mTLS asks for a client's
// and verifies it, reading the files again when they change.
type Server struct {
	files   Files
	current atomic.Pointer[loaded]

	mu sync.Mutex // one Reload at a time
	// refused is the change last refused, so that it is reported once.
	refused string
}

// loaded is what one reading of the files serves.
type loaded struct {
	// sum tells this reading's contents from another's.
	sum      string
	notAfter time.Time
	// config is what a handshake is served: the key pair, and for mTLS the
	// client CAs.
	config *tls.Config
}

// Load reads the files and checks them: the key must match the
// certificate, and the client CA bundle hold one or more certificates and
// nothing else.
func Load(files Files) (*Server, error) {
	if files.Cert == "" || files.Key == "" {
		return nil, errors.New("TLS needs a certificate and its key")
	}
	raw, err := files.read()
	if err != nil {
		return nil, err
	}
	l, err := files.load(raw)
	if err != nil {
		return nil, err
	}
	s := &Server{files: files}
	s.current.Store(l)
	return s, nil
}

// Mutual is whether a client certificate is required.
func (s *Server) Mutual() bool { return s.files.ClientCA != "" }

// NotAfter is when the certificate being served expires.
func (s *Server) NotAfter() time.Time { return s.current.Load().notAfter }

// Config is the gRPC port's TLS configuration: TLS 1.2 or later, ALPN h2,
// and Go's cipher suites. Every handshake is served the files last loaded:
// GetConfigForClient hands it their key pair and client CAs, read
// together, so a handshake never pairs one reading's certificate with
// another's CAs.
func (s *Server) Config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.current.Load().config.GetCertificate(nil)
		},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return s.current.Load().config, nil
		},
	}
}

// Reload reads the files again and, when they changed, serves them from
// the next handshake. It reports whether it loaded a change, and why it
// refused one; the last good files are served meanwhile. A change already
// refused is not reported again until the files change once more.
func (s *Server) Reload() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.files.read()
	if err != nil {
		return s.refuse("read:"+err.Error(), err)
	}
	sum := raw.sum()
	if sum == s.current.Load().sum {
		s.refused = ""
		return false, nil
	}
	if sum == s.refused {
		return false, nil
	}
	l, err := s.files.load(raw)
	if err != nil {
		return s.refuse(sum, err)
	}
	s.current.Store(l)
	s.refused = ""
	return true, nil
}

func (s *Server) refuse(change string, err error) (bool, error) {
	if change == s.refused {
		return false, nil
	}
	s.refused = change
	return false, err
}

// Watch calls Reload every interval until ctx ends, and passes changed
// each change it loaded, with a nil error, or refused, with why.
func (s *Server) Watch(ctx context.Context, every time.Duration, changed func(error)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if ok, err := s.Reload(); ok || err != nil {
			changed(err)
		}
	}
}

// contents are the files' bytes.
type contents struct{ cert, key, clientCA []byte }

func (f Files) read() (contents, error) {
	var c contents
	var err error
	if c.cert, err = os.ReadFile(f.Cert); err != nil {
		return c, err
	}
	if c.key, err = os.ReadFile(f.Key); err != nil {
		return c, err
	}
	if f.ClientCA != "" {
		if c.clientCA, err = os.ReadFile(f.ClientCA); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (c contents) sum() string {
	h := sha256.New()
	for _, b := range [][]byte{c.cert, c.key, c.clientCA} {
		h.Write([]byte(strconv.Itoa(len(b)) + ":"))
		h.Write(b)
	}
	return string(h.Sum(nil))
}

func (f Files) load(c contents) (*loaded, error) {
	pair, err := tls.X509KeyPair(c.cert, c.key)
	if err != nil {
		return nil, fmt.Errorf("%s and %s: %w", f.Cert, f.Key, err)
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Cert, err)
		}
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &pair, nil
		},
	}
	if f.ClientCA != "" {
		pool, err := certPool(c.clientCA)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.ClientCA, err)
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = pool
	}
	return &loaded{sum: c.sum(), notAfter: leaf.NotAfter, config: config}, nil
}

// certPool reads a PEM bundle of certificates, refusing one that holds
// none, or a block that is not a certificate it can parse:
// AppendCertsFromPEM would skip it, and a CA silently left out is a client
// silently refused. Text around the blocks is ignored.
func certPool(bundle []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n := 0
	for rest := bundle; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the client CA bundle holds a %q block; it may hold certificates only", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d of the client CA bundle: %w", n+1, err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, errors.New("no PEM certificate in the client CA bundle")
	}
	return pool, nil
}
