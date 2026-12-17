// Command tollgate is Pontive Tollgate, Pontive's external authorization
// service for Envoy, Istio and agentgateway: an ext_authz gRPC server that
// answers the gateway for one registered API, by the map in tollgate.yaml.
//
//	tollgate -map tollgate.yaml -listen :9001 -metrics-listen :9090
//	tollgate -check -map tollgate.yaml
//
// Each flag has an environment variable, read when the flag is not given.
// The secret key is read from PONTIVE_SECRET_KEY only, never a flag or the
// map. Traces are sent over OTLP when the standard OTEL_EXPORTER_OTLP_*
// environment names an endpoint.
//
// The gRPC port is plain gRPC unless -tls-cert and -tls-key name a
// certificate and its key; -tls-client-ca then requires a client
// certificate from the gateway, mTLS. The files are read again when they
// change. The metrics port stays plain HTTP.
//
// On SIGTERM or SIGINT Tollgate stops being ready, stops taking Checks,
// answers those in flight, and drains what they left behind. A second
// signal stops it at once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/pontivehq/tollgate/internal/extauthz"
	"github.com/pontivehq/tollgate/internal/mapfile"
	"github.com/pontivehq/tollgate/internal/observe"
	"github.com/pontivehq/tollgate/internal/tlsfiles"
)

// version is the release, set at build: -ldflags "-X main.version=0.1.0".
var version = "dev"

// The environment variables, each a flag's default.
const (
	envMap             = "TOLLGATE_MAP"
	envListen          = "TOLLGATE_LISTEN"
	envMetricsListen   = "TOLLGATE_METRICS_LISTEN"
	envMaxBodyBytes    = "TOLLGATE_MAX_BODY_BYTES"
	envDecisionTimeout = "TOLLGATE_DECISION_TIMEOUT"
	envTLSCert         = "TOLLGATE_TLS_CERT"
	envTLSKey          = "TOLLGATE_TLS_KEY"
	envTLSClientCA     = "TOLLGATE_TLS_CLIENT_CA"
)

const (
	// shutdownGrace is how long a stop waits for Checks in flight.
	shutdownGrace = 10 * time.Second
	// drainGrace is how long a stop gives the work Checks left behind.
	drainGrace = 10 * time.Second
	// scopesTimeout bounds one read of the API's scopes; scopesRetryMax is
	// the longest wait between two reads while none has succeeded.
	scopesTimeout  = 10 * time.Second
	scopesRetryMax = 30 * time.Second
	// tlsReloadEvery is how often the TLS files are read again.
	tlsReloadEvery = 5 * time.Second
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "tollgate:", err)
		os.Exit(1)
	}
}

type config struct {
	mapPath       string
	listen        string
	metricsListen string
	managementURL string
	maxBodyBytes  int64
	// decisionTimeout is the deadline of a Check the gateway sends none
	// with (extauthz.Options.DecisionTimeout).
	decisionTimeout time.Duration
	// tls names the gRPC port's PEM files; none for plain gRPC.
	tls     tlsfiles.Files
	check   bool
	version bool
}

func parseFlags(args []string, getenv func(string) string) (config, error) {
	or := func(name, fallback string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return fallback
	}
	maxBody := int64(extauthz.DefaultMaxBodyBytes)
	if v := getenv(envMaxBodyBytes); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return config{}, fmt.Errorf("%s is a number of bytes above zero, not %q", envMaxBodyBytes, v)
		}
		maxBody = n
	}
	decisionTimeout := extauthz.DefaultDecisionTimeout
	if v := getenv(envDecisionTimeout); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return config{}, fmt.Errorf("%s is a duration above zero, such as 3s, not %q", envDecisionTimeout, v)
		}
		decisionTimeout = d
	}
	var c config
	fs := flag.NewFlagSet("tollgate", flag.ContinueOnError)
	fs.StringVar(&c.mapPath, "map", or(envMap, "tollgate.yaml"), "the map's path (env "+envMap+")")
	fs.StringVar(&c.listen, "listen", or(envListen, ":9001"), "the gRPC address the gateway calls (env "+envListen+")")
	fs.StringVar(&c.metricsListen, "metrics-listen", or(envMetricsListen, ":9090"),
		"the HTTP address of /metrics, /healthz and /readyz (env "+envMetricsListen+")")
	fs.StringVar(&c.managementURL, "management-url", or(management.EnvManagementURL, ""),
		"the management API's origin; default: the region the secret key names (env "+management.EnvManagementURL+")")
	fs.Int64Var(&c.maxBodyBytes, "max-body-bytes", maxBody, "the largest MCP body read (env "+envMaxBodyBytes+")")
	fs.DurationVar(&c.decisionTimeout, "decision-timeout", decisionTimeout,
		"the deadline of a Check the gateway sends none with, such as agentgateway's: set it to the gateway's timeout (env "+envDecisionTimeout+")")
	fs.StringVar(&c.tls.Cert, "tls-cert", or(envTLSCert, ""),
		"a PEM certificate chain, the leaf first: the gRPC port serves TLS, with -tls-key; default plain gRPC (env "+envTLSCert+")")
	fs.StringVar(&c.tls.Key, "tls-key", or(envTLSKey, ""), "the certificate's PEM private key (env "+envTLSKey+")")
	fs.StringVar(&c.tls.ClientCA, "tls-client-ca", or(envTLSClientCA, ""),
		"a PEM bundle of the CAs a client certificate must chain to: mTLS, a client without one refused (env "+envTLSClientCA+")")
	fs.BoolVar(&c.check, "check", false, "load and check the map, and the TLS files if set, then exit")
	fs.BoolVar(&c.version, "version", false, "print the version, then exit")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if c.maxBodyBytes <= 0 {
		return config{}, errors.New("-max-body-bytes is a number of bytes above zero")
	}
	if c.decisionTimeout <= 0 {
		return config{}, errors.New("-decision-timeout is a duration above zero, such as 3s")
	}
	if (c.tls.Cert == "") != (c.tls.Key == "") {
		return config{}, errors.New("-tls-cert and -tls-key are set together, or neither")
	}
	if c.tls.ClientCA != "" && c.tls.Cert == "" {
		return config{}, errors.New("-tls-client-ca needs -tls-cert and -tls-key: a client certificate is asked for over TLS")
	}
	return c, nil
}

func run(args []string, stdout io.Writer, getenv func(string) string) error {
	c, err := parseFlags(args, getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if c.version {
		_, err := fmt.Fprintln(stdout, "tollgate", version)
		return err
	}
	m, err := mapfile.Load(c.mapPath)
	if err != nil {
		return err
	}
	var certs *tlsfiles.Server
	if c.tls.Cert != "" {
		if certs, err = tlsfiles.Load(c.tls); err != nil {
			return err
		}
	}
	if c.check {
		return checked(stdout, c, certs)
	}

	// One JSON line per refusal and per failure; never the token or a tool's
	// arguments (pontive-spec 58 D14).
	logger := slog.New(slog.NewJSONHandler(stdout, nil))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tp, shutdownTracing, err := observe.Tracing(ctx, getenv, version)
	if err != nil {
		return err
	}
	defer func() {
		flush, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTracing(flush); err != nil {
			logger.Warn("the last spans could not be sent", "error", err)
		}
	}()
	metrics := observe.NewMetrics(version)

	srv, err := extauthz.New(m, extauthz.Options{
		SecretKey:       getenv(pontive.EnvSecretKey),
		ManagementURL:   c.managementURL,
		MaxBodyBytes:    c.maxBodyBytes,
		DecisionTimeout: c.decisionTimeout,
		Logger:          logger,
		Metrics:         metrics,
		TracerProvider:  tp,
	})
	if err != nil {
		return err
	}

	health := &observe.Health{}
	if srv.ReadsScopes() {
		health.NeedScopes()
	}
	ops, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.metricsListen)
	if err != nil {
		return err
	}
	opsServer := &http.Server{Handler: observe.Handler(metrics, health), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = opsServer.Serve(ops) }()
	defer func() {
		closing, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = opsServer.Shutdown(closing)
	}()

	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.listen)
	if err != nil {
		return err
	}
	// A Check carries the body and the headers: room for both.
	opts := []grpc.ServerOption{grpc.MaxRecvMsgSize(int(c.maxBodyBytes) + 1<<20)} //nolint:gosec // bounded by the operator's own limit
	tlsMode := "off"
	if certs != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(certs.Config())))
		tlsMode = "tls"
		if certs.Mutual() {
			tlsMode = "mtls"
		}
		metrics.ServingTLS(certs.NotAfter())
		if time.Now().After(certs.NotAfter()) {
			logger.Warn("the TLS certificate has expired: gateways refuse it until it is renewed", "not_after", certs.NotAfter().UTC())
		}
		go certs.Watch(ctx, tlsReloadEvery, func(err error) {
			metrics.TLSReloaded(certs.NotAfter(), err)
			if err != nil {
				logger.Warn("the TLS files changed but do not load; the last good ones are still served", "error", err)
				return
			}
			logger.Info("the TLS files changed and were loaded: new connections are served them", "not_after", certs.NotAfter().UTC())
		})
	}
	g := grpc.NewServer(opts...)
	srv.Register(g)

	served := make(chan error, 1)
	go func() { served <- g.Serve(lis) }()
	health.Serving()
	if srv.ReadsScopes() {
		go readScopes(ctx, srv, health, logger)
	}
	logger.Info("tollgate is serving", "version", version, "listen", lis.Addr().String(), "tls", tlsMode, "metrics", ops.Addr().String(),
		"resource", m.Resource, "routes", len(m.Routes), "mcp", m.MCP != nil, "tracing", observe.TracingEnabled(getenv))

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	// A second signal stops at once.
	stop()
	logger.Info("tollgate is stopping: no new Checks, the ones in flight answered, then a drain")
	health.Draining()
	done := make(chan struct{})
	go func() { g.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		logger.Warn("Checks still in flight were cut off", "after", shutdownGrace.String())
		g.Stop()
	}
	drain, cancel := context.WithTimeout(context.Background(), drainGrace)
	defer cancel()
	if err := srv.Drain(drain); err != nil {
		logger.Error("the drain did not finish", "error", err)
	}
	logger.Info("tollgate stopped")
	return nil
}

// checked says what -check found good: the map, and the TLS files if set.
func checked(stdout io.Writer, c config, certs *tlsfiles.Server) error {
	if _, err := fmt.Fprintf(stdout, "%s: the map is good\n", c.mapPath); err != nil {
		return err
	}
	if certs == nil {
		return nil
	}
	if expired := certs.NotAfter(); time.Now().After(expired) {
		return fmt.Errorf("%s: the certificate expired at %s", c.tls.Cert, expired.UTC().Format(time.RFC3339))
	}
	if _, err := fmt.Fprintf(stdout, "%s: the certificate and its key are good, until %s\n",
		c.tls.Cert, certs.NotAfter().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if certs.Mutual() {
		_, err := fmt.Fprintf(stdout, "%s: the client CA bundle is good: a client certificate is required\n", c.tls.ClientCA)
		return err
	}
	return nil
}

// readScopes reads the API's scopes until a read succeeds, then marks them
// read, so Tollgate is ready. Meanwhile tool calls are refused 503. Later
// reads refresh them as calls need them, the last good copy kept when one
// fails.
func readScopes(ctx context.Context, srv *extauthz.Server, health *observe.Health, logger *slog.Logger) {
	wait := time.Second
	for {
		attempt, cancel := context.WithTimeout(ctx, scopesTimeout)
		err := srv.Prime(attempt)
		cancel()
		if err == nil {
			health.ScopesRead()
			return
		}
		if ctx.Err() != nil {
			return
		}
		logger.Error("the API's scopes could not be read; tool calls are refused and /readyz fails until a read succeeds",
			"error", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, scopesRetryMax)
	}
}
