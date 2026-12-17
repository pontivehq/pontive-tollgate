// Command tollgate is Pontive Tollgate, Pontive's external authorization
// service for Envoy, Istio and agentgateway: an ext_authz gRPC server that
// answers the gateway for one registered API, by the map in tollgate.yaml.
//
//	tollgate -map tollgate.yaml -listen :9001
//	tollgate -check -map tollgate.yaml
//
// Each flag has an environment variable, read when the flag is not given.
// The secret key is read from PONTIVE_SECRET_KEY only, never a flag or the
// map.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
	"google.golang.org/grpc"

	"github.com/pontivehq/pontive-tollgate/internal/extauthz"
	"github.com/pontivehq/pontive-tollgate/internal/mapfile"
)

// The environment variables, each a flag's default.
const (
	envMap          = "TOLLGATE_MAP"
	envListen       = "TOLLGATE_LISTEN"
	envMaxBodyBytes = "TOLLGATE_MAX_BODY_BYTES"
)

// shutdownGrace is how long a stop waits for Checks in flight.
const shutdownGrace = 10 * time.Second

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "tollgate:", err)
		os.Exit(1)
	}
}

type config struct {
	mapPath       string
	listen        string
	managementURL string
	maxBodyBytes  int64
	check         bool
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
	var c config
	fs := flag.NewFlagSet("tollgate", flag.ContinueOnError)
	fs.StringVar(&c.mapPath, "map", or(envMap, "tollgate.yaml"), "the map's path (env "+envMap+")")
	fs.StringVar(&c.listen, "listen", or(envListen, ":9001"), "the gRPC address the gateway calls (env "+envListen+")")
	fs.StringVar(&c.managementURL, "management-url", or(management.EnvManagementURL, ""),
		"the management API's origin; default: the region the secret key names (env "+management.EnvManagementURL+")")
	fs.Int64Var(&c.maxBodyBytes, "max-body-bytes", maxBody, "the largest MCP body read (env "+envMaxBodyBytes+")")
	fs.BoolVar(&c.check, "check", false, "load and check the map, then exit")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if c.maxBodyBytes <= 0 {
		return config{}, errors.New("-max-body-bytes is a number of bytes above zero")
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
	m, err := mapfile.Load(c.mapPath)
	if err != nil {
		return err
	}
	if c.check {
		_, err := fmt.Fprintf(stdout, "%s: the map is good\n", c.mapPath)
		return err
	}

	logger := slog.New(slog.NewJSONHandler(stdout, nil))
	srv, err := extauthz.New(m, extauthz.Options{
		SecretKey:     getenv(pontive.EnvSecretKey),
		ManagementURL: c.managementURL,
		MaxBodyBytes:  c.maxBodyBytes,
		Logger:        logger,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	prime, cancel := context.WithTimeout(ctx, 10*time.Second)
	if err := srv.Prime(prime); err != nil {
		logger.Error("the API's scopes could not be read at start; tool calls are refused until a read succeeds", "error", err)
	}
	cancel()

	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.listen)
	if err != nil {
		return err
	}
	// A Check carries the body and the headers: room for both.
	g := grpc.NewServer(grpc.MaxRecvMsgSize(int(c.maxBodyBytes) + 1<<20)) //nolint:gosec // bounded by the operator's own limit
	srv.Register(g)

	served := make(chan error, 1)
	go func() { served <- g.Serve(lis) }()
	logger.Info("tollgate is serving", "listen", lis.Addr().String(), "resource", m.Resource, "routes", len(m.Routes), "mcp", m.MCP != nil)

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	logger.Info("tollgate is stopping")
	done := make(chan struct{})
	go func() { g.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		g.Stop()
	}
	return nil
}
