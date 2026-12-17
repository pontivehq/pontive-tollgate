package extauthz

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// TestGRPCRoundTrip calls Authorization/Check as a gateway does, over gRPC.
func TestGRPCRoundTrip(t *testing.T) {
	f := newFixture(t, "verify")
	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	f.srv.Register(g)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)

	conn, err := grpc.NewClient("passthrough:///tollgate",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := authv3.NewAuthorizationClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	headers := f.bearer(t, nil)
	headers["x-pontive-actor"] = "agt_mallory"
	resp, err := client.Check(ctx, checkRequest("POST", "/mcp", headers, toolCall(1, "read_file", `{"path":"a"}`)))
	if err != nil {
		t.Fatal(err)
	}
	ok := allowed(t, resp)
	if headerValue(ok.GetHeaders(), "x-pontive-sub") != "user_alice" || len(ok.GetHeadersToRemove()) != 1 {
		t.Errorf("allow: %v", ok)
	}

	resp, err = client.Check(ctx, checkRequest("GET", "/v1/invoices", nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetStatus().GetCode() != int32(codes.Unauthenticated) {
		t.Errorf("status %v", resp.GetStatus())
	}
	d := denied(t, resp, http.StatusUnauthorized)
	if headerValue(d.GetHeaders(), "www-authenticate") == "" {
		t.Errorf("denial: %v", d)
	}

	resp, err = client.Check(ctx, checkRequest("POST", "/v1/invoices/inv_1/pay", f.bearer(t, nil), ""))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Errorf("status %v", resp.GetStatus())
	}
	denied(t, resp, http.StatusForbidden)

	// A Check the gateway gave up on ends with the gateway's own error.
	f.is.jwksDown.Store(true)
	short, stop := context.WithTimeout(ctx, time.Nanosecond)
	defer stop()
	_, err = client.Check(short, checkRequest("GET", "/v1/invoices", f.bearer(t, nil), ""))
	if code := status.Code(err); code != codes.DeadlineExceeded && code != codes.Canceled {
		t.Errorf("a Check past its deadline: %v", err)
	}
}
