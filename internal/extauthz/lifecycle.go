package extauthz

import "context"

// ReadsScopes is whether the server reads the API's scopes and their tools
// from Pontive: an MCP endpoint with api_id. Until a read succeeds, tool
// calls are refused and Tollgate is not ready.
func (s *Server) ReadsScopes() bool { return s.m.MCP != nil && s.m.APIID != "" }

// Drain finishes the work a Check leaves behind it, once the gRPC server
// has stopped taking Checks and every Check in flight has been answered:
// called once, on SIGTERM, within ctx's deadline.
//
// What it finishes are the late writes (pontive-spec 58 D12): the usage of
// each call let through while billing did not answer, by its feature's
// on_unavailable, which pontive-go's transactions client holds in memory and
// retries until billing records it. Metrics.LateWritesPending counts them
// down. When ctx ends first, those still unsent are given up, each logged
// with its transaction id, and Drain returns ctx's error.
func (s *Server) Drain(ctx context.Context) error {
	if s.d == nil {
		return nil
	}
	if n := s.d.late.pending(); n > 0 {
		s.logger.Info("writing the late writes held in memory before stopping", "pending", n)
	}
	return s.d.decisions.Close(ctx)
}
