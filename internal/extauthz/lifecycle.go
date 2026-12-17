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
// The late writes Tollgate holds while Pontive's billing is unreachable
// (pontive-spec 58 D12) are flushed here, and Metrics.LateWritesPending
// counts them down. Nothing is held yet, so there is nothing to flush.
func (s *Server) Drain(ctx context.Context) error {
	return nil
}
