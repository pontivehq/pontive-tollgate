package observe

import (
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Health is what /healthz and /readyz answer. Tollgate is live while the
// process runs, and ready once it serves the gateway with the map loaded
// and, where the API's scopes come from Pontive, read once; it stops being
// ready when it starts to drain.
type Health struct {
	serving    atomic.Bool
	needScopes atomic.Bool
	scopesRead atomic.Bool
	draining   atomic.Bool
}

// NeedScopes says readiness waits for the first read of the API's scopes.
func (h *Health) NeedScopes() { h.needScopes.Store(true) }

// ScopesRead says the API's scopes were read.
func (h *Health) ScopesRead() { h.scopesRead.Store(true) }

// Serving says the map is loaded and the gRPC port takes Checks.
func (h *Health) Serving() { h.serving.Store(true) }

// Draining says Tollgate is stopping: it takes no new Checks.
func (h *Health) Draining() { h.draining.Store(true) }

// Ready is whether Tollgate is ready, and if not, why.
func (h *Health) Ready() (bool, string) {
	var why []string
	if h.draining.Load() {
		why = append(why, "stopping")
	}
	if !h.serving.Load() {
		why = append(why, "the gRPC port is not serving yet")
	}
	if h.needScopes.Load() && !h.scopesRead.Load() {
		why = append(why, "the API's scopes have not been read from Pontive")
	}
	return len(why) == 0, strings.Join(why, "; ")
}

// Handler serves /metrics, /healthz and /readyz.
func Handler(m *Metrics, h *Health) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.Registry(), promhttp.HandlerOpts{Registry: m.Registry()}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		text(w, http.StatusOK, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ok, why := h.Ready(); !ok {
			text(w, http.StatusServiceUnavailable, "not ready: "+why)
			return
		}
		text(w, http.StatusOK, "ready")
	})
	return mux
}

func text(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}
