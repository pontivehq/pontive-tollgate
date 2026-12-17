// Package observe is what an operator sees of Tollgate (pontive-spec 58
// D14): Prometheus metrics, OTLP traces when the environment asks for them,
// and the health endpoints, all on a port of their own, apart from the
// gateway's.
package observe

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// The outcomes of a Check, the outcome label of tollgate_checks_total.
const (
	// OutcomePublic: a public path, passed with no token.
	OutcomePublic = "public"
	// OutcomeVerified: let through on the token and its scopes alone.
	OutcomeVerified = "verified"
	// OutcomeAllowed: let through by Pontive's decision.
	OutcomeAllowed = "allowed"
	// OutcomeReplayed: let through as the replay of a decided call.
	OutcomeReplayed = "replayed"
	// OutcomeRefused: refused, with a 4xx or an MCP tool error.
	OutcomeRefused = "refused"
	// OutcomeError: refused because something failed, a 5xx, or the Check
	// ended before it was answered. The gateway fails closed.
	OutcomeError = "error"
)

// Calls to Pontive, the call label of tollgate_pontive_requests_total.
const (
	CallKeys     = "keys"     // an issuer's discovery document or key set
	CallScopes   = "scopes"   // the registered API, its scopes and their tools
	CallMetadata = "metadata" // the API's protected resource metadata
	CallCheck    = "check"    // an action check on AuthZEN
	CallDecision = "decision" // the decision route, and its settles and releases
	CallOther    = "other"
)

// Metrics are Tollgate's Prometheus metrics, in a registry of their own. A
// nil *Metrics records nothing, so tests may leave it out.
type Metrics struct {
	registry *prometheus.Registry

	checks         *prometheus.CounterVec
	checkSeconds   *prometheus.HistogramVec
	inFlight       prometheus.Gauge
	pontive        *prometheus.CounterVec
	pontiveSeconds *prometheus.HistogramVec
	scopes         *prometheus.CounterVec
	scopesAt       prometheus.Gauge

	// The gRPC port's TLS, registered only when it serves TLS.
	tlsOnce    sync.Once
	tlsReloads *prometheus.CounterVec
	tlsExpiry  prometheus.Gauge

	lateWrites atomic.Pointer[func() float64]
}

// WatchLateWrites reads the late writes held in memory from pending.
func (m *Metrics) WatchLateWrites(pending func() float64) { m.lateWrites.Store(&pending) }

// latencyBuckets cover a Check answered from memory, in a millisecond, to
// one that waits out the gateway's 3-second timeout.
var latencyBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5}

// NewMetrics returns the metrics of a build, version naming it.
func NewMetrics(version string) *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		checks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tollgate_checks_total",
			Help: "Checks answered, by outcome, the refusal's reason and refused_by, and the map entry; entry is empty for an unmapped call.",
		}, []string{"outcome", "reason", "refused_by", "entry"}),
		checkSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tollgate_check_duration_seconds",
			Help:    "How long a Check took to answer, by outcome.",
			Buckets: latencyBuckets,
		}, []string{"outcome"}),
		inFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tollgate_checks_in_flight",
			Help: "Checks being answered.",
		}),
		pontive: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tollgate_pontive_requests_total",
			Help: "Requests to Pontive: the issuers' keys, the API's scopes, checks and decisions; result is the status class, or error when no answer came.",
		}, []string{"call", "result"}),
		pontiveSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tollgate_pontive_request_duration_seconds",
			Help:    "How long Pontive took to answer, by call.",
			Buckets: latencyBuckets,
		}, []string{"call"}),
		scopes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tollgate_scopes_refreshes_total",
			Help: "Reads of the API's scopes and their tools from Pontive, by result: ok or failed. A failed refresh keeps the last good copy.",
		}, []string{"result"}),
		scopesAt: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tollgate_scopes_last_refresh_timestamp_seconds",
			Help: "When the API's scopes were last read from Pontive, in Unix seconds; 0 before the first read.",
		}),
		tlsReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tollgate_tls_reloads_total",
			Help: "Changes to the gRPC port's TLS files, by result: ok, served from the next handshake, or failed, which keeps the last good files.",
		}, []string{"result"}),
		tlsExpiry: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tollgate_tls_certificate_expiration_timestamp_seconds",
			Help: "When the certificate the gRPC port serves expires, in Unix seconds.",
		}),
	}
	late := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "tollgate_late_writes_pending",
		Help: "Late writes held in memory until Pontive answers.",
	}, func() float64 {
		if f := m.lateWrites.Load(); f != nil {
			return (*f)()
		}
		return 0
	})
	info := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "tollgate_build_info",
		Help:        "Tollgate's version and the Go release it was built with; always 1.",
		ConstLabels: prometheus.Labels{"version": version, "go_version": runtime.Version()},
	})
	info.Set(1)
	m.registry.MustRegister(
		m.checks, m.checkSeconds, m.inFlight, m.pontive, m.pontiveSeconds, m.scopes, m.scopesAt, late, info,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

// ServingTLS says the gRPC port serves TLS with a certificate that expires
// at notAfter. The TLS metrics are shown from then on, and not without TLS.
func (m *Metrics) ServingTLS(notAfter time.Time) {
	if m == nil {
		return
	}
	m.tlsOnce.Do(func() { m.registry.MustRegister(m.tlsReloads, m.tlsExpiry) })
	m.tlsExpiry.Set(float64(notAfter.Unix()))
}

// TLSReloaded records a change to the TLS files: loaded, with the new
// certificate's expiry, or refused when err is set.
func (m *Metrics) TLSReloaded(notAfter time.Time, err error) {
	if m == nil {
		return
	}
	if err != nil {
		m.tlsReloads.WithLabelValues("failed").Inc()
		return
	}
	m.tlsReloads.WithLabelValues("ok").Inc()
	m.tlsExpiry.Set(float64(notAfter.Unix()))
}

// Registry is where the metrics are registered, for the /metrics handler.
func (m *Metrics) Registry() *prometheus.Registry { return m.registry }

// CheckStarted counts a Check in flight; the function it returns records
// its answer.
func (m *Metrics) CheckStarted() func(outcome, reason, refusedBy, entry string, took time.Duration) {
	if m == nil {
		return func(string, string, string, string, time.Duration) {}
	}
	m.inFlight.Inc()
	return func(outcome, reason, refusedBy, entry string, took time.Duration) {
		m.inFlight.Dec()
		m.checks.WithLabelValues(outcome, reason, refusedBy, entry).Inc()
		m.checkSeconds.WithLabelValues(outcome).Observe(took.Seconds())
	}
}

// PontiveRequest records a request to Pontive: its call, its result, and
// how long it took. A read of the scopes is a refresh as well.
func (m *Metrics) PontiveRequest(call, result string, took time.Duration, at time.Time) {
	if m == nil {
		return
	}
	m.pontive.WithLabelValues(call, result).Inc()
	m.pontiveSeconds.WithLabelValues(call).Observe(took.Seconds())
	if call != CallScopes {
		return
	}
	if result == "2xx" {
		m.scopes.WithLabelValues("ok").Inc()
		m.scopesAt.Set(float64(at.UnixNano()) / 1e9)
		return
	}
	m.scopes.WithLabelValues("failed").Inc()
}
