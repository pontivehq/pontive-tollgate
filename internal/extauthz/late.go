package extauthz

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/pontivehq/pontive-go/decisions"

	"github.com/pontivehq/tollgate/internal/observe"
)

// lateWrites counts the late writes pontive-go's decisions client holds in
// memory (pontive-spec 58 D12): the usage of a call let through while
// billing did not answer, written by billing's record-only consume once it
// does. The client keeps them in its queue and says nothing of how many,
// so they are counted here, into Metrics.LateWritesPending: one more for
// each decision let through so, one fewer for each record-only consume
// billing recorded, and for each the client gave up on and reported.
type lateWrites struct {
	metrics *observe.Metrics
	logger  *slog.Logger

	mu sync.Mutex
	n  int
}

func newLateWrites(metrics *observe.Metrics, logger *slog.Logger) *lateWrites {
	return &lateWrites{metrics: metrics, logger: logger}
}

// add counts a late write queued.
func (l *lateWrites) add() { l.move(1) }

// done counts a late write written or given up.
func (l *lateWrites) done() { l.move(-1) }

// move moves the count. A write can land before the decision that queued
// it is counted, so the count can dip below zero for a moment; the gauge
// never shows less than zero.
func (l *lateWrites) move(by int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n += by
	if l.metrics != nil {
		l.metrics.LateWritesPending.Set(float64(max(l.n, 0)))
	}
}

// pending is how many late writes are held.
func (l *lateWrites) pending() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return max(l.n, 0)
}

// failed is the decisions client's OnError: a write sent in the background
// that failed for good, logged. A late write's is counted down.
func (l *lateWrites) failed(err error) {
	var be *decisions.BackgroundError
	if errors.As(err, &be) && be.Op == decisions.OpConsume {
		l.done()
		l.logger.Error("a late write was given up: the usage of a call let through while billing did not answer is not recorded",
			"transaction_id", be.TransactionID, "error", err)
		return
	}
	l.logger.Error("a decision's background call failed", "error", err)
}

// transport counts down each late write billing recorded: a record-only
// consume it answered allowed. Tollgate calls the consume route for
// nothing else; a decision goes to the decision route.
func (l *lateWrites) transport(next http.RoundTripper) http.RoundTripper {
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		res, err := next.RoundTrip(req)
		if err != nil || res.StatusCode/100 != 2 || req.Method != http.MethodPost ||
			!strings.HasSuffix(strings.TrimSuffix(req.URL.Path, "/"), "/v1/entitlements/consume") {
			return res, err
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, maxCheckAnswer))
		_ = res.Body.Close()
		if err != nil {
			return nil, err
		}
		res.Body = io.NopCloser(bytes.NewReader(body))
		var answer struct {
			Allowed bool `json:"allowed"`
		}
		// One answered allowed false is reported to failed instead.
		if json.Unmarshal(body, &answer) == nil && answer.Allowed {
			l.done()
		}
		return res, nil
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
