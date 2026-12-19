package extauthz

import (
	"errors"
	"log/slog"

	"github.com/pontivehq/pontive-go/transactions"

	"github.com/pontivehq/tollgate/internal/observe"
)

// lateWrites reports the late writes pontive-go's transactions client holds in
// memory (pontive-spec 58 D12) into Metrics.LateWritesPending, and logs the
// ones it gives up.
type lateWrites struct {
	metrics *observe.Metrics
	logger  *slog.Logger
	d       *transactions.Client
}

func newLateWrites(metrics *observe.Metrics, logger *slog.Logger) *lateWrites {
	return &lateWrites{metrics: metrics, logger: logger}
}

// watch reads the client's count into the gauge.
func (l *lateWrites) watch(d *transactions.Client) {
	l.d = d
	if l.metrics != nil {
		l.metrics.WatchLateWrites(func() float64 { return float64(d.PendingLateWrites()) })
	}
}

// pending is how many late writes are held.
func (l *lateWrites) pending() int { return l.d.PendingLateWrites() }

// failed is the transactions client's OnError.
func (l *lateWrites) failed(err error) {
	var be *transactions.BackgroundError
	if errors.As(err, &be) && be.Op == transactions.OpConsume {
		l.logger.Error("a late write was given up: the usage of a call let through while billing did not answer is not recorded",
			"transaction_id", be.TransactionID, "error", err)
		return
	}
	l.logger.Error("a decision's background call failed", "error", err)
}
