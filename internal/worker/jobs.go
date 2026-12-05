package worker

import (
	"context"
	"fmt"
	"github.com/huponx/audit/internal/blob"
	"time"

	"github.com/huponx/audit/internal/store"
	"github.com/huponx/gocommon/tasks"
	"go.uber.org/zap"
)

// PurgeKind is the kind of the task RunPurgeNow asks for (gocommon/tasks, service "audit").
const PurgeKind = "purge"

// Jobs are the periodic jobs of the worker.
type Jobs struct {
	St   *store.Store
	Blob blob.Store // the files of the exports, dropped when an export expires
	Log  *zap.Logger

	PurgeBatch      int
	PartitionsAhead int
	IdempotencyKeep time.Duration
	VerifyWindow    time.Duration

	// Hooks for the metrics (optional).
	OnPurged  func(n int64)
	OnVerify  func(ok bool, checked int64)
	OnOldest  func(t time.Time)
	OnExpired func(n int64)
}

// Purge deletes the events whose retention is over, in batches, until none is left or ctx ends. It returns the number
// deleted. A batch is a transaction of its own, so a stop in the middle loses nothing.
func (j *Jobs) Purge(ctx context.Context) (int64, error) {
	var total int64
	for ctx.Err() == nil {
		n, err := j.St.PurgeExpired(ctx, j.PurgeBatch)
		total += n
		if j.OnPurged != nil && n > 0 {
			j.OnPurged(n)
		}
		if err != nil {
			return total, fmt.Errorf("purge: %w", err)
		}
		if n == 0 {
			break
		}
	}
	if t, err := j.St.OldestEvent(ctx); err == nil && j.OnOldest != nil {
		j.OnOldest(t)
	}
	if total > 0 {
		j.Log.Info("purged audit events", zap.Int64("deleted", total))
	}
	return total, ctx.Err()
}

// Maintain keeps the database tidy: partitions ahead, empty old partitions dropped, idempotency keys and fired marks
// forgotten, finished exports expired.
func (j *Jobs) Maintain(ctx context.Context) error {
	var first error
	keep := func(what string, err error) {
		if err != nil {
			j.Log.Warn("audit maintenance: "+what, zap.Error(err))
			if first == nil {
				first = fmt.Errorf("%s: %w", what, err)
			}
		}
	}
	keep("partitions", j.St.EnsurePartitions(ctx, j.PartitionsAhead))
	if dropped, err := j.St.DropEmptyPartitions(ctx); err != nil {
		keep("drop partitions", err)
	} else if len(dropped) > 0 {
		j.Log.Info("dropped empty audit partitions", zap.Strings("partitions", dropped))
	}
	if _, err := j.St.ForgetIdempotency(ctx, j.IdempotencyKeep); err != nil {
		keep("idempotency keys", err)
	}
	if _, err := j.St.ForgetFired(ctx, 30*24*time.Hour); err != nil {
		keep("alert marks", err)
	}
	if _, err := j.St.CancelStale(ctx); err != nil {
		keep("stale exports", err)
	}
	n, err := j.St.ExpireExports(ctx, j.Blob.Delete)
	keep("expire exports", err)
	if n > 0 && j.OnExpired != nil {
		j.OnExpired(n)
	}
	return first
}

// Verify checks the chain of the events received in the window and records a critical event when it is broken (the
// service that reads the log is told by the alert rules and by the metric).
func (j *Jobs) Verify(ctx context.Context) error {
	from := time.Now().Add(-j.VerifyWindow)
	res, err := j.St.VerifyChain(ctx, from, time.Time{})
	if err != nil {
		return fmt.Errorf("verify chain: %w", err)
	}
	ok := res.Problem == nil
	if j.OnVerify != nil {
		j.OnVerify(ok, res.Checked)
	}
	if ok {
		j.Log.Info("audit chain verified", zap.Int64("events", res.Checked))
		return nil
	}
	j.Log.Error("audit chain is BROKEN", zap.String("event", res.Problem.EventID), zap.String("reason", res.Problem.Reason))
	_, _, err = j.St.Insert(ctx, store.NewEvent{
		OccurredAt: time.Now().UTC(), Service: "audit", Category: "audit", Action: "audit.chain_broken", Severity: store.SevCritical,
		Visibility: store.VisInternal, Result: store.ResFailure, ActorType: store.ActorSystem, TargetType: "event", TargetID: res.Problem.EventID,
		Metadata: fmt.Sprintf(`{"reason":%q}`, res.Problem.Reason),
		// one record per event and day: the job runs every day until somebody looks at it
		IdempotencyKey: "chain-broken:" + res.Problem.EventID + ":" + time.Now().UTC().Format("2006-01-02"),
	})
	return err
}

// PurgeTask is the handler of the task RunPurgeNow asks for.
func (j *Jobs) PurgeTask() tasks.Handler {
	return func(ctx context.Context) (any, error) {
		n, err := j.Purge(ctx)
		return map[string]int64{"deleted": n}, err
	}
}
