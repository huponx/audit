// Package worker holds the background jobs of audit-worker: the export runner, the purge and the maintenance of the
// database, the verification of the hash chain and the evaluation of the alert rules.
package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/huponx/audit/internal/blob"
	"github.com/huponx/audit/internal/export"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/gocommon/notifyclient"
	"go.uber.org/zap"
)

// Notifier sends an event through courier (notifyclient.Client).
type Notifier interface {
	Notify(ctx context.Context, r notifyclient.Request) (notifyclient.Result, error)
}

// ExportConfig is the part of the worker configuration the runner uses.
type ExportConfig struct {
	Workers, PDFWorkers int
	Lease, Timeout      time.Duration
	Retries             int
	Poll                time.Duration
	WebOrigin           string
	TTL                 time.Duration
}

// Exporter runs the exports queued in the database.
type Exporter struct {
	St     *store.Store
	Blob   blob.Store // where the files go
	Cfg    ExportConfig
	Notify Notifier // nil: no notification
	Log    *zap.Logger

	// Hooks for the metrics (optional).
	OnFinished func(format int, state string, d time.Duration, rows int64)

	pdfRunning atomic.Int32
}

var errCancelled = errors.New("export cancelled")

// Run claims and runs exports until ctx ends; it returns after the running ones ended (they get the cancelled ctx).
func (x *Exporter) Run(ctx context.Context) {
	slots := make(chan struct{}, x.Cfg.Workers)
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		formats := []int{store.FormatCSV, store.FormatJSONL}
		if int(x.pdfRunning.Load()) < x.Cfg.PDFWorkers {
			formats = append(formats, store.FormatPDF)
		}
		ex, err := x.St.ClaimExport(ctx, formats, x.Cfg.Lease)
		if err != nil || ex == nil {
			<-slots
			if err != nil && ctx.Err() == nil {
				x.Log.Warn("claim export", zap.Error(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(x.Cfg.Poll):
			}
			continue
		}
		isPDF := ex.Format == store.FormatPDF
		if isPDF {
			x.pdfRunning.Add(1)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if isPDF {
				defer x.pdfRunning.Add(-1)
			}
			x.RunOne(ctx, *ex)
		}()
	}
}

// RunOne builds the file of a claimed export and records the outcome.
func (x *Exporter) RunOne(parent context.Context, ex store.Export) {
	started := time.Now()
	log := x.Log.With(zap.String("export", ex.ID), zap.Int("attempt", ex.Attempts))
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	ctx, stopTimeout := context.WithTimeout(ctx, x.Cfg.Timeout)
	defer stopTimeout()
	// what is written after the build must work even when the work context is over
	final := context.WithoutCancel(parent)

	var done atomic.Int64
	hbDone := make(chan struct{})
	go x.heartbeat(ctx, cancel, ex, &done, hbDone)

	size, sha, rows, err := x.build(ctx, ex, &done)
	stopTimeout()
	cancel(nil)
	<-hbDone

	fin := func(state string) {
		if x.OnFinished != nil {
			x.OnFinished(ex.Format, state, time.Since(started), rows)
		}
	}
	switch {
	case err == nil:
		name := fmt.Sprintf("audit-%s.%s", started.UTC().Format("20060102-150405"), export.Extension(ex.Format))
		if err := x.St.CompleteExport(final, ex.ID, ex.LeaseID, name, size, sha, rows); err != nil {
			log.Warn("complete export", zap.Error(err))
			fin("lost")
			return
		}
		log.Info("export done", zap.Int64("rows", rows), zap.Int64("bytes", size), zap.Duration("took", time.Since(started)))
		fin("done")
		x.notifyReady(final, ex, name, rows)
	case errors.Is(context.Cause(ctx), errCancelled) || errors.Is(err, errCancelled):
		_ = x.Blob.Delete(final, ex.ID)
		if err := x.St.CancelledExport(final, ex.ID, ex.LeaseID); err != nil {
			log.Warn("cancel export", zap.Error(err))
		}
		fin("cancelled")
	case errors.Is(err, store.ErrLeaseLost) || errors.Is(context.Cause(ctx), store.ErrLeaseLost):
		// another worker owns it now
		log.Warn("export lease lost")
		fin("lost")
	case parent.Err() != nil:
		// the worker is stopping: leave it to be taken again when the lease ends
		log.Info("export interrupted by shutdown")
		fin("interrupted")
	default:
		log.Warn("export attempt failed", zap.Error(err))
		if ex.Attempts >= x.Cfg.Retries {
			_ = x.Blob.Delete(final, ex.ID)
			if e := x.St.FailExport(final, ex.ID, ex.LeaseID, "the export failed; try again"); e != nil {
				log.Warn("fail export", zap.Error(e))
			}
			fin("failed")
			return
		}
		if e := x.St.RequeueExport(final, ex.ID, ex.LeaseID, "attempt failed"); e != nil {
			log.Warn("requeue export", zap.Error(e))
		}
		fin("retry")
	}
}

func (x *Exporter) build(ctx context.Context, ex store.Export, done *atomic.Int64) (size int64, sha string, rows int64, err error) {
	sp, err := export.ParseSpec(ex.Filter)
	if err != nil {
		return 0, "", 0, fmt.Errorf("parse spec: %w", err)
	}
	w, err := x.Blob.Create(ctx, ex.ID, ex.LeaseID)
	if err != nil {
		return 0, "", 0, err
	}
	sum := export.NewSum(w)
	rows, err = export.Write(ctx, x.St, sp, ex.Format, ex.Locale, sum, func(n int64) error {
		done.Store(n)
		return context.Cause(ctx)
	})
	if err != nil {
		w.Abort()
		if c := context.Cause(ctx); c != nil && !errors.Is(c, context.Canceled) {
			err = c
		}
		return 0, "", rows, err
	}
	// the file exists only once this returns
	if err := w.Close(); err != nil {
		return 0, "", rows, err
	}
	return sum.Size(), sum.Hex(), rows, nil
}

// heartbeat extends the lease while the export runs and ends the work when a cancel is asked or the lease is lost.
func (x *Exporter) heartbeat(ctx context.Context, cancel context.CancelCauseFunc, ex store.Export, done *atomic.Int64, out chan<- struct{}) {
	defer close(out)
	t := time.NewTicker(max(x.Cfg.Lease/3, time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			stop, err := x.St.Heartbeat(context.WithoutCancel(ctx), ex.ID, ex.LeaseID, done.Load(), ex.RowsTotal, x.Cfg.Lease)
			switch {
			case errors.Is(err, store.ErrLeaseLost):
				cancel(store.ErrLeaseLost)
				return
			case err != nil:
				x.Log.Warn("export heartbeat", zap.String("export", ex.ID), zap.Error(err))
			case stop:
				cancel(errCancelled)
				return
			}
		}
	}
}

func (x *Exporter) notifyReady(ctx context.Context, ex store.Export, name string, rows int64) {
	if x.Notify == nil {
		return
	}
	link := x.Cfg.WebOrigin
	if link != "" {
		link += "/audit/exports"
	}
	if link == "" {
		link = "/audit/exports"
	}
	format := export.Extension(ex.Format)
	_, err := x.Notify.Notify(ctx, notifyclient.Request{
		EventType: "audit.export_ready", IdempotencyKey: "audit-export-" + ex.ID, UserIDs: []string{ex.RequestedBy}, Locale: ex.Locale,
		Data: map[string]string{"file_name": name, "rows": fmt.Sprint(rows), "format": format, "expires_in": humanDuration(x.Cfg.TTL, ex.Locale), "link": link},
	})
	if err != nil {
		// the export is done: the user finds it in the list even without the notification
		x.Log.Warn("notify export ready", zap.String("export", ex.ID), zap.Error(err))
	}
}

func humanDuration(d time.Duration, locale string) string {
	h := int(d.Hours())
	if h >= 48 {
		if locale == "vi" {
			return fmt.Sprintf("%d ngày", h/24)
		}
		return fmt.Sprintf("%d days", h/24)
	}
	if locale == "vi" {
		return fmt.Sprintf("%d giờ", max(h, 1))
	}
	if h <= 1 {
		return "1 hour"
	}
	return fmt.Sprintf("%d hours", h)
}
