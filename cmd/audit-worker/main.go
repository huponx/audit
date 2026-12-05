// Command audit-worker runs the background work of the audit service: it reads the events services publish to the Redis
// Stream, purges the events whose retention is over, builds the exports, verifies the hash chain and evaluates the alert
// rules. Run as many replicas as needed: every job is safe to run on several (leases, skip locked, consumer group).
package main

import (
	"context"
	"github.com/huponx/audit/internal/blob"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/huponx/audit/internal/appconfig"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/stream"
	"github.com/huponx/audit/internal/worker"
	"github.com/huponx/gocommon/config"
	"github.com/huponx/gocommon/healthz"
	"github.com/huponx/gocommon/logging"
	gometrics "github.com/huponx/gocommon/metrics"
	"github.com/huponx/gocommon/notifyclient"
	"github.com/huponx/gocommon/tasks"
	gworker "github.com/huponx/gocommon/worker"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

func main() {
	cfg := config.MustLoad[appconfig.Worker]()
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	log, err := logging.New(logging.Config{Level: cfg.Level, Encoding: cfg.Encoding, Service: serviceName(cfg.Service), Env: cfg.Env})
	if err != nil {
		panic(err)
	}
	defer logging.Sync(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.New(ctx, cfg.Postgres.URL(), []byte(cfg.PseudonymKey))
	if err != nil {
		log.Fatal("postgres", zap.Error(err))
	}
	st.SetPreviousKeys(cfg.PreviousKeys()...)
	defer st.Close()
	files, err := blob.New(ctx, cfg.Config, st)
	if err != nil {
		log.Fatal("export storage", zap.Error(err))
	}
	log.Info("export files are kept in", zap.String("storage", cfg.Storage))

	opt, err := redis.ParseURL(cfg.Redis.URL())
	if err != nil {
		log.Fatal("redis url", zap.Error(err))
	}
	rdb := redis.NewClient(opt)
	defer rdb.Close()
	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Fatal("redis", zap.Error(err))
	}

	reg := gometrics.NewRegistry()
	m := newMetrics(reg)
	defer gometrics.Serve(cfg.MetricsAddr, reg, log)()

	var notifier worker.Notifier
	if cfg.CourierTarget != "" {
		client, closeCourier, err := notifyclient.Dial(ctx, notifyclient.DialConfig{
			Target: cfg.CourierTarget, TokenFile: cfg.CourierTokenFile, Timeout: 10 * time.Second,
			Secure: !cfg.CourierInsecure, TLS: cfg.ClientTLS(), Logger: log,
		})
		if err != nil {
			log.Fatal("courier", zap.Error(err))
		}
		defer closeCourier()
		notifier = client
	} else {
		log.Warn("AUDIT_COURIER_TARGET is not set: no export-ready mails and no alerts are sent")
	}

	host, _ := os.Hostname()
	consumer := stream.New(rdb, st, stream.Config{
		Stream: cfg.Stream, Dead: cfg.StreamDead, Group: cfg.StreamGroup, Name: host + "-" + time.Now().Format("150405"),
		Batch: cfg.StreamBatch, MaxDeliveries: cfg.StreamMaxDeliveries, ClaimIdle: cfg.StreamClaimIdle, MaxLen: cfg.StreamMaxLen, MaxFuture: cfg.MaxFuture,
	}, log)
	consumer.OnStored = func(n int) { m.streamStored.Add(float64(n)) }
	consumer.OnDead = func(n int) { m.streamDead.Add(float64(n)) }
	if err := consumer.EnsureGroup(ctx); err != nil {
		log.Fatal("stream group", zap.Error(err))
	}

	jobs := &worker.Jobs{
		St: st, Blob: files, Log: log, PurgeBatch: cfg.PurgeBatch, PartitionsAhead: cfg.PartitionsAhead, IdempotencyKeep: cfg.IdempotencyKeep,
		VerifyWindow: 2 * cfg.ChainVerifyEvery,
		OnPurged:     func(n int64) { m.purged.Add(float64(n)) },
		OnVerify:     m.verify,
		OnOldest:     func(t time.Time) { m.oldest.Set(float64(t.Unix())) },
		OnExpired:    func(n int64) { m.expired.Add(float64(n)) },
	}
	exporter := &worker.Exporter{
		St: st, Blob: files, Notify: notifier, Log: log,
		Cfg: worker.ExportConfig{
			Workers: cfg.ExportWorkers, PDFWorkers: cfg.PDFWorkers, Lease: cfg.ExportLease, Timeout: cfg.ExportTimeout, Retries: cfg.ExportRetries,
			Poll: cfg.ExportPoll, WebOrigin: cfg.WebOrigin, TTL: cfg.ExportTTL,
		},
		OnFinished: m.exportFinished,
	}
	alerts := &worker.Alerts{St: st, Notify: notifier, Log: log, WebOrigin: cfg.WebOrigin, OnFired: m.alertFired}

	health := gworker.NewHealth(cfg.HealthAddr,
		healthz.Check{Name: "postgres", Fn: func(c context.Context) error { return st.Pool().Ping(c) }},
		healthz.Check{Name: "redis", Fn: func(c context.Context) error { return rdb.Ping(c).Err() }},
	)
	go func() {
		if err := health.ListenAndServe(); err != nil {
			log.Error("health server", zap.Error(err))
		}
	}()

	var wg sync.WaitGroup
	run := func(name string, fn func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Error("worker goroutine panicked", zap.String("job", name), zap.Any("panic", r))
				}
			}()
			fn(ctx)
		}()
	}
	every := func(d time.Duration, fn func(context.Context) error, immediate bool) func(context.Context) {
		return func(c context.Context) {
			opts := []gworker.EveryOption{gworker.EveryLogger(log)}
			if immediate {
				opts = append(opts, gworker.RunImmediately())
			}
			gworker.Every(c, d, fn, opts...)
		}
	}

	run("stream", consumer.Run)
	run("stream-trim", every(time.Minute, func(c context.Context) error {
		if err := consumer.Trim(c); err != nil {
			return err
		}
		if lag, err := consumer.Lag(c); err == nil {
			m.streamLag.Set(float64(lag))
		}
		return nil
	}, false))
	run("exports", exporter.Run)
	run("export-gauges", every(15*time.Second, func(c context.Context) error {
		q, r, err := st.ExportQueue(c)
		if err == nil {
			m.exportQueued.Set(float64(q))
			m.exportRunning.Set(float64(r))
		}
		return err
	}, true))
	run("purge", every(cfg.PurgeEvery, func(c context.Context) error { _, err := jobs.Purge(c); return err }, true))
	run("maintain", every(10*time.Minute, jobs.Maintain, true))
	run("verify", every(cfg.ChainVerifyEvery, jobs.Verify, false))
	run("alerts", every(cfg.AlertEvery, alerts.Evaluate, false))
	// RunPurgeNow of the API
	run("tasks", func(c context.Context) {
		tasks.Run(c, tasks.New(st.Pool(), "audit"), log, map[string]tasks.Handler{worker.PurgeKind: jobs.PurgeTask()})
	})

	log.Info("audit worker started")
	<-ctx.Done()
	health.SetReady(false)
	log.Info("audit worker stopping")
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(cfg.ShutdownTimeout):
		log.Warn("audit worker: jobs did not stop in time")
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = health.Shutdown(shut)
}

func serviceName(name string) string {
	if name == "" || name == "app" {
		return "audit-worker"
	}
	return name
}
