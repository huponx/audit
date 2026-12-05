package main

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics are the audit_* series of the worker (the shared grpc_* ones belong to the API).
type metrics struct {
	streamStored, streamDead, purged, expired prometheus.Counter
	streamLag, oldest, exportQueued           prometheus.Gauge
	exportRunning, chainOK, chainChecked      prometheus.Gauge
	exports                                   *prometheus.CounterVec
	exportSeconds                             *prometheus.HistogramVec
	alerts                                    *prometheus.CounterVec
}

func newMetrics(reg *prometheus.Registry) *metrics {
	c := func(name, help string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Name: name, Help: help})
	}
	g := func(name, help string) prometheus.Gauge {
		return prometheus.NewGauge(prometheus.GaugeOpts{Name: name, Help: help})
	}
	m := &metrics{
		streamStored:  c("audit_stream_events_stored_total", "Events stored from the Redis Stream."),
		streamDead:    c("audit_stream_events_dead_total", "Stream entries moved to the dead stream."),
		purged:        c("audit_purged_events_total", "Events deleted because their retention was over."),
		expired:       c("audit_exports_expired_total", "Exports whose files were dropped."),
		streamLag:     g("audit_stream_lag", "Stream entries not yet stored (unread and pending)."),
		oldest:        g("audit_oldest_event_timestamp_seconds", "Time of the oldest stored event."),
		exportQueued:  g("audit_exports_queued", "Exports waiting for a worker."),
		exportRunning: g("audit_exports_running", "Exports being built."),
		chainOK:       g("audit_chain_ok", "1 when the last verification of the hash chain found nothing wrong."),
		chainChecked:  g("audit_chain_checked_events", "Events checked by the last verification."),
		exports:       prometheus.NewCounterVec(prometheus.CounterOpts{Name: "audit_exports_total", Help: "Export attempts by format and outcome."}, []string{"format", "outcome"}),
		exportSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "audit_export_seconds", Help: "Time to build an export.", Buckets: prometheus.ExponentialBuckets(0.5, 2, 12)}, []string{"format"}),
		alerts:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "audit_alerts_fired_total", Help: "Alerts sent, by rule."}, []string{"rule"}),
	}
	m.chainOK.Set(1)
	reg.MustRegister(m.streamStored, m.streamDead, m.purged, m.expired, m.streamLag, m.oldest, m.exportQueued, m.exportRunning, m.chainOK,
		m.chainChecked, m.exports, m.exportSeconds, m.alerts)
	return m
}

func (m *metrics) verify(ok bool, checked int64) {
	v := 0.0
	if ok {
		v = 1
	}
	m.chainOK.Set(v)
	m.chainChecked.Set(float64(checked))
}

func formatName(f int) string {
	switch f {
	case 1:
		return "csv"
	case 2:
		return "jsonl"
	case 3:
		return "pdf"
	}
	return "other"
}

func (m *metrics) exportFinished(format int, state string, d time.Duration, _ int64) {
	m.exports.WithLabelValues(formatName(format), state).Inc()
	if state == "done" {
		m.exportSeconds.WithLabelValues(formatName(format)).Observe(d.Seconds())
	}
}

func (m *metrics) alertFired(rule string) { m.alerts.WithLabelValues(rule).Inc() }
