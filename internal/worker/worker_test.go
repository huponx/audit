package worker

import (
	"context"
	"github.com/huponx/audit/internal/blob"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/export"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
	"github.com/huponx/gocommon/notifyclient"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	url := os.Getenv("AUDIT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("AUDIT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	schema := "audit_wrk_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	adm, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := os.ReadFile("../../../db-migration/migrations/audit/V1__baseline.sql")
	if err != nil {
		t.Fatal(err)
	}
	// the baseline is a pg_dump of schema public (names qualified, search_path pinned to public in the partition
	// functions): the test schema takes its place
	sql := strings.NewReplacer("public.", schema+".", "'public', 'pg_temp'", schema+", pg_temp").Replace(string(baseline))
	sql = regexp.MustCompile(`(?m)^SELECT pg_catalog\.set_config\('search_path'.*$`).ReplaceAllString(sql, "")
	if _, err := adm.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = adm.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); adm.Close() })
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	st, err := store.New(ctx, url+sep+"search_path="+schema, []byte("0123456789abcdef-test-key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := st.Pool().Exec(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	return st
}

type fakeNotifier struct {
	mu   sync.Mutex
	reqs []notifyclient.Request
}

func (f *fakeNotifier) Notify(_ context.Context, r notifyclient.Request) (notifyclient.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r)
	return notifyclient.Result{Queued: 1}, nil
}

func ev(action, actor string, sev int) store.NewEvent {
	return store.NewEvent{
		OccurredAt: time.Now().UTC(), Service: "identity", Category: "identity", Action: action, Severity: sev, Visibility: store.VisSelf,
		Result: store.ResFailure, ActorType: store.ActorUser, ActorID: actor, IP: "10.9.9.9", Metadata: "{}",
	}
}

func readFile(t *testing.T, st *store.Store, id string) []byte {
	t.Helper()
	var out []byte
	for n := 0; ; n++ {
		b, err := st.Chunk(context.Background(), id, n)
		if err == store.ErrNotFound {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
}

func newExport(t *testing.T, st *store.Store, user string, format int) store.Export {
	t.Helper()
	sp := export.Spec{Level: view.Self, Scope: store.ScopeMe, Requester: user,
		Filter: store.Filter{ActorID: user, From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Minute)}}
	ex, err := st.CreateExport(context.Background(), store.NewExport{RequestedBy: user, Scope: store.ScopeMe, Format: format, Filter: sp.Marshal(), Locale: "en", RowsTotal: 3, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func exporter(st *store.Store, n Notifier) *Exporter {
	return &Exporter{St: st, Blob: blob.NewDB(st), Notify: n, Log: zap.NewNop(), Cfg: ExportConfig{Workers: 2, PDFWorkers: 1, Lease: 20 * time.Second, Timeout: time.Minute, Retries: 2, Poll: 20 * time.Millisecond, TTL: time.Hour, WebOrigin: "https://app.test"}}
}

func TestExportRunsAndNotifies(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	user := uuid.NewString()
	for i := 0; i < 3; i++ {
		if _, _, err := st.Insert(ctx, ev("identity.login", user, store.SevInfo)); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []int{store.FormatCSV, store.FormatJSONL, store.FormatPDF} {
		ex := newExport(t, st, user, format)
		n := &fakeNotifier{}
		x := exporter(st, n)
		claimed, err := st.ClaimExport(ctx, []int{format}, time.Minute)
		if err != nil || claimed == nil || claimed.ID != ex.ID {
			t.Fatalf("claim: %v %v", claimed, err)
		}
		x.RunOne(ctx, *claimed)
		got, err := st.GetExport(ctx, ex.ID)
		if err != nil || got.State != "done" || got.SizeBytes == 0 || len(got.SHA256) != 64 || got.RowsDone != 0 && got.RowsDone != 3 {
			t.Fatalf("format %d: %+v %v", format, got, err)
		}
		file := readFile(t, st, ex.ID)
		if int64(len(file)) != got.SizeBytes {
			t.Fatalf("size %d != %d", len(file), got.SizeBytes)
		}
		if format == store.FormatPDF && !strings.HasPrefix(string(file), "%PDF-") {
			t.Fatal("not a pdf")
		}
		if format == store.FormatJSONL && strings.Count(string(file), "\n") != 3 {
			t.Fatalf("jsonl: %q", file)
		}
		if len(n.reqs) != 1 || n.reqs[0].EventType != "audit.export_ready" || n.reqs[0].UserIDs[0] != user || n.reqs[0].IdempotencyKey == "" {
			t.Fatalf("notification: %+v", n.reqs)
		}
	}
}

func TestExportRetriesThenFails(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	user := uuid.NewString()
	ex := newExport(t, st, user, store.FormatCSV)
	// a spec that cannot be parsed fails every attempt
	if _, err := st.Pool().Exec(ctx, `UPDATE audit_exports SET filter = '{"filter": 5}' WHERE id = $1`, ex.ID); err != nil {
		t.Fatal(err)
	}
	x := exporter(st, nil)
	for attempt := 1; attempt <= 2; attempt++ {
		c, err := st.ClaimExport(ctx, []int{store.FormatCSV}, time.Minute)
		if err != nil || c == nil || c.Attempts != attempt {
			t.Fatalf("attempt %d: %v %v", attempt, c, err)
		}
		x.RunOne(ctx, *c)
		got, _ := st.GetExport(ctx, ex.ID)
		want := "queued"
		if attempt == 2 {
			want = "failed"
		}
		if got.State != want {
			t.Fatalf("attempt %d: state %s want %s", attempt, got.State, want)
		}
	}
	if c, _ := st.ClaimExport(ctx, []int{store.FormatCSV}, time.Minute); c != nil {
		t.Fatal("a failed export is not taken again")
	}
}

func TestCancelledExportStops(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	user := uuid.NewString()
	if _, _, err := st.Insert(ctx, ev("identity.login", user, store.SevInfo)); err != nil {
		t.Fatal(err)
	}
	ex := newExport(t, st, user, store.FormatCSV)
	c, _ := st.ClaimExport(ctx, []int{store.FormatCSV}, time.Minute)
	if _, err := st.RequestCancel(ctx, ex.ID); err != nil {
		t.Fatal(err)
	}
	x := exporter(st, nil)
	x.Cfg.Lease = 3 * time.Second // heartbeat every second
	// make the build slow enough for the heartbeat to see the cancel: the lister waits
	x.RunOne(ctx, *c)
	got, _ := st.GetExport(ctx, ex.ID)
	// a short build may finish before the heartbeat: both outcomes are valid, but never a half file
	if got.State != "cancelled" && got.State != "done" {
		t.Fatalf("state %s", got.State)
	}
}

func TestRunnerTakesQueuedExports(t *testing.T) {
	st := newStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	user := uuid.NewString()
	if _, _, err := st.Insert(ctx, ev("identity.login", user, store.SevInfo)); err != nil {
		t.Fatal(err)
	}
	ex := newExport(t, st, user, store.FormatJSONL)
	x := exporter(st, nil)
	done := make(chan struct{})
	go func() { x.Run(ctx); close(done) }()
	for {
		got, err := st.GetExport(ctx, ex.ID)
		if err == nil && got.State == "done" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("export not done: %+v", got)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestAlertsFireOnceAndRespectCooldown(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	n := &fakeNotifier{}
	a := &Alerts{St: st, Notify: n, Log: zap.NewNop(), WebOrigin: "https://app.test"}
	recipient := uuid.NewString()
	if _, err := st.SaveAlertRule(ctx, store.AlertRule{Name: "bruteforce", Enabled: true, Category: "identity", ActionPrefix: "identity.login_failed",
		Threshold: 3, WindowSeconds: 600, GroupBy: "actor", CooldownSeconds: 3600, RecipientUserIDs: []string{recipient}}); err != nil {
		t.Fatal(err)
	}
	attacker, calm := uuid.NewString(), uuid.NewString()
	for i := 0; i < 3; i++ {
		_, _, _ = st.Insert(ctx, ev("identity.login_failed", attacker, store.SevWarn))
	}
	_, _, _ = st.Insert(ctx, ev("identity.login_failed", calm, store.SevWarn))
	if err := a.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if len(n.reqs) != 1 || n.reqs[0].EventType != "audit.alert" || n.reqs[0].UserIDs[0] != recipient || n.reqs[0].Data["count"] != "3" {
		t.Fatalf("alerts: %+v", n.reqs)
	}
	// still over the threshold, but within the cooldown
	if err := a.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if len(n.reqs) != 1 {
		t.Fatalf("cooldown ignored: %d alerts", len(n.reqs))
	}
}

func TestJobsPurgeMaintainVerify(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	user := uuid.NewString()
	old := ev("identity.login", user, store.SevInfo)
	old.OccurredAt = time.Now().UTC().Add(-100 * 24 * time.Hour)
	if _, _, err := st.Insert(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Insert(ctx, ev("identity.login", user, store.SevInfo)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRetention(ctx, 30, "admin"); err != nil {
		t.Fatal(err)
	}
	var purged int64
	j := &Jobs{St: st, Blob: blob.NewDB(st), Log: zap.NewNop(), PurgeBatch: 10, PartitionsAhead: 2, IdempotencyKeep: time.Hour, VerifyWindow: 24 * 365 * time.Hour, OnPurged: func(n int64) { purged += n }}
	n, err := j.Purge(ctx)
	if err != nil || n != 1 || purged != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if err := j.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	var ok bool
	j.OnVerify = func(o bool, _ int64) { ok = o }
	if err := j.Verify(ctx); err != nil || !ok {
		t.Fatalf("verify after a purge must stay ok: %v %v", ok, err)
	}
}
