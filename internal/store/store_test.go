package store

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

var testKey = []byte("0123456789abcdef-test-key")

// newTestStore needs a PostgreSQL (AUDIT_TEST_POSTGRES_URL, for example the one of db-migration's docker compose).
// The tables come from the real baseline of the audit database (db-migration/migrations/audit), created in a schema of their own.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("AUDIT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("AUDIT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	schema := "audit_test_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	admin, err := pgxpool.New(ctx, url)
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
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	st, err := New(ctx, url+sep+"search_path="+schema, testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := st.pool.Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
	return st
}

func ev(action string) NewEvent {
	return NewEvent{
		OccurredAt: time.Now().UTC(), Service: "billing", Category: "billing", Action: action, Severity: SevInfo, Visibility: VisWorkspace,
		Result: ResSuccess, ActorType: ActorUser, ActorID: "11111111-1111-1111-1111-111111111111", ClientID: "bill-web",
		WorkspaceID: "22222222-2222-2222-2222-222222222222", TargetType: "bill", TargetID: "b1", IP: "10.0.0.1", UserAgent: "ua",
		RequestID: "r1", Metadata: `{"amount":10}`,
	}
}

func TestInsertListGet(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	id, dup, err := st.Insert(ctx, ev("billing.payment_recorded"))
	if err != nil || dup || id == "" {
		t.Fatalf("insert: %q %v %v", id, dup, err)
	}
	got, err := st.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "billing.payment_recorded" || got.IP != "10.0.0.1" || got.ActorID == "" || got.Seq != 1 || got.Hash == "" || got.ActorRef == "" {
		t.Fatalf("stored event: %+v", got)
	}
	list, err := st.List(ctx, Filter{WorkspaceID: "22222222-2222-2222-2222-222222222222"}, 10, Cursor{})
	if err != nil || len(list) != 1 || list[0].ID != id {
		t.Fatalf("list: %v %v", list, err)
	}
	if _, err := st.Get(ctx, uuid.NewString()); err != ErrNotFound {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := st.Get(ctx, "nope"); err != ErrNotFound {
		t.Fatalf("bad id: %v", err)
	}
}

func TestIdempotentInsert(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	e := ev("billing.bill_created")
	e.IdempotencyKey = "k1"
	id1, d1, _ := st.Insert(ctx, e)
	id2, d2, err := st.Insert(ctx, e)
	if err != nil || d1 || !d2 || id1 != id2 {
		t.Fatalf("second insert: %s %s %v %v %v", id1, id2, d1, d2, err)
	}
	list, _ := st.List(ctx, Filter{}, 10, Cursor{})
	if len(list) != 1 {
		t.Fatalf("a repeat stored %d events", len(list))
	}
	// another service may use the same key
	e.Service = "finance"
	if _, dup, err := st.Insert(ctx, e); err != nil || dup {
		t.Fatalf("same key of another service: %v %v", dup, err)
	}
	// no key: always new
	a, _, _ := st.Insert(ctx, ev("x.y"))
	b, _, _ := st.Insert(ctx, ev("x.y"))
	if a == b {
		t.Fatal("events without a key must not collapse")
	}
}

func TestConcurrentInsertsKeepTheChainGapFree(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := ev("billing.bill_updated")
			if _, _, err := st.Insert(ctx, e); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	res, err := st.VerifyChain(ctx, time.Time{}, time.Time{})
	if err != nil || res.Problem != nil || res.Checked != 40 {
		t.Fatalf("verify: %+v %v", res, err)
	}
}

func TestListFiltersAndKeyset(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 5; i++ {
		e := ev("billing.bill_created")
		e.OccurredAt = base.Add(time.Duration(i) * time.Minute)
		if _, _, err := st.Insert(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	other := ev("finance.account_deleted")
	other.Category, other.Severity, other.Visibility, other.ActorID, other.WorkspaceID = "finance", SevCritical, VisInternal, "33333333-3333-3333-3333-333333333333", ""
	if _, _, err := st.Insert(ctx, other); err != nil {
		t.Fatal(err)
	}

	page1, _ := st.List(ctx, Filter{Category: "billing"}, 2, Cursor{})
	if len(page1) != 2 || !page1[0].OccurredAt.After(page1[1].OccurredAt) {
		t.Fatalf("page 1 must be newest first: %+v", page1)
	}
	page2, _ := st.List(ctx, Filter{Category: "billing"}, 10, Cursor{OccurredAt: page1[1].OccurredAt, ID: page1[1].ID})
	if len(page2) != 3 {
		t.Fatalf("page 2 has %d, want 3", len(page2))
	}
	if n, _ := st.List(ctx, Filter{MinSeverity: SevCritical}, 10, Cursor{}); len(n) != 1 || n[0].Category != "finance" {
		t.Fatalf("min severity: %v", n)
	}
	if n, _ := st.List(ctx, Filter{Action: "billing."}, 10, Cursor{}); len(n) != 5 {
		t.Fatalf("action prefix: %d", len(n))
	}
	if n, _ := st.List(ctx, Filter{ActorID: "33333333-3333-3333-3333-333333333333"}, 10, Cursor{}); len(n) != 1 {
		t.Fatalf("actor: %d", len(n))
	}
	if n, _ := st.List(ctx, Filter{Visibilities: []int{VisInternal}}, 10, Cursor{}); len(n) != 1 {
		t.Fatalf("visibility: %d", len(n))
	}
	if n, _ := st.List(ctx, Filter{From: base.Add(2 * time.Minute), To: base.Add(4 * time.Minute)}, 10, Cursor{}); len(n) != 2 {
		t.Fatalf("time range: %d", len(n))
	}
	if n, _ := st.Count(ctx, Filter{Category: "billing"}, 3); n != 4 {
		t.Fatalf("count capped at max+1: %d", n)
	}
}

func TestAppendOnly(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	id, _, _ := st.Insert(ctx, ev("billing.bill_created"))
	if _, err := st.pool.Exec(ctx, `DELETE FROM audit_events WHERE id = $1`, id); err == nil {
		t.Fatal("a plain delete must be refused")
	}
	if _, err := st.pool.Exec(ctx, `UPDATE audit_events SET action = 'x' WHERE id = $1`, id); err == nil {
		t.Fatal("an update of the content must be refused")
	}
	if _, err := st.pool.Exec(ctx, `UPDATE audit_events SET ip = NULL WHERE id = $1`, id); err == nil {
		t.Fatal("removing the ip outside the anonymization must be refused")
	}
	if got, err := st.Get(ctx, id); err != nil || got.IP == "" {
		t.Fatalf("event changed: %+v %v", got, err)
	}
}

func TestAnonymizeKeepsTheChainValid(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, _, err := st.Insert(ctx, ev("billing.bill_created")); err != nil {
			t.Fatal(err)
		}
	}
	other := ev("billing.bill_created")
	other.ActorID = "44444444-4444-4444-4444-444444444444"
	if _, _, err := st.Insert(ctx, other); err != nil {
		t.Fatal(err)
	}
	n, err := st.Anonymize(ctx, "11111111-1111-1111-1111-111111111111")
	if err != nil || n != 3 {
		t.Fatalf("anonymize: %d %v", n, err)
	}
	list, _ := st.List(ctx, Filter{}, 10, Cursor{})
	anon := 0
	for _, e := range list {
		if e.ActorID == "" {
			anon++
			if e.IP != "" || e.UserAgent != "" || e.ActorRef == "" {
				t.Fatalf("anonymized event keeps data or lost the ref: %+v", e)
			}
		}
	}
	if anon != 3 {
		t.Fatalf("%d anonymized, want 3", anon)
	}
	if res, err := st.VerifyChain(ctx, time.Time{}, time.Time{}); err != nil || res.Problem != nil || res.Checked != 4 {
		t.Fatalf("the chain must stay valid: %+v %v", res, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	var ids []string
	for i := 0; i < 3; i++ {
		id, _, _ := st.Insert(ctx, ev("billing.bill_created"))
		ids = append(ids, id)
	}
	// an attacker with the table disables the guard and edits an event
	tamper := func(sql string, args ...any) {
		t.Helper()
		tx, _ := st.pool.Begin(ctx)
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_guard`); err != nil {
			t.Skipf("cannot disable the trigger here: %v", err)
		}
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = st.pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_guard`)
	}
	tamper(`UPDATE audit_events SET metadata = '{"amount":1}' WHERE id = $1`, ids[1])
	res, err := st.VerifyChain(ctx, time.Time{}, time.Time{})
	if err != nil || res.Problem == nil || res.Problem.EventID != ids[1] {
		t.Fatalf("tampered content not found: %+v %v", res, err)
	}
}

func TestVerifyDetectsADeletedEvent(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	var ids []string
	for i := 0; i < 4; i++ {
		id, _, _ := st.Insert(ctx, ev("billing.bill_created"))
		ids = append(ids, id)
	}
	tx, _ := st.pool.Begin(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_guard`); err != nil {
		t.Skipf("cannot disable the trigger here: %v", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE id = $1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	_, _ = st.pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_guard`)
	res, err := st.VerifyChain(ctx, time.Time{}, time.Time{})
	if err != nil || res.Problem == nil {
		t.Fatalf("a deleted event must be found: %+v %v", res, err)
	}
}

func TestRetentionResolutionAndPurge(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	old := time.Now().UTC().AddDate(0, 0, -100)
	ws := "22222222-2222-2222-2222-222222222222"
	add := func(category, workspace string, at time.Time) string {
		e := ev(category + ".something")
		e.Category, e.WorkspaceID, e.OccurredAt = category, workspace, at
		id, _, err := st.Insert(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	// global 365 (default), billing 730, dictionary 90
	keepGlobal := add("user", "", old)                    // 100 days, global 365: kept
	keepBilling := add("billing", ws, old)                // billing 730: kept
	goneDict := add("dictionary", "", old)                // dictionary 90: purged
	keepRecent := add("dictionary", "", time.Now().UTC()) // recent: kept
	add2 := add("finance", ws, old.AddDate(0, 0, -300))   // 400 days, finance 730: kept
	_ = add2

	n, err := st.PurgeExpired(ctx, 100)
	if err != nil || n != 1 {
		t.Fatalf("first purge: %d %v", n, err)
	}
	for _, id := range []string{keepGlobal, keepBilling, keepRecent} {
		if _, err := st.Get(ctx, id); err != nil {
			t.Fatalf("event %s purged by mistake: %v", id, err)
		}
	}
	if _, err := st.Get(ctx, goneDict); err != ErrNotFound {
		t.Fatalf("expired dictionary event kept: %v", err)
	}

	// workspace override beats the category: 30 days on the workspace purges the billing event
	if err := st.SetWorkspaceRetention(ctx, ws, 30, "admin"); err != nil {
		t.Fatal(err)
	}
	if d, _ := st.WorkspaceRetentionDays(ctx, ws); d != 30 {
		t.Fatalf("workspace days = %d", d)
	}
	n, _ = st.PurgeExpired(ctx, 100)
	if n != 2 { // billing and finance events of the workspace
		t.Fatalf("workspace purge deleted %d, want 2", n)
	}
	// 0 keeps for ever: category dictionary kept for ever, the recent event is untouched anyway
	if err := st.SetCategoryRetention(ctx, "user", 0, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRetention(ctx, 7, "admin"); err != nil {
		t.Fatal(err)
	}
	n, _ = st.PurgeExpired(ctx, 100)
	if n != 0 { // the old "user" event is kept for ever by its category, the dictionary one is recent
		t.Fatalf("purge deleted %d, want 0", n)
	}
	if ok, err := st.DeleteWorkspaceRetention(ctx, ws); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, _ := st.DeleteCategoryRetention(ctx, "user"); !ok {
		t.Fatal("category retention not found")
	}
	n, _ = st.PurgeExpired(ctx, 100)
	if n != 1 { // global 7 days now purges the 100-day-old "user" event
		t.Fatalf("global purge deleted %d, want 1", n)
	}

	// purged events leave tombstones: the chain still verifies
	if res, err := st.VerifyChain(ctx, time.Time{}, time.Time{}); err != nil || res.Problem != nil {
		t.Fatalf("chain after purge: %+v %v", res, err)
	}
}

func TestPurgeBatchLimit(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		e := ev("dictionary.x")
		e.Category, e.WorkspaceID, e.OccurredAt = "dictionary", "", time.Now().UTC().AddDate(0, 0, -200)
		if _, _, err := st.Insert(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	var total int64
	calls := 0
	for {
		n, err := st.PurgeExpired(ctx, 2)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		total += n
		if calls++; calls > 10 {
			t.Fatal("purge does not end")
		}
	}
	if total != 5 || calls != 3 {
		t.Fatalf("purged %d in %d calls", total, calls)
	}
}

func TestPartitionsAndLateEvents(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if err := st.EnsurePartitions(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsurePartitions(ctx, 3); err != nil {
		t.Fatalf("not idempotent: %v", err)
	}
	// an event far in the past lands in the default partition and is still stored and purged
	e := ev("dictionary.x")
	e.Category, e.WorkspaceID, e.OccurredAt = "dictionary", "", time.Now().UTC().AddDate(-3, 0, 0)
	if _, _, err := st.Insert(ctx, e); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.PurgeExpired(ctx, 10); n != 1 {
		t.Fatalf("old event in the default partition not purged: %d", n)
	}
	dropped, err := st.DropEmptyPartitions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 0 {
		t.Fatalf("recent partitions dropped: %v", dropped)
	}
	// an old empty partition is dropped
	if _, err := st.pool.Exec(ctx, `SELECT audit_ensure_partition('2020-03-01')`); err != nil {
		t.Fatal(err)
	}
	dropped, err = st.DropEmptyPartitions(ctx)
	if err != nil || len(dropped) != 1 || dropped[0] != "audit_events_202003" {
		t.Fatalf("old empty partition: %v %v", dropped, err)
	}
}

func TestForgetIdempotency(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	e := ev("billing.x")
	e.IdempotencyKey = "k"
	_, _, _ = st.Insert(ctx, e)
	if n, _ := st.ForgetIdempotency(ctx, time.Hour); n != 0 {
		t.Fatalf("a fresh key forgotten: %d", n)
	}
	_, _ = st.pool.Exec(ctx, `UPDATE audit_idempotency SET created_at = now() - interval '8 days'`)
	if n, _ := st.ForgetIdempotency(ctx, 7*24*time.Hour); n != 1 {
		t.Fatalf("an old key kept: %d", n)
	}
}

func TestExportLifecycle(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	x, err := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeMe, Format: FormatPDF, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour})
	if err != nil || x.State != "queued" {
		t.Fatalf("create: %+v %v", x, err)
	}
	if _, err := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeMe, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour}); err != ErrActiveExport {
		t.Fatalf("a second active export must be refused: %v", err)
	}
	if _, err := st.CreateExport(ctx, NewExport{RequestedBy: "u2", Scope: ScopeMe, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour}); err != nil {
		t.Fatalf("another user: %v", err)
	}

	// a PDF-less worker does not take the PDF
	got, err := st.ClaimExport(ctx, []int{FormatCSV, FormatJSONL}, time.Minute)
	if err != nil || got == nil || got.RequestedBy != "u2" {
		t.Fatalf("claim without pdf: %+v %v", got, err)
	}
	pdf, err := st.ClaimExport(ctx, []int{FormatPDF}, time.Minute)
	if err != nil || pdf == nil || pdf.ID != x.ID || pdf.Attempts != 1 {
		t.Fatalf("claim pdf: %+v %v", pdf, err)
	}
	if again, _ := st.ClaimExport(ctx, []int{FormatPDF, FormatCSV}, time.Minute); again != nil {
		t.Fatalf("a running export with a live lease was taken again: %+v", again)
	}
	if _, err := st.Heartbeat(ctx, pdf.ID, pdf.LeaseID, 10, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Heartbeat(ctx, pdf.ID, uuid.NewString(), 10, 100, time.Minute); err != ErrLeaseLost {
		t.Fatalf("wrong lease: %v", err)
	}
	if err := st.PutChunk(ctx, pdf.ID, pdf.LeaseID, 0, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := st.PutChunk(ctx, pdf.ID, uuid.NewString(), 1, []byte("x")); err != ErrLeaseLost {
		t.Fatalf("chunk under a wrong lease: %v", err)
	}

	// a cancel is seen at the next heartbeat
	if _, err := st.RequestCancel(ctx, pdf.ID); err != nil {
		t.Fatal(err)
	}
	cancel, err := st.Heartbeat(ctx, pdf.ID, pdf.LeaseID, 20, 100, time.Minute)
	if err != nil || !cancel {
		t.Fatalf("cancel not seen: %v %v", cancel, err)
	}
	if err := st.CancelledExport(ctx, pdf.ID, pdf.LeaseID); err != nil {
		t.Fatal(err)
	}
	if x, _ := st.GetExport(ctx, pdf.ID); x.State != "cancelled" {
		t.Fatalf("state %s", x.State)
	}
	// the user can start again
	if _, err := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeMe, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour}); err != nil {
		t.Fatalf("after cancel: %v", err)
	}
}

func TestExportTakeoverAndDone(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	x, _ := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeAdmin, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour})
	first, _ := st.ClaimExport(ctx, []int{FormatCSV}, time.Minute)
	if err := st.PutChunk(ctx, x.ID, first.LeaseID, 0, []byte("old")); err != nil {
		t.Fatal(err)
	}
	// the worker dies: the lease ends, another worker takes the export
	_, _ = st.pool.Exec(ctx, `UPDATE audit_exports SET lease_until = now() - interval '1 second'`)
	second, err := st.ClaimExport(ctx, []int{FormatCSV}, time.Minute)
	if err != nil || second == nil || second.Attempts != 2 || second.LeaseID == first.LeaseID {
		t.Fatalf("takeover: %+v %v", second, err)
	}
	if err := st.CompleteExport(ctx, x.ID, first.LeaseID, "f.csv", 3, "sha", 1); err != ErrLeaseLost {
		t.Fatalf("the old worker must not complete: %v", err)
	}
	_ = st.ClearChunks(ctx, x.ID)
	_ = st.PutChunk(ctx, x.ID, second.LeaseID, 0, []byte("new"))
	if err := st.CompleteExport(ctx, x.ID, second.LeaseID, "f.csv", 3, "sha", 1); err != nil {
		t.Fatal(err)
	}
	b, err := st.Chunk(ctx, x.ID, 0)
	if err != nil || string(b) != "new" {
		t.Fatalf("chunk: %q %v", b, err)
	}
	if _, err := st.Chunk(ctx, x.ID, 1); err != ErrNotFound {
		t.Fatalf("after the last chunk: %v", err)
	}

	_, _ = st.pool.Exec(ctx, `UPDATE audit_exports SET expires_at = now() - interval '1 second'`)
	if n, err := st.ExpireExports(ctx, st.ClearChunks); err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	if _, err := st.Chunk(ctx, x.ID, 0); err != ErrNotFound {
		t.Fatalf("the file of an expired export must go: %v", err)
	}
}

func TestExpiryWaitsForTheFileToBeDropped(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	x, _ := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeAdmin, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour})
	c, _ := st.ClaimExport(ctx, []int{FormatCSV}, time.Minute)
	if err := st.CompleteExport(ctx, x.ID, c.LeaseID, "f.csv", 3, "sha", 1); err != nil {
		t.Fatal(err)
	}
	_, _ = st.pool.Exec(ctx, `UPDATE audit_exports SET expires_at = now() - interval '1 second'`)

	// the storage is down: the export must not be marked expired, or its file would stay for ever
	down := errors.New("storage down")
	n, err := st.ExpireExports(ctx, func(context.Context, string) error { return down })
	if n != 0 || !errors.Is(err, down) {
		t.Fatalf("with the storage down: %d %v", n, err)
	}
	if got, _ := st.GetExport(ctx, x.ID); got.State != "done" {
		t.Fatalf("state %s: it must stay done until the file is gone", got.State)
	}
	// the next run, with the storage back, finishes the job
	var dropped []string
	n, err = st.ExpireExports(ctx, func(_ context.Context, id string) error { dropped = append(dropped, id); return nil })
	if err != nil || n != 1 || len(dropped) != 1 || dropped[0] != x.ID {
		t.Fatalf("retry: %d %v %v", n, err, dropped)
	}
	if got, _ := st.GetExport(ctx, x.ID); got.State != "expired" {
		t.Fatalf("state %s", got.State)
	}
	// and an expired export is not dropped again
	if n, _ := st.ExpireExports(ctx, func(context.Context, string) error { t.Fatal("dropped twice"); return nil }); n != 0 {
		t.Fatalf("again: %d", n)
	}
}

func TestQueuedCancelAndStale(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	x, _ := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeMe, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour})
	got, err := st.RequestCancel(ctx, x.ID)
	if err != nil || got.State != "cancelled" {
		t.Fatalf("a queued export is cancelled at once: %+v %v", got, err)
	}
	y, _ := st.CreateExport(ctx, NewExport{RequestedBy: "u1", Scope: ScopeMe, Format: FormatCSV, Filter: []byte(`{}`), Locale: "en", TTL: time.Hour})
	_, _ = st.ClaimExport(ctx, []int{FormatCSV}, time.Minute)
	_, _ = st.RequestCancel(ctx, y.ID)
	_, _ = st.pool.Exec(ctx, `UPDATE audit_exports SET lease_until = now() - interval '1 second'`)
	if n, _ := st.CancelStale(ctx); n != 1 {
		t.Fatalf("stale cancel: %d", n)
	}
}

func TestAlertRulesAndGroups(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	rule, err := st.SaveAlertRule(ctx, AlertRule{Name: "failed logins", Enabled: true, Category: "auth", ActionPrefix: "auth.login", Result: ResFailure,
		Threshold: 3, WindowSeconds: 600, GroupBy: "ip", CooldownSeconds: 3600, RecipientUserIDs: []string{"u1"}})
	if err != nil || rule.ID == "" {
		t.Fatalf("save: %+v %v", rule, err)
	}
	for i := 0; i < 3; i++ {
		e := ev("auth.login_failed")
		e.Category, e.Result, e.IP, e.WorkspaceID = "auth", ResFailure, "9.9.9.9", ""
		_, _, _ = st.Insert(ctx, e)
	}
	e := ev("auth.login_failed")
	e.Category, e.Result, e.IP, e.WorkspaceID = "auth", ResFailure, "8.8.8.8", ""
	_, _, _ = st.Insert(ctx, e)

	groups, err := st.MatchingGroups(ctx, rule, time.Now().Add(-time.Hour))
	if err != nil || len(groups) != 1 || groups[0].Key != "9.9.9.9" || groups[0].Count != 3 {
		t.Fatalf("groups: %v %v", groups, err)
	}
	if ok, _ := st.TryFire(ctx, rule.ID, "9.9.9.9", 3, time.Hour); !ok {
		t.Fatal("first fire must send")
	}
	if ok, _ := st.TryFire(ctx, rule.ID, "9.9.9.9", 4, time.Hour); ok {
		t.Fatal("cooldown must hold")
	}
	if ok, _ := st.TryFire(ctx, rule.ID, "1.1.1.1", 4, time.Hour); !ok {
		t.Fatal("another group fires on its own")
	}
	_, _ = st.pool.Exec(ctx, `UPDATE audit_alert_fired SET fired_at = now() - interval '2 hours'`)
	if ok, _ := st.TryFire(ctx, rule.ID, "9.9.9.9", 5, time.Hour); !ok {
		t.Fatal("after the cooldown it fires again")
	}

	rule.Threshold = 10
	updated, err := st.SaveAlertRule(ctx, rule)
	if err != nil || updated.Threshold != 10 {
		t.Fatalf("update: %+v %v", updated, err)
	}
	if _, err := st.SaveAlertRule(ctx, AlertRule{ID: uuid.NewString(), Name: "x", Threshold: 1, WindowSeconds: 10}); err != ErrNotFound {
		t.Fatalf("update of an unknown rule: %v", err)
	}
	if ok, _ := st.DeleteAlertRule(ctx, rule.ID); !ok {
		t.Fatal("delete")
	}
	if list, _ := st.ListAlertRules(ctx); len(list) != 0 {
		t.Fatalf("rules left: %v", list)
	}
}

func TestVerifyAfterAPseudonymKeyRotation(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, _, err := st.Insert(ctx, ev("billing.bill_updated")); err != nil {
			t.Fatal(err)
		}
	}
	old := st.key
	st.key = []byte("rotated-key-0123456789")
	res, err := st.VerifyChain(ctx, time.Time{}, time.Time{})
	if err != nil || res.Problem == nil {
		t.Fatalf("the new key alone must not verify events made with the old one: %+v %v", res, err)
	}
	st.SetPreviousKeys(old)
	// events after the rotation use the new key, and both kinds verify together
	for i := 0; i < 2; i++ {
		if _, _, err := st.Insert(ctx, ev("billing.bill_updated")); err != nil {
			t.Fatal(err)
		}
	}
	res, err = st.VerifyChain(ctx, time.Time{}, time.Time{})
	if err != nil || res.Problem != nil || res.Checked != 5 {
		t.Fatalf("verify with the previous key listed: %+v %v", res, err)
	}
}
