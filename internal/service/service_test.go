package service

import (
	"context"
	"github.com/huponx/audit/internal/blob"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/gocommon/apperror"
	"github.com/huponx/gocommon/authn"
	"github.com/huponx/gocommon/grpcserver"
	"github.com/huponx/gocommon/workspaceclient"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestEveryMethodHasARule(t *testing.T) {
	grpcserver.CheckCoverage(t, auditv1.File_audit_v1_audit_proto, auditv1.File_audit_v1_permissions_proto)
}

var (
	owner  = uuid.NewString()
	other  = uuid.NewString()
	ws     = uuid.NewString()
	admin  = &authn.Principal{Subject: uuid.NewString(), ClientID: "audit-web", Perms: []string{"audit:event:read", "audit:event:export", "audit:retention:manage"}}
	member = &authn.Principal{Subject: other, ClientID: "audit-web"}
	svcP   = &authn.Principal{Subject: "billing", ClientID: "billing"}
)

func as(p *authn.Principal) context.Context { return authn.WithPrincipal(context.Background(), p) }
func user(id string) *authn.Principal       { return &authn.Principal{Subject: id, ClientID: "web"} }

func newSvc(t *testing.T) (*Service, *workspaceclient.Fake) {
	t.Helper()
	url := os.Getenv("AUDIT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("AUDIT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	schema := "audit_svc_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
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
	fake := workspaceclient.NewFake()
	fake.Set(owner, ws, workspaceclient.Membership{Role: workspaceclient.Owner})
	fake.Set(other, ws, workspaceclient.Membership{Role: workspaceclient.Member})
	return New(st, blob.NewDB(st), Config{MinDays: 7, MaxDays: 3650, MaxBatch: 3, MaxFuture: 5 * time.Minute, ExportMaxRows: 100, PDFMaxRows: 10,
		ExportMaxRange: 365 * 24 * time.Hour, ExportTTL: time.Hour}, fake, nil), fake
}

func rec(t *testing.T, s *Service, e *auditv1.EventInput) {
	t.Helper()
	if _, err := s.RecordEvent(as(svcP), &auditv1.RecordEventRequest{Event: e}); err != nil {
		t.Fatal(err)
	}
}

func reasonOf(err error) string { r, _ := apperror.ReasonOf(status.Convert(err)); return r }

func code(err error) codes.Code { return status.Code(err) }

func in(action string, actor, workspace string, vis auditv1.Visibility) *auditv1.EventInput {
	return &auditv1.EventInput{
		Category: "billing", Action: action, Actor: &auditv1.Actor{Id: actor}, WorkspaceId: workspace, Visibility: vis,
		Target: &auditv1.Target{Type: "bill", Id: "1"}, Ip: "10.1.1.1", UserAgent: "ua",
	}
}

func TestRecordUsesTheClientAsServiceAndLimitsBatches(t *testing.T) {
	s, _ := newSvc(t)
	rec(t, s, in("billing.a", owner, ws, auditv1.Visibility_VISIBILITY_WORKSPACE))
	l, err := s.ListEvents(as(admin), &auditv1.ListEventsRequest{PageSize: 10})
	if err != nil || len(l.Events) == 0 {
		t.Fatalf("%v %v", l, err)
	}
	var found bool
	for _, e := range l.Events {
		if e.Action == "billing.a" {
			found = e.Service == "billing"
		}
	}
	if !found {
		t.Fatalf("service not defaulted: %v", l.Events)
	}
	_, err = s.RecordEvents(as(svcP), &auditv1.RecordEventsRequest{Events: make([]*auditv1.EventInput, 4)})
	if code(err) != codes.InvalidArgument {
		t.Fatalf("batch too big: %v", err)
	}
	r, err := s.RecordEvents(as(svcP), &auditv1.RecordEventsRequest{Events: []*auditv1.EventInput{
		in("billing.b", owner, ws, 0), {Category: "BAD", Action: "x"},
	}})
	if err != nil || r.Results[0].Id == "" || r.Results[1].Error == "" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestRateLimit(t *testing.T) {
	s, _ := newSvc(t)
	s.cfg.RatePerSecond, s.cfg.Burst = 1, 2
	now := time.Now()
	s.now = func() time.Time { return now }
	rec(t, s, in("billing.a", owner, ws, 0))
	rec(t, s, in("billing.a", owner, ws, 0))
	_, err := s.RecordEvent(as(svcP), &auditv1.RecordEventRequest{Event: in("billing.a", owner, ws, 0)})
	if code(err) != codes.ResourceExhausted {
		t.Fatalf("want rate limited: %v", err)
	}
	now = now.Add(2 * time.Second)
	rec(t, s, in("billing.a", owner, ws, 0))
}

func TestMyEventsAreOnlyMineAndOnlySelf(t *testing.T) {
	s, _ := newSvc(t)
	rec(t, s, in("identity.login", owner, "", auditv1.Visibility_VISIBILITY_SELF))
	rec(t, s, in("identity.login", other, "", auditv1.Visibility_VISIBILITY_SELF))
	rec(t, s, in("identity.internal", owner, "", auditv1.Visibility_VISIBILITY_INTERNAL))
	rec(t, s, in("billing.paid", owner, ws, auditv1.Visibility_VISIBILITY_WORKSPACE))

	r, err := s.ListMyEvents(as(user(owner)), &auditv1.ListMyEventsRequest{})
	if err != nil || len(r.Events) != 1 {
		t.Fatalf("%v %v", r, err)
	}
	e := r.Events[0]
	if e.Actor.Id != owner || e.Hash != "" || e.Metadata != nil {
		t.Fatalf("self view leaks: %+v", e)
	}
	if _, err := s.ListMyEvents(as(svcP), &auditv1.ListMyEventsRequest{}); err == nil {
		t.Fatal("a service token is not a user")
	}
}

func TestWorkspaceEventsNeedOwnerOrAdmin(t *testing.T) {
	s, _ := newSvc(t)
	rec(t, s, in("billing.paid", owner, ws, auditv1.Visibility_VISIBILITY_WORKSPACE))
	rec(t, s, in("billing.hidden", owner, ws, auditv1.Visibility_VISIBILITY_INTERNAL))
	rec(t, s, in("billing.elsewhere", owner, uuid.NewString(), auditv1.Visibility_VISIBILITY_WORKSPACE))

	r, err := s.ListWorkspaceEvents(as(user(owner)), &auditv1.ListWorkspaceEventsRequest{WorkspaceId: ws, PageSize: 10})
	if err != nil || len(r.Events) != 1 || r.Events[0].Action != "billing.paid" {
		t.Fatalf("%v %v", r, err)
	}
	if r.Events[0].Ip != "" || r.Events[0].UserAgent != "" {
		t.Fatalf("workspace view leaks ip: %+v", r.Events[0])
	}
	// a plain member and a stranger get the same answer as an unknown workspace
	for _, u := range []string{other, uuid.NewString()} {
		_, err := s.ListWorkspaceEvents(as(user(u)), &auditv1.ListWorkspaceEventsRequest{WorkspaceId: ws})
		if code(err) != codes.NotFound {
			t.Fatalf("user %s: %v", u, err)
		}
	}
	// the filter cannot widen the scope
	r, err = s.ListWorkspaceEvents(as(user(owner)), &auditv1.ListWorkspaceEventsRequest{WorkspaceId: ws, Filter: &auditv1.EventFilter{WorkspaceId: uuid.NewString()}})
	if err != nil || len(r.Events) != 1 {
		t.Fatalf("filter widened the scope: %v %v", r, err)
	}
}

func TestPaging(t *testing.T) {
	s, _ := newSvc(t)
	for i := 0; i < 5; i++ {
		rec(t, s, in("billing.a", owner, ws, auditv1.Visibility_VISIBILITY_WORKSPACE))
	}
	f := &auditv1.EventFilter{WorkspaceId: ws}
	seen := map[string]bool{}
	tok := ""
	for {
		r, err := s.ListEvents(as(admin), &auditv1.ListEventsRequest{Filter: f, PageSize: 2, PageToken: tok})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range r.Events {
			if seen[e.Id] {
				t.Fatal("event on two pages")
			}
			seen[e.Id] = true
		}
		if tok = r.NextPageToken; tok == "" {
			break
		}
	}
	if len(seen) != 5 {
		t.Fatalf("saw %d", len(seen))
	}
	if _, err := s.ListEvents(as(admin), &auditv1.ListEventsRequest{PageToken: "garbage"}); code(err) != codes.InvalidArgument {
		t.Fatalf("garbage token: %v", err)
	}
}

func TestRetentionValidationAndSelfRecord(t *testing.T) {
	s, _ := newSvc(t)
	ctx := as(admin)
	for _, d := range []int32{-1, 3, 99999, 0} {
		if _, err := s.SetRetention(ctx, &auditv1.SetRetentionRequest{RetentionDays: d}); code(err) != codes.InvalidArgument {
			t.Fatalf("%d: %v", d, err)
		}
	}
	if _, err := s.SetRetention(ctx, &auditv1.SetRetentionRequest{RetentionDays: 90}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetCategoryRetention(ctx, &auditv1.SetCategoryRetentionRequest{Category: "Bad!", RetentionDays: 30}); code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	if _, err := s.SetWorkspaceRetention(ctx, &auditv1.SetWorkspaceRetentionRequest{WorkspaceId: "x", RetentionDays: 30}); code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	if _, err := s.SetWorkspaceRetention(ctx, &auditv1.SetWorkspaceRetentionRequest{WorkspaceId: ws, RetentionDays: 30}); err != nil {
		t.Fatal(err)
	}
	g, err := s.GetRetention(ctx, &auditv1.GetRetentionRequest{})
	if err != nil || g.RetentionDays != 90 || len(g.Workspaces) != 1 || g.MinDays != 7 {
		t.Fatalf("%v %v", g, err)
	}
	if _, err := s.DeleteWorkspaceRetention(ctx, &auditv1.DeleteWorkspaceRetentionRequest{WorkspaceId: ws}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteWorkspaceRetention(ctx, &auditv1.DeleteWorkspaceRetentionRequest{WorkspaceId: ws}); code(err) != codes.NotFound {
		t.Fatal(err)
	}
	l, _ := s.ListEvents(ctx, &auditv1.ListEventsRequest{Filter: &auditv1.EventFilter{Action: "audit.retention_changed"}, PageSize: 50})
	if len(l.Events) != 3 || l.Events[0].Severity != auditv1.Severity_SEVERITY_CRITICAL {
		t.Fatalf("self records: %v", l.Events)
	}
}

func TestExportScopesAndLimits(t *testing.T) {
	s, _ := newSvc(t)
	rec(t, s, in("identity.login", owner, "", auditv1.Visibility_VISIBILITY_SELF))
	rec(t, s, in("billing.paid", owner, ws, auditv1.Visibility_VISIBILITY_WORKSPACE))
	start := func(p *authn.Principal, scope auditv1.ExportScope, wsID string, f auditv1.ExportFormat) (*auditv1.StartExportResponse, error) {
		return s.StartExport(as(p), &auditv1.StartExportRequest{Scope: scope, Format: f, WorkspaceId: wsID})
	}
	// the admin scope needs the permission
	if _, err := start(user(owner), auditv1.ExportScope_EXPORT_SCOPE_ADMIN, "", auditv1.ExportFormat_EXPORT_FORMAT_CSV); code(err) != codes.PermissionDenied {
		t.Fatalf("admin scope without permission: %v", err)
	}
	// a member cannot export the workspace
	if _, err := start(user(other), auditv1.ExportScope_EXPORT_SCOPE_WORKSPACE, ws, auditv1.ExportFormat_EXPORT_FORMAT_CSV); code(err) != codes.NotFound {
		t.Fatalf("member: %v", err)
	}
	// a user with nothing to export
	if _, err := start(user(uuid.NewString()), auditv1.ExportScope_EXPORT_SCOPE_ME, "", auditv1.ExportFormat_EXPORT_FORMAT_PDF); code(err) != codes.FailedPrecondition {
		t.Fatalf("empty: %v", err)
	}
	r, err := start(user(owner), auditv1.ExportScope_EXPORT_SCOPE_WORKSPACE, ws, auditv1.ExportFormat_EXPORT_FORMAT_PDF)
	if err != nil || r.Export.RowsTotal != 1 || r.Export.State != auditv1.ExportState_EXPORT_STATE_QUEUED {
		t.Fatalf("%v %v", r, err)
	}
	// one at a time
	_, err = start(user(owner), auditv1.ExportScope_EXPORT_SCOPE_ME, "", auditv1.ExportFormat_EXPORT_FORMAT_CSV)
	if code(err) != codes.AlreadyExists || reasonOf(err) != ReasonExportInProgress {
		t.Fatalf("second export: %v", err)
	}
	// only the owner of the export sees it, even an admin does not
	if _, err := s.GetExportStatus(as(admin), &auditv1.GetExportStatusRequest{Id: r.Export.Id}); code(err) != codes.NotFound {
		t.Fatalf("admin reads an export of another: %v", err)
	}
	c, err := s.CancelExport(as(user(owner)), &auditv1.CancelExportRequest{Id: r.Export.Id})
	if err != nil || c.Export.State != auditv1.ExportState_EXPORT_STATE_CANCELLED {
		t.Fatalf("%v %v", c, err)
	}
	// a range longer than the limit
	_, err = s.StartExport(as(user(owner)), &auditv1.StartExportRequest{Scope: auditv1.ExportScope_EXPORT_SCOPE_ME, Format: auditv1.ExportFormat_EXPORT_FORMAT_CSV,
		Filter: &auditv1.EventFilter{From: timestamppb.New(time.Now().Add(-800 * 24 * time.Hour))}})
	if code(err) != codes.InvalidArgument {
		t.Fatalf("range: %v", err)
	}
}

func TestAlertRuleValidation(t *testing.T) {
	s, _ := newSvc(t)
	ctx := as(admin)
	good := &auditv1.AlertRule{Name: "bruteforce", Enabled: true, Category: "identity", ActionPrefix: "identity.login_failed", Threshold: 10, WindowSeconds: 60,
		GroupBy: "ip", CooldownSeconds: 300, RecipientUserIds: []string{owner}}
	r, err := s.SetAlertRule(ctx, &auditv1.SetAlertRuleRequest{Rule: good})
	if err != nil || r.Rule.Id == "" {
		t.Fatalf("%v %v", r, err)
	}
	for name, mut := range map[string]func(*auditv1.AlertRule){
		"no name":          func(r *auditv1.AlertRule) { r.Name = "" },
		"zero threshold":   func(r *auditv1.AlertRule) { r.Threshold = 0 },
		"tiny window":      func(r *auditv1.AlertRule) { r.WindowSeconds = 1 },
		"bad group":        func(r *auditv1.AlertRule) { r.GroupBy = "everything" },
		"no recipients":    func(r *auditv1.AlertRule) { r.RecipientUserIds = nil },
		"recipient not id": func(r *auditv1.AlertRule) { r.RecipientUserIds = []string{"bob"} },
	} {
		bad := proto.Clone(good).(*auditv1.AlertRule)
		mut(bad)
		if _, err := s.SetAlertRule(ctx, &auditv1.SetAlertRuleRequest{Rule: bad}); code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	l, _ := s.ListAlertRules(ctx, &auditv1.ListAlertRulesRequest{})
	if len(l.Rules) != 1 {
		t.Fatal(l)
	}
	if _, err := s.DeleteAlertRule(ctx, &auditv1.DeleteAlertRuleRequest{Id: r.Rule.Id}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyAndAnonymize(t *testing.T) {
	s, _ := newSvc(t)
	rec(t, s, in("identity.login", owner, "", auditv1.Visibility_VISIBILITY_SELF))
	v, err := s.VerifyChain(as(admin), &auditv1.VerifyChainRequest{})
	if err != nil || !v.Ok || v.Checked != 1 {
		t.Fatalf("%v %v", v, err)
	}
	a, err := s.AnonymizeUser(as(admin), &auditv1.AnonymizeUserRequest{UserId: owner})
	if err != nil || a.Events != 1 {
		t.Fatalf("%v %v", a, err)
	}
	if _, err := s.AnonymizeUser(as(admin), &auditv1.AnonymizeUserRequest{}); code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	v, err = s.VerifyChain(as(admin), &auditv1.VerifyChainRequest{})
	if err != nil || !v.Ok {
		t.Fatalf("anonymize broke the chain: %v %v", v, err)
	}
}
