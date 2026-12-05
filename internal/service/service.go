// Package service is the gRPC implementation of AuditService: it records the events services send, answers who may see
// what (administrators everything, a workspace owner the events of the workspace, a user the security events of the
// own account), keeps the retention settings, and starts, serves and cancels the exports.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/huponx/audit/internal/blob"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/ingest"
	"github.com/huponx/audit/internal/redact"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
	"github.com/huponx/gocommon/apperror"
	"github.com/huponx/gocommon/authn"
	"github.com/huponx/gocommon/grpcserver"
	"github.com/huponx/gocommon/pagination"
	"github.com/huponx/gocommon/tasks"
	"github.com/huponx/gocommon/workspaceclient"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Permissions is the rule of every method, read from the authz.v1.rule options of audit.proto. It is deny by default.
var Permissions = grpcserver.PermissionsFromProto(auditv1.File_audit_v1_audit_proto, auditv1.File_audit_v1_permissions_proto)

// Reasons a client may want to recognize.
const (
	ReasonInvalidRetention  = "invalid_retention"
	ReasonInvalidCategory   = "invalid_category"
	ReasonInvalidWorkspace  = "invalid_workspace_id"
	ReasonInvalidRange      = "invalid_time_range"
	ReasonExportEmpty       = "export_empty"
	ReasonExportTooLarge    = "export_too_large"
	ReasonExportRangeTooBig = "export_range_too_large"
	ReasonExportInProgress  = "export_in_progress"
	ReasonExportNotReady    = "export_not_ready"
	ReasonInvalidRule       = "invalid_alert_rule"
	ReasonRateLimited       = "rate_limited"
)

// Permissions names used by checks that depend on the scope of a call.
const (
	permRead   = "audit:event:read"
	permExport = "audit:event:export"
)

var (
	categoryRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
	localeRe   = regexp.MustCompile(`^(en|vi)$`)
)

// Config is the part of the configuration the service uses.
type Config struct {
	MinDays        int
	MaxDays        int
	MaxBatch       int
	MaxFuture      time.Duration
	RatePerSecond  float64
	Burst          int
	ExportMaxRows  int
	PDFMaxRows     int
	ExportMaxRange time.Duration
	ExportTTL      time.Duration
}

// Service implements auditv1.AuditServiceServer.
type Service struct {
	auditv1.UnimplementedAuditServiceServer
	st    *store.Store
	blob  blob.Store // the files of the exports
	cfg   Config
	ws    workspaceclient.Requirer
	tasks *tasks.Store
	log   *zap.Logger
	now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

// New builds the service. ws may be nil (the workspace RPCs then answer NOT_FOUND).
func New(st *store.Store, blobs blob.Store, cfg Config, ws workspaceclient.Requirer, log *zap.Logger) *Service {
	if log == nil {
		log = zap.NewNop()
	}
	return &Service{st: st, blob: blobs, cfg: cfg, ws: ws, tasks: tasks.New(st.Pool(), "audit"), log: log, now: time.Now, buckets: map[string]*bucket{}}
}

// fail turns a store error into the error the client sees.
func (s *Service) fail(ctx context.Context, op string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return apperror.NotFound("not found")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return apperror.Wrap(codes.Canceled, "request ended", err)
	}
	var app *apperror.Error
	if errors.As(err, &app) {
		return err
	}
	s.log.Error(op, zap.Error(err))
	return apperror.Internal("internal error")
}

// ---- callers -------------------------------------------------------------------------------------------------

// by is who a change is attributed to: the user of the token, else the client.
func by(ctx context.Context) string {
	p := authn.FromContext(ctx)
	if p == nil {
		return ""
	}
	return p.Subject
}

func canExport(ctx context.Context) bool { return authn.FromContext(ctx).Can(permExport) }
func canRead(ctx context.Context) bool   { return authn.FromContext(ctx).Can(permRead) }

// requireManager returns NOT_FOUND unless the caller owns or administers the workspace (the same answer as for an
// unknown workspace, so nothing is told about the workspaces of others).
func (s *Service) requireManager(ctx context.Context, workspaceID string) error {
	if _, err := uuid.Parse(workspaceID); err != nil {
		return apperror.InvalidArgument("workspace_id must be a uuid").WithReason(ReasonInvalidWorkspace)
	}
	if s.ws == nil {
		return apperror.NotFound("not found")
	}
	m, err := s.ws.Require(ctx, workspaceID)
	if err != nil {
		return err
	}
	if !m.CanManage() {
		return apperror.NotFound("not found")
	}
	return nil
}

// ---- self records ---------------------------------------------------------------------------------------------

// record stores an event of the audit service itself (a retention change, an export, a view). The caller does not
// fail when it cannot be stored, but the failure is logged.
func (s *Service) record(ctx context.Context, action string, sev int, target store.Event, md map[string]any) {
	e := store.NewEvent{
		OccurredAt: s.now().UTC(), Service: "audit", Category: "audit", Action: action, Severity: sev, Visibility: store.VisInternal,
		Result: store.ResSuccess, ActorType: store.ActorSystem, TargetType: target.TargetType, TargetID: target.TargetID,
		Metadata: redact.Metadata(md),
	}
	if p := authn.FromContext(ctx); p != nil {
		e.ClientID = p.ClientID
		if p.Subject != "" && !p.IsService() {
			e.ActorType, e.ActorID = store.ActorUser, p.Subject
		} else {
			e.ActorType = store.ActorService
		}
	}
	if _, _, err := s.st.Insert(ctx, e); err != nil {
		s.log.Error("record audit event", zap.String("action", action), zap.Error(err))
	}
}

func target(typ, id string) store.Event { return store.Event{TargetType: typ, TargetID: id} }

// ---- mapping --------------------------------------------------------------------------------------------------

func sevToProto(v int) auditv1.Severity {
	switch v {
	case store.SevWarn:
		return auditv1.Severity_SEVERITY_WARN
	case store.SevCritical:
		return auditv1.Severity_SEVERITY_CRITICAL
	}
	return auditv1.Severity_SEVERITY_INFO
}

func visToProto(v int) auditv1.Visibility {
	switch v {
	case store.VisWorkspace:
		return auditv1.Visibility_VISIBILITY_WORKSPACE
	case store.VisSelf:
		return auditv1.Visibility_VISIBILITY_SELF
	}
	return auditv1.Visibility_VISIBILITY_INTERNAL
}

func resToProto(v int) auditv1.Result {
	switch v {
	case store.ResFailure:
		return auditv1.Result_RESULT_FAILURE
	case store.ResDenied:
		return auditv1.Result_RESULT_DENIED
	}
	return auditv1.Result_RESULT_SUCCESS
}

func actorToProto(v int) auditv1.ActorType {
	switch v {
	case store.ActorService:
		return auditv1.ActorType_ACTOR_TYPE_SERVICE
	case store.ActorSystem:
		return auditv1.ActorType_ACTOR_TYPE_SYSTEM
	}
	return auditv1.ActorType_ACTOR_TYPE_USER
}

func sevFromProto(v auditv1.Severity) int {
	switch v {
	case auditv1.Severity_SEVERITY_WARN:
		return store.SevWarn
	case auditv1.Severity_SEVERITY_CRITICAL:
		return store.SevCritical
	case auditv1.Severity_SEVERITY_INFO:
		return store.SevInfo
	}
	return 0
}

func resFromProto(v auditv1.Result) int {
	switch v {
	case auditv1.Result_RESULT_SUCCESS:
		return store.ResSuccess
	case auditv1.Result_RESULT_FAILURE:
		return store.ResFailure
	case auditv1.Result_RESULT_DENIED:
		return store.ResDenied
	}
	return 0
}

// eventToProto maps a stored event as the level may see it.
func eventToProto(e store.Event, l view.Level) *auditv1.Event {
	e = view.Apply(e, l)
	out := &auditv1.Event{
		Id: e.ID, OccurredAt: timestamppb.New(e.OccurredAt), ReceivedAt: timestamppb.New(e.ReceivedAt), Service: e.Service,
		Category: e.Category, Action: e.Action, Severity: sevToProto(e.Severity), Visibility: visToProto(e.Visibility),
		Result: resToProto(e.Result), Actor: &auditv1.Actor{Type: actorToProto(e.ActorType), Id: e.ActorID, ClientId: e.ClientID},
		WorkspaceId: e.WorkspaceID, Target: &auditv1.Target{Type: e.TargetType, Id: e.TargetID}, Ip: e.IP, UserAgent: e.UserAgent,
		RequestId: e.RequestID, Hash: e.Hash,
	}
	var md map[string]any
	if json.Unmarshal([]byte(e.Metadata), &md) == nil && len(md) > 0 {
		if st, err := structpb.NewStruct(md); err == nil {
			out.Metadata = st
		}
	}
	return out
}

func eventsToProto(es []store.Event, l view.Level) []*auditv1.Event {
	out := make([]*auditv1.Event, 0, len(es))
	for _, e := range es {
		out = append(out, eventToProto(e, l))
	}
	return out
}

// ---- filters and pages -----------------------------------------------------------------------------------------

// filterFromProto maps an EventFilter. The caller overrides the fields its scope fixes.
func filterFromProto(f *auditv1.EventFilter) (store.Filter, error) {
	out := store.Filter{
		ActorID: strings.TrimSpace(f.GetActorId()), WorkspaceID: strings.TrimSpace(f.GetWorkspaceId()), Category: strings.TrimSpace(f.GetCategory()),
		Action: strings.TrimSpace(f.GetAction()), TargetType: strings.TrimSpace(f.GetTargetType()), TargetID: strings.TrimSpace(f.GetTargetId()),
		Service: strings.TrimSpace(f.GetService()), MinSeverity: sevFromProto(f.GetMinSeverity()), Result: resFromProto(f.GetResult()),
	}
	if out.WorkspaceID != "" {
		id, err := uuid.Parse(out.WorkspaceID)
		if err != nil {
			return out, apperror.InvalidArgument("workspace_id must be a uuid").WithReason(ReasonInvalidWorkspace)
		}
		out.WorkspaceID = id.String()
	}
	var err error
	out.From, out.To, err = timeRange(f.GetFrom(), f.GetTo())
	return out, err
}

func timeRange(from, to *timestamppb.Timestamp) (time.Time, time.Time, error) {
	var f, t time.Time
	if from.IsValid() {
		f = from.AsTime().UTC()
	}
	if to.IsValid() {
		t = to.AsTime().UTC()
	}
	if !f.IsZero() && !t.IsZero() && !f.Before(t) {
		return f, t, apperror.InvalidArgument("from must be before to").WithReason(ReasonInvalidRange)
	}
	return f, t, nil
}

func encodeCursor(e store.Event) string {
	return pagination.Encode(e.OccurredAt.UTC().Format(time.RFC3339Nano), e.ID)
}

func decodeCursor(token string) (store.Cursor, error) {
	parts, err := pagination.Decode(token, 2)
	if err != nil {
		return store.Cursor{}, err
	}
	if token == "" {
		return store.Cursor{}, nil
	}
	at, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return store.Cursor{}, apperror.InvalidArgument("invalid page_token").WithReason("invalid_page_token")
	}
	if _, err := uuid.Parse(parts[1]); err != nil {
		return store.Cursor{}, apperror.InvalidArgument("invalid page_token").WithReason("invalid_page_token")
	}
	return store.Cursor{OccurredAt: at, ID: parts[1]}, nil
}

// page lists one page of events and the token of the next one.
func (s *Service) page(ctx context.Context, f store.Filter, size int32, token string) ([]store.Event, string, error) {
	n, err := pagination.Size(size)
	if err != nil {
		return nil, "", err
	}
	cur, err := decodeCursor(token)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.st.List(ctx, f, n+1, cur)
	if err != nil {
		return nil, "", s.fail(ctx, "list events", err)
	}
	next := ""
	if len(rows) > n {
		rows = rows[:n]
		next = encodeCursor(rows[n-1])
	}
	return rows, next, nil
}

// ---- rate limit ------------------------------------------------------------------------------------------------

type bucket struct {
	tokens float64
	at     time.Time
}

// allow takes n tokens of the bucket of the caller; false when the caller records faster than the limit.
func (s *Service) allow(ctx context.Context, n int) bool {
	if s.cfg.RatePerSecond <= 0 {
		return true
	}
	key := "anonymous"
	if p := authn.FromContext(ctx); p != nil {
		key = p.ClientID
		if key == "" {
			key = p.Subject
		}
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[key]
	if b == nil {
		b = &bucket{tokens: float64(s.cfg.Burst), at: now}
		s.buckets[key] = b
	}
	b.tokens = min(float64(s.cfg.Burst), b.tokens+now.Sub(b.at).Seconds()*s.cfg.RatePerSecond)
	b.at = now
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

func (s *Service) normalizeOptions(ctx context.Context) ingest.Options {
	o := ingest.Options{MaxFuture: s.cfg.MaxFuture, Now: s.now}
	if p := authn.FromContext(ctx); p != nil {
		o.DefaultService = p.ClientID
	}
	return o
}
