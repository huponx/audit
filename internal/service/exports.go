package service

import (
	"context"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/huponx/audit/internal/blob"
	"github.com/huponx/audit/internal/export"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
	"github.com/huponx/gocommon/apperror"
	"github.com/huponx/gocommon/authn"
	"github.com/huponx/gocommon/pagination"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func stateToProto(s string) auditv1.ExportState {
	switch s {
	case "queued":
		return auditv1.ExportState_EXPORT_STATE_QUEUED
	case "running":
		return auditv1.ExportState_EXPORT_STATE_RUNNING
	case "done":
		return auditv1.ExportState_EXPORT_STATE_DONE
	case "failed":
		return auditv1.ExportState_EXPORT_STATE_FAILED
	case "cancelled":
		return auditv1.ExportState_EXPORT_STATE_CANCELLED
	case "expired":
		return auditv1.ExportState_EXPORT_STATE_EXPIRED
	}
	return auditv1.ExportState_EXPORT_STATE_UNSPECIFIED
}

func exportToProto(e store.Export) *auditv1.Export {
	out := &auditv1.Export{
		Id: e.ID, Scope: auditv1.ExportScope(e.Scope), Format: auditv1.ExportFormat(e.Format), WorkspaceId: e.WorkspaceID,
		State: stateToProto(e.State), RowsDone: e.RowsDone, RowsTotal: e.RowsTotal, SizeBytes: e.SizeBytes, Sha256: e.SHA256, Error: e.Error,
		RequestedBy: e.RequestedBy, CreatedAt: timestamppb.New(e.CreatedAt), ExpiresAt: timestamppb.New(e.ExpiresAt), Locale: e.Locale,
	}
	if e.FinishedAt != nil {
		out.FinishedAt = timestamppb.New(*e.FinishedAt)
	}
	// the filter shown is the one the requester asked for; the spec holds the rest
	if sp, err := export.ParseSpec(e.Filter); err == nil {
		f := sp.Filter
		out.Filter = &auditv1.EventFilter{Category: f.Category, Action: f.Action, ActorId: f.ActorID, Service: f.Service}
		if !f.From.IsZero() {
			out.Filter.From = timestamppb.New(f.From)
		}
		if !f.To.IsZero() {
			out.Filter.To = timestamppb.New(f.To)
		}
	}
	return out
}

// StartExport queues an export of the events the caller may see in the scope asked for.
func (s *Service) StartExport(ctx context.Context, req *auditv1.StartExportRequest) (*auditv1.StartExportResponse, error) {
	user, err := authn.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	var format int
	switch req.GetFormat() {
	case auditv1.ExportFormat_EXPORT_FORMAT_CSV:
		format = store.FormatCSV
	case auditv1.ExportFormat_EXPORT_FORMAT_JSONL:
		format = store.FormatJSONL
	case auditv1.ExportFormat_EXPORT_FORMAT_PDF:
		format = store.FormatPDF
	default:
		return nil, apperror.InvalidArgument("format is required").WithReason("invalid_format")
	}
	locale := req.GetLocale()
	if locale == "" {
		locale = "en"
	}
	if !localeRe.MatchString(locale) {
		return nil, apperror.InvalidArgument("locale must be en or vi").WithReason("invalid_locale")
	}

	f, err := filterFromProto(req.GetFilter())
	if err != nil {
		return nil, err
	}
	spec := export.Spec{Requester: user}
	var scope int
	var workspaceID string
	switch req.GetScope() {
	case auditv1.ExportScope_EXPORT_SCOPE_ADMIN:
		if !canExport(ctx) {
			return nil, apperror.PermissionDenied("missing permission " + permExport)
		}
		scope, spec.Level = store.ScopeAdmin, view.Full
	case auditv1.ExportScope_EXPORT_SCOPE_WORKSPACE:
		if err := s.requireManager(ctx, req.GetWorkspaceId()); err != nil {
			return nil, err
		}
		scope, workspaceID, spec.Level = store.ScopeWorkspace, req.GetWorkspaceId(), view.Workspace
		f.WorkspaceID = workspaceID
		f.Visibilities = []int{store.VisSelf, store.VisWorkspace}
	case auditv1.ExportScope_EXPORT_SCOPE_ME:
		scope, spec.Level = store.ScopeMe, view.Self
		f.ActorID, f.WorkspaceID = user, ""
		f.Visibilities = []int{store.VisSelf}
	default:
		return nil, apperror.InvalidArgument("scope is required").WithReason("invalid_scope")
	}

	// a range is always bounded: the default is the last 30 days
	now := s.now().UTC()
	if f.To.IsZero() || f.To.After(now) {
		f.To = now
	}
	if f.From.IsZero() {
		f.From = f.To.Add(-30 * 24 * time.Hour)
	}
	if !f.From.Before(f.To) {
		return nil, apperror.InvalidArgument("from must be before to").WithReason(ReasonInvalidRange)
	}
	if f.To.Sub(f.From) > s.cfg.ExportMaxRange {
		return nil, apperror.InvalidArgument("the time range is too long").WithReason(ReasonExportRangeTooBig)
	}
	spec.Filter, spec.Scope = f, scope
	if workspaceID != "" {
		if days, err := s.st.WorkspaceRetentionDays(ctx, workspaceID); err == nil {
			spec.RetentionDays = days
		}
	}

	max := s.cfg.ExportMaxRows
	if format == store.FormatPDF {
		max = s.cfg.PDFMaxRows
	}
	n, err := s.st.Count(ctx, f, max)
	if err != nil {
		return nil, s.fail(ctx, "count export", err)
	}
	if n == 0 {
		return nil, apperror.FailedPrecondition("there is nothing to export in this range").WithReason(ReasonExportEmpty)
	}
	if n > int64(max) {
		return nil, apperror.InvalidArgument("too many events: narrow the filter").WithReason(ReasonExportTooLarge, "max", strconv.Itoa(max))
	}

	ex, err := s.st.CreateExport(ctx, store.NewExport{
		RequestedBy: user, Scope: scope, Format: format, WorkspaceID: workspaceID, Filter: spec.Marshal(), Locale: locale, RowsTotal: n, TTL: s.cfg.ExportTTL,
	})
	if errors.Is(err, store.ErrActiveExport) {
		return nil, apperror.AlreadyExists("you already have an export in progress").WithReason(ReasonExportInProgress)
	}
	if err != nil {
		return nil, s.fail(ctx, "create export", err)
	}
	s.record(ctx, "audit.export_started", store.SevInfo, target("export", ex.ID),
		map[string]any{"scope": scope, "format": format, "workspace_id": workspaceID, "rows": n})
	return &auditv1.StartExportResponse{Export: exportToProto(ex)}, nil
}

// own returns the export if the caller made it: NOT_FOUND otherwise (an administrator does not read the exports of
// others either: the file may hold more than they could see).
func (s *Service) own(ctx context.Context, id string) (store.Export, error) {
	user, err := authn.RequireUser(ctx)
	if err != nil {
		return store.Export{}, err
	}
	e, err := s.st.GetExport(ctx, id)
	if err != nil {
		return store.Export{}, s.fail(ctx, "get export", err)
	}
	if e.RequestedBy != user {
		return store.Export{}, apperror.NotFound("not found")
	}
	return e, nil
}

// GetExportStatus returns an export of the caller.
func (s *Service) GetExportStatus(ctx context.Context, req *auditv1.GetExportStatusRequest) (*auditv1.GetExportStatusResponse, error) {
	e, err := s.own(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	return &auditv1.GetExportStatusResponse{Export: exportToProto(e)}, nil
}

// ListMyExports lists the exports of the caller, newest first.
func (s *Service) ListMyExports(ctx context.Context, req *auditv1.ListMyExportsRequest) (*auditv1.ListMyExportsResponse, error) {
	user, err := authn.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	n, err := pagination.Size(req.GetPageSize())
	if err != nil {
		return nil, err
	}
	cur, err := decodeCursor(req.GetPageToken())
	if err != nil {
		return nil, err
	}
	rows, err := s.st.ListExports(ctx, user, n+1, cur)
	if err != nil {
		return nil, s.fail(ctx, "list exports", err)
	}
	out := &auditv1.ListMyExportsResponse{}
	if len(rows) > n {
		rows = rows[:n]
		last := rows[n-1]
		out.NextPageToken = pagination.Encode(last.CreatedAt.UTC().Format(time.RFC3339Nano), last.ID)
	}
	for _, e := range rows {
		out.Exports = append(out.Exports, exportToProto(e))
	}
	return out, nil
}

// CancelExport cancels an export of the caller.
func (s *Service) CancelExport(ctx context.Context, req *auditv1.CancelExportRequest) (*auditv1.CancelExportResponse, error) {
	e, err := s.own(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	e, err = s.st.RequestCancel(ctx, e.ID)
	if err != nil {
		return nil, s.fail(ctx, "cancel export", err)
	}
	return &auditv1.CancelExportResponse{Export: exportToProto(e)}, nil
}

// DownloadExport streams the file of a finished export of the caller.
func (s *Service) DownloadExport(req *auditv1.DownloadExportRequest, stream auditv1.AuditService_DownloadExportServer) error {
	ctx := stream.Context()
	e, err := s.own(ctx, req.GetId())
	if err != nil {
		return err
	}
	if e.State != "done" {
		return apperror.FailedPrecondition("the export is not ready").WithReason(ReasonExportNotReady)
	}
	f, err := s.blob.Open(ctx, e.ID)
	if errors.Is(err, blob.ErrNotFound) {
		return apperror.Wrap(codes.DataLoss, "the file is gone", nil)
	}
	if err != nil {
		return s.fail(ctx, "open export file", err)
	}
	defer f.Close()
	if err := stream.Send(&auditv1.DownloadExportResponse{Filename: e.FileName, Size: e.SizeBytes}); err != nil {
		return err
	}
	buf := make([]byte, export.ChunkSize)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if err := stream.Send(&auditv1.DownloadExportResponse{Data: buf[:n]}); err != nil {
				return err
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return s.fail(ctx, "read export file", rerr)
		}
	}
	s.record(ctx, "audit.export_downloaded", store.SevInfo, target("export", e.ID), nil)
	return nil
}
