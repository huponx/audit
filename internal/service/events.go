package service

import (
	"context"

	"github.com/huponx/audit/internal/ingest"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
	"github.com/huponx/gocommon/apperror"
	"github.com/huponx/gocommon/authn"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"google.golang.org/grpc/codes"
)

func refused(err error) error {
	if ie, ok := err.(*ingest.Error); ok {
		return apperror.InvalidArgument(ie.Msg).WithReason(ie.Reason)
	}
	return err
}

// RecordEvent stores one event.
func (s *Service) RecordEvent(ctx context.Context, req *auditv1.RecordEventRequest) (*auditv1.RecordEventResponse, error) {
	if !s.allow(ctx, 1) {
		return nil, apperror.Wrap(codes.ResourceExhausted, "too many events", nil).WithReason(ReasonRateLimited)
	}
	e, err := ingest.Normalize(req.GetEvent(), s.normalizeOptions(ctx))
	if err != nil {
		return nil, refused(err)
	}
	id, dup, err := s.st.Insert(ctx, e)
	if err != nil {
		return nil, s.fail(ctx, "record event", err)
	}
	return &auditv1.RecordEventResponse{Id: id, Duplicate: dup}, nil
}

// RecordEvents stores up to MaxBatch events, each on its own.
func (s *Service) RecordEvents(ctx context.Context, req *auditv1.RecordEventsRequest) (*auditv1.RecordEventsResponse, error) {
	n := len(req.GetEvents())
	if n == 0 {
		return &auditv1.RecordEventsResponse{}, nil
	}
	if n > s.cfg.MaxBatch {
		return nil, apperror.InvalidArgument("too many events in one call").WithReason("batch_too_large")
	}
	if !s.allow(ctx, n) {
		return nil, apperror.Wrap(codes.ResourceExhausted, "too many events", nil).WithReason(ReasonRateLimited)
	}
	opts := s.normalizeOptions(ctx)
	out := make([]*auditv1.RecordResult, 0, n)
	for _, in := range req.GetEvents() {
		e, err := ingest.Normalize(in, opts)
		if err != nil {
			out = append(out, &auditv1.RecordResult{Error: err.Error()})
			continue
		}
		id, dup, err := s.st.Insert(ctx, e)
		if err != nil {
			s.log.Error("record events", zapErr(err))
			out = append(out, &auditv1.RecordResult{Error: "internal error"})
			continue
		}
		out = append(out, &auditv1.RecordResult{Id: id, Duplicate: dup})
	}
	return &auditv1.RecordEventsResponse{Results: out}, nil
}

// ListEvents lists the events of every visibility.
func (s *Service) ListEvents(ctx context.Context, req *auditv1.ListEventsRequest) (*auditv1.ListEventsResponse, error) {
	f, err := filterFromProto(req.GetFilter())
	if err != nil {
		return nil, err
	}
	rows, next, err := s.page(ctx, f, req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	if req.GetPageToken() == "" {
		s.record(ctx, "audit.events_viewed", store.SevInfo, target("audit", "events"), map[string]any{
			"workspace_id": f.WorkspaceID, "category": f.Category, "actor_id": f.ActorID,
		})
	}
	return &auditv1.ListEventsResponse{Events: eventsToProto(rows, view.Full), NextPageToken: next}, nil
}

// GetEvent returns one event.
func (s *Service) GetEvent(ctx context.Context, req *auditv1.GetEventRequest) (*auditv1.GetEventResponse, error) {
	e, err := s.st.Get(ctx, req.GetId())
	if err != nil {
		return nil, s.fail(ctx, "get event", err)
	}
	s.record(ctx, "audit.event_viewed", store.SevInfo, target("event", e.ID), nil)
	return &auditv1.GetEventResponse{Event: eventToProto(e, view.Full)}, nil
}

// ListMyEvents lists the security events of the caller. The user is the subject of the token.
func (s *Service) ListMyEvents(ctx context.Context, req *auditv1.ListMyEventsRequest) (*auditv1.ListMyEventsResponse, error) {
	user, err := authn.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	from, to, err := timeRange(req.GetFrom(), req.GetTo())
	if err != nil {
		return nil, err
	}
	f := store.Filter{ActorID: user, Visibilities: []int{store.VisSelf}, From: from, To: to}
	rows, next, err := s.page(ctx, f, req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	return &auditv1.ListMyEventsResponse{Events: eventsToProto(rows, view.Self), NextPageToken: next}, nil
}

// ListWorkspaceEvents lists the events of a workspace the caller owns or administers.
func (s *Service) ListWorkspaceEvents(ctx context.Context, req *auditv1.ListWorkspaceEventsRequest) (*auditv1.ListWorkspaceEventsResponse, error) {
	if _, err := authn.RequireUser(ctx); err != nil {
		return nil, err
	}
	if err := s.requireManager(ctx, req.GetWorkspaceId()); err != nil {
		return nil, err
	}
	f, err := filterFromProto(req.GetFilter())
	if err != nil {
		return nil, err
	}
	// what the scope fixes: the workspace, and the visibilities a workspace may see; the filter cannot widen them
	f.WorkspaceID = req.GetWorkspaceId()
	f.Visibilities = []int{store.VisSelf, store.VisWorkspace}
	rows, next, err := s.page(ctx, f, req.GetPageSize(), req.GetPageToken())
	if err != nil {
		return nil, err
	}
	days, err := s.st.WorkspaceRetentionDays(ctx, req.GetWorkspaceId())
	if err != nil {
		return nil, s.fail(ctx, "workspace retention", err)
	}
	return &auditv1.ListWorkspaceEventsResponse{Events: eventsToProto(rows, view.Workspace), NextPageToken: next, RetentionDays: int32(days)}, nil
}
