// Package ingest turns an event sent by a service (EventInput of the API, or the same message as JSON on the Redis
// stream) into an event ready to store: validated, with defaults for what is left out and the metadata cleaned.
// The API and the stream consumer share it, so an event is judged the same way wherever it comes from.
package ingest

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/redact"
	"github.com/huponx/audit/internal/store"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
)

// Error is a refused event; Reason is a stable key.
type Error struct {
	Reason string
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func bad(reason, format string, a ...any) *Error {
	return &Error{Reason: reason, Msg: fmt.Sprintf(format, a...)}
}

// IsRefused reports whether err is a refused event (as opposed to a failure to store it).
func IsRefused(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

var (
	serviceRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	categoryRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
	actionRe   = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`)
)

// Limits of the free-form fields.
const (
	maxAction  = 100
	maxID      = 128
	maxKey     = 200
	maxAgent   = 256
	maxRequest = 128
)

// Options of Normalize.
type Options struct {
	// DefaultService is the service of an event that names none (the client id of the caller).
	DefaultService string
	// MaxFuture is how far in the future an event may be dated.
	MaxFuture time.Duration
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
}

// Normalize validates an event and fills the defaults: severity info, visibility internal (the safe one), result
// success, the actor type from the actor id, the time from now.
func Normalize(in *auditv1.EventInput, o Options) (store.NewEvent, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if in == nil {
		return store.NewEvent{}, bad("event_required", "event is required")
	}
	e := store.NewEvent{
		Service: strings.TrimSpace(in.GetService()), Category: strings.TrimSpace(in.GetCategory()), Action: strings.TrimSpace(in.GetAction()),
		ClientID: clip(in.GetActor().GetClientId(), maxID), TargetType: clip(in.GetTarget().GetType(), maxID), TargetID: clip(in.GetTarget().GetId(), maxID),
		RequestID: clip(in.GetRequestId(), maxRequest), UserAgent: clip(in.GetUserAgent(), maxAgent), IdempotencyKey: in.GetIdempotencyKey(),
	}
	if e.Service == "" {
		e.Service = o.DefaultService
	}
	if !serviceRe.MatchString(e.Service) {
		return e, bad("invalid_service", "service must be lowercase letters, digits, - or _, got %q", e.Service)
	}
	if !categoryRe.MatchString(e.Category) {
		return e, bad("invalid_category", "category must be lowercase letters, digits or _, got %q", e.Category)
	}
	if len(e.Action) > maxAction || !actionRe.MatchString(e.Action) {
		return e, bad("invalid_action", "action must look like category.verb, got %q", e.Action)
	}
	if len(e.IdempotencyKey) > maxKey {
		return e, bad("invalid_idempotency_key", "idempotency_key is longer than %d", maxKey)
	}

	switch in.GetSeverity() {
	case auditv1.Severity_SEVERITY_UNSPECIFIED, auditv1.Severity_SEVERITY_INFO:
		e.Severity = store.SevInfo
	case auditv1.Severity_SEVERITY_WARN:
		e.Severity = store.SevWarn
	case auditv1.Severity_SEVERITY_CRITICAL:
		e.Severity = store.SevCritical
	default:
		return e, bad("invalid_severity", "unknown severity")
	}
	switch in.GetVisibility() {
	case auditv1.Visibility_VISIBILITY_UNSPECIFIED, auditv1.Visibility_VISIBILITY_INTERNAL:
		e.Visibility = store.VisInternal
	case auditv1.Visibility_VISIBILITY_WORKSPACE:
		e.Visibility = store.VisWorkspace
	case auditv1.Visibility_VISIBILITY_SELF:
		e.Visibility = store.VisSelf
	default:
		return e, bad("invalid_visibility", "unknown visibility")
	}
	switch in.GetResult() {
	case auditv1.Result_RESULT_UNSPECIFIED, auditv1.Result_RESULT_SUCCESS:
		e.Result = store.ResSuccess
	case auditv1.Result_RESULT_FAILURE:
		e.Result = store.ResFailure
	case auditv1.Result_RESULT_DENIED:
		e.Result = store.ResDenied
	default:
		return e, bad("invalid_result", "unknown result")
	}

	e.ActorID = clip(in.GetActor().GetId(), maxID)
	switch in.GetActor().GetType() {
	case auditv1.ActorType_ACTOR_TYPE_UNSPECIFIED:
		if e.ActorID != "" {
			e.ActorType = store.ActorUser
		} else {
			e.ActorType = store.ActorSystem
		}
	case auditv1.ActorType_ACTOR_TYPE_USER:
		e.ActorType = store.ActorUser
	case auditv1.ActorType_ACTOR_TYPE_SERVICE:
		e.ActorType = store.ActorService
	case auditv1.ActorType_ACTOR_TYPE_SYSTEM:
		e.ActorType = store.ActorSystem
	default:
		return e, bad("invalid_actor", "unknown actor type")
	}
	if e.ActorType != store.ActorUser {
		// only a user is personal data; the id of a service or of the system stays out of actor_id (it is the client id)
		if e.ClientID == "" {
			e.ClientID = e.ActorID
		}
		e.ActorID = ""
	}

	if w := strings.TrimSpace(in.GetWorkspaceId()); w != "" {
		id, err := uuid.Parse(w)
		if err != nil {
			return e, bad("invalid_workspace_id", "workspace_id must be a uuid")
		}
		e.WorkspaceID = id.String()
	}
	if ip := strings.TrimSpace(in.GetIp()); ip != "" {
		if p := net.ParseIP(ip); p != nil {
			e.IP = p.String()
		}
	}

	t := now().UTC()
	if in.GetOccurredAt().IsValid() {
		t = in.GetOccurredAt().AsTime().UTC()
	}
	if t.After(now().UTC().Add(o.MaxFuture)) {
		return e, bad("occurred_at_in_future", "occurred_at is more than %s in the future", o.MaxFuture)
	}
	if t.Year() < 2000 {
		return e, bad("occurred_at_too_old", "occurred_at is before 2000")
	}
	e.OccurredAt = t

	var md map[string]any
	if in.GetMetadata() != nil {
		md = in.GetMetadata().AsMap()
	}
	e.Metadata = redact.Metadata(md)
	return e, nil
}

// clip trims s and cuts it to n bytes without splitting a character.
func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}
