package ingest

import (
	"strings"
	"testing"
	"time"

	"github.com/huponx/audit/internal/store"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var now = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func opts() Options {
	return Options{DefaultService: "billing", MaxFuture: 5 * time.Minute, Now: func() time.Time { return now }}
}

func valid() *auditv1.EventInput {
	return &auditv1.EventInput{Category: "billing", Action: "billing.payment_voided", Severity: auditv1.Severity_SEVERITY_CRITICAL,
		Visibility: auditv1.Visibility_VISIBILITY_WORKSPACE, Actor: &auditv1.Actor{Id: "u1"}, WorkspaceId: "22222222-2222-2222-2222-222222222222",
		Target: &auditv1.Target{Type: "payment", Id: "p1"}, Ip: "10.0.0.1"}
}

func TestNormalizeDefaults(t *testing.T) {
	in := &auditv1.EventInput{Category: "user", Action: "user.created"}
	e, err := Normalize(in, opts())
	if err != nil {
		t.Fatal(err)
	}
	if e.Service != "billing" || e.Severity != store.SevInfo || e.Visibility != store.VisInternal || e.Result != store.ResSuccess ||
		e.ActorType != store.ActorSystem || !e.OccurredAt.Equal(now) || e.Metadata != "{}" {
		t.Fatalf("defaults: %+v", e)
	}
}

func TestNormalizeKeepsWhatIsGiven(t *testing.T) {
	in := valid()
	in.OccurredAt = timestamppb.New(now.Add(-time.Hour))
	in.Metadata, _ = structpb.NewStruct(map[string]any{"amount": 10, "password": "x", "note": "free"})
	e, err := Normalize(in, opts())
	if err != nil {
		t.Fatal(err)
	}
	if e.Severity != store.SevCritical || e.Visibility != store.VisWorkspace || e.ActorType != store.ActorUser || e.ActorID != "u1" ||
		e.WorkspaceID != "22222222-2222-2222-2222-222222222222" || e.IP != "10.0.0.1" || e.Metadata != `{"amount":10}` ||
		!e.OccurredAt.Equal(now.Add(-time.Hour)) {
		t.Fatalf("event: %+v", e)
	}
}

func TestNormalizeServiceActorIsNotPersonalData(t *testing.T) {
	in := valid()
	in.Actor = &auditv1.Actor{Type: auditv1.ActorType_ACTOR_TYPE_SERVICE, Id: "finance-dev"}
	e, err := Normalize(in, opts())
	if err != nil {
		t.Fatal(err)
	}
	if e.ActorID != "" || e.ClientID != "finance-dev" || e.ActorType != store.ActorService {
		t.Fatalf("service actor: %+v", e)
	}
}

func TestNormalizeRefuses(t *testing.T) {
	cases := map[string]func(*auditv1.EventInput){
		"invalid_service":       func(e *auditv1.EventInput) { e.Service = "Bad Service" },
		"invalid_category":      func(e *auditv1.EventInput) { e.Category = "" },
		"invalid_action":        func(e *auditv1.EventInput) { e.Action = "nodot" },
		"invalid_workspace_id":  func(e *auditv1.EventInput) { e.WorkspaceId = "not-a-uuid" },
		"occurred_at_in_future": func(e *auditv1.EventInput) { e.OccurredAt = timestamppb.New(now.Add(time.Hour)) },
		"occurred_at_too_old": func(e *auditv1.EventInput) {
			e.OccurredAt = timestamppb.New(time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC))
		},
		"invalid_severity":        func(e *auditv1.EventInput) { e.Severity = 99 },
		"invalid_idempotency_key": func(e *auditv1.EventInput) { e.IdempotencyKey = strings.Repeat("k", 201) },
	}
	for want, mut := range cases {
		in := valid()
		mut(in)
		_, err := Normalize(in, opts())
		var ie *Error
		if err == nil || !IsRefused(err) {
			t.Errorf("%s: not refused (%v)", want, err)
			continue
		}
		ie = err.(*Error)
		if ie.Reason != want {
			t.Errorf("%s: reason %q", want, ie.Reason)
		}
	}
	if _, err := Normalize(nil, opts()); !IsRefused(err) {
		t.Fatal("nil event must be refused")
	}
}

func TestNormalizeIgnoresABadIPAndClipsLongFields(t *testing.T) {
	in := valid()
	in.Ip = "not an ip"
	in.UserAgent = strings.Repeat("é", 400)
	in.Target.Id = strings.Repeat("x", 300)
	e, err := Normalize(in, opts())
	if err != nil {
		t.Fatal(err)
	}
	if e.IP != "" || len(e.UserAgent) > maxAgent || len(e.TargetID) != maxID {
		t.Fatalf("ip %q ua %d target %d", e.IP, len(e.UserAgent), len(e.TargetID))
	}
}
