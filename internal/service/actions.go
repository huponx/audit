package service

import (
	"context"

	auditv1 "github.com/huponx/protogen/go/audit/v1"

	"github.com/huponx/audit/internal/catalog"
)

// GetActionNames gives the name of every action in every language. It is the same for everyone and holds nothing
// about any event, so any signed-in user may ask (the gateway needs the token; no permission).
func (s *Service) GetActionNames(context.Context, *auditv1.GetActionNamesRequest) (*auditv1.GetActionNamesResponse, error) {
	all := catalog.All()
	out := &auditv1.GetActionNamesResponse{Actions: make([]*auditv1.ActionName, 0, len(all))}
	for _, e := range all {
		out.Actions = append(out.Actions, &auditv1.ActionName{Action: e.Action, Names: e.Names})
	}
	return out, nil
}
