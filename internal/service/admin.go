package service

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/gocommon/apperror"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func zapErr(err error) zap.Field { return zap.Error(err) }

// ---- retention -------------------------------------------------------------------------------------------------

func (s *Service) validDays(days int32, allowForever bool) error {
	d := int(days)
	if d == 0 {
		if allowForever {
			return nil
		}
		return apperror.InvalidArgument("keeping events for ever is not allowed").WithReason(ReasonInvalidRetention)
	}
	if d < s.cfg.MinDays || d > s.cfg.MaxDays {
		return apperror.InvalidArgument("retention_days is out of range").WithReason(ReasonInvalidRetention,
			"min", strconv.Itoa(s.cfg.MinDays), "max", strconv.Itoa(s.cfg.MaxDays))
	}
	return nil
}

// GetRetention returns every retention setting and the bounds.
func (s *Service) GetRetention(ctx context.Context, _ *auditv1.GetRetentionRequest) (*auditv1.GetRetentionResponse, error) {
	r, err := s.st.GetRetention(ctx)
	if err != nil {
		return nil, s.fail(ctx, "get retention", err)
	}
	out := &auditv1.GetRetentionResponse{RetentionDays: int32(r.Days), MinDays: int32(s.cfg.MinDays), MaxDays: int32(s.cfg.MaxDays), AllowForever: r.AllowForever}
	cats := make([]string, 0, len(r.Categories))
	for c := range r.Categories {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, c := range cats {
		out.Categories = append(out.Categories, &auditv1.CategoryRetention{Category: c, RetentionDays: int32(r.Categories[c])})
	}
	wss := make([]string, 0, len(r.Workspaces))
	for w := range r.Workspaces {
		wss = append(wss, w)
	}
	sort.Strings(wss)
	for _, w := range wss {
		out.Workspaces = append(out.Workspaces, &auditv1.WorkspaceRetention{WorkspaceId: w, RetentionDays: int32(r.Workspaces[w])})
	}
	return out, nil
}

// SetRetention sets the global retention.
func (s *Service) SetRetention(ctx context.Context, req *auditv1.SetRetentionRequest) (*auditv1.SetRetentionResponse, error) {
	cur, err := s.st.GetRetention(ctx)
	if err != nil {
		return nil, s.fail(ctx, "get retention", err)
	}
	if err := s.validDays(req.GetRetentionDays(), cur.AllowForever); err != nil {
		return nil, err
	}
	if err := s.st.SetRetention(ctx, int(req.GetRetentionDays()), by(ctx)); err != nil {
		return nil, s.fail(ctx, "set retention", err)
	}
	s.record(ctx, "audit.retention_changed", store.SevCritical, target("retention", "global"),
		map[string]any{"scope": "global", "old_days": cur.Days, "new_days": req.GetRetentionDays()})
	return &auditv1.SetRetentionResponse{}, nil
}

// SetCategoryRetention sets the retention of a category.
func (s *Service) SetCategoryRetention(ctx context.Context, req *auditv1.SetCategoryRetentionRequest) (*auditv1.SetCategoryRetentionResponse, error) {
	cat := strings.TrimSpace(req.GetCategory())
	if !categoryRe.MatchString(cat) {
		return nil, apperror.InvalidArgument("invalid category").WithReason(ReasonInvalidCategory)
	}
	cur, err := s.st.GetRetention(ctx)
	if err != nil {
		return nil, s.fail(ctx, "get retention", err)
	}
	if err := s.validDays(req.GetRetentionDays(), cur.AllowForever); err != nil {
		return nil, err
	}
	if err := s.st.SetCategoryRetention(ctx, cat, int(req.GetRetentionDays()), by(ctx)); err != nil {
		return nil, s.fail(ctx, "set category retention", err)
	}
	old, had := cur.Categories[cat]
	md := map[string]any{"scope": "category", "category": cat, "new_days": req.GetRetentionDays()}
	if had {
		md["old_days"] = old
	}
	s.record(ctx, "audit.retention_changed", store.SevCritical, target("retention", "category:"+cat), md)
	return &auditv1.SetCategoryRetentionResponse{}, nil
}

// DeleteCategoryRetention removes the retention of a category.
func (s *Service) DeleteCategoryRetention(ctx context.Context, req *auditv1.DeleteCategoryRetentionRequest) (*auditv1.DeleteCategoryRetentionResponse, error) {
	cat := strings.TrimSpace(req.GetCategory())
	if !categoryRe.MatchString(cat) {
		return nil, apperror.InvalidArgument("invalid category").WithReason(ReasonInvalidCategory)
	}
	ok, err := s.st.DeleteCategoryRetention(ctx, cat)
	if err != nil {
		return nil, s.fail(ctx, "delete category retention", err)
	}
	if !ok {
		return nil, apperror.NotFound("this category has no retention of its own")
	}
	s.record(ctx, "audit.retention_changed", store.SevCritical, target("retention", "category:"+cat),
		map[string]any{"scope": "category", "category": cat, "removed": true})
	return &auditv1.DeleteCategoryRetentionResponse{}, nil
}

// SetWorkspaceRetention sets the retention of a workspace.
func (s *Service) SetWorkspaceRetention(ctx context.Context, req *auditv1.SetWorkspaceRetentionRequest) (*auditv1.SetWorkspaceRetentionResponse, error) {
	ws, err := uuid.Parse(strings.TrimSpace(req.GetWorkspaceId()))
	if err != nil {
		return nil, apperror.InvalidArgument("workspace_id must be a uuid").WithReason(ReasonInvalidWorkspace)
	}
	cur, err := s.st.GetRetention(ctx)
	if err != nil {
		return nil, s.fail(ctx, "get retention", err)
	}
	if err := s.validDays(req.GetRetentionDays(), cur.AllowForever); err != nil {
		return nil, err
	}
	if err := s.st.SetWorkspaceRetention(ctx, ws.String(), int(req.GetRetentionDays()), by(ctx)); err != nil {
		return nil, s.fail(ctx, "set workspace retention", err)
	}
	md := map[string]any{"scope": "workspace", "workspace_id": ws.String(), "new_days": req.GetRetentionDays()}
	if old, had := cur.Workspaces[ws.String()]; had {
		md["old_days"] = old
	}
	s.record(ctx, "audit.retention_changed", store.SevCritical, target("retention", "workspace:"+ws.String()), md)
	return &auditv1.SetWorkspaceRetentionResponse{}, nil
}

// DeleteWorkspaceRetention removes the retention of a workspace.
func (s *Service) DeleteWorkspaceRetention(ctx context.Context, req *auditv1.DeleteWorkspaceRetentionRequest) (*auditv1.DeleteWorkspaceRetentionResponse, error) {
	ws, err := uuid.Parse(strings.TrimSpace(req.GetWorkspaceId()))
	if err != nil {
		return nil, apperror.InvalidArgument("workspace_id must be a uuid").WithReason(ReasonInvalidWorkspace)
	}
	ok, err := s.st.DeleteWorkspaceRetention(ctx, ws.String())
	if err != nil {
		return nil, s.fail(ctx, "delete workspace retention", err)
	}
	if !ok {
		return nil, apperror.NotFound("this workspace has no retention of its own")
	}
	s.record(ctx, "audit.retention_changed", store.SevCritical, target("retention", "workspace:"+ws.String()),
		map[string]any{"scope": "workspace", "workspace_id": ws.String(), "removed": true})
	return &auditv1.DeleteWorkspaceRetentionResponse{}, nil
}

const purgeKind = "purge"

// RunPurgeNow asks the worker to purge now (a request while one runs changes nothing).
func (s *Service) RunPurgeNow(ctx context.Context, _ *auditv1.RunPurgeNowRequest) (*auditv1.RunPurgeNowResponse, error) {
	if _, requested, err := s.tasks.Request(ctx, purgeKind); err != nil {
		return nil, s.fail(ctx, "request purge", err)
	} else if requested {
		s.record(ctx, "audit.purge_requested", store.SevWarn, target("purge", "now"), nil)
	}
	return &auditv1.RunPurgeNowResponse{}, nil
}

// GetPurgeStatus returns the latest purge requested through RunPurgeNow.
func (s *Service) GetPurgeStatus(ctx context.Context, _ *auditv1.GetPurgeStatusRequest) (*auditv1.GetPurgeStatusResponse, error) {
	t, err := s.tasks.Status(ctx, purgeKind)
	if err != nil {
		return nil, s.fail(ctx, "purge status", err)
	}
	out := &auditv1.GetPurgeStatusResponse{State: "none"}
	if t.Status == "" {
		return out, nil
	}
	out.State, out.Error = t.Status, t.Error
	if !t.RequestedAt.IsZero() {
		out.RequestedAt = timestamppb.New(t.RequestedAt)
	}
	if !t.FinishedAt.IsZero() {
		out.FinishedAt = timestamppb.New(t.FinishedAt)
	}
	var res struct {
		Deleted int64 `json:"deleted"`
	}
	if len(t.Result) > 0 {
		_ = json.Unmarshal(t.Result, &res)
	}
	out.Deleted = res.Deleted
	return out, nil
}

// ---- integrity and privacy -------------------------------------------------------------------------------------

// VerifyChain checks the hash chain.
func (s *Service) VerifyChain(ctx context.Context, req *auditv1.VerifyChainRequest) (*auditv1.VerifyChainResponse, error) {
	from, to, err := timeRange(req.GetFrom(), req.GetTo())
	if err != nil {
		return nil, err
	}
	res, err := s.st.VerifyChain(ctx, from, to)
	if err != nil {
		return nil, s.fail(ctx, "verify chain", err)
	}
	out := &auditv1.VerifyChainResponse{Ok: res.Problem == nil, Checked: res.Checked}
	if res.Problem != nil {
		out.BrokenEventId, out.Reason = res.Problem.EventID, res.Problem.Reason
	}
	return out, nil
}

// AnonymizeUser removes the personal data of a deleted user from every event.
func (s *Service) AnonymizeUser(ctx context.Context, req *auditv1.AnonymizeUserRequest) (*auditv1.AnonymizeUserResponse, error) {
	id := strings.TrimSpace(req.GetUserId())
	if id == "" || len(id) > 128 {
		return nil, apperror.InvalidArgument("user_id is required").WithReason("user_id_required")
	}
	n, err := s.st.Anonymize(ctx, id)
	if err != nil {
		return nil, s.fail(ctx, "anonymize", err)
	}
	// the user id is not written to the record: that is what is being removed
	s.record(ctx, "audit.user_anonymized", store.SevCritical, target("user", "anonymized"), map[string]any{"events": n})
	return &auditv1.AnonymizeUserResponse{Events: n}, nil
}

// ---- alert rules -----------------------------------------------------------------------------------------------

func ruleToProto(r store.AlertRule) *auditv1.AlertRule {
	return &auditv1.AlertRule{
		Id: r.ID, Name: r.Name, Enabled: r.Enabled, Category: r.Category, ActionPrefix: r.ActionPrefix, MinSeverity: sevToProto(r.MinSeverity),
		Result: resToProto(r.Result), Threshold: int32(r.Threshold), WindowSeconds: int32(r.WindowSeconds), GroupBy: r.GroupBy,
		CooldownSeconds: int32(r.CooldownSeconds), RecipientUserIds: r.RecipientUserIDs,
	}
}

func (s *Service) ruleFromProto(r *auditv1.AlertRule) (store.AlertRule, error) {
	bad := func(msg string) error { return apperror.InvalidArgument(msg).WithReason(ReasonInvalidRule) }
	out := store.AlertRule{
		ID: strings.TrimSpace(r.GetId()), Name: strings.TrimSpace(r.GetName()), Enabled: r.GetEnabled(), Category: strings.TrimSpace(r.GetCategory()),
		ActionPrefix: strings.TrimSpace(r.GetActionPrefix()), MinSeverity: sevFromProto(r.GetMinSeverity()), Result: resFromProto(r.GetResult()),
		Threshold: int(r.GetThreshold()), WindowSeconds: int(r.GetWindowSeconds()), GroupBy: r.GetGroupBy(), CooldownSeconds: int(r.GetCooldownSeconds()),
	}
	if out.Name == "" || len(out.Name) > 100 {
		return out, bad("name is required (at most 100 characters)")
	}
	if out.Category != "" && !categoryRe.MatchString(out.Category) {
		return out, bad("invalid category")
	}
	if len(out.ActionPrefix) > 100 {
		return out, bad("action_prefix is too long")
	}
	if out.Threshold < 1 || out.Threshold > 1000000 {
		return out, bad("threshold must be at least 1")
	}
	if out.WindowSeconds < 10 || out.WindowSeconds > 7*24*3600 {
		return out, bad("window_seconds must be between 10 and 604800")
	}
	if out.CooldownSeconds < 0 || out.CooldownSeconds > 30*24*3600 {
		return out, bad("cooldown_seconds must be between 0 and 2592000")
	}
	switch out.GroupBy {
	case "", "actor", "ip", "workspace":
	default:
		return out, bad("group_by must be empty, actor, ip or workspace")
	}
	if len(r.GetRecipientUserIds()) > 20 {
		return out, bad("at most 20 recipients")
	}
	seen := map[string]bool{}
	for _, u := range r.GetRecipientUserIds() {
		u = strings.TrimSpace(u)
		if _, err := uuid.Parse(u); err != nil {
			return out, bad("recipient_user_ids must be user ids")
		}
		if !seen[u] {
			seen[u] = true
			out.RecipientUserIDs = append(out.RecipientUserIDs, u)
		}
	}
	if out.Enabled && len(out.RecipientUserIDs) == 0 {
		return out, bad("an enabled rule needs at least one recipient")
	}
	return out, nil
}

// ListAlertRules lists the rules.
func (s *Service) ListAlertRules(ctx context.Context, _ *auditv1.ListAlertRulesRequest) (*auditv1.ListAlertRulesResponse, error) {
	rules, err := s.st.ListAlertRules(ctx)
	if err != nil {
		return nil, s.fail(ctx, "list rules", err)
	}
	out := &auditv1.ListAlertRulesResponse{}
	for _, r := range rules {
		out.Rules = append(out.Rules, ruleToProto(r))
	}
	return out, nil
}

// SetAlertRule creates or replaces a rule.
func (s *Service) SetAlertRule(ctx context.Context, req *auditv1.SetAlertRuleRequest) (*auditv1.SetAlertRuleResponse, error) {
	r, err := s.ruleFromProto(req.GetRule())
	if err != nil {
		return nil, err
	}
	r.UpdatedBy = by(ctx)
	saved, err := s.st.SaveAlertRule(ctx, r)
	if err != nil {
		return nil, s.fail(ctx, "save rule", err)
	}
	s.record(ctx, "audit.alert_rule_changed", store.SevWarn, target("alert_rule", saved.ID), map[string]any{"name": saved.Name, "enabled": saved.Enabled, "created": r.ID == ""})
	return &auditv1.SetAlertRuleResponse{Rule: ruleToProto(saved)}, nil
}

// DeleteAlertRule deletes a rule.
func (s *Service) DeleteAlertRule(ctx context.Context, req *auditv1.DeleteAlertRuleRequest) (*auditv1.DeleteAlertRuleResponse, error) {
	ok, err := s.st.DeleteAlertRule(ctx, strings.TrimSpace(req.GetId()))
	if err != nil {
		return nil, s.fail(ctx, "delete rule", err)
	}
	if !ok {
		return nil, apperror.NotFound("not found")
	}
	s.record(ctx, "audit.alert_rule_changed", store.SevWarn, target("alert_rule", req.GetId()), map[string]any{"deleted": true})
	return &auditv1.DeleteAlertRuleResponse{}, nil
}
