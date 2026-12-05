package worker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/huponx/audit/internal/store"
	"github.com/huponx/gocommon/notifyclient"
	"go.uber.org/zap"
)

// Alerts evaluates the alert rules and tells the recipients of the rules that fired.
type Alerts struct {
	St        *store.Store
	Notify    Notifier // nil: the rules are evaluated and logged, nothing is sent
	Log       *zap.Logger
	WebOrigin string

	// OnFired counts the alerts (optional).
	OnFired func(rule string)

	now func() time.Time
}

// Evaluate checks every enabled rule once.
func (a *Alerts) Evaluate(ctx context.Context) error {
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	rules, err := a.St.ListAlertRules(ctx)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	for _, r := range rules {
		if !r.Enabled || ctx.Err() != nil {
			continue
		}
		since := now().Add(-time.Duration(r.WindowSeconds) * time.Second)
		groups, err := a.St.MatchingGroups(ctx, r, since)
		if err != nil {
			a.Log.Warn("evaluate alert rule", zap.String("rule", r.ID), zap.Error(err))
			continue
		}
		for _, g := range groups {
			fire, err := a.St.TryFire(ctx, r.ID, g.Key, g.Count, time.Duration(r.CooldownSeconds)*time.Second)
			if err != nil {
				a.Log.Warn("alert cooldown", zap.String("rule", r.ID), zap.Error(err))
				continue
			}
			if !fire {
				continue
			}
			a.send(ctx, r, g)
		}
	}
	return nil
}

func (a *Alerts) send(ctx context.Context, r store.AlertRule, g store.GroupCount) {
	a.Log.Warn("audit alert fired", zap.String("rule", r.Name), zap.String("group", g.Key), zap.Int("count", g.Count))
	if a.OnFired != nil {
		a.OnFired(r.Name)
	}
	if a.Notify == nil || len(r.RecipientUserIDs) == 0 {
		return
	}
	link := "/audit"
	if a.WebOrigin != "" {
		link = strings.TrimRight(a.WebOrigin, "/") + "/audit"
	}
	data := map[string]string{"rule": r.Name, "count": fmt.Sprint(g.Count), "window": window(r.WindowSeconds), "link": link}
	if g.Key != "" {
		data["group"] = g.Key
	}
	if r.Category != "" {
		data["category"] = r.Category
	}
	_, err := a.Notify.Notify(ctx, notifyclient.Request{
		EventType: "audit.alert", UserIDs: r.RecipientUserIDs, Data: data,
		// a rule that fires again after its cooldown is a new alert; a retry of this one is the same
		IdempotencyKey: fmt.Sprintf("audit-alert-%s-%s-%d", r.ID, g.Key, now().Unix()/int64(max(r.CooldownSeconds, 60))),
	})
	if err != nil {
		a.Log.Error("notify audit alert", zap.String("rule", r.Name), zap.Error(err))
	}
}

func now() time.Time { return time.Now() }

func window(sec int) string {
	switch {
	case sec%3600 == 0:
		return fmt.Sprintf("%dh", sec/3600)
	case sec%60 == 0:
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}
