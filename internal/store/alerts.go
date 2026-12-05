package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AlertRule is a row of audit_alert_rules.
type AlertRule struct {
	ID               string
	Name             string
	Enabled          bool
	Category         string
	ActionPrefix     string
	MinSeverity      int
	Result           int
	Threshold        int
	WindowSeconds    int
	GroupBy          string // "", actor, ip, workspace
	CooldownSeconds  int
	RecipientUserIDs []string
	UpdatedBy        string
}

const ruleColumns = `id::text, name, enabled, category, action_prefix, min_severity, result, threshold, window_seconds, group_by,
	cooldown_seconds, recipient_user_ids, updated_by`

func scanRule(row pgx.Row) (AlertRule, error) {
	var r AlertRule
	var sev, res int16
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Category, &r.ActionPrefix, &sev, &res, &r.Threshold, &r.WindowSeconds, &r.GroupBy,
		&r.CooldownSeconds, &r.RecipientUserIDs, &r.UpdatedBy)
	r.MinSeverity, r.Result = int(sev), int(res)
	return r, err
}

// ListAlertRules lists every rule by name.
func (s *Store) ListAlertRules(ctx context.Context) ([]AlertRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+ruleColumns+` FROM audit_alert_rules ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveAlertRule creates the rule (empty ID) or replaces it, and returns it as stored.
func (s *Store) SaveAlertRule(ctx context.Context, r AlertRule) (AlertRule, error) {
	if r.RecipientUserIDs == nil {
		r.RecipientUserIDs = []string{}
	}
	if r.ID == "" {
		return scanRule(s.pool.QueryRow(ctx, `
			INSERT INTO audit_alert_rules (name, enabled, category, action_prefix, min_severity, result, threshold, window_seconds, group_by,
				cooldown_seconds, recipient_user_ids, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING `+ruleColumns,
			r.Name, r.Enabled, r.Category, r.ActionPrefix, r.MinSeverity, r.Result, r.Threshold, r.WindowSeconds, r.GroupBy,
			r.CooldownSeconds, r.RecipientUserIDs, r.UpdatedBy))
	}
	if _, err := uuid.Parse(r.ID); err != nil {
		return AlertRule{}, ErrNotFound
	}
	out, err := scanRule(s.pool.QueryRow(ctx, `
		UPDATE audit_alert_rules SET name = $2, enabled = $3, category = $4, action_prefix = $5, min_severity = $6, result = $7,
			threshold = $8, window_seconds = $9, group_by = $10, cooldown_seconds = $11, recipient_user_ids = $12, updated_by = $13,
			updated_at = now()
		WHERE id = $1 RETURNING `+ruleColumns,
		r.ID, r.Name, r.Enabled, r.Category, r.ActionPrefix, r.MinSeverity, r.Result, r.Threshold, r.WindowSeconds, r.GroupBy,
		r.CooldownSeconds, r.RecipientUserIDs, r.UpdatedBy))
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertRule{}, ErrNotFound
	}
	return out, err
}

// DeleteAlertRule deletes a rule; it reports whether there was one.
func (s *Store) DeleteAlertRule(ctx context.Context, id string) (bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_alert_rules WHERE id = $1`, id)
	return tag.RowsAffected() > 0, err
}

// GroupCount is a group of events that reached the threshold of a rule.
type GroupCount struct {
	Key   string
	Count int
}

// MatchingGroups counts the events a rule watches that were received since `since`, per group, and returns the groups
// with at least the threshold. group_by "" is one group with the key "".
func (s *Store) MatchingGroups(ctx context.Context, r AlertRule, since time.Time) ([]GroupCount, error) {
	expr := `''`
	switch r.GroupBy {
	case "actor":
		expr = `coalesce(nullif(actor_ref, ''), 'system')`
	case "ip":
		expr = `coalesce(ip, '')`
	case "workspace":
		expr = `coalesce(workspace_id::text, '')`
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+expr+` AS g, count(*) FROM audit_events
		WHERE received_at >= $1
		  AND ($2 = '' OR category = $2)
		  AND ($3 = '' OR starts_with(action, $3))
		  AND severity >= $4
		  AND ($5 = 0 OR result = $5)
		GROUP BY g HAVING count(*) >= $6 ORDER BY count(*) DESC LIMIT 100`,
		since, r.Category, r.ActionPrefix, r.MinSeverity, r.Result, r.Threshold)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GroupCount
	for rows.Next() {
		var g GroupCount
		if err := rows.Scan(&g.Key, &g.Count); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// TryFire records that the rule fired for the group and reports whether the caller should send the alert: false when
// it fired for the same group less than the cooldown ago.
func (s *Store) TryFire(ctx context.Context, ruleID, group string, count int, cooldown time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO audit_alert_fired (rule_id, group_key, count) VALUES ($1::uuid, $2, $3)
		ON CONFLICT (rule_id, group_key) DO UPDATE SET fired_at = now(), count = EXCLUDED.count
		WHERE audit_alert_fired.fired_at < now() - make_interval(secs => $4)`, ruleID, group, count, cooldown.Seconds())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ForgetFired deletes the fired marks older than keep (their cooldown is over for any rule).
func (s *Store) ForgetFired(ctx context.Context, keep time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_alert_fired WHERE fired_at < now() - make_interval(secs => $1)`, keep.Seconds())
	return tag.RowsAffected(), err
}
