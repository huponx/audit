package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// Retention is the retention settings. A value is a number of days, 0 keeps for ever.
type Retention struct {
	Days         int
	AllowForever bool
	Categories   map[string]int
	Workspaces   map[string]int
}

// GetRetention returns the global, the category and the workspace settings.
func (s *Store) GetRetention(ctx context.Context) (Retention, error) {
	r := Retention{Categories: map[string]int{}, Workspaces: map[string]int{}}
	if err := s.pool.QueryRow(ctx, `SELECT retention_days, allow_forever FROM audit_retention`).Scan(&r.Days, &r.AllowForever); err != nil {
		return r, err
	}
	rows, err := s.pool.Query(ctx, `SELECT category, retention_days FROM audit_category_retention`)
	if err != nil {
		return r, err
	}
	for rows.Next() {
		var c string
		var d int
		if err := rows.Scan(&c, &d); err != nil {
			rows.Close()
			return r, err
		}
		r.Categories[c] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return r, err
	}
	rows, err = s.pool.Query(ctx, `SELECT workspace_id::text, retention_days FROM audit_workspace_retention`)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var w string
		var d int
		if err := rows.Scan(&w, &d); err != nil {
			return r, err
		}
		r.Workspaces[w] = d
	}
	return r, rows.Err()
}

// SetRetention sets the global retention.
func (s *Store) SetRetention(ctx context.Context, days int, by string) error {
	_, err := s.pool.Exec(ctx, `UPDATE audit_retention SET retention_days = $1, updated_by = $2, updated_at = now()`, days, by)
	return err
}

// SetAllowForever turns the acceptance of "keep for ever" (0 days) on or off.
func (s *Store) SetAllowForever(ctx context.Context, allow bool, by string) error {
	_, err := s.pool.Exec(ctx, `UPDATE audit_retention SET allow_forever = $1, updated_by = $2, updated_at = now()`, allow, by)
	return err
}

// SetCategoryRetention sets the retention of a category.
func (s *Store) SetCategoryRetention(ctx context.Context, category string, days int, by string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_category_retention (category, retention_days, updated_by) VALUES ($1, $2, $3)
		ON CONFLICT (category) DO UPDATE SET retention_days = EXCLUDED.retention_days, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		category, days, by)
	return err
}

// DeleteCategoryRetention removes the retention of a category; it reports whether there was one.
func (s *Store) DeleteCategoryRetention(ctx context.Context, category string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_category_retention WHERE category = $1`, category)
	return tag.RowsAffected() > 0, err
}

// SetWorkspaceRetention sets the retention of a workspace.
func (s *Store) SetWorkspaceRetention(ctx context.Context, workspaceID string, days int, by string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_workspace_retention (workspace_id, retention_days, updated_by) VALUES ($1::uuid, $2, $3)
		ON CONFLICT (workspace_id) DO UPDATE SET retention_days = EXCLUDED.retention_days, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		workspaceID, days, by)
	return err
}

// DeleteWorkspaceRetention removes the retention of a workspace; it reports whether there was one.
func (s *Store) DeleteWorkspaceRetention(ctx context.Context, workspaceID string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_workspace_retention WHERE workspace_id = $1::uuid`, workspaceID)
	return tag.RowsAffected() > 0, err
}

// WorkspaceRetentionDays is the retention that applies to the events of a workspace without a category: its own
// setting, else the global one.
func (s *Store) WorkspaceRetentionDays(ctx context.Context, workspaceID string) (int, error) {
	var d int
	err := s.pool.QueryRow(ctx, `
		SELECT coalesce((SELECT retention_days FROM audit_workspace_retention WHERE workspace_id = $1::uuid),
		                (SELECT retention_days FROM audit_retention))`, workspaceID).Scan(&d)
	return d, err
}

// PurgeExpired deletes up to batch expired events and returns how many it deleted. An event is expired when it is
// older than the retention that applies to it: the one of its workspace, else the one of its category, else the global
// one; 0 keeps for ever. The (shard, seq, hash) of every deleted event is kept in audit_chain_tombstone first, so the
// chain stays verifiable. Call it until it returns 0.
func (s *Store) PurgeExpired(ctx context.Context, batch int) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('audit.purge', 'on', true)`); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `
		WITH doomed AS (
			SELECT e.occurred_at, e.id, e.shard, e.seq, e.hash
			FROM audit_events e
			CROSS JOIN audit_retention g
			LEFT JOIN audit_workspace_retention w ON w.workspace_id = e.workspace_id
			LEFT JOIN audit_category_retention c ON c.category = e.category
			WHERE coalesce(w.retention_days, c.retention_days, g.retention_days) > 0
			  AND e.occurred_at < now() - make_interval(days => coalesce(w.retention_days, c.retention_days, g.retention_days))
			ORDER BY e.occurred_at
			LIMIT $1
		), tomb AS (
			INSERT INTO audit_chain_tombstone (shard, seq, hash) SELECT shard, seq, hash FROM doomed ON CONFLICT DO NOTHING
		)
		DELETE FROM audit_events e USING doomed d WHERE e.occurred_at = d.occurred_at AND e.id = d.id`, batch)
	if err != nil {
		return 0, fmt.Errorf("purge: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ForgetIdempotency deletes the idempotency keys older than keep (the window in which a repeat is recognised).
func (s *Store) ForgetIdempotency(ctx context.Context, keep time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_idempotency WHERE created_at < now() - make_interval(secs => $1)`, keep.Seconds())
	return tag.RowsAffected(), err
}

// EnsurePartitions creates the partitions of the current month and of the next ahead months.
func (s *Store) EnsurePartitions(ctx context.Context, ahead int) error {
	for i := 0; i <= ahead; i++ {
		if _, err := s.pool.Exec(ctx, `SELECT audit_ensure_partition((now() + make_interval(months => $1))::date)`, i); err != nil {
			return fmt.Errorf("partition +%d: %w", i, err)
		}
	}
	return nil
}

var partitionName = regexp.MustCompile(`^audit_events_(\d{4})(\d{2})$`)

// DropEmptyPartitions drops the monthly partitions that ended more than a month ago and hold no rows (the purge has
// emptied them), and returns their names. The default partition is never dropped.
func (s *Store) DropEmptyPartitions(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.relname FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.oid = to_regclass('audit_events') AND c.relname ~ '^audit_events_[0-9]{6}$'`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var dropped []string
	cutoff := s.now().AddDate(0, -1, 0)
	for _, n := range names {
		m := partitionName.FindStringSubmatch(n)
		if m == nil {
			continue
		}
		var y, mo int
		_, _ = fmt.Sscanf(m[1]+" "+m[2], "%d %d", &y, &mo)
		end := time.Date(y, time.Month(mo), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0)
		if end.After(cutoff) {
			continue
		}
		var has bool
		if err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s)`, pgIdent(n))).Scan(&has); err != nil {
			return dropped, err
		}
		if has {
			continue
		}
		if _, err := s.pool.Exec(ctx, `DROP TABLE `+pgIdent(n)); err != nil {
			return dropped, err
		}
		dropped = append(dropped, n)
	}
	return dropped, nil
}

func pgIdent(n string) string { return pgx.Identifier{n}.Sanitize() }

// OldestEvent is the time of the oldest stored event (zero when the log is empty), for the metrics of the purge.
func (s *Store) OldestEvent(ctx context.Context) (time.Time, error) {
	var t *time.Time
	err := s.pool.QueryRow(ctx, `SELECT min(occurred_at) FROM audit_events`).Scan(&t)
	if err != nil || t == nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

var _ = errors.New
