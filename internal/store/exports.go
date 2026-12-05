package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Formats and scopes of an export as stored.
const (
	FormatCSV   = 1
	FormatJSONL = 2
	FormatPDF   = 3

	ScopeAdmin     = 1
	ScopeWorkspace = 2
	ScopeMe        = 3
)

// Export is a row of audit_exports.
type Export struct {
	ID          string
	RequestedBy string
	Scope       int
	Format      int
	WorkspaceID string
	Filter      []byte // JSON
	Locale      string
	State       string
	RowsDone    int64
	RowsTotal   int64
	Attempts    int
	FileName    string
	SizeBytes   int64
	SHA256      string
	Error       string
	LeaseID     string
	Cancel      bool
	CreatedAt   time.Time
	StartedAt   *time.Time
	FinishedAt  *time.Time
	ExpiresAt   time.Time
}

// NewExport is what StartExport stores.
type NewExport struct {
	RequestedBy string
	Scope       int
	Format      int
	WorkspaceID string
	Filter      []byte
	Locale      string
	RowsTotal   int64
	TTL         time.Duration
}

const exportColumns = `id::text, requested_by, scope, format, coalesce(workspace_id::text, ''), filter, locale, state, rows_done, rows_total,
	attempts, file_name, size_bytes, sha256, error, coalesce(lease_id::text, ''), cancel, created_at, started_at, finished_at, expires_at`

func scanExport(row pgx.Row) (Export, error) {
	var e Export
	var scope, format int16
	err := row.Scan(&e.ID, &e.RequestedBy, &scope, &format, &e.WorkspaceID, &e.Filter, &e.Locale, &e.State, &e.RowsDone, &e.RowsTotal,
		&e.Attempts, &e.FileName, &e.SizeBytes, &e.SHA256, &e.Error, &e.LeaseID, &e.Cancel, &e.CreatedAt, &e.StartedAt, &e.FinishedAt, &e.ExpiresAt)
	e.Scope, e.Format = int(scope), int(format)
	return e, err
}

// CreateExport queues an export. A user has one export queued or running at a time: ErrActiveExport otherwise.
func (s *Store) CreateExport(ctx context.Context, n NewExport) (Export, error) {
	e, err := scanExport(s.pool.QueryRow(ctx, `
		INSERT INTO audit_exports (requested_by, scope, format, workspace_id, filter, locale, rows_total, expires_at)
		VALUES ($1, $2, $3, $4::uuid, $5, $6, $7, now() + make_interval(secs => $8))
		RETURNING `+exportColumns, n.RequestedBy, n.Scope, n.Format, nullIf(n.WorkspaceID), n.Filter, n.Locale, n.RowsTotal, n.TTL.Seconds()))
	if IsUniqueViolation(err) {
		return Export{}, ErrActiveExport
	}
	return e, err
}

// GetExport returns an export.
func (s *Store) GetExport(ctx context.Context, id string) (Export, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Export{}, ErrNotFound
	}
	e, err := scanExport(s.pool.QueryRow(ctx, `SELECT `+exportColumns+` FROM audit_exports WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Export{}, ErrNotFound
	}
	return e, err
}

// ListExports lists the exports of a user, newest first; after is the (created_at, id) of the last one of the
// previous page.
func (s *Store) ListExports(ctx context.Context, user string, limit int, after Cursor) ([]Export, error) {
	q := `SELECT ` + exportColumns + ` FROM audit_exports WHERE requested_by = $1`
	args := []any{user}
	if !after.IsZero() {
		q += ` AND (created_at, id) < ($2, $3::uuid)`
		args = append(args, after.OccurredAt, after.ID)
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY created_at DESC, id DESC LIMIT `+itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Export
	for rows.Next() {
		e, err := scanExport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RequestCancel cancels an export: a queued one at once, a running one at its next heartbeat. It returns the export
// as it is afterwards; a finished export is left alone.
func (s *Store) RequestCancel(ctx context.Context, id string) (Export, error) {
	e, err := scanExport(s.pool.QueryRow(ctx, `
		UPDATE audit_exports SET
			state = CASE WHEN state = 'queued' THEN 'cancelled' ELSE state END,
			finished_at = CASE WHEN state = 'queued' THEN now() ELSE finished_at END,
			cancel = CASE WHEN state IN ('queued', 'running') THEN true ELSE cancel END
		WHERE id = $1 RETURNING `+exportColumns, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Export{}, ErrNotFound
	}
	return e, err
}

// ClaimExport takes one export for this worker: a queued one, or a running one whose lease ended (its worker died). The
// formats limit what this call may take (a worker that has no free PDF slot asks for CSV and JSONL only). It returns
// nil when there is nothing to do.
func (s *Store) ClaimExport(ctx context.Context, formats []int, lease time.Duration) (*Export, error) {
	fs := make([]int16, len(formats))
	for i, f := range formats {
		fs[i] = int16(f)
	}
	e, err := scanExport(s.pool.QueryRow(ctx, `
		UPDATE audit_exports SET state = 'running', lease_id = gen_random_uuid(), lease_until = now() + make_interval(secs => $2),
			heartbeat_at = now(), started_at = coalesce(started_at, now()), attempts = attempts + 1, error = ''
		WHERE id = (
			SELECT id FROM audit_exports
			WHERE (state = 'queued' OR (state = 'running' AND lease_until < now())) AND format = ANY($1) AND NOT cancel
			ORDER BY created_at
			FOR UPDATE SKIP LOCKED
			LIMIT 1)
		RETURNING `+exportColumns, fs, lease.Seconds()))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// CancelStale marks as cancelled the running exports whose lease ended while a cancel was asked (no worker will take
// them: ClaimExport skips them). It returns how many.
func (s *Store) CancelStale(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE audit_exports SET state = 'cancelled', finished_at = now()
		WHERE state = 'running' AND cancel AND lease_until < now()`)
	return tag.RowsAffected(), err
}

// Heartbeat extends the lease and records the progress. cancel is true when a cancel was asked. ErrLeaseLost when the
// export is not running under this lease any more.
func (s *Store) Heartbeat(ctx context.Context, id, lease string, rowsDone, rowsTotal int64, leaseFor time.Duration) (cancel bool, err error) {
	err = s.pool.QueryRow(ctx, `
		UPDATE audit_exports SET lease_until = now() + make_interval(secs => $3), heartbeat_at = now(), rows_done = $4,
			rows_total = CASE WHEN $5 > 0 THEN $5 ELSE rows_total END
		WHERE id = $1 AND lease_id = $2::uuid AND state = 'running' RETURNING cancel`,
		id, lease, leaseFor.Seconds(), rowsDone, rowsTotal).Scan(&cancel)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrLeaseLost
	}
	return cancel, err
}

// CompleteExport marks the export done.
func (s *Store) CompleteExport(ctx context.Context, id, lease, fileName string, size int64, sha string, rows int64) error {
	return s.finish(ctx, `UPDATE audit_exports SET state = 'done', file_name = $3, size_bytes = $4, sha256 = $5, rows_done = $6,
		finished_at = now(), lease_until = NULL WHERE id = $1 AND lease_id = $2::uuid AND state = 'running'`, id, lease, fileName, size, sha, rows)
}

// FailExport marks the export failed.
func (s *Store) FailExport(ctx context.Context, id, lease, msg string) error {
	return s.finish(ctx, `UPDATE audit_exports SET state = 'failed', error = $3, finished_at = now(), lease_until = NULL
		WHERE id = $1 AND lease_id = $2::uuid AND state = 'running'`, id, lease, msg)
}

// CancelledExport marks the export cancelled (the worker saw the cancel).
func (s *Store) CancelledExport(ctx context.Context, id, lease string) error {
	return s.finish(ctx, `UPDATE audit_exports SET state = 'cancelled', finished_at = now(), lease_until = NULL
		WHERE id = $1 AND lease_id = $2::uuid AND state = 'running'`, id, lease)
}

// RequeueExport puts the export back in the queue after a failed attempt (the worker will take it again).
func (s *Store) RequeueExport(ctx context.Context, id, lease, msg string) error {
	return s.finish(ctx, `UPDATE audit_exports SET state = 'queued', error = $3, lease_until = NULL, lease_id = NULL
		WHERE id = $1 AND lease_id = $2::uuid AND state = 'running'`, id, lease, msg)
}

func (s *Store) finish(ctx context.Context, q string, args ...any) error {
	tag, err := s.pool.Exec(ctx, q, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// ClearChunks deletes the file chunks of an export (before a new attempt, or when it expires).
func (s *Store) ClearChunks(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM audit_export_chunks WHERE export_id = $1`, id)
	return err
}

// PutChunk stores chunk n of the file of an export, if the export still runs under the lease.
func (s *Store) PutChunk(ctx context.Context, id, lease string, n int, data []byte) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO audit_export_chunks (export_id, n, data)
		SELECT id, $3, $4 FROM audit_exports WHERE id = $1 AND lease_id = $2::uuid AND state = 'running'
		ON CONFLICT (export_id, n) DO UPDATE SET data = EXCLUDED.data`, id, lease, n, data)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Chunk returns chunk n of the file of an export (ErrNotFound after the last one).
func (s *Store) Chunk(ctx context.Context, id string, n int) ([]byte, error) {
	var b []byte
	err := s.pool.QueryRow(ctx, `SELECT data FROM audit_export_chunks WHERE export_id = $1 AND n = $2`, id, n).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

// ExpireExports expires the exports whose time is over: drop removes the file of each (it must not fail for a file that
// is not there), and only then the export gets the state expired, so a file that could not be removed is tried again at
// the next run. After a month the rows of expired exports are forgotten. It returns the number of exports expired.
func (s *Store) ExpireExports(ctx context.Context, drop func(ctx context.Context, id string) error) (int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM audit_exports WHERE expires_at < now() AND state IN ('done', 'failed', 'cancelled') ORDER BY expires_at LIMIT 200`)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	var expired int64
	var first error
	for _, id := range ids {
		if err := drop(ctx, id); err != nil {
			if first == nil {
				first = fmt.Errorf("drop the file of export %s: %w", id, err)
			}
			continue
		}
		tag, err := s.pool.Exec(ctx, `UPDATE audit_exports SET state = 'expired' WHERE id = $1::uuid AND state IN ('done', 'failed', 'cancelled')`, id)
		if err != nil {
			return expired, err
		}
		expired += tag.RowsAffected()
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM audit_exports WHERE state = 'expired' AND expires_at < now() - interval '30 days'`); err != nil && first == nil {
		first = err
	}
	return expired, first
}

// ExportQueue is the number of exports queued and running (metrics).
func (s *Store) ExportQueue(ctx context.Context) (queued, running int64, err error) {
	err = s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'queued'), count(*) FILTER (WHERE state = 'running') FROM audit_exports`).Scan(&queued, &running)
	return
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
