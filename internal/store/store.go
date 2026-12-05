// Package store keeps the audit log in PostgreSQL: the events (append-only, partitioned by month, hash-chained), the
// retention settings and the purge, the exports and their files, the alert rules.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/chain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Errors of the store.
var (
	ErrNotFound = errors.New("store: not found")
	// ErrActiveExport: the user already has an export that is queued or running.
	ErrActiveExport = errors.New("store: an export is already queued or running")
	// ErrLeaseLost: the export was taken over by another worker (or finished); the caller must stop.
	ErrLeaseLost = errors.New("store: the lease of the export is lost")
)

// Store is the audit database.
type Store struct {
	pool *pgxpool.Pool
	key  []byte
	// older are the pseudonym keys of before a rotation: they only verify old events, new ones use key
	older [][]byte
	now   func() time.Time
}

// New connects to url and pings it. key is the pseudonym key of the chain (actor_ref).
func New(ctx context.Context, url string, key []byte) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: %w", err)
	}
	return &Store{pool: pool, key: key, now: func() time.Time { return time.Now().UTC() }}, nil
}

// Ping checks the connection.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Pool is the connection pool (for the tests and for gocommon/tasks).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Key is the pseudonym key (the verification of the chain needs it).
func (s *Store) Key() []byte { return s.key }

// SetPreviousKeys sets the pseudonym keys used before a rotation. Events recorded with them still verify; every new
// event is made with the current key. Call it before the store is used.
func (s *Store) SetPreviousKeys(keys ...[]byte) { s.older = keys }

// verifyKeys is the current key followed by the previous ones.
func (s *Store) verifyKeys() [][]byte { return append([][]byte{s.key}, s.older...) }

// Severity, visibility, result and actor type as stored.
const (
	SevInfo     = 1
	SevWarn     = 2
	SevCritical = 3

	VisInternal  = 1
	VisWorkspace = 2
	VisSelf      = 3

	ResSuccess = 1
	ResFailure = 2
	ResDenied  = 3

	ActorUser    = 1
	ActorService = 2
	ActorSystem  = 3
)

// NewEvent is an event ready to be stored: validated and redacted by the service.
type NewEvent struct {
	OccurredAt     time.Time
	Service        string
	Category       string
	Action         string
	Severity       int
	Visibility     int
	Result         int
	ActorType      int
	ActorID        string
	ClientID       string
	WorkspaceID    string
	TargetType     string
	TargetID       string
	IP             string
	UserAgent      string
	RequestID      string
	Metadata       string // canonical JSON
	IdempotencyKey string
}

// Event is a stored event.
type Event struct {
	ID             string
	OccurredAt     time.Time
	ReceivedAt     time.Time
	Service        string
	Category       string
	Action         string
	Severity       int
	Visibility     int
	Result         int
	ActorType      int
	ActorID        string // empty after the anonymization of the user
	ActorRef       string
	ClientID       string
	WorkspaceID    string
	TargetType     string
	TargetID       string
	IP             string
	UserAgent      string
	RequestID      string
	Metadata       string
	IdempotencyKey string
	Shard          int
	Seq            int64
	PrevHash       string
	Hash           string
}

const eventColumns = `id::text, occurred_at, received_at, service, category, action, severity, visibility, result, actor_type,
	coalesce(actor_id, ''), actor_ref, client_id, coalesce(workspace_id::text, ''), target_type, target_id,
	coalesce(ip, ''), coalesce(user_agent, ''), request_id, metadata, idempotency_key, shard, seq, prev_hash, hash`

func scanEvent(row pgx.Row) (Event, error) {
	var e Event
	var sev, vis, res, at, shard int16
	err := row.Scan(&e.ID, &e.OccurredAt, &e.ReceivedAt, &e.Service, &e.Category, &e.Action, &sev, &vis, &res, &at,
		&e.ActorID, &e.ActorRef, &e.ClientID, &e.WorkspaceID, &e.TargetType, &e.TargetID,
		&e.IP, &e.UserAgent, &e.RequestID, &e.Metadata, &e.IdempotencyKey, &shard, &e.Seq, &e.PrevHash, &e.Hash)
	e.Severity, e.Visibility, e.Result, e.ActorType, e.Shard = int(sev), int(vis), int(res), int(at), int(shard)
	e.OccurredAt, e.ReceivedAt = e.OccurredAt.UTC(), e.ReceivedAt.UTC()
	return e, err
}

// ChainEvent is the part of the event the hash covers.
func (e Event) ChainEvent() chain.Event {
	return chain.Event{
		ID: e.ID, OccurredAt: e.OccurredAt, ReceivedAt: e.ReceivedAt, Service: e.Service, Category: e.Category, Action: e.Action,
		Severity: e.Severity, Visibility: e.Visibility, Result: e.Result, ActorType: e.ActorType, ActorRef: e.ActorRef,
		ClientID: e.ClientID, WorkspaceID: e.WorkspaceID, TargetType: e.TargetType, TargetID: e.TargetID, RequestID: e.RequestID,
		Metadata: e.Metadata, IdempotencyKey: e.IdempotencyKey, Shard: e.Shard, Seq: e.Seq,
	}
}

// Insert stores an event at the end of its chain shard. The same (service, idempotency_key) stores it once: the
// second call returns the id of the first with dup true. The shard row is locked for the transaction, so events of a
// shard get a gap-free sequence.
func (s *Store) Insert(ctx context.Context, e NewEvent) (id string, dup bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	newID, err := uuid.NewV7()
	if err != nil {
		return "", false, err
	}
	id = newID.String()
	if e.IdempotencyKey != "" {
		tag, err := tx.Exec(ctx, `INSERT INTO audit_idempotency (service, idempotency_key, event_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			e.Service, e.IdempotencyKey, id)
		if err != nil {
			return "", false, err
		}
		if tag.RowsAffected() == 0 {
			var existing string
			if err := tx.QueryRow(ctx, `SELECT event_id::text FROM audit_idempotency WHERE service = $1 AND idempotency_key = $2`,
				e.Service, e.IdempotencyKey).Scan(&existing); err != nil {
				return "", false, err
			}
			return existing, true, nil
		}
	}

	ref := chain.ActorRef(s.key, e.ActorID)
	shard := chain.ShardOf(e.WorkspaceID, ref)
	var seq int64
	var prev string
	if err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_chain_head WHERE shard = $1 FOR UPDATE`, shard).Scan(&seq, &prev); err != nil {
		return "", false, fmt.Errorf("chain head: %w", err)
	}
	seq++
	received := s.now().Truncate(time.Microsecond)
	occurred := e.OccurredAt.UTC().Truncate(time.Microsecond)
	h := chain.Hash(chain.Event{
		ID: id, OccurredAt: occurred, ReceivedAt: received, Service: e.Service, Category: e.Category, Action: e.Action,
		Severity: e.Severity, Visibility: e.Visibility, Result: e.Result, ActorType: e.ActorType, ActorRef: ref,
		ClientID: e.ClientID, WorkspaceID: e.WorkspaceID, TargetType: e.TargetType, TargetID: e.TargetID, RequestID: e.RequestID,
		Metadata: e.Metadata, IdempotencyKey: e.IdempotencyKey, Shard: shard, Seq: seq,
	}, prev)
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_events (id, occurred_at, received_at, service, category, action, severity, visibility, result, actor_type,
			actor_id, actor_ref, client_id, workspace_id, target_type, target_id, ip, user_agent, request_id, metadata,
			idempotency_key, shard, seq, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25)`,
		id, occurred, received, e.Service, e.Category, e.Action, e.Severity, e.Visibility, e.Result, e.ActorType,
		nullIf(e.ActorID), ref, e.ClientID, nullIf(e.WorkspaceID), e.TargetType, e.TargetID, nullIf(e.IP), nullIf(e.UserAgent),
		e.RequestID, e.Metadata, e.IdempotencyKey, shard, seq, prev, h)
	if err != nil {
		return "", false, fmt.Errorf("insert event: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_chain_head SET seq = $2, hash = $3 WHERE shard = $1`, shard, seq, h); err != nil {
		return "", false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, err
	}
	return id, false, nil
}

func nullIf(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Filter narrows a query. Empty fields do not filter.
type Filter struct {
	ActorID     string
	WorkspaceID string
	Category    string
	Action      string // a prefix
	TargetType  string
	TargetID    string
	Service     string
	MinSeverity int
	Result      int
	From, To    time.Time
	// Visibilities limits the events to these visibilities (empty: all).
	Visibilities []int
}

// Cursor is the keyset of the last event of a page.
type Cursor struct {
	OccurredAt time.Time
	ID         string
}

func (c Cursor) IsZero() bool { return c.ID == "" }

type where struct {
	conds []string
	args  []any
}

func (w *where) add(cond string, arg any) {
	w.args = append(w.args, arg)
	w.conds = append(w.conds, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(w.args))))
}

func (f Filter) where(after Cursor) where {
	var w where
	if f.ActorID != "" {
		w.add("actor_id = ?", f.ActorID)
	}
	if f.WorkspaceID != "" {
		w.add("workspace_id = ?::uuid", f.WorkspaceID)
	}
	if f.Category != "" {
		w.add("category = ?", f.Category)
	}
	if f.Action != "" {
		w.add("starts_with(action, ?)", f.Action)
	}
	if f.TargetType != "" {
		w.add("target_type = ?", f.TargetType)
	}
	if f.TargetID != "" {
		w.add("target_id = ?", f.TargetID)
	}
	if f.Service != "" {
		w.add("service = ?", f.Service)
	}
	if f.MinSeverity > 0 {
		w.add("severity >= ?", f.MinSeverity)
	}
	if f.Result > 0 {
		w.add("result = ?", f.Result)
	}
	if !f.From.IsZero() {
		w.add("occurred_at >= ?", f.From)
	}
	if !f.To.IsZero() {
		w.add("occurred_at < ?", f.To)
	}
	if len(f.Visibilities) > 0 {
		vs := make([]int16, len(f.Visibilities))
		for i, v := range f.Visibilities {
			vs[i] = int16(v)
		}
		w.add("visibility = ANY(?)", vs)
	}
	if !after.IsZero() {
		w.args = append(w.args, after.OccurredAt, after.ID)
		n := len(w.args)
		w.conds = append(w.conds, fmt.Sprintf("(occurred_at, id) < ($%d, $%d::uuid)", n-1, n))
	}
	return w
}

func (w where) sql() string {
	if len(w.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.conds, " AND ")
}

// List returns up to limit events matching f, newest first, after the cursor (zero: from the newest).
func (s *Store) List(ctx context.Context, f Filter, limit int, after Cursor) ([]Event, error) {
	w := f.where(after)
	q := `SELECT ` + eventColumns + ` FROM audit_events` + w.sql() + ` ORDER BY occurred_at DESC, id DESC LIMIT ` + fmt.Sprint(limit)
	rows, err := s.pool.Query(ctx, q, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Count returns how many events match f, counting at most max+1 (so a huge log does not make the count slow).
func (s *Store) Count(ctx context.Context, f Filter, max int) (int64, error) {
	w := f.where(Cursor{})
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM audit_events`+w.sql()+` LIMIT `+fmt.Sprint(max+1)+`) t`, w.args...).Scan(&n)
	return n, err
}

// Get returns one event by id.
func (s *Store) Get(ctx context.Context, id string) (Event, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Event{}, ErrNotFound
	}
	e, err := scanEvent(s.pool.QueryRow(ctx, `SELECT `+eventColumns+` FROM audit_events WHERE id = $1 LIMIT 1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	return e, err
}

// IsUniqueViolation reports a PostgreSQL unique violation.
func IsUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}
