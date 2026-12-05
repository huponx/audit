package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/huponx/audit/internal/chain"
	"github.com/jackc/pgx/v5"
)

// Anonymize removes the personal data of a user from every event: actor_id, ip and user_agent. The events and the
// hash chain stay valid (those fields are not part of the hash; the user stands in the hash as actor_ref). It
// returns the number of events changed.
func (s *Store) Anonymize(ctx context.Context, userID string) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('audit.anonymize', 'on', true)`); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE audit_events SET actor_id = NULL, ip = NULL, user_agent = NULL WHERE actor_id = $1`, userID)
	if err != nil {
		return 0, fmt.Errorf("anonymize: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// VerifyResult is the outcome of VerifyChain.
type VerifyResult struct {
	Checked int64
	Problem *chain.Problem
}

// VerifyChain checks the hash chain of every shard: each event against its own hash and against the hash of the event
// before it (which may be a purged one, kept in audit_chain_tombstone), and the head of the shard against its last
// event. from and to limit the check to events received in that range (zero: no limit); the head is checked only
// without a range. It stops at the first problem.
func (s *Store) VerifyChain(ctx context.Context, from, to time.Time) (VerifyResult, error) {
	var res VerifyResult
	for shard := 0; shard < chain.Shards; shard++ {
		p, n, err := s.verifyShard(ctx, shard, from, to)
		res.Checked += n
		if err != nil {
			return res, err
		}
		if p != nil {
			res.Problem = p
			return res, nil
		}
	}
	return res, nil
}

func (s *Store) verifyShard(ctx context.Context, shard int, from, to time.Time) (*chain.Problem, int64, error) {
	q := `SELECT ` + eventColumns + ` FROM audit_events WHERE shard = $1`
	args := []any{shard}
	if !from.IsZero() {
		args = append(args, from)
		q += fmt.Sprintf(" AND received_at >= $%d", len(args))
	}
	if !to.IsZero() {
		args = append(args, to)
		q += fmt.Sprintf(" AND received_at < $%d", len(args))
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY seq`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var checked int64
	var prevSeq int64 = -1
	var prevHash string
	var lastSeq int64
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, checked, err
		}
		prev := prevHash
		if e.Seq != prevSeq+1 || prevSeq < 0 {
			prev, err = s.hashAt(ctx, shard, e.Seq-1)
			if errors.Is(err, ErrNotFound) {
				return &chain.Problem{EventID: e.ID, Reason: fmt.Sprintf("the event before seq %d is missing", e.Seq)}, checked, nil
			}
			if err != nil {
				return nil, checked, err
			}
		}
		if reason := chain.Check(chain.Row{Event: e.ChainEvent(), ActorID: e.ActorID, PrevHash: e.PrevHash, Hash: e.Hash}, prev, s.verifyKeys()...); reason != "" {
			return &chain.Problem{EventID: e.ID, Reason: reason}, checked, nil
		}
		checked++
		prevSeq, prevHash, lastSeq = e.Seq, e.Hash, e.Seq
	}
	if err := rows.Err(); err != nil {
		return nil, checked, err
	}
	if from.IsZero() && to.IsZero() {
		var headSeq int64
		var headHash string
		if err := s.pool.QueryRow(ctx, `SELECT seq, hash FROM audit_chain_head WHERE shard = $1`, shard).Scan(&headSeq, &headHash); err != nil {
			return nil, checked, err
		}
		if headSeq > 0 {
			got, err := s.hashAt(ctx, shard, headSeq)
			if errors.Is(err, ErrNotFound) {
				return &chain.Problem{Reason: fmt.Sprintf("shard %d: the last event (seq %d) is missing", shard, headSeq)}, checked, nil
			}
			if err != nil {
				return nil, checked, err
			}
			if got != headHash {
				return &chain.Problem{Reason: fmt.Sprintf("shard %d: the last event (seq %d) does not match the head of the chain", shard, headSeq)}, checked, nil
			}
		}
		_ = lastSeq
	}
	return nil, checked, nil
}

// hashAt is the hash of the event (shard, seq): from the log, else from the tombstones of the purge. seq 0 is the
// start of the chain (hash ""), so a chain that was never purged verifies from its first event.
func (s *Store) hashAt(ctx context.Context, shard int, seq int64) (string, error) {
	if seq <= 0 {
		return "", nil
	}
	var h string
	err := s.pool.QueryRow(ctx, `SELECT hash FROM audit_events WHERE shard = $1 AND seq = $2 LIMIT 1`, shard, seq).Scan(&h)
	if err == nil {
		return h, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	err = s.pool.QueryRow(ctx, `SELECT hash FROM audit_chain_tombstone WHERE shard = $1 AND seq = $2`, shard, seq).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return h, err
}
