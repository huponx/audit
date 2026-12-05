// Package stream reads the audit events services publish to a Redis Stream (the path that does not depend on the audit
// API being up) and stores them. A message is acknowledged once it is stored or known to be unusable (then it is copied
// to the dead stream); a message that fails for another reason is delivered again, up to MaxDeliveries times.
package stream

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/huponx/audit/internal/ingest"
	"github.com/huponx/audit/internal/store"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protojson"
)

// Field is the field of a stream entry that holds the event (protojson of auditv1.EventInput). The field Service holds
// the name of the publishing service, used when the event does not name one.
const (
	Field        = "event"
	ServiceField = "service"
)

// Inserter is what the consumer needs of the store.
type Inserter interface {
	Insert(ctx context.Context, e store.NewEvent) (id string, duplicate bool, err error)
}

// Config of a Consumer.
type Config struct {
	Stream, Dead, Group, Name string
	Batch                     int
	MaxDeliveries             int
	ClaimIdle                 time.Duration
	MaxLen                    int64
	MaxFuture                 time.Duration
	Block                     time.Duration
}

// Consumer reads the stream as a member of a consumer group.
type Consumer struct {
	rdb *redis.Client
	st  Inserter
	cfg Config
	log *zap.Logger
	now func() time.Time

	// OnStored and OnDead are counters for the metrics (optional).
	OnStored func(n int)
	OnDead   func(n int)
}

// New builds a consumer.
func New(rdb *redis.Client, st Inserter, cfg Config, log *zap.Logger) *Consumer {
	if cfg.Block <= 0 {
		cfg.Block = 2 * time.Second
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &Consumer{rdb: rdb, st: st, cfg: cfg, log: log, now: time.Now}
}

// EnsureGroup creates the stream and the group.
func (c *Consumer) EnsureGroup(ctx context.Context) error {
	err := c.rdb.XGroupCreateMkStream(ctx, c.cfg.Stream, c.cfg.Group, "0").Err()
	if err != nil && err.Error() != "BUSYGROUP Consumer Group name already exists" {
		return fmt.Errorf("xgroup create: %w", err)
	}
	return nil
}

// Run reads until ctx ends.
func (c *Consumer) Run(ctx context.Context) {
	for ctx.Err() == nil {
		n, err := c.Once(ctx, c.cfg.Block)
		if err != nil && ctx.Err() == nil {
			c.log.Warn("audit stream", zap.Error(err))
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		_ = n
	}
}

// Once takes the entries other consumers left pending for too long, then new ones, and handles them. It returns the
// number of entries it handled.
func (c *Consumer) Once(ctx context.Context, block time.Duration) (int, error) {
	n := 0
	// entries a dead consumer left behind
	start := "0-0"
	for {
		msgs, next, err := c.rdb.XAutoClaim(ctx, &redis.XAutoClaimArgs{
			Stream: c.cfg.Stream, Group: c.cfg.Group, Consumer: c.cfg.Name, MinIdle: c.cfg.ClaimIdle, Start: start, Count: int64(c.cfg.Batch),
		}).Result()
		if err != nil {
			return n, fmt.Errorf("xautoclaim: %w", err)
		}
		for _, m := range msgs {
			c.handle(ctx, m, true)
		}
		n += len(msgs)
		if next == "0-0" || len(msgs) == 0 {
			break
		}
		start = next
	}

	res, err := c.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group: c.cfg.Group, Consumer: c.cfg.Name, Streams: []string{c.cfg.Stream, ">"}, Count: int64(c.cfg.Batch), Block: block,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return n, nil
	}
	if err != nil {
		return n, fmt.Errorf("xreadgroup: %w", err)
	}
	for _, s := range res {
		for _, m := range s.Messages {
			c.handle(ctx, m, false)
			n++
		}
	}
	return n, nil
}

func (c *Consumer) deliveries(ctx context.Context, id string) int64 {
	p, err := c.rdb.XPendingExt(ctx, &redis.XPendingExtArgs{Stream: c.cfg.Stream, Group: c.cfg.Group, Start: id, End: id, Count: 1}).Result()
	if err != nil || len(p) == 0 {
		return 1
	}
	return p[0].RetryCount
}

func (c *Consumer) handle(ctx context.Context, m redis.XMessage, claimed bool) {
	err := c.store(ctx, m)
	switch {
	case err == nil:
		c.ack(ctx, m.ID)
		if c.OnStored != nil {
			c.OnStored(1)
		}
	case permanent(err):
		c.dead(ctx, m, err.Error())
	default:
		if claimed && c.deliveries(ctx, m.ID) >= int64(c.cfg.MaxDeliveries) {
			c.dead(ctx, m, "gave up after "+fmt.Sprint(c.cfg.MaxDeliveries)+" deliveries: "+err.Error())
			return
		}
		c.log.Warn("store audit event from stream: will be delivered again", zap.String("id", m.ID), zap.Error(err))
	}
}

type permanentError struct{ error }

func permanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

func (c *Consumer) store(ctx context.Context, m redis.XMessage) error {
	raw, _ := m.Values[Field].(string)
	if raw == "" {
		return permanentError{errors.New("entry has no event")}
	}
	var in auditv1.EventInput
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(raw), &in); err != nil {
		return permanentError{fmt.Errorf("decode event: %w", err)}
	}
	svc, _ := m.Values[ServiceField].(string)
	e, err := ingest.Normalize(&in, ingest.Options{DefaultService: svc, MaxFuture: c.cfg.MaxFuture, Now: c.now})
	if err != nil {
		if ingest.IsRefused(err) {
			return permanentError{err}
		}
		return err
	}
	_, _, err = c.st.Insert(ctx, e)
	return err
}

func (c *Consumer) ack(ctx context.Context, id string) {
	if err := c.rdb.XAck(ctx, c.cfg.Stream, c.cfg.Group, id).Err(); err != nil {
		c.log.Warn("ack audit stream entry", zap.String("id", id), zap.Error(err))
	}
}

// dead copies an entry to the dead stream, with the reason, and acknowledges it.
func (c *Consumer) dead(ctx context.Context, m redis.XMessage, reason string) {
	vals := map[string]any{"reason": reason, "source_id": m.ID}
	for k, v := range m.Values {
		vals[k] = v
	}
	if err := c.rdb.XAdd(ctx, &redis.XAddArgs{Stream: c.cfg.Dead, MaxLen: 100000, Approx: true, Values: vals}).Err(); err != nil {
		c.log.Error("copy audit entry to the dead stream: left pending", zap.String("id", m.ID), zap.Error(err))
		return
	}
	c.log.Warn("audit stream entry moved to the dead stream", zap.String("id", m.ID), zap.String("reason", reason))
	c.ack(ctx, m.ID)
	if c.OnDead != nil {
		c.OnDead(1)
	}
}

// Trim bounds the stream: entries every group has handled are dropped beyond MaxLen.
func (c *Consumer) Trim(ctx context.Context) error {
	if c.cfg.MaxLen <= 0 {
		return nil
	}
	return c.rdb.XTrimMaxLenApprox(ctx, c.cfg.Stream, c.cfg.MaxLen, 0).Err()
}

// Lag is the number of entries not yet read (metrics).
func (c *Consumer) Lag(ctx context.Context) (int64, error) {
	gs, err := c.rdb.XInfoGroups(ctx, c.cfg.Stream).Result()
	if err != nil {
		return 0, err
	}
	for _, g := range gs {
		if g.Name == c.cfg.Group {
			return g.Lag + g.Pending, nil
		}
	}
	return 0, nil
}
