package stream

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/huponx/audit/internal/store"
	"github.com/redis/go-redis/v9"
	"google.golang.org/protobuf/encoding/protojson"

	auditv1 "github.com/huponx/protogen/go/audit/v1"
)

type fakeStore struct {
	mu   sync.Mutex
	got  []store.NewEvent
	fail error
}

func (f *fakeStore) Insert(_ context.Context, e store.NewEvent) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return "", false, f.fail
	}
	f.got = append(f.got, e)
	return uuid.NewString(), false, nil
}

func setup(t *testing.T, fs *fakeStore, maxDeliveries int) (*Consumer, *redis.Client) {
	t.Helper()
	url := os.Getenv("AUDIT_TEST_REDIS_URL")
	if url == "" {
		t.Skip("AUDIT_TEST_REDIS_URL is not set")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	name := "audit-test-" + uuid.NewString()
	c := New(rdb, fs, Config{Stream: name, Dead: name + ":dead", Group: "g", Name: "c1", Batch: 10, MaxDeliveries: maxDeliveries, ClaimIdle: time.Millisecond, MaxFuture: time.Minute}, nil)
	t.Cleanup(func() { rdb.Del(context.Background(), name, name+":dead") })
	if err := c.EnsureGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c, rdb
}

func add(t *testing.T, c *Consumer, rdb *redis.Client, in *auditv1.EventInput, svc string) {
	t.Helper()
	b, err := protojson.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := rdb.XAdd(context.Background(), &redis.XAddArgs{Stream: c.cfg.Stream, Values: map[string]any{Field: string(b), ServiceField: svc}}).Err(); err != nil {
		t.Fatal(err)
	}
}

func valid() *auditv1.EventInput {
	return &auditv1.EventInput{Category: "billing", Action: "billing.plan_changed", Actor: &auditv1.Actor{Id: uuid.NewString()}}
}

func pending(t *testing.T, c *Consumer, rdb *redis.Client) int64 {
	t.Helper()
	p, err := rdb.XPending(context.Background(), c.cfg.Stream, c.cfg.Group).Result()
	if err != nil {
		t.Fatal(err)
	}
	return p.Count
}

func TestStoresAndAcknowledges(t *testing.T) {
	fs := &fakeStore{}
	c, rdb := setup(t, fs, 3)
	add(t, c, rdb, valid(), "billing")
	n, err := c.Once(context.Background(), 100*time.Millisecond)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(fs.got) != 1 || fs.got[0].Service != "billing" || pending(t, c, rdb) != 0 {
		t.Fatalf("got %+v pending %d", fs.got, pending(t, c, rdb))
	}
}

func TestUnusableEntryGoesToTheDeadStream(t *testing.T) {
	fs := &fakeStore{}
	c, rdb := setup(t, fs, 3)
	add(t, c, rdb, &auditv1.EventInput{Category: "Bad Category!", Action: "x"}, "billing")
	if err := rdb.XAdd(context.Background(), &redis.XAddArgs{Stream: c.cfg.Stream, Values: map[string]any{Field: "{not json"}}).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Once(context.Background(), 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	dead, _ := rdb.XLen(context.Background(), c.cfg.Dead).Result()
	if dead != 2 || len(fs.got) != 0 || pending(t, c, rdb) != 0 {
		t.Fatalf("dead=%d stored=%d pending=%d", dead, len(fs.got), pending(t, c, rdb))
	}
}

func TestTransientFailureIsRetriedThenDead(t *testing.T) {
	fs := &fakeStore{fail: errors.New("db down")}
	c, rdb := setup(t, fs, 2)
	add(t, c, rdb, valid(), "billing")
	ctx := context.Background()
	if _, err := c.Once(ctx, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if pending(t, c, rdb) != 1 {
		t.Fatal("the entry must stay pending")
	}
	time.Sleep(5 * time.Millisecond)
	// the database comes back before the limit: it is stored
	fs.mu.Lock()
	fs.fail = nil
	fs.mu.Unlock()
	if _, err := c.Once(ctx, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(fs.got) != 1 || pending(t, c, rdb) != 0 {
		t.Fatalf("stored=%d pending=%d", len(fs.got), pending(t, c, rdb))
	}

	// and when it does not, the entry ends up dead after MaxDeliveries
	fs.mu.Lock()
	fs.fail = errors.New("db down")
	fs.mu.Unlock()
	add(t, c, rdb, valid(), "billing")
	for i := 0; i < 4; i++ {
		_, _ = c.Once(ctx, 20*time.Millisecond)
		time.Sleep(5 * time.Millisecond)
	}
	dead, _ := rdb.XLen(ctx, c.cfg.Dead).Result()
	if dead != 1 || pending(t, c, rdb) != 0 {
		t.Fatalf("dead=%d pending=%d", dead, pending(t, c, rdb))
	}
}
