package chain

import (
	"testing"
	"time"
)

func sample() Event {
	return Event{
		ID: "e1", OccurredAt: time.Date(2026, 12, 5, 1, 2, 3, 123456789, time.UTC), ReceivedAt: time.Date(2026, 12, 5, 1, 2, 4, 0, time.UTC),
		Service: "billing", Category: "billing", Action: "billing.payment_voided", Severity: 3, Visibility: 2, Result: 1, ActorType: 1,
		ActorRef: "ref", WorkspaceID: "w1", TargetType: "payment", TargetID: "p1", Metadata: `{"amount":10}`, Shard: 3, Seq: 7,
	}
}

func TestHashIsStableAndDependsOnEveryField(t *testing.T) {
	e := sample()
	h := Hash(e, "prev")
	if h != Hash(e, "prev") {
		t.Fatal("hash is not stable")
	}
	if h == Hash(e, "other") {
		t.Fatal("prev_hash does not change the hash")
	}
	mut := []func(*Event){
		func(x *Event) { x.ID = "e2" },
		func(x *Event) { x.OccurredAt = x.OccurredAt.Add(time.Second) },
		func(x *Event) { x.Action = "billing.payment_recorded" },
		func(x *Event) { x.Severity = 1 },
		func(x *Event) { x.Visibility = 1 },
		func(x *Event) { x.Result = 2 },
		func(x *Event) { x.ActorRef = "x" },
		func(x *Event) { x.WorkspaceID = "w2" },
		func(x *Event) { x.TargetID = "p2" },
		func(x *Event) { x.Metadata = `{"amount":11}` },
		func(x *Event) { x.Seq = 8 },
	}
	for i, m := range mut {
		c := sample()
		m(&c)
		if Hash(c, "prev") == h {
			t.Errorf("mutation %d does not change the hash", i)
		}
	}
}

func TestHashTruncatesTimeLikePostgres(t *testing.T) {
	a, b := sample(), sample()
	b.OccurredAt = a.OccurredAt.Truncate(time.Microsecond)
	if Hash(a, "") != Hash(b, "") {
		t.Fatal("sub-microsecond digits must not change the hash")
	}
}

func TestShardOf(t *testing.T) {
	if ShardOf("w1", "a") != ShardOf("w1", "b") {
		t.Fatal("events of a workspace must share a shard")
	}
	for _, k := range []string{"a", "b", "c", "d", "e", "f"} {
		if s := ShardOf("", k); s < 0 || s >= Shards {
			t.Fatalf("shard %d out of range", s)
		}
	}
}

func TestActorRef(t *testing.T) {
	k := []byte("key")
	if ActorRef(k, "") != "" {
		t.Fatal("no user, no ref")
	}
	if ActorRef(k, "u1") == ActorRef(k, "u2") || ActorRef(k, "u1") != ActorRef(k, "u1") {
		t.Fatal("ref must be stable and distinct")
	}
	if ActorRef(k, "u1") == ActorRef([]byte("other"), "u1") {
		t.Fatal("ref depends on the key")
	}
}

func TestCheck(t *testing.T) {
	key := []byte("key")
	e := sample()
	e.ActorRef = ActorRef(key, "u1")
	r := Row{Event: e, ActorID: "u1", PrevHash: "p"}
	r.Hash = Hash(e, "p")
	if got := Check(r, "p", key); got != "" {
		t.Fatalf("valid row rejected: %s", got)
	}
	if Check(r, "q", key) == "" {
		t.Fatal("wrong prev accepted")
	}
	tampered := r
	tampered.Metadata = `{"amount":1}`
	if Check(tampered, "p", key) == "" {
		t.Fatal("tampered content accepted")
	}
	swapped := r
	swapped.ActorID = "u2"
	if Check(swapped, "p", key) == "" {
		t.Fatal("changed actor_id accepted")
	}
	anon := r
	anon.ActorID = ""
	if got := Check(anon, "p", key); got != "" {
		t.Fatalf("an anonymized row must stay valid: %s", got)
	}
}

func TestCheckAcceptsThePreviousKeyAfterARotation(t *testing.T) {
	oldKey, newKey := []byte("old-key-0123456789"), []byte("new-key-0123456789")
	e := sample()
	e.ActorRef = ActorRef(oldKey, "u1")
	r := Row{Event: e, ActorID: "u1", PrevHash: "p", Hash: Hash(e, "p")}
	if got := Check(r, "p", newKey); got == "" {
		t.Fatal("an event made with the old key verified with the new key alone")
	}
	if got := Check(r, "p", newKey, oldKey); got != "" {
		t.Fatalf("event of before the rotation does not verify with the old key listed: %s", got)
	}
	// an anonymized event has no actor_id: no key is needed
	r.ActorID = ""
	if got := Check(r, "p", newKey); got != "" {
		t.Fatalf("anonymized event: %s", got)
	}
	// a wrong user id still fails with every key
	r.ActorID = "u2"
	if got := Check(r, "p", newKey, oldKey); got == "" {
		t.Fatal("actor_id of another user matched")
	}
}
