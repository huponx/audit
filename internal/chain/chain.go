// Package chain is the hash chain of the audit log: every event carries the SHA-256 of its own content and of the
// hash of the event before it in its shard, so an event that is changed or removed later breaks the chain from
// that point on. Personal data (the user id, the ip, the device) is not part of the hash, so the anonymization of a
// deleted user leaves the chain valid; the user id counts through actor_ref, a keyed pseudonym.
package chain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash/fnv"
	"time"
)

// Shards is the number of independent chains. Writers of different shards do not wait for each other.
const Shards = 16

// Event is the part of an audit event that the hash covers.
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
	ActorRef       string
	ClientID       string
	WorkspaceID    string
	TargetType     string
	TargetID       string
	RequestID      string
	Metadata       string
	IdempotencyKey string
	Shard          int
	Seq            int64
}

// canonical is the exact byte sequence that is hashed: a struct, so the field order is fixed.
type canonical struct {
	ID             string `json:"id"`
	OccurredAt     string `json:"occurred_at"`
	ReceivedAt     string `json:"received_at"`
	Service        string `json:"service"`
	Category       string `json:"category"`
	Action         string `json:"action"`
	Severity       int    `json:"severity"`
	Visibility     int    `json:"visibility"`
	Result         int    `json:"result"`
	ActorType      int    `json:"actor_type"`
	ActorRef       string `json:"actor_ref"`
	ClientID       string `json:"client_id"`
	WorkspaceID    string `json:"workspace_id"`
	TargetType     string `json:"target_type"`
	TargetID       string `json:"target_id"`
	RequestID      string `json:"request_id"`
	Metadata       string `json:"metadata"`
	IdempotencyKey string `json:"idempotency_key"`
	Shard          int    `json:"shard"`
	Seq            int64  `json:"seq"`
}

// stamp is a time as PostgreSQL stores it (microseconds, UTC), so the hash computed before the insert equals the one
// computed from the row later.
func stamp(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}

// Canonical returns the bytes of an event that are hashed.
func Canonical(e Event) []byte {
	b, _ := json.Marshal(canonical{
		ID: e.ID, OccurredAt: stamp(e.OccurredAt), ReceivedAt: stamp(e.ReceivedAt), Service: e.Service,
		Category: e.Category, Action: e.Action, Severity: e.Severity, Visibility: e.Visibility, Result: e.Result,
		ActorType: e.ActorType, ActorRef: e.ActorRef, ClientID: e.ClientID, WorkspaceID: e.WorkspaceID,
		TargetType: e.TargetType, TargetID: e.TargetID, RequestID: e.RequestID, Metadata: e.Metadata,
		IdempotencyKey: e.IdempotencyKey, Shard: e.Shard, Seq: e.Seq,
	})
	return b
}

// Hash is the hash of an event after the event whose hash is prev ("" for the first of a shard).
func Hash(e Event, prev string) string {
	h := sha256.New()
	h.Write(Canonical(e))
	h.Write([]byte{0})
	h.Write([]byte(prev))
	return hex.EncodeToString(h.Sum(nil))
}

// ShardOf spreads events over the chains: by workspace when there is one, else by actor, so the events of one
// workspace stay together and a busy workspace does not block the others.
func ShardOf(workspaceID, actorRef string) int {
	key := workspaceID
	if key == "" {
		key = actorRef
	}
	h := fnv.New32a()
	h.Write([]byte(key))
	return int(h.Sum32() % Shards)
}

// ActorRef is the keyed pseudonym of a user id ("" for no user).
func ActorRef(key []byte, actorID string) string {
	if actorID == "" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(actorID))
	return hex.EncodeToString(m.Sum(nil))
}

// Problem describes where a chain is broken.
type Problem struct {
	EventID string
	Reason  string
}

// Row is an event as stored, with the fields of the chain.
type Row struct {
	Event
	ActorID  string // empty after anonymization
	PrevHash string
	Hash     string
}

// Check verifies one row against the hash of the row before it (prev) and returns "" when it is right, else the
// reason. keys check that actor_id still belongs to actor_ref: the current key first, then the previous ones (the
// events recorded before a key rotation carry a pseudonym made with the key of their time).
func Check(r Row, prev string, keys ...[]byte) string {
	if r.PrevHash != prev {
		return "prev_hash does not match the event before it"
	}
	if r.ActorID != "" && !refMatches(r, keys) {
		return "actor_id does not match actor_ref"
	}
	if Hash(r.Event, r.PrevHash) != r.Hash {
		return "the content does not match the hash"
	}
	return ""
}

func refMatches(r Row, keys [][]byte) bool {
	for _, k := range keys {
		if hmac.Equal([]byte(ActorRef(k, r.ActorID)), []byte(r.ActorRef)) {
			return true
		}
	}
	return false
}
