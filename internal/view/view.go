// Package view decides how much of a stored event a reader sees. The same rule serves the list calls and the
// exports, so a PDF never shows more than the screen does.
package view

import "github.com/huponx/audit/internal/store"

// Level is who is looking.
type Level int

const (
	// Full: an administrator (audit:event:read or audit:event:export): everything.
	Full Level = iota + 1
	// Workspace: the owner or an admin of a workspace: no ip and no device, and no metadata of the security events
	// of a user (visibility self) that happen to carry the workspace.
	Workspace
	// Self: the user looking at their own security events: their ip and device, no metadata, no chain data.
	Self
)

// Apply returns the event as the level may see it.
func Apply(e store.Event, l Level) store.Event {
	switch l {
	case Full:
		return e
	case Workspace:
		e.IP, e.UserAgent = "", ""
		if e.Visibility == store.VisSelf {
			e.Metadata = "{}"
		}
		e.PrevHash, e.Hash, e.IdempotencyKey = "", "", ""
	default: // Self, and anything unknown: the least
		e.Metadata = "{}"
		e.PrevHash, e.Hash, e.IdempotencyKey, e.ActorRef = "", "", "", ""
	}
	return e
}
