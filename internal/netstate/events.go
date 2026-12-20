package netstate

import (
	"context"
	"time"
)

// EventKind identifies the kernel/system event category observed by Watcher.
type EventKind string

const (
	EventLink     EventKind = "link"
	EventAddr     EventKind = "addr"
	EventRoute    EventKind = "route"
	EventFirewall EventKind = "firewall"
	EventSignal   EventKind = "signal"
	EventTimer    EventKind = "timer"
)

// Event represents a state-change notification that may require control-plane reconciliation.
type Event struct {
	Kind      EventKind
	Urgent    bool
	Detail    string
	Timestamp time.Time
}

// Watcher streams kernel network and firewall change events until ctx is canceled.
type Watcher interface {
	Watch(ctx context.Context) (<-chan Event, error)
}
