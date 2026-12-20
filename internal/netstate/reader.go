package netstate

import (
	"context"
	"net/netip"
)

// ReadOptions hints which LAN interface and subnet to scope neighbor/conntrack aggregation to.
type ReadOptions struct {
	LanIf     string
	LanPrefix netip.Prefix
}

// Reader observes kernel network state without modifying system configuration.
type Reader interface {
	Read(ctx context.Context, opts ReadOptions) (Snapshot, error)
}
