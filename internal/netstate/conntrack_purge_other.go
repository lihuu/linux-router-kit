//go:build !linux

package netstate

import "net/netip"

// PurgeInboundWANConntrack is a no-op stub on non-Linux hosts.
func PurgeInboundWANConntrack(_ netip.Prefix, _ bool) (uint, error) {
	return 0, nil
}

// PurgeInboundWANConntrackV6 is a no-op stub on non-Linux hosts.
func PurgeInboundWANConntrackV6(_ []netip.Prefix) (uint, error) {
	return 0, nil
}
