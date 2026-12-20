//go:build linux

package netstate

import (
	"net/netip"

	"github.com/vishvananda/netlink"
)

type inboundWANFilter struct {
	lanPrefix         netip.Prefix
	preserveTailscale bool
}

func (f inboundWANFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow == nil {
		return false
	}
	var src, dst netip.Addr
	if ip4 := flow.Forward.SrcIP.To4(); ip4 != nil {
		src, _ = netip.AddrFromSlice(ip4)
	}
	if ip4 := flow.Forward.DstIP.To4(); ip4 != nil {
		dst, _ = netip.AddrFromSlice(ip4)
	}
	return ShouldPurgeInboundWANFlow(src, dst, f.lanPrefix, f.preserveTailscale)
}

// PurgeInboundWANConntrack deletes IPv4 conntrack entries originated outside the LAN
// (and optionally outside Tailscale CGNAT) when restoring a lost firewall guard.
func PurgeInboundWANConntrack(lanPrefix netip.Prefix, preserveTailscale bool) (uint, error) {
	return netlink.ConntrackDeleteFilters(
		netlink.ConntrackTable,
		netlink.FAMILY_V4,
		inboundWANFilter{lanPrefix: lanPrefix, preserveTailscale: preserveTailscale},
	)
}
