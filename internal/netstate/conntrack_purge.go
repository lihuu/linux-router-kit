package netstate

import "net/netip"

var tailscaleCGNAT = netip.MustParsePrefix("100.64.0.0/10")

// ShouldPurgeInboundWANFlow reports whether an IPv4 conntrack flow should be
// deleted when restoring the WAN firewall after runtime tampering/loss.
// Any flow initiated from outside the LAN (and outside loopback, plus optionally
// Tailscale CGNAT when Tailscale management is active) is severed so connections
// that slipped through a firewall gap cannot stay alive via ct state established.
func ShouldPurgeInboundWANFlow(src, dst netip.Addr, lanPrefix netip.Prefix, preserveTailscale bool) bool {
	if !src.Is4() || src.IsLoopback() || src.IsUnspecified() {
		return false
	}
	if lanPrefix.IsValid() && lanPrefix.Contains(src) {
		return false
	}
	if preserveTailscale && tailscaleCGNAT.Contains(src) {
		return false
	}
	return true
}

// ShouldPurgeInboundWANFlowV6 reports whether an IPv6 conntrack flow should be
// deleted when restoring the WAN firewall after runtime tampering/loss.
// Flows initiated from any LAN IPv6 prefix (as well as loopback, unspecified,
// link-local unicast, and multicast traffic) are preserved; WAN-originated
// inbound IPv6 flows are purged so connections that slipped through a firewall
// gap cannot stay alive via ct state established.
func ShouldPurgeInboundWANFlowV6(src, dst netip.Addr, lanPrefixes []netip.Prefix) bool {
	if !src.IsValid() || !dst.IsValid() || !src.Is6() || !dst.Is6() || src.Is4In6() || dst.Is4In6() {
		return false
	}
	if src.IsLoopback() || dst.IsLoopback() ||
		src.IsUnspecified() || dst.IsUnspecified() ||
		src.IsLinkLocalUnicast() || dst.IsLinkLocalUnicast() ||
		src.IsMulticast() || dst.IsMulticast() {
		return false
	}
	for _, pfx := range lanPrefixes {
		if pfx.IsValid() && pfx.Contains(src) {
			return false
		}
	}
	return true
}
