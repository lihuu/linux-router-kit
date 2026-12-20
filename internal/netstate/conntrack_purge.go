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
