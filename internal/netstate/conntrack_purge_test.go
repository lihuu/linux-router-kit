package netstate

import (
	"net/netip"
	"testing"
)

func TestShouldPurgeInboundWANFlow(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.2.0/24")
	cases := []struct {
		name      string
		src, dst  string
		keepTS    bool
		wantPurge bool
	}{
		{"wan_to_router", "203.0.113.9", "198.51.100.1", true, true},
		{"wan_to_lan", "203.0.113.9", "192.168.2.10", true, true},
		{"lan_outbound", "192.168.2.10", "1.1.1.1", true, false},
		{"loopback", "127.0.0.1", "127.0.0.1", true, false},
		{"tailscale_preserved", "100.64.1.2", "192.168.2.1", true, false},
		{"tailscale_purged_when_disabled", "100.64.1.2", "192.168.2.1", false, true},
	}
	for _, tc := range cases {
		got := ShouldPurgeInboundWANFlow(netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst), lan, tc.keepTS)
		if got != tc.wantPurge {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.wantPurge)
		}
	}
}
