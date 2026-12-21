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

func TestShouldPurgeInboundWANFlowV6(t *testing.T) {
	lanPrefixes := []netip.Prefix{
		netip.MustParsePrefix("2001:db8:2::/64"),
		netip.MustParsePrefix("fd12:3456:789a::/64"),
	}

	cases := []struct {
		name      string
		src, dst  netip.Addr
		prefixes  []netip.Prefix
		wantPurge bool
	}{
		{
			name:      "lan_gua_outbound_preserved",
			src:       netip.MustParseAddr("2001:db8:2::100"),
			dst:       netip.MustParseAddr("2606:4700:4700::1111"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "lan_ula_outbound_preserved",
			src:       netip.MustParseAddr("fd12:3456:789a::42"),
			dst:       netip.MustParseAddr("2606:4700:4700::1111"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "wan_gua_to_lan_purged",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: true,
		},
		{
			name:      "wan_gua_to_router_wan_purged",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("2001:db8:1::2"),
			prefixes:  lanPrefixes,
			wantPurge: true,
		},
		{
			name:      "empty_lan_prefixes_purges_external_gua",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  nil,
			wantPurge: true,
		},
		{
			name:      "invalid_prefix_entry_ignored",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  []netip.Prefix{{}, netip.MustParsePrefix("2001:db8:2::/64")},
			wantPurge: true,
		},
		{
			name:      "link_local_src_skipped",
			src:       netip.MustParseAddr("fe80::1"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "link_local_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("fe80::2"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "loopback_src_skipped",
			src:       netip.MustParseAddr("::1"),
			dst:       netip.MustParseAddr("::1"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "loopback_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("::1"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "unspecified_src_skipped",
			src:       netip.MustParseAddr("::"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "unspecified_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("::"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "multicast_src_skipped",
			src:       netip.MustParseAddr("ff02::1"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "multicast_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("ff02::1:2"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "ipv4_src_skipped",
			src:       netip.MustParseAddr("203.0.113.9"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "ipv4_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("192.168.2.10"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "ipv4_mapped_v6_src_skipped",
			src:       netip.MustParseAddr("::ffff:203.0.113.9"),
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "ipv4_mapped_v6_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.MustParseAddr("::ffff:192.168.2.10"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "invalid_src_skipped",
			src:       netip.Addr{},
			dst:       netip.MustParseAddr("2001:db8:2::100"),
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
		{
			name:      "invalid_dst_skipped",
			src:       netip.MustParseAddr("2606:4700:4700::1111"),
			dst:       netip.Addr{},
			prefixes:  lanPrefixes,
			wantPurge: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ShouldPurgeInboundWANFlowV6(tc.src, tc.dst, tc.prefixes)
			if got != tc.wantPurge {
				t.Errorf("ShouldPurgeInboundWANFlowV6(%v, %v, %v) = %v, want %v", tc.src, tc.dst, tc.prefixes, got, tc.wantPurge)
			}
		})
	}
}
