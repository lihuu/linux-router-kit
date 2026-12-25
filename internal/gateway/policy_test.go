package gateway

import (
	"linux-router-kit/internal/router"
	"strings"
	"testing"
)

func TestPolicies(t *testing.T) {
	p := Plan{LinkOnly: true, Config: router.Config{WAN: router.WAN{Interface: "eth0", Mode: "dhcp"}, LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "10.77.0.1/24", DHCPStart: "10.77.0.20", DHCPEnd: "10.77.0.200", Management: []router.Service{{Protocol: "tcp", Port: 22}}}}}
	for _, only := range []bool{true, false} {
		p.LinkOnly = only
		r := p.rules()
		if strings.Count(r, "policy drop") != 2 || strings.Contains(r, "flush ruleset") || strings.Contains(r, "masquerade") == only || strings.Count(r, "meta nfproto ipv6 counter drop") != 2 {
			t.Fatal(r)
		}
		for _, line := range strings.Split(r, "\n") {
			if strings.Contains(line, "dport 22") && !strings.Contains(line, "iifname \"eth1\"") {
				t.Fatal(line)
			}
		}
		if strings.Contains(r, "tailscale0") {
			t.Fatal(r)
		}
		if !strings.Contains(p.dns(), "interface=eth1\n") || !strings.Contains(p.dns(), "except-interface=lo") {
			t.Fatal(p.dns())
		}
	}
	p.Config.LAN.TailscaleManagement = true
	r := p.rules()
	if !strings.Contains(r, `iifname "tailscale0" ip saddr 100.64.0.0/10 tcp dport 22 counter accept`) {
		t.Fatal(r)
	}
	for _, line := range strings.Split(r, "\n") {
		if strings.Contains(line, "dport 22") && !strings.Contains(line, `iifname "eth1"`) && !strings.Contains(line, `iifname "tailscale0"`) {
			t.Fatal(line)
		}
	}
}

func TestIsTailscaleOnlyFirewall(t *testing.T) {
	tables := "table ip filter\ntable ip nat\ntable ip6 filter\ntable ip6 nat\ntable ip mangle\ntable ip6 mangle\n"
	rules := `table ip filter {
	chain ts-input {
		iifname "tailscale0" counter accept
	}
	chain INPUT {
		type filter hook input priority filter; policy accept;
		counter jump ts-input
	}
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
		counter jump ts-forward
	}
}
table ip nat {
	chain ts-postrouting {
		meta mark & 0x00ff0000 == 0x00040000 counter masquerade
	}
	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		counter jump ts-postrouting
	}
}
table ip mangle {
	chain PREROUTING {
		type filter hook prerouting priority mangle; policy accept;
		ct state related,established ct mark and 0xff0000 != 0x0 counter meta mark set ct mark and 0xff0000
	}
}`
	if !isTailscaleOnlyFirewall(tables, rules) {
		t.Fatal("expected valid tailscale-only ruleset")
	}
	if isTailscaleOnlyFirewall(tables+"table inet lrk\n", rules) {
		t.Fatal("expected rejection of extra table")
	}
	if isTailscaleOnlyFirewall(tables, strings.Replace(rules, "jump ts-input", "tcp dport 22 accept", 1)) {
		t.Fatal("expected rejection of custom INPUT rule")
	}
}

func TestStaticLeasesAndCustomDAE(t *testing.T) {
	p := Plan{
		CustomDAE: customDAEFile,
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:   []string{"enp2s0", "enp3s0"},
				AddressCIDR:  "192.168.2.1/24",
				DHCPStart:    "192.168.2.100",
				DHCPEnd:      "192.168.2.199",
				StaticLeases: []router.StaticLease{{MAC: "02:00:00:00:00:03", IP: "192.168.2.3", Name: "workstation"}},
			},
		},
	}
	dns := p.dns()
	if !strings.Contains(dns, "dhcp-host=02:00:00:00:00:03,192.168.2.3,workstation\n") || !strings.Contains(dns, "server=127.0.0.1#15353\n") || !strings.Contains(dns, "cache-size=0\n") {
		t.Fatal(dns)
	}
	rules := p.rules()
	if !strings.Contains(rules, "th dport 53 counter drop") || strings.Contains(rules, "ip daddr != {") || !strings.Contains(rules, "masquerade") {
		t.Fatal(rules)
	}
	if p.verifyProxy(true) != nil || p.verifyProxy(false) == nil {
		t.Fatal("verifyProxy failed for CustomDAE")
	}
}

func TestStaticRouteForwardRules(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			Routes: []router.StaticRoute{
				{To: "192.168.50.0/24", Via: "192.168.2.50", Scope: "lan"},
				{To: "172.20.0.0/16", Via: "192.168.31.1", Scope: "wan"},
			},
		},
	}
	rules := p.rules()
	if !strings.Contains(rules, `iifname "br-lan" oifname "br-lan" ip saddr 192.168.2.0/24 ip daddr 192.168.50.0/24 counter accept`) {
		t.Fatal(rules)
	}
	if !strings.Contains(rules, `iifname "br-lan" oifname "br-lan" ip saddr 192.168.50.0/24 ip daddr 192.168.2.0/24 ct state established,related counter accept`) {
		t.Fatal(rules)
	}
	if strings.Contains(rules, "172.20.0.0/16") {
		t.Fatalf("WAN static route should not emit br-lan hairpin rule:\n%s", rules)
	}
	if !strings.Contains(rules, "set client_up") || !strings.Contains(rules, "update @client_down { ip daddr counter }") {
		t.Fatalf("missing per-client accounting sets/chains:\n%s", rules)
	}
	p.LinkOnly = true
	if strings.Contains(p.rules(), "client_up") {
		t.Fatalf("LinkOnly should not emit client traffic accounting")
	}
}
func TestPortForwardRules(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			PortForwards: []router.PortForward{
				{Name: "web", Protocol: "tcp", ExternalPort: 8088, InternalIP: "192.168.2.50", InternalPort: 8080},
				{Name: "game", Protocol: "both", ExternalPort: 9099, InternalIP: "192.168.2.51"},
				{Name: "paused", Protocol: "udp", ExternalPort: 7777, InternalIP: "192.168.2.52", Disabled: true},
			},
		},
	}
	rules := p.rules()
	for _, want := range []string{
		"chain prerouting_nat {",
		"type nat hook prerouting priority dstnat; policy accept;",
		`iifname "enp1s0" tcp dport 8088 counter dnat ip to 192.168.2.50:8080`,
		`iifname "enp1s0" oifname "enp2s0" ip daddr 192.168.2.50 tcp dport 8080 ct state new counter accept`,
		`iifname "enp1s0" tcp dport 9099 counter dnat ip to 192.168.2.51:9099`,
		`iifname "enp1s0" udp dport 9099 counter dnat ip to 192.168.2.51:9099`,
		`iifname "enp1s0" oifname "enp2s0" ip daddr 192.168.2.51 tcp dport 9099 ct state new counter accept`,
		`iifname "enp1s0" oifname "enp2s0" ip daddr 192.168.2.51 udp dport 9099 ct state new counter accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing rule %q in:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "7777") || strings.Contains(rules, "192.168.2.52") {
		t.Fatalf("disabled port forward must not emit rules:\n%s", rules)
	}
	p.LinkOnly = true
	if r := p.rules(); strings.Contains(r, "prerouting_nat") || strings.Contains(r, "8088") {
		t.Fatalf("LinkOnly should not emit DNAT rules:\n%s", r)
	}
}
func TestTailscalePolicyRules(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:          []string{"enp2s0"},
				AddressCIDR:         "192.168.2.1/24",
				DHCPStart:           "192.168.2.100",
				DHCPEnd:             "192.168.2.199",
				Management:          []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
				TailscaleManagement: true,
			},
			Routes: []router.StaticRoute{
				{To: "172.20.0.0/16", Via: "192.168.31.1", Scope: "wan"},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:         true,
				AllowWANDirect:  true,
				AdvertiseLAN:    true,
				AdvertiseRoutes: []string{"192.168.2.0/24", "192.168.50.0/24", "172.20.0.0/16"},
				ExitNode:        true,
			},
		},
	}
	rules := p.rules()
	for _, want := range []string{
		`iifname "enp1s0" udp dport 41641 counter accept`,
		`iifname "tailscale0" ip saddr 100.64.0.0/10 tcp dport 8443 counter accept`,
		`iifname "tailscale0" oifname "enp2s0" ip saddr 100.64.0.0/10 ip daddr 192.168.2.0/24 counter accept`,
		`iifname "enp2s0" oifname "tailscale0" ip saddr 192.168.2.0/24 ip daddr 100.64.0.0/10 counter accept`,
		`iifname "tailscale0" oifname "enp2s0" ip saddr 100.64.0.0/10 ip daddr 192.168.50.0/24 counter accept`,
		`iifname "tailscale0" oifname "enp1s0" ip saddr 100.64.0.0/10 ip daddr 172.20.0.0/16 counter accept`,
		`iifname "tailscale0" oifname "enp1s0" ip saddr 100.64.0.0/10 ip daddr != 192.168.2.0/24 counter accept`,
		`oifname "enp1s0" ip saddr 100.64.0.0/10 counter masquerade`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing rule %q in:\n%s", want, rules)
		}
	}
	if count := strings.Count(rules, `ip daddr 192.168.2.0/24 counter accept`); count != 1 {
		t.Fatalf("expected deduplicated LAN subnet rule, got count=%d in:\n%s", count, rules)
	}

	p.Config.Tailscale.Enabled = false
	p.Config.LAN.TailscaleManagement = false
	reclaimed := p.rules()
	for _, forbidden := range []string{"41641", "tailscale0", "100.64.0.0/10"} {
		if strings.Contains(reclaimed, forbidden) {
			t.Fatalf("disabled Tailscale must reclaim %q:\n%s", forbidden, reclaimed)
		}
	}
}

func TestPPPoEPolicyRulesAndMSS(t *testing.T) {
	p := Plan{
		Proxy: &Policy{
			Direct:        []string{"223.5.5.5"},
			Forced:        []string{"1.1.1.1"},
			DirectDNS:     "223.5.5.5",
			ProtectedDNS:  "1.1.1.1",
			DirectDomains: []string{"example.cn"},
		},
		Config: router.Config{
			WAN: router.WAN{
				Interface: "enp1s0",
				Mode:      "pppoe",
				PPPoE:     &router.PPPoEConfig{Username: "u@isp", MTU: 1492},
			},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0", "enp3s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
				Management:  []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
			},
			PortForwards: []router.PortForward{
				{Name: "web", Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.50"},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:        true,
				AllowWANDirect: true,
				ExitNode:       true,
			},
		},
	}

	if p.wanPhysical() != "enp1s0" || p.wanL3() != "ppp-wan" {
		t.Fatalf("unexpected interfaces phys=%q l3=%q", p.wanPhysical(), p.wanL3())
	}

	rules := p.rules()
	if strings.Contains(rules, "enp1s0") {
		t.Fatalf("PPPoE L3 rules must bind ppp-wan, not physical NIC enp1s0:\n%s", rules)
	}
	if strings.Contains(rules, "udp sport 67 udp dport 68") {
		t.Fatalf("PPPoE mode must not open DHCP client port 68:\n%s", rules)
	}
	for _, want := range []string{
		`iifname "ppp-wan" udp dport 41641 counter accept`,
		`oifname "ppp-wan" tcp flags & (syn | rst) == syn tcp option maxseg size > 1452 tcp option maxseg size set 1452 counter`,
		`iifname "ppp-wan" tcp flags & (syn | rst) == syn tcp option maxseg size > 1452 tcp option maxseg size set 1452 counter`,
		`iifname "ppp-wan" oifname "br-lan" ip daddr 192.168.2.0/24 ct state established,related counter accept`,
		`iifname "br-lan" oifname "ppp-wan" ip saddr 192.168.2.0/24 ip daddr != 192.168.2.0/24 counter accept`,
		`iifname "ppp-wan" tcp dport 8080 counter dnat ip to 192.168.2.50:8080`,
		`oifname "ppp-wan" ip saddr 192.168.2.0/24 counter masquerade`,
		`oifname "ppp-wan" ip saddr 100.64.0.0/10 counter masquerade`,
		`oifname "ppp-wan" ip daddr { 1.1.1.1 } counter drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing PPPoE rule %q in:\n%s", want, rules)
		}
	}

	// Custom MTU 1480 -> MSS 1440
	p.Config.WAN.PPPoE.MTU = 1480
	custom := p.rules()
	if !strings.Contains(custom, "tcp option maxseg size > 1440 tcp option maxseg size set 1440") {
		t.Fatalf("expected custom MSS 1440 in:\n%s", custom)
	}
}

func extractChain(rules, name string) string {
	marker := " chain " + name + " {\n"
	idx := strings.Index(rules, marker)
	if idx < 0 {
		return ""
	}
	rest := rules[idx+len(marker):]
	end := strings.Index(rest, "\n }\n")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

func TestSingleStackPreservationWithDisabledIPv6(t *testing.T) {
	base := Plan{
		CustomDAE: customDAEFile,
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0", "enp3s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
				Management:  []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
			},
		},
	}
	withDisabled := base
	withDisabled.Config.IPv6 = &router.IPv6Config{
		Enabled: false,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "slaac"},
	}
	withDisabled.Config.IPv6Rules = []router.IPv6FirewallRule{
		{Name: "web", Protocol: "tcp", MatchMode: "suffix", Target: "::1:2", Port: 443},
	}
	if base.rules() != withDisabled.rules() {
		t.Fatalf("disabled IPv6 changed rules output:\n--- base ---\n%s\n--- disabled ---\n%s", base.rules(), withDisabled.rules())
	}
	if base.dns() != withDisabled.dns() {
		t.Fatalf("disabled IPv6 changed dns output:\n--- base ---\n%s\n--- disabled ---\n%s", base.dns(), withDisabled.dns())
	}
}

func TestDualStackDHCPFirewallAndDNS(t *testing.T) {
	p := Plan{
		CustomDAE: customDAEFile,
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:          []string{"enp2s0", "enp3s0"},
				AddressCIDR:         "192.168.2.1/24",
				DHCPStart:           "192.168.2.100",
				DHCPEnd:             "192.168.2.199",
				Management:          []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
				TailscaleManagement: true,
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
			IPv6Rules: []router.IPv6FirewallRule{
				{Name: "https", Protocol: "tcp", Target: "::0001:00ab", Port: 443},
				{Name: "game", Protocol: "both", MatchMode: "suffix", Target: "::dead:beef", Port: 8000, PortEnd: 8100},
				{Name: "same-end", Protocol: "udp", MatchMode: "address", Target: "2001:0db8:0002::0050", Port: 51820, PortEnd: 51820},
				{Name: "range-addr", Protocol: "tcp", MatchMode: "address", Target: "2001:db8:2::51", Port: 9000, PortEnd: 9010},
				{Name: "paused", Protocol: "tcp", MatchMode: "suffix", Target: "::9999", Port: 7777, Disabled: true},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:        true,
				AllowWANDirect: true,
				AdvertiseLAN:   true,
				ExitNode:       true,
			},
		},
	}

	rules := p.rules()
	inputChain := extractChain(rules, "input")
	forwardChain := extractChain(rules, "forward")

	if strings.Contains(inputChain, "meta nfproto ipv6 counter drop") {
		t.Fatalf("dual-stack input chain must not drop all IPv6:\n%s", inputChain)
	}
	if strings.Contains(forwardChain, "meta nfproto ipv6 counter drop") {
		t.Fatalf("dual-stack forward chain must not drop all IPv6:\n%s", forwardChain)
	}

	for _, want := range []string{
		`icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter accept`,
		`iifname "br-lan" ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld2-listener-report } accept`,
		`iifname "br-lan" icmpv6 type echo-request accept`,
		`iifname "enp1s0" ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept`,
		`iifname "enp1s0" ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`,
		`iifname "br-lan" ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept`,
		`iifname "br-lan" meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 accept`,
		`iifname "enp1s0" udp dport 41641 counter accept`,
	} {
		if !strings.Contains(inputChain, want) {
			t.Fatalf("missing input rule %q in:\n%s", want, inputChain)
		}
	}

	// WAN echo-request and WAN management/DNS must never be opened.
	if strings.Contains(inputChain, `iifname "enp1s0" icmpv6 type echo-request`) {
		t.Fatalf("WAN IPv6 echo-request must stay dropped:\n%s", inputChain)
	}
	for _, line := range strings.Split(inputChain, "\n") {
		if (strings.Contains(line, "dport 8443") || strings.Contains(line, "dport 22") || strings.Contains(line, "dport 53")) && strings.Contains(line, `"enp1s0"`) {
			t.Fatalf("management/DNS must never be exposed on WAN:\n%s", line)
		}
	}

	for _, want := range []string{
		`iifname "br-lan" meta l4proto {tcp, udp} th dport 53 counter drop`,
		`iifname "br-lan" oifname "enp1s0" ip6 saddr { fe80::/10, fc00::/7, ::1/128, ff00::/8 } counter drop`,
		`iifname "br-lan" oifname "enp1s0" meta nfproto ipv6 counter accept`,
		`iifname "enp1s0" oifname "br-lan" meta nfproto ipv6 ct state established,related counter accept`,
		`iifname "enp1s0" oifname "br-lan" icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } ct state established,related counter accept`,
		`iifname "enp1s0" oifname "br-lan" ip6 daddr != { fe80::/10, fc00::/7, ff00::/8 } ip6 daddr & ::ffff:ffff:ffff:ffff == ::1:ab tcp dport 443 ct state new counter accept`,
		`iifname "enp1s0" oifname "br-lan" ip6 daddr != { fe80::/10, fc00::/7, ff00::/8 } ip6 daddr & ::ffff:ffff:ffff:ffff == ::dead:beef tcp dport 8000-8100 ct state new counter accept`,
		`iifname "enp1s0" oifname "br-lan" ip6 daddr != { fe80::/10, fc00::/7, ff00::/8 } ip6 daddr & ::ffff:ffff:ffff:ffff == ::dead:beef udp dport 8000-8100 ct state new counter accept`,
		`iifname "enp1s0" oifname "br-lan" ip6 daddr 2001:db8:2::50 udp dport 51820 ct state new counter accept`,
		`iifname "enp1s0" oifname "br-lan" ip6 daddr 2001:db8:2::51 tcp dport 9000-9010 ct state new counter accept`,
	} {
		if !strings.Contains(forwardChain, want) {
			t.Fatalf("missing forward rule %q in:\n%s", want, forwardChain)
		}
	}

	// Disabled pinhole must be skipped.
	if strings.Contains(forwardChain, "7777") || strings.Contains(forwardChain, "::9999") {
		t.Fatalf("disabled IPv6 pinhole must not emit rules:\n%s", forwardChain)
	}

	// Ordering checks: DNS bypass drop and ULA/LL egress block must precede LAN->WAN IPv6 accept.
	idxDNSDrop := strings.Index(forwardChain, `th dport 53 counter drop`)
	idxSpoofDrop := strings.Index(forwardChain, `ip6 saddr { fe80::/10, fc00::/7, ::1/128, ff00::/8 } counter drop`)
	idxV6Out := strings.Index(forwardChain, `iifname "br-lan" oifname "enp1s0" meta nfproto ipv6 counter accept`)
	if !(idxDNSDrop >= 0 && idxSpoofDrop > idxDNSDrop && idxV6Out > idxSpoofDrop) {
		t.Fatalf("unexpected rule ordering (dns=%d spoof=%d v6out=%d) in:\n%s", idxDNSDrop, idxSpoofDrop, idxV6Out, forwardChain)
	}

	// Tailscale IPv6 forward rules must remain strictly scoped to fd7a:115c:a1e0::/48.
	for _, line := range strings.Split(forwardChain, "\n") {
		if strings.Contains(line, `"tailscale0"`) && (strings.Contains(line, "ip6") || strings.Contains(line, "ipv6")) {
			if !strings.Contains(line, "fd7a:115c:a1e0::/48") {
				t.Fatalf("tailscale0 IPv6 forward rule must be scoped to fd7a:115c:a1e0::/48: %s", line)
			}
		}
	}

	// Tailscale IPv6 management input rules must remain strictly scoped to tailscale0 + fd7a:115c:a1e0::/48.
	for _, want := range []string{
		`iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 icmpv6 type echo-request accept`,
		`iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 tcp dport 22 counter accept`,
		`iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 tcp dport 8443 counter accept`,
	} {
		if !strings.Contains(inputChain, want) {
			t.Fatalf("missing Tailscale IPv6 input rule %q in:\n%s", want, inputChain)
		}
	}

	// NAT66 must never apply to LAN traffic; only Tailscale Exit Node ULA is masqueraded.
	postrouting := extractChain(rules, "postrouting")
	for _, line := range strings.Split(postrouting, "\n") {
		if strings.Contains(line, "ip6") || strings.Contains(line, "ipv6") {
			if !strings.Contains(line, `oifname "enp1s0" ip6 saddr fd7a:115c:a1e0::/48 counter masquerade`) {
				t.Fatalf("unexpected NAT66 rule in postrouting:\n%s", line)
			}
		}
	}
	noExit := p
	tsNoExit := *p.Config.Tailscale
	tsNoExit.ExitNode = false
	noExit.Config.Tailscale = &tsNoExit
	if pr := extractChain(noExit.rules(), "postrouting"); strings.Contains(pr, "ip6") || strings.Contains(pr, "ipv6") {
		t.Fatalf("postrouting without ExitNode must not contain NAT66:\n%s", pr)
	}

	// Dual-stack per-client accounting sets and chains.
	for _, want := range []string{
		"set client_up6 {\n  type ipv6_addr\n  size 1024\n  flags dynamic,timeout\n  timeout 7d\n }",
		"set client_down6 {\n  type ipv6_addr\n  size 1024\n  flags dynamic,timeout\n  timeout 7d\n }",
		`iifname "br-lan" meta nfproto ipv6 ip6 saddr != { fe80::/10, ::/128, ::1/128, ff00::/8 } ip6 daddr != { fe80::/10, ff00::/8 } update @client_up6 { ip6 saddr counter }`,
		`oifname "br-lan" meta nfproto ipv6 ip6 daddr != { fe80::/10, ::/128, ::1/128, ff00::/8 } ip6 saddr != { fe80::/10, ff00::/8 } update @client_down6 { ip6 daddr counter }`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing IPv6 accounting rule %q in:\n%s", want, rules)
		}
	}

	// dnsmasq RA + stateless DHCPv6 + CustomDAE coexistence.
	dns := p.dns()
	for _, want := range []string{
		"no-resolv\n",
		"cache-size=0\n",
		"server=127.0.0.1#15353\n",
		"enable-ra\n",
		"dhcp-range=::,constructor:br-lan,ra-stateless,ra-names,12h\n",
		"dhcp-option=option6:dns-server,[::]\n",
		"ra-param=br-lan,10,600\n",
	} {
		if !strings.Contains(dns, want) {
			t.Fatalf("missing dnsmasq directive %q in:\n%s", want, dns)
		}
	}

	// LinkOnly must suppress DHCPv6, LAN IPv6 DNS, IPv6 forward rules, Pinholes, IPv6 accounting, and dnsmasq RA.
	p.LinkOnly = true
	linkRules := p.rules()
	for _, forbidden := range []string{
		"udp sport 547 udp dport 546",
		"udp sport 546 udp dport 547",
		"th dport 53 accept",
		"udp dport 41641",
		"meta nfproto ipv6 counter accept",
		"::1:ab",
		"client_up6",
		"client_down6",
		"ip6 saddr fd7a:115c:a1e0::/48 counter masquerade",
	} {
		if strings.Contains(linkRules, forbidden) {
			t.Fatalf("LinkOnly must not emit %q:\n%s", forbidden, linkRules)
		}
	}
	if strings.Contains(p.dns(), "enable-ra") {
		t.Fatalf("LinkOnly dns() must not emit enable-ra:\n%s", p.dns())
	}
}

func TestDualStackPPPoEFirewallAndMSS(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{
				Interface: "enp1s0",
				Mode:      "pppoe",
				PPPoE:     &router.PPPoEConfig{Username: "u@isp", MTU: 1492},
			},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
			IPv6Rules: []router.IPv6FirewallRule{
				{Name: "ssh", Protocol: "tcp", MatchMode: "suffix", Target: "::42", Port: 2222},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:        true,
				AllowWANDirect: true,
			},
		},
	}
	rules := p.rules()
	if strings.Contains(rules, "enp1s0") {
		t.Fatalf("PPPoE dual-stack rules must bind ppp-wan, not enp1s0:\n%s", rules)
	}
	for _, want := range []string{
		`iifname "ppp-wan" ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept`,
		`iifname "ppp-wan" ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`,
		`iifname "ppp-wan" udp dport 41641 counter accept`,
		`oifname "ppp-wan" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1452 tcp option maxseg size set 1452 counter`,
		`iifname "ppp-wan" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1452 tcp option maxseg size set 1452 counter`,
		`oifname "ppp-wan" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1432 tcp option maxseg size set 1432 counter`,
		`iifname "ppp-wan" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1432 tcp option maxseg size set 1432 counter`,
		`iifname "ppp-wan" oifname "enp2s0" ip6 daddr != { fe80::/10, fc00::/7, ff00::/8 } ip6 daddr & ::ffff:ffff:ffff:ffff == ::42 tcp dport 2222 ct state new counter accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing PPPoE dual-stack rule %q in:\n%s", want, rules)
		}
	}
	if !strings.Contains(p.dns(), "dhcp-range=::,constructor:enp2s0,ra-stateless,ra-names,12h\n") {
		t.Fatalf("missing single-NIC constructor in dns():\n%s", p.dns())
	}

	// Custom MTU 1480 -> IPv4 MSS 1440, IPv6 MSS 1420.
	p.Config.WAN.PPPoE.MTU = 1480
	custom := p.rules()
	for _, want := range []string{
		`meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1440 tcp option maxseg size set 1440 counter`,
		`meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1420 tcp option maxseg size set 1420 counter`,
	} {
		if !strings.Contains(custom, want) {
			t.Fatalf("missing custom MTU rule %q in:\n%s", want, custom)
		}
	}
}

func TestRouterOnlyAndStaticDisabledWANIPv6(t *testing.T) {
	// Router-only IPv6 mode: WAN IPv6 active on ppp-wan, LAN IPv6 disabled.
	routerOnly := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "pppoe", PPPoE: &router.PPPoEConfig{Username: "u@isp"}},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "disabled"},
			},
		},
	}
	rules := routerOnly.rules()
	inputChain := extractChain(rules, "input")
	forwardChain := extractChain(rules, "forward")

	if strings.Contains(inputChain, "meta nfproto ipv6 counter drop") {
		t.Fatalf("router-only input must allow WAN IPv6:\n%s", inputChain)
	}
	for _, want := range []string{
		`icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter accept`,
		`iifname "ppp-wan" ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept`,
		`iifname "ppp-wan" ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`,
	} {
		if !strings.Contains(inputChain, want) {
			t.Fatalf("router-only input missing %q:\n%s", want, inputChain)
		}
	}
	for _, forbidden := range []string{
		`nd-router-solicit`,
		`icmpv6 type echo-request`,
		`udp sport 546 udp dport 547`,
		`meta nfproto ipv6 meta l4proto`,
	} {
		if strings.Contains(inputChain, forbidden) {
			t.Fatalf("router-only input must not emit LAN IPv6 rule %q:\n%s", forbidden, inputChain)
		}
	}
	if !strings.Contains(forwardChain, "meta nfproto ipv6 counter drop") {
		t.Fatalf("router-only forward must keep meta nfproto ipv6 counter drop:\n%s", forwardChain)
	}
	if strings.Contains(forwardChain, "meta nfproto ipv6 tcp flags") || strings.Contains(forwardChain, "meta nfproto ipv6 counter accept") {
		t.Fatalf("router-only forward must not emit IPv6 MSS clamp or forwarding:\n%s", forwardChain)
	}
	if !strings.Contains(forwardChain, "meta nfproto ipv4 tcp flags") {
		t.Fatalf("router-only PPPoE forward should keep IPv4 MSS clamp:\n%s", forwardChain)
	}
	if strings.Contains(routerOnly.dns(), "enable-ra") || strings.Contains(routerOnly.dns(), "option6:dns-server") {
		t.Fatalf("router-only dns() must omit RA and stateless DHCPv6:\n%s", routerOnly.dns())
	}
	if strings.Contains(rules, "client_up6") || strings.Contains(rules, "client_down6") {
		t.Fatalf("router-only IPv6 must not emit client_up6/client_down6:\n%s", rules)
	}

	// Static WAN IPv6: allows WAN NDP/RA, omits DHCPv6 client port 546.
	staticWAN := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "static", AddressCIDR: "203.0.113.2/24", Gateway: "203.0.113.1", DNS: []string{"1.1.1.1"}},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "2001:db8:1::1", DNS: []string{"2606:4700:4700::1111"}},
				LAN:     router.IPv6LAN{Mode: "slaac", StaticPrefix: "2001:db8:2::/64"},
			},
		},
	}
	staticInput := extractChain(staticWAN.rules(), "input")
	if !strings.Contains(staticInput, `iifname "enp1s0" ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept`) {
		t.Fatalf("static WAN IPv6 should allow WAN NDP/RA:\n%s", staticInput)
	}
	if strings.Contains(staticInput, "udp sport 547 udp dport 546") {
		t.Fatalf("static WAN IPv6 must not open DHCPv6 client port 546:\n%s", staticInput)
	}

	// WAN IPv6 disabled (ULA-only LAN): omits WAN RA/NDP and WAN DHCPv6, keeps LAN RA/DHCPv6/DNS.
	ulaOnly := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "disabled"},
				LAN:     router.IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
			},
		},
	}
	ulaInput := extractChain(ulaOnly.rules(), "input")
	if strings.Contains(ulaInput, `iifname "enp1s0" ip6 hoplimit 255`) || strings.Contains(ulaInput, "udp sport 547 udp dport 546") {
		t.Fatalf("WAN IPv6 disabled must not allow WAN RA/NDP or DHCPv6:\n%s", ulaInput)
	}
	if !strings.Contains(ulaInput, `iifname "enp2s0" ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept`) {
		t.Fatalf("ULA-only LAN must still allow LAN stateless DHCPv6:\n%s", ulaInput)
	}
}

func TestLANIPv6ManagementInputRules(t *testing.T) {
	base := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0", "enp3s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
				Management: []router.Service{
					{Protocol: "tcp", Port: 22},
					{Protocol: "tcp", Port: 8443},
				},
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
		},
	}

	input := extractChain(base.rules(), "input")
	for _, want := range []string{
		`iifname "br-lan" meta nfproto ipv6 fib daddr type local meta l4proto tcp th dport 22 counter accept`,
		`iifname "br-lan" meta nfproto ipv6 fib daddr type local meta l4proto tcp th dport 8443 counter accept`,
	} {
		if !strings.Contains(input, want) {
			t.Fatalf("missing LAN IPv6 management rule %q in:\n%s", want, input)
		}
	}
	for _, line := range strings.Split(input, "\n") {
		if (strings.Contains(line, "dport 22") || strings.Contains(line, "dport 8443")) && strings.Contains(line, `"enp1s0"`) {
			t.Fatalf("management port must never be allowed on WAN:\n%s", line)
		}
	}

	// LinkOnly must suppress IPv6 management rules.
	linkOnly := base
	linkOnly.LinkOnly = true
	if r := extractChain(linkOnly.rules(), "input"); strings.Contains(r, "fib daddr type local") {
		t.Fatalf("LinkOnly must not emit IPv6 management rules:\n%s", r)
	}

	// IPv4-only config must not emit IPv6 management rules.
	ipv4Only := base
	ipv4Only.Config.IPv6 = nil
	if r := extractChain(ipv4Only.rules(), "input"); strings.Contains(r, "fib daddr type local") {
		t.Fatalf("IPv4-only config must not emit IPv6 management rules:\n%s", r)
	}

	// Router-only IPv6 (LAN IPv6 disabled) must not emit IPv6 management rules.
	routerOnly := base
	routerOnly.Config.IPv6 = &router.IPv6Config{
		Enabled: true,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "disabled"},
	}
	if r := extractChain(routerOnly.rules(), "input"); strings.Contains(r, "fib daddr type local") {
		t.Fatalf("router-only IPv6 config must not emit LAN IPv6 management rules:\n%s", r)
	}
}

func TestTailscaleIPv6PolicyRules(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:          []string{"enp2s0"},
				AddressCIDR:         "192.168.2.1/24",
				DHCPStart:           "192.168.2.100",
				DHCPEnd:             "192.168.2.199",
				Management:          []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
				TailscaleManagement: true,
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN: router.IPv6LAN{
					Mode:         "slaac",
					StaticPrefix: "2001:db8:2::/64",
					ULAEnabled:   true,
					ULAPrefix:    "fd12:3456:789a::/64",
				},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:         true,
				AllowWANDirect:  true,
				AdvertiseLAN:    true,
				AdvertiseRoutes: []string{"2001:0db8:2::/64", "2001:db8:50::/48"},
				ExitNode:        true,
			},
		},
	}

	rules := p.rules()
	input := extractChain(rules, "input")
	forward := extractChain(rules, "forward")
	postrouting := extractChain(rules, "postrouting")

	for _, want := range []string{
		`iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 icmpv6 type echo-request accept`,
		`iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 tcp dport 22 counter accept`,
		`iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 tcp dport 8443 counter accept`,
	} {
		if !strings.Contains(input, want) {
			t.Fatalf("missing Tailscale IPv6 input rule %q in:\n%s", want, input)
		}
	}
	for _, want := range []string{
		`iifname "tailscale0" oifname "enp2s0" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr 2001:db8:2::/64 counter accept`,
		`iifname "enp2s0" oifname "tailscale0" ip6 saddr 2001:db8:2::/64 ip6 daddr fd7a:115c:a1e0::/48 counter accept`,
		`iifname "tailscale0" oifname "enp2s0" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd12:3456:789a::/64 counter accept`,
		`iifname "enp2s0" oifname "tailscale0" ip6 saddr fd12:3456:789a::/64 ip6 daddr fd7a:115c:a1e0::/48 counter accept`,
		`iifname "tailscale0" oifname "enp2s0" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr 2001:db8:50::/48 counter accept`,
		`iifname "enp2s0" oifname "tailscale0" ip6 saddr 2001:db8:50::/48 ip6 daddr fd7a:115c:a1e0::/48 counter accept`,
		`iifname "tailscale0" oifname "enp1s0" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr != { fe80::/10, fc00::/7, ::1/128, ff00::/8 } counter accept`,
		`iifname "enp1s0" oifname "tailscale0" ip6 daddr fd7a:115c:a1e0::/48 ct state established,related counter accept`,
	} {
		if !strings.Contains(forward, want) {
			t.Fatalf("missing Tailscale IPv6 forward rule %q in:\n%s", want, forward)
		}
	}
	if count := strings.Count(forward, `ip6 daddr 2001:db8:2::/64 counter accept`); count != 1 {
		t.Fatalf("expected deduplicated static IPv6 LAN route rule, got count=%d:\n%s", count, forward)
	}
	if !strings.Contains(postrouting, `oifname "enp1s0" ip6 saddr fd7a:115c:a1e0::/48 counter masquerade`) {
		t.Fatalf("missing Tailscale IPv6 Exit Node masquerade in:\n%s", postrouting)
	}
	for _, line := range strings.Split(postrouting, "\n") {
		if strings.Contains(line, "2001:db8:2::/64") || strings.Contains(line, "fd12:3456:789a::/64") {
			t.Fatalf("LAN IPv6 must never be NAT66-masqueraded:\n%s", line)
		}
	}

	// ULA disabled -> ULA prefix must not be advertised/forwarded even if string is saved.
	p.Config.IPv6.LAN.ULAEnabled = false
	noULA := p.rules()
	if strings.Contains(noULA, "fd12:3456:789a::/64") {
		t.Fatalf("disabled ULA prefix must not appear in Tailscale rules:\n%s", noULA)
	}

	// IPv6 disabled -> no client_up6/client_down6 or Tailscale IPv6 rules.
	p.Config.IPv6.Enabled = false
	v4Only := p.rules()
	for _, forbidden := range []string{"client_up6", "client_down6", "fd7a:115c:a1e0::/48", "2001:db8:2::/64", "2001:db8:50::/48"} {
		if strings.Contains(v4Only, forbidden) {
			t.Fatalf("IPv4-only config must not emit %q:\n%s", forbidden, v4Only)
		}
	}

	// Re-enable IPv6 and disable Tailscale -> all Tailscale IPv6 rules reclaimed.
	p.Config.IPv6.Enabled = true
	p.Config.Tailscale.Enabled = false
	p.Config.LAN.TailscaleManagement = false
	reclaimed := p.rules()
	for _, forbidden := range []string{"tailscale0", "fd7a:115c:a1e0::/48", "2001:db8:50::/48"} {
		if strings.Contains(reclaimed, forbidden) {
			t.Fatalf("disabled Tailscale must reclaim %q:\n%s", forbidden, reclaimed)
		}
	}
}
