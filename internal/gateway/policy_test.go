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
