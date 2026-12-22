package gateway

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func ipv6ManagedInventory(ifs ...string) router.Inventory {
	inv := router.Inventory{
		ListenersVerified:    true,
		L2IsolationConfirmed: true,
	}
	for i, name := range ifs {
		inv.Interfaces = append(inv.Interfaces, router.Interface{
			Name:      name,
			MAC:       "02:00:00:00:00:0" + string(rune('1'+i)),
			Ownership: "managed",
		})
	}
	return inv
}

func TestEncodeRejectsProxyWithIPv6(t *testing.T) {
	inv := ipv6ManagedInventory("enp1s0", "enp2s0")
	baseCfg := router.Config{
		WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
		LAN: router.LAN{
			Interfaces:  []string{"enp2s0"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
		ExpectedMAC: map[string]string{
			"enp1s0": "02:00:00:00:00:01",
			"enp2s0": "02:00:00:00:00:02",
		},
	}
	pol := &Policy{
		Direct:        []string{"223.5.5.5"},
		Forced:        []string{"1.1.1.1"},
		DirectDNS:     "223.5.5.5",
		ProtectedDNS:  "1.1.1.1",
		DirectDomains: []string{"example.cn"},
	}

	// Legacy Proxy + IPv6 enabled must be rejected.
	dualProxy := Plan{
		Config: baseCfg,
		Proxy:  pol,
	}
	dualProxy.Config.IPv6 = &router.IPv6Config{
		Enabled: true,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "slaac"},
	}
	if _, err := encode(dualProxy, inv); err == nil || !strings.Contains(err.Error(), "policy proxy mode does not support IPv6 dual-stack") {
		t.Fatalf("expected IPv6 + policy proxy rejection, got: %v", err)
	}

	// Legacy Proxy + IPv6 disabled continues to work.
	singleProxy := Plan{
		Config: baseCfg,
		Proxy:  pol,
	}
	singleProxy.Config.IPv6 = &router.IPv6Config{
		Enabled: false,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "slaac"},
	}
	if _, err := encode(singleProxy, inv); err != nil {
		t.Fatalf("expected legacy proxy with IPv6 disabled to encode cleanly, got: %v", err)
	}

	// CustomDAE + IPv6 enabled must succeed.
	customDAEPlan := Plan{
		Config:    dualProxy.Config,
		CustomDAE: customDAEFile,
	}
	if _, err := encode(customDAEPlan, inv); err != nil {
		t.Fatalf("expected custom_dae + IPv6 dual-stack to encode cleanly, got: %v", err)
	}
}

func TestCheckSourcesFlagsUnmanagedDHCPCD(t *testing.T) {
	origGlob := sysGlob
	origActive := sysActive
	origText := sysTextFile
	t.Cleanup(func() {
		sysGlob = origGlob
		sysActive = origActive
		sysTextFile = origText
	})

	sysGlob = func(string) ([]string, error) { return nil, nil }
	sysTextFile = func(string) string { return "ENABLED=no\n" }
	activeUnits := map[string]bool{
		"systemd-networkd": true,
		"systemd-resolved": true,
	}
	sysActive = func(unit string) bool { return activeUnits[unit] }

	if err := checkSources(); err != nil {
		t.Fatalf("expected clean sources check, got: %v", err)
	}

	activeUnits["dhcpcd"] = true
	err := checkSources()
	if err == nil || !strings.Contains(err.Error(), "conflicting service dhcpcd") {
		t.Fatalf("expected conflicting service dhcpcd error, got: %v", err)
	}
}

func TestAttributeDNSIPv6AndDHCPv6Port547(t *testing.T) {
	origRun := sysRun
	t.Cleanup(func() { sysRun = origRun })

	var sawSSFilter string
	ssOut := strings.Join([]string{
		`udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=412,fd=14))`,
		`tcp LISTEN 0 4096 [::1]:53 [::]:* users:(("systemd-resolve",pid=412,fd=15))`,
		`udp UNCONN 0 0 [::1]%lo:53 [::]:* users:(("systemd-resolve",pid=412,fd=16))`,
		`udp UNCONN 0 0 ::1:53 :::* users:(("systemd-resolve",pid=412,fd=17))`,
		`udp UNCONN 0 0 192.168.2.1:53 0.0.0.0:* users:(("dnsmasq",pid=900,fd=8))`,
		`udp UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:(("dnsmasq",pid=900,fd=9))`,
		`udp UNCONN 0 0 [2001:db8:2::1]:53 [::]:* users:(("dnsmasq",pid=900,fd=10))`,
		`udp UNCONN 0 0 [::]:547 [::]:* users:(("dnsmasq",pid=900,fd=11))`,
	}, "\n")

	sysRun = func(_ string, name string, args ...string) (string, error) {
		switch name {
		case "systemctl":
			return "900", nil
		case "ss":
			if len(args) >= 2 {
				sawSSFilter = args[1]
			}
			return ssOut, nil
		default:
			return "", errors.New("unexpected cmd: " + name)
		}
	}

	inv := router.Inventory{
		Listeners: []router.Listener{
			{Protocol: "udp", Port: 53, Address: "192.168.2.1"},
			{Protocol: "udp", Port: 67, Address: "0.0.0.0"},
			{Protocol: "udp", Port: 547, Address: "::"},
			{Protocol: "tcp", Port: 22, Address: "0.0.0.0"},
		},
	}
	if err := attributeDNS(&inv); err != nil {
		t.Fatalf("expected attributeDNS to pass for dnsmasq + loopback listeners, got: %v", err)
	}
	if !strings.Contains(sawSSFilter, ":547") {
		t.Fatalf("expected ss filter to include :547, got %q", sawSSFilter)
	}
	for _, l := range inv.Listeners {
		wantOwned := l.Port == 53 || l.Port == 67 || l.Port == 547
		if l.ProjectOwned != wantOwned {
			t.Fatalf("listener port %d ProjectOwned=%v, want %v", l.Port, l.ProjectOwned, wantOwned)
		}
	}

	// Foreign process on :547 must be rejected.
	ssOut = `udp UNCONN 0 0 [::]:547 [::]:* users:(("rogue-dhcp6",pid=1234,fd=4))`
	if err := attributeDNS(&inv); err == nil || !strings.Contains(err.Error(), "foreign DNS or DHCP listener") {
		t.Fatalf("expected foreign :547 listener rejection, got: %v", err)
	}
}

func TestSuspendWANDisablesIPv6ForwardingAndStopsDHCP6C(t *testing.T) {
	origText := sysTextFile
	origDo := sysDo
	origActive := sysActive
	origStopDHCP6C := sysStopDHCP6C
	origRestore := sysRestoreKernel
	t.Cleanup(func() {
		sysTextFile = origText
		sysDo = origDo
		sysActive = origActive
		sysStopDHCP6C = origStopDHCP6C
		sysRestoreKernel = origRestore
	})

	var cmds []string
	stoppedDHCP6C := false
	files := map[string]string{
		ipv4ForwardPath: "1",
		ipv6ForwardPath: "1",
	}
	sysTextFile = func(path string) string { return files[path] }
	sysDo = func(name string, args ...string) error {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return nil
	}
	sysActive = func(string) bool { return false }
	sysStopDHCP6C = func() error {
		stoppedDHCP6C = true
		return nil
	}
	sysRestoreKernel = func() error { return nil }

	if err := suspendWAN(); err != nil {
		t.Fatalf("suspendWAN failed: %v", err)
	}
	if !stoppedDHCP6C {
		t.Fatal("expected suspendWAN to call stopDHCP6C")
	}
	for _, want := range []string{
		"sysctl -q -w net.ipv4.ip_forward=0",
		"sysctl -q -w net.ipv6.conf.all.forwarding=0",
	} {
		if !slices.Contains(cmds, want) {
			t.Fatalf("missing command %q in %v", want, cmds)
		}
	}

	// When IPv6 forwarding procfs file is absent, suspendWAN still succeeds and stops dhcp6c.
	cmds = nil
	stoppedDHCP6C = false
	files[ipv4ForwardPath] = "0"
	delete(files, ipv6ForwardPath)
	if err := suspendWAN(); err != nil {
		t.Fatalf("suspendWAN without ipv6 procfs failed: %v", err)
	}
	if !stoppedDHCP6C || len(cmds) != 0 {
		t.Fatalf("expected only stopDHCP6C when forwarding already 0/absent, got stopped=%v cmds=%v", stoppedDHCP6C, cmds)
	}
}

func TestCheckGuardRulesIPv6ModesAndTailscale(t *testing.T) {
	// 1. Single-stack IPv4: must require IPv6 drop in both input and forward.
	single := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
		},
	}
	singleRules := single.rules()
	if err := checkGuardRules(single, singleRules); err != nil {
		t.Fatalf("single-stack generated rules failed checkGuardRules: %v", err)
	}
	liveSingle := strings.ReplaceAll(singleRules, "counter drop", "counter packets 4 bytes 256 drop")
	if err := checkGuardRules(single, liveSingle); err != nil {
		t.Fatalf("single-stack live nft output failed checkGuardRules: %v", err)
	}
	missingInputDrop := strings.Replace(singleRules, "meta nfproto ipv6 counter drop", "", 1)
	if err := checkGuardRules(single, missingInputDrop); err == nil {
		t.Fatal("expected error when input IPv6 drop is missing in single-stack mode")
	}
	idxLast := strings.LastIndex(singleRules, "meta nfproto ipv6 counter drop")
	missingForwardDrop := singleRules[:idxLast] + singleRules[idxLast+len("meta nfproto ipv6 counter drop"):]
	if err := checkGuardRules(single, missingForwardDrop); err == nil {
		t.Fatal("expected error when forward IPv6 drop is missing in single-stack mode")
	}

	// 2. Router-only IPv6: input must NOT drop IPv6, forward MUST drop IPv6.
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
	roRules := routerOnly.rules()
	if err := checkGuardRules(routerOnly, roRules); err != nil {
		t.Fatalf("router-only generated rules failed checkGuardRules: %v", err)
	}
	roWithInputDrop := strings.Replace(roRules, `iifname "lo" accept`, "iifname \"lo\" accept\n meta nfproto ipv6 counter drop", 1)
	if err := checkGuardRules(routerOnly, roWithInputDrop); err == nil {
		t.Fatal("expected error when router-only input chain contains IPv6 drop")
	}
	roNoForwardDrop := strings.Replace(roRules, "meta nfproto ipv6 counter drop", "", 1)
	if err := checkGuardRules(routerOnly, roNoForwardDrop); err == nil {
		t.Fatal("expected error when router-only forward chain is missing IPv6 drop")
	}

	// 3. Full dual-stack PPPoE + Pinholes (suffix, address, range, both, disabled) + Tailscale 41641.
	dual := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "pppoe", PPPoE: &router.PPPoEConfig{Username: "u@isp", MTU: 1492}},
			LAN: router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
			IPv6Rules: []router.IPv6FirewallRule{
				{Name: "web", Protocol: "tcp", MatchMode: "suffix", Target: "::0001:00ab", Port: 443},
				{Name: "game", Protocol: "both", MatchMode: "suffix", Target: "::dead:beef", Port: 8000, PortEnd: 8100},
				{Name: "wg", Protocol: "udp", MatchMode: "address", Target: "2001:db8:2::50", Port: 51820},
				{Name: "off", Protocol: "tcp", MatchMode: "suffix", Target: "::9999", Port: 7777, Disabled: true},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:        true,
				AllowWANDirect: true,
			},
		},
	}
	dualRules := dual.rules()
	if err := checkGuardRules(dual, dualRules); err != nil {
		t.Fatalf("dual-stack generated rules failed checkGuardRules: %v", err)
	}
	// Simulate live `nft list table inet lrk` formatting (counters expanded + `and` keyword).
	liveDual := strings.ReplaceAll(dualRules, "counter accept", "counter packets 7 bytes 420 accept")
	liveDual = strings.ReplaceAll(liveDual, "ip6 daddr & ::ffff:ffff:ffff:ffff", "ip6 daddr and ::ffff:ffff:ffff:ffff")
	if err := checkGuardRules(dual, liveDual); err != nil {
		t.Fatalf("dual-stack live nft rules failed checkGuardRules: %v", err)
	}

	// Dual-stack must reject stray IPv6 drop in either chain.
	if err := checkGuardRules(dual, strings.Replace(dualRules, `iifname "lo" accept`, "iifname \"lo\" accept\n meta nfproto ipv6 counter drop", 1)); err == nil {
		t.Fatal("expected error when dual-stack input contains IPv6 drop")
	}
	if err := checkGuardRules(dual, strings.Replace(dualRules, "ct state invalid drop\n oifname", "meta nfproto ipv6 counter drop\n ct state invalid drop\n oifname", 1)); err == nil {
		t.Fatal("expected error when dual-stack forward contains IPv6 drop")
	}

	// Dual-stack PPPoE must require BOTH v4 (1452) and v6 (1432) MSS clamp.
	noV6MSS := strings.ReplaceAll(dualRules, "meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1432 tcp option maxseg size set 1432 counter", "")
	if err := checkGuardRules(dual, noV6MSS); err == nil || !strings.Contains(err.Error(), "IPv6 MSS") {
		t.Fatalf("expected missing IPv6 MSS clamp error, got: %v", err)
	}
	noV4MSS := strings.ReplaceAll(dualRules, "meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1452 tcp option maxseg size set 1452 counter", "")
	if err := checkGuardRules(dual, noV4MSS); err == nil || !strings.Contains(err.Error(), "IPv4 MSS") {
		t.Fatalf("expected missing IPv4 MSS clamp error, got: %v", err)
	}

	// Missing suffix pinhole rule or missing address pinhole rule must fail.
	noSuffixRule := strings.ReplaceAll(dualRules, "::1:ab tcp dport 443", "::1:ab tcp dport 8443")
	if err := checkGuardRules(dual, noSuffixRule); err == nil || !strings.Contains(err.Error(), "pinhole") {
		t.Fatalf("expected missing suffix pinhole error, got: %v", err)
	}
	noRangeUDP := strings.ReplaceAll(dualRules, "::dead:beef udp dport 8000-8100", "::dead:beef udp dport 9000")
	if err := checkGuardRules(dual, noRangeUDP); err == nil || !strings.Contains(err.Error(), "pinhole") {
		t.Fatalf("expected missing UDP half of 'both' pinhole error, got: %v", err)
	}
	noAddrRule := strings.ReplaceAll(dualRules, "2001:db8:2::50 udp dport 51820", "2001:db8:2::51 udp dport 51820")
	if err := checkGuardRules(dual, noAddrRule); err == nil || !strings.Contains(err.Error(), "pinhole") {
		t.Fatalf("expected missing address pinhole error, got: %v", err)
	}

	// Tailscale 41641 must exist in input chain AND must not be restricted to IPv4-only.
	noTS := strings.ReplaceAll(dualRules, `iifname "ppp-wan" udp dport 41641 counter accept`, "")
	if err := checkGuardRules(dual, noTS); err == nil || !strings.Contains(err.Error(), "41641") {
		t.Fatalf("expected missing Tailscale 41641 error, got: %v", err)
	}
	v4OnlyTS := strings.ReplaceAll(dualRules, `iifname "ppp-wan" udp dport 41641 counter accept`, `iifname "ppp-wan" ip saddr 0.0.0.0/0 udp dport 41641 counter accept`)
	if err := checkGuardRules(dual, v4OnlyTS); err == nil || !strings.Contains(err.Error(), "IP family") {
		t.Fatalf("expected single-family Tailscale 41641 rejection, got: %v", err)
	}
	nfprotoV4TS := strings.ReplaceAll(dualRules, `iifname "ppp-wan" udp dport 41641 counter accept`, `iifname "ppp-wan" meta nfproto ipv4 udp dport 41641 counter accept`)
	if err := checkGuardRules(dual, nfprotoV4TS); err == nil || !strings.Contains(err.Error(), "IP family") {
		t.Fatalf("expected meta nfproto ipv4 Tailscale 41641 rejection, got: %v", err)
	}
}

func TestRoutingSysctlsIPv6ModesAndBridgeMembers(t *testing.T) {
	allExist := func(string) bool { return true }

	// 1. Single-stack IPv4.
	single := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
		},
	}
	gotSingle := routingSysctls(single, allExist)
	for _, want := range []string{
		"net.ipv4.ip_forward=1",
		"net.ipv6.conf.all.forwarding=0",
		"net.ipv6.conf.default.forwarding=0",
	} {
		if !slices.Contains(gotSingle, want) {
			t.Fatalf("single-stack missing %q in %v", want, gotSingle)
		}
	}
	if slices.Contains(gotSingle, "net.ipv6.conf.all.forwarding=1") {
		t.Fatalf("single-stack must not enable ipv6 forwarding: %v", gotSingle)
	}

	// 2. Router-only IPv6.
	ro := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "disabled"},
			},
		},
	}
	gotRO := routingSysctls(ro, allExist)
	for _, want := range []string{
		"net.ipv6.conf.all.forwarding=0",
		"net.ipv6.conf.default.forwarding=0",
		"net.ipv6.conf.enp1s0.disable_ipv6=0",
		"net.ipv6.conf.enp1s0.accept_ra=0",
		"net.ipv6.conf.enp1s0.accept_redirects=0",
		"net.ipv6.conf.enp2s0.disable_ipv6=1",
	} {
		if !slices.Contains(gotRO, want) {
			t.Fatalf("router-only missing %q in %v", want, gotRO)
		}
	}

	// 3. Full dual-stack PPPoE + bridged LAN (2 members).
	dual := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "pppoe", PPPoE: &router.PPPoEConfig{Username: "u@isp"}},
			LAN: router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
		},
	}
	gotDual := routingSysctls(dual, allExist)
	for _, want := range []string{
		"net.ipv6.conf.all.forwarding=1",
		"net.ipv6.conf.default.forwarding=1",
		"net.ipv6.conf.all.accept_redirects=0",
		"net.ipv6.conf.default.accept_redirects=0",
		"net.ipv6.conf.br-lan.disable_ipv6=0",
		"net.ipv6.conf.br-lan.forwarding=1",
		"net.ipv6.conf.br-lan.accept_ra=0",
		"net.ipv6.conf.br-lan.accept_redirects=0",
		"net.ipv6.conf.ppp-wan.disable_ipv6=0",
		"net.ipv6.conf.ppp-wan.forwarding=1",
		"net.ipv6.conf.ppp-wan.accept_ra=0",
		"net.ipv6.conf.ppp-wan.accept_redirects=0",
		"net.ipv6.conf.enp1s0.disable_ipv6=1",
		"net.ipv6.conf.enp2s0.disable_ipv6=1",
		"net.ipv6.conf.enp3s0.disable_ipv6=1",
	} {
		if !slices.Contains(gotDual, want) {
			t.Fatalf("dual-stack missing %q in %v", want, gotDual)
		}
	}

	// Missing dynamic ppp-wan procfs dir must skip ppp-wan IPv6 sysctls cleanly.
	gotNoPPP := routingSysctls(dual, func(path string) bool {
		return !strings.Contains(path, "ppp-wan")
	})
	for _, item := range gotNoPPP {
		if strings.Contains(item, "ppp-wan") {
			t.Fatalf("should skip absent ppp-wan sysctl %q", item)
		}
	}
}

func TestLANLinkAndLinkIPv6Scenarios(t *testing.T) {
	origMatches := sysMatches
	origReadlink := sysReadlink
	origAddrs := sysIfaceAddrs
	origRun := sysRun
	t.Cleanup(func() {
		sysMatches = origMatches
		sysReadlink = origReadlink
		sysIfaceAddrs = origAddrs
		sysRun = origRun
	})

	sysMatches = func(router.Config) error { return nil }
	sysReadlink = func(string) (string, error) { return "../../devices/virtual/net/br-lan", nil }

	mustPfxs := func(ss ...string) []netip.Prefix {
		out := make([]netip.Prefix, 0, len(ss))
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}

	// 1. Single-stack stays strictly IPv4-only.
	single := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
		},
	}
	ifaces := map[string][]netip.Prefix{
		"enp2s0": mustPfxs("192.168.2.1/24"),
		"enp1s0": mustPfxs("203.0.113.10/24"),
	}
	sysIfaceAddrs = func(name string) ([]netip.Prefix, error) { return ifaces[name], nil }
	dnsOut := "Link 2 (enp1s0): 1.1.1.1"
	route4Out := "default via 203.0.113.1 proto dhcp"
	route6Out := ""
	sysRun = func(_ string, name string, args ...string) (string, error) {
		switch name {
		case "ip":
			if len(args) > 0 && args[0] == "-6" {
				return route6Out, nil
			}
			return route4Out, nil
		case "resolvectl":
			return dnsOut, nil
		default:
			return "", errors.New("unexpected cmd")
		}
	}
	if err := link(single); err != nil {
		t.Fatalf("single-stack link should pass: %v", err)
	}
	ifaces["enp2s0"] = mustPfxs("192.168.2.1/24", "fe80::1/64")
	if err := lanLink(single); err == nil {
		t.Fatal("single-stack lanLink must reject IPv6 address on LAN")
	}
	ifaces["enp2s0"] = mustPfxs("192.168.2.1/24")
	dnsOut = "Link 2 (enp1s0): 2606:4700:4700::1111"
	if err := link(single); err == nil {
		t.Fatal("single-stack link must reject IPv6 DNS")
	}

	// 2. Router-only IPv6: LAN strictly IPv4-only; WAN auto succeeds even without WAN IPv6 yet & accepts dual-stack DNS.
	routerOnly := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "disabled"},
			},
		},
	}
	dnsOut = "Link 2 (enp1s0): 1.1.1.1 2606:4700:4700::1111"
	if err := link(routerOnly); err != nil {
		t.Fatalf("router-only link should pass with no WAN IPv6 yet: %v", err)
	}
	ifaces["enp2s0"] = mustPfxs("192.168.2.1/24", "fe80::1/64")
	if err := lanLink(routerOnly); err == nil {
		t.Fatal("router-only lanLink must still reject IPv6 address on LAN")
	}

	// 3. Full dual-stack Static WAN + Static LAN prefix + ULA + Bridged LAN.
	dualStatic := Plan{
		Config: router.Config{
			WAN: router.WAN{
				Interface:   "enp1s0",
				Mode:        "static",
				AddressCIDR: "203.0.113.10/24",
				Gateway:     "203.0.113.1",
				DNS:         []string{"1.1.1.1"},
			},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0", "enp3s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN: router.IPv6WAN{
					Mode:        "static",
					AddressCIDR: "2001:db8:1::2/64",
					Gateway:     "fe80::1",
					DNS:         []string{"2606:4700:4700::1111"},
				},
				LAN: router.IPv6LAN{
					Mode:         "slaac",
					StaticPrefix: "2001:db8:2::/64",
					ULAEnabled:   true,
					ULAPrefix:    "fd12:3456:789a::/64",
				},
			},
		},
	}
	ifaces = map[string][]netip.Prefix{
		"enp2s0": nil,
		"enp3s0": nil,
		"br-lan": mustPfxs("192.168.2.1/24", "fe80::1/64", "2001:db8:2::1/64", "fd12:3456:789a::1/64"),
		"enp1s0": mustPfxs("203.0.113.10/24", "fe80::2/64", "2001:db8:1::2/64"),
	}
	route4Out = "default via 203.0.113.1 proto static"
	route6Out = "default via fe80::1 proto static metric 100 pref medium"
	dnsOut = "Link 2 (enp1s0): 2606:4700:4700::1111"
	if err := link(dualStatic); err != nil {
		t.Fatalf("dual-stack static link should pass: %v", err)
	}

	// Bridge member with IPv6 L3 address must fail.
	ifaces["enp2s0"] = mustPfxs("fe80::22/64")
	if err := lanLink(dualStatic); err == nil {
		t.Fatal("bridge member with L3 address must fail lanLink")
	}
	ifaces["enp2s0"] = nil

	// Missing LAN static prefix gateway address must fail.
	ifaces["br-lan"] = mustPfxs("192.168.2.1/24", "fe80::1/64", "fd12:3456:789a::1/64")
	if err := lanLink(dualStatic); err == nil || !strings.Contains(err.Error(), "static IPv6") {
		t.Fatalf("expected missing LAN static IPv6 address error, got: %v", err)
	}
	// Missing LAN ULA gateway address must fail.
	ifaces["br-lan"] = mustPfxs("192.168.2.1/24", "fe80::1/64", "2001:db8:2::1/64")
	if err := lanLink(dualStatic); err == nil || !strings.Contains(err.Error(), "ULA IPv6") {
		t.Fatalf("expected missing LAN ULA IPv6 address error, got: %v", err)
	}
	ifaces["br-lan"] = mustPfxs("192.168.2.1/24", "fe80::1/64", "2001:db8:2::1/64", "fd12:3456:789a::1/64")

	// Missing static WAN IPv6 address or wrong IPv6 default route must fail.
	ifaces["enp1s0"] = mustPfxs("203.0.113.10/24", "fe80::2/64")
	if err := link(dualStatic); err == nil || !strings.Contains(err.Error(), "static WAN IPv6") {
		t.Fatalf("expected missing static WAN IPv6 error, got: %v", err)
	}
	ifaces["enp1s0"] = mustPfxs("203.0.113.10/24", "fe80::2/64", "2001:db8:1::2/64")
	route6Out = "default via 2001:db8:1::99 proto static"
	if err := link(dualStatic); err == nil || !strings.Contains(err.Error(), "IPv6 default route") {
		t.Fatalf("expected IPv6 default route mismatch error, got: %v", err)
	}
	route6Out = "default via fe80::1 proto static metric 100 pref medium"

	// Unsafe IPv6 DNS values must be rejected.
	for _, badDNS := range []string{
		"Link 2 (enp1s0): ::1",
		"Link 2 (enp1s0): ::",
		"Link 2 (enp1s0): ff02::1",
		"Link 2 (enp1s0): fe80::1",
		"Link 2 (enp1s0): 2001:db8:2::1",
		"Link 2 (enp1s0): fd12:3456:789a::53",
		"Link 2 (enp1s0): 127.0.0.53",
		"Link 2 (enp1s0): 192.168.2.1",
		"Link 2 (enp1s0): ",
	} {
		dnsOut = badDNS
		if err := link(dualStatic); err == nil {
			t.Fatalf("expected unsafe/empty DNS %q to fail link()", badDNS)
		}
	}

	// 4. Dual-stack Auto WAN (DHCP): no IPv6 yet succeeds; WAN GUA overlapping LAN static_prefix fails.
	dualAuto := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac", StaticPrefix: "2001:db8:2::/64"},
			},
		},
	}
	ifaces = map[string][]netip.Prefix{
		"enp2s0": mustPfxs("192.168.2.1/24", "fe80::1/64", "2001:db8:2::1/64", "2001:db8:99::1/64"),
		"enp1s0": mustPfxs("203.0.113.10/24"), // No WAN IPv6 yet!
	}
	route4Out = "default via 203.0.113.1 proto dhcp"
	dnsOut = "Link 2 (enp1s0): 1.1.1.1"
	if err := link(dualAuto); err != nil {
		t.Fatalf("dual-stack auto must succeed when WAN IPv6 has not arrived yet: %v", err)
	}
	ifaces["enp1s0"] = mustPfxs("203.0.113.10/24", "2001:db8:2::99/64")
	if err := link(dualAuto); err == nil || !strings.Contains(err.Error(), "overlaps LAN static prefix") {
		t.Fatalf("expected WAN IPv6 overlap with LAN static prefix error, got: %v", err)
	}
}

func TestVerifyIPv6StateAndLifecycleApplyEnable(t *testing.T) {
	dualAuto := testIPv6Plan("dhcp", "auto", "slaac", nil, 0, []string{"enp2s0"})
	dualStatic := testIPv6Plan("static", "static", "slaac", nil, 0, []string{"enp2s0"})
	routerOnly := testIPv6Plan("dhcp", "auto", "disabled", nil, 0, []string{"enp2s0"})
	single := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
		},
	}

	if err := verifyIPv6State(dualAuto, "1", true); err != nil {
		t.Fatalf("dualAuto valid state failed: %v", err)
	}
	if err := verifyIPv6State(dualAuto, "0", true); err == nil {
		t.Fatal("dualAuto with forwarding6=0 must fail")
	}
	if err := verifyIPv6State(dualAuto, "1", false); err == nil {
		t.Fatal("dualAuto with dhcp6c inactive must fail")
	}
	if err := verifyIPv6State(dualStatic, "1", false); err != nil {
		t.Fatalf("dualStatic valid state failed: %v", err)
	}
	if err := verifyIPv6State(dualStatic, "1", true); err == nil {
		t.Fatal("dualStatic with unexpected dhcp6c active must fail")
	}
	if err := verifyIPv6State(routerOnly, "0", true); err != nil {
		t.Fatalf("routerOnly valid state failed: %v", err)
	}
	if err := verifyIPv6State(routerOnly, "1", true); err == nil {
		t.Fatal("routerOnly with forwarding6=1 must fail")
	}
	if err := verifyIPv6State(single, "0", false); err != nil {
		t.Fatalf("single valid state failed: %v", err)
	}
	if err := verifyIPv6State(single, "", false); err != nil {
		t.Fatalf("single with absent ipv6 procfs should pass: %v", err)
	}
	if err := verifyIPv6State(single, "1", false); err == nil {
		t.Fatal("single with forwarding6=1 must fail")
	}

	// Verify apply() flushes stale global IPv6 addresses and stops dhcp6c when transitioning to single-stack.
	origLive := sysLive
	origQuiet := sysQuiet
	origStopPPPoE := sysStopPPPoE
	origStopDHCP6C := sysStopDHCP6C
	origGuard := sysGuard
	origDo := sysDo
	origText := sysTextFile
	origReady := sysReady
	origCheckGuard := sysCheckGuard
	t.Cleanup(func() {
		sysLive = origLive
		sysQuiet = origQuiet
		sysStopPPPoE = origStopPPPoE
		sysStopDHCP6C = origStopDHCP6C
		sysGuard = origGuard
		sysDo = origDo
		sysTextFile = origText
		sysReady = origReady
		sysCheckGuard = origCheckGuard
	})

	tmp := t.TempDir()
	origStore := store
	t.Cleanup(func() { store = origStore })
	store = nettxn.Store{Netplan: filepath.Join(tmp, "netplan"), State: filepath.Join(tmp, "state")}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}

	// Test flushIPv6GlobalAddrs directly + enableWithOpts dhcp6c start/stop behavior.
	var cmds []string
	startedDHCP6C := 0
	stoppedDHCP6C := 0
	sysDo = func(name string, args ...string) error {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return nil
	}
	sysStopPPPoE = func() error { return nil }
	sysStopDHCP6C = func() error {
		stoppedDHCP6C++
		return nil
	}
	origStartDHCP6C := sysStartDHCP6C
	t.Cleanup(func() { sysStartDHCP6C = origStartDHCP6C })
	sysStartDHCP6C = func(Plan) error {
		startedDHCP6C++
		return nil
	}
	sysReady = func(Plan) error { return nil }
	sysCheckGuard = func(Plan) error { return nil }

	flushIPv6GlobalAddrs("br-lan", "enp1s0", "br-lan")
	wantFlushes := []string{
		"ip -6 addr flush dev br-lan scope global",
		"ip -6 addr flush dev enp1s0 scope global",
	}
	if !slices.Equal(cmds, wantFlushes) {
		t.Fatalf("unexpected flush commands: got %v, want %v", cmds, wantFlushes)
	}

	// LinkOnly stops dhcp6c and never starts it.
	linkOnly := dualAuto
	linkOnly.LinkOnly = true
	if err := enableWithOpts(linkOnly, false); err != nil {
		t.Fatalf("enableWithOpts(linkOnly) failed: %v", err)
	}
	if startedDHCP6C != 0 || stoppedDHCP6C != 1 {
		t.Fatalf("expected LinkOnly to stop dhcp6c without starting it, started=%d stopped=%d", startedDHCP6C, stoppedDHCP6C)
	}

	// Non-LinkOnly dualAuto starts dhcp6c; dualStatic stops dhcp6c; start error propagates.
	origWritePrivate := sysWritePrivate
	origActive := sysActive
	t.Cleanup(func() {
		sysWritePrivate = origWritePrivate
		sysActive = origActive
	})
	sysWritePrivate = func(string, []byte) error { return nil }
	sysActive = func(string) bool { return false }

	startedDHCP6C, stoppedDHCP6C = 0, 0
	if err := enableWithOpts(dualAuto, false); err != nil {
		t.Fatalf("enableWithOpts(dualAuto) failed: %v", err)
	}
	if startedDHCP6C != 1 || stoppedDHCP6C != 0 {
		t.Fatalf("expected dualAuto to start dhcp6c once, started=%d stopped=%d", startedDHCP6C, stoppedDHCP6C)
	}

	startedDHCP6C, stoppedDHCP6C = 0, 0
	if err := enableWithOpts(dualStatic, false); err != nil {
		t.Fatalf("enableWithOpts(dualStatic) failed: %v", err)
	}
	if startedDHCP6C != 0 || stoppedDHCP6C != 1 {
		t.Fatalf("expected dualStatic to stop dhcp6c once, started=%d stopped=%d", startedDHCP6C, stoppedDHCP6C)
	}

	// IPv6 dhcp6c start failure must warn without aborting IPv4 enablement.
	sysStartDHCP6C = func(Plan) error { return errors.New("dhcp6c preflight failed") }
	if err := enableWithOpts(dualAuto, false); err != nil {
		t.Fatalf("expected startDHCP6C error to be isolated from IPv4 enable, got: %v", err)
	}
}
