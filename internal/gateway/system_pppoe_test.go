package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestPPPoELifecycleHelpers(t *testing.T) {
	// 1. Default route parser for PPP point-to-point vs via routes.
	for _, good := range []string{
		"default dev ppp-wan scope link",
		"default via 10.0.0.1 dev ppp-wan proto static",
		"default via 100.64.0.1 dev ppp-wan",
	} {
		if !isPPPoEDefaultRoute(good) {
			t.Fatalf("expected valid PPPoE default route %q", good)
		}
	}
	for _, bad := range []string{"", "10.0.0.0/24 dev ppp-wan", "unreachable default"} {
		if isPPPoEDefaultRoute(bad) {
			t.Fatalf("expected invalid PPPoE default route %q", bad)
		}
	}

	// 2. checkGuardRulesString requires maxseg size set in pppoe mode.
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{
				Interface: "enp1s0",
				Mode:      "pppoe",
				PPPoE:     &router.PPPoEConfig{Username: "u@isp"},
			},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
			},
		},
	}
	rules := p.rules()
	if err := checkGuardRules(p, rules); err != nil {
		t.Fatalf("expected generated PPPoE rules to pass checkGuardRules: %v", err)
	}
	withoutMSS := strings.ReplaceAll(rules, "maxseg size set 1452", "maxseg size 1452")
	if err := checkGuardRules(p, withoutMSS); err == nil {
		t.Fatal("expected checkGuardRules to fail when MSS clamp is missing")
	}

	// 3. Managed marker stores mode hint so uninstall from pppoe skips mandatory DHCP uplink wait.
	origStore := store
	t.Cleanup(func() { store = origStore })
	tmp := t.TempDir()
	store = storeForTest(tmp)
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeManagedState("enp1s0", "pppoe"); err != nil {
		t.Fatal(err)
	}
	if got := readManagedModeHint(); got != "pppoe" {
		t.Fatalf("expected managed mode hint pppoe, got %q", got)
	}
	if !shouldSkipUplinkWait(false) {
		t.Fatal("expected shouldSkipUplinkWait true when restoring from pppoe")
	}
	if err := writeManagedState("enp1s0", "dhcp"); err != nil {
		t.Fatal(err)
	}
	if shouldSkipUplinkWait(false) {
		t.Fatal("expected shouldSkipUplinkWait false for dhcp")
	}
	if !shouldSkipUplinkWait(true) {
		t.Fatal("expected shouldSkipUplinkWait true when explicit flag set")
	}

	// 4. PPPoE dialing/offline verification allows forwarding=0 + dns=true + dae=false,
	// while rejecting WAN/LAN overlap or forwarding=1 while WAN is still down.
	if isPPPoEOverlapErr(nil) {
		t.Fatal("nil error cannot be overlap")
	}
	if !isPPPoEOverlapErr(errForTest("WAN lease overlaps LAN")) {
		t.Fatal("expected overlap error detected")
	}
	if err := verifyPPPoEOfflineState(p, errForTest("route ip+net: no such network interface"), true, "0", true, false); err != nil {
		t.Fatalf("expected valid PPPoE dialing state, got %v", err)
	}
	if err := verifyPPPoEOfflineState(p, errForTest("WAN lease overlaps LAN"), true, "0", true, false); err == nil {
		t.Fatal("expected overlap error to fail verifyPPPoEOfflineState")
	}
	if err := verifyPPPoEOfflineState(p, errForTest("no route"), true, "1", true, false); err == nil {
		t.Fatal("expected forwarding=1 while PPPoE offline to fail")
	}
	if err := verifyPPPoEOfflineState(p, errForTest("no route"), true, "0", false, false); err == nil {
		t.Fatal("expected dns=false while PPPoE offline to fail")
	}
	if err := verifyPPPoEOfflineState(p, errForTest("no route"), false, "0", true, false); err == nil {
		t.Fatal("expected pppoe unit disabled to fail")
	}
}

type errForTest string

func (e errForTest) Error() string { return string(e) }

func TestRoutingSysctls(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "pppoe", PPPoE: &router.PPPoEConfig{Username: "u@isp"}},
			LAN: router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}, AddressCIDR: "192.168.2.1/24", DHCPStart: "192.168.2.100", DHCPEnd: "192.168.2.199"},
		},
	}
	gotNoHelper := strings.Join(routingSysctls(p, func(path string) bool {
		return path != "/proc/sys/net/netfilter/nf_conntrack_helper"
	}), "\n")
	for _, want := range []string{
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.all.accept_redirects=0",
		"net.ipv4.conf.default.send_redirects=0",
		"net.ipv4.conf.all.accept_source_route=0",
		"net.ipv4.conf.br-lan.accept_redirects=0",
		"net.ipv4.conf.enp1s0.send_redirects=0",
		"net.ipv4.conf.ppp-wan.accept_source_route=0",
	} {
		if !strings.Contains(gotNoHelper, want) {
			t.Fatalf("missing sysctl %q in:\n%s", want, gotNoHelper)
		}
	}
	if strings.Contains(gotNoHelper, "nf_conntrack_helper") {
		t.Fatal("should skip nf_conntrack_helper when procfs node is absent")
	}

	gotWithHelper := strings.Join(routingSysctls(p, func(path string) bool {
		return path == "/proc/sys/net/netfilter/nf_conntrack_helper" || path == "/proc/sys/net/ipv4/conf/br-lan"
	}), "\n")
	if !strings.Contains(gotWithHelper, "net.netfilter.nf_conntrack_helper=0") {
		t.Fatal("expected nf_conntrack_helper=0 when procfs node exists")
	}
}

func storeForTest(tmp string) nettxn.Store {
	return nettxn.Store{
		Netplan: filepath.Join(tmp, "netplan"),
		State:   filepath.Join(tmp, "state"),
	}
}
