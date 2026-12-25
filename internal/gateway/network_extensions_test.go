package gateway

import (
	"os"
	"strings"
	"testing"

	"linux-router-kit/internal/router"
)

func TestNetworkRenderingFourStatesAndDegradation(t *testing.T) {
	baseCfg := router.Config{
		WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: router.LAN{
			Interfaces:  []string{"eth1"},
			AddressCIDR: "192.168.10.1/24",
			DHCPStart:   "192.168.10.100",
			DHCPEnd:     "192.168.10.200",
		},
	}

	// 1. No extensions == exact base DNS + base rules.
	core := Plan{Config: baseCfg}
	baseDNS := core.baseDNS()
	if core.dns() != baseDNS {
		t.Fatalf("core dns() diverged from baseDNS():\ngot:\n%s\nwant:\n%s", core.dns(), baseDNS)
	}
	if got := core.renderDNSWithExtensions(false); !strings.Contains(got, "resolv-file=/run/systemd/resolve/resolv.conf") || !strings.Contains(got, "local=/home.arpa/local/") || strings.Contains(got, "127.0.0.1#5354") {
		t.Fatalf("unexpected no-extension DNS:\n%s", got)
	}

	// 2. Healthy home-dns extension routes local domains to loopback 5354.
	if got := core.renderDNSWithExtensions(true); !strings.Contains(got, "server=/home.arpa/local/127.0.0.1#5354\n") || strings.Contains(got, "local=/home.arpa/local/") {
		t.Fatalf("unexpected healthy home-dns DNS:\n%s", got)
	}

	// 3. home-dns enabled link present but service inactive falls back to local=/home.arpa/local/.
	origLstat, origActive := homeDNSLinkStat, sysActive
	t.Cleanup(func() { homeDNSLinkStat, sysActive = origLstat, origActive })
	homeDNSLinkStat = func(string) (os.FileInfo, error) { return nil, nil }
	sysActive = func(unit string) bool { return unit != homeDNSService }
	if got := addonDNS(core.dns()); !strings.Contains(got, "local=/home.arpa/local/") || strings.Contains(got, "127.0.0.1#5354") {
		t.Fatalf("inactive home-dns must keep local domains local:\n%s", got)
	}
	sysActive = func(unit string) bool { return unit == homeDNSService }
	if got := addonDNS(core.dns()); !strings.Contains(got, "server=/home.arpa/local/127.0.0.1#5354") {
		t.Fatalf("active home-dns should forward local domains to loopback:\n%s", got)
	}

	// 4. Policy proxy fault degradation keeps forced traffic & protected DNS blocked.
	proxyPlan := Plan{
		Config: baseCfg,
		Proxy: &Policy{
			Direct:        []string{"223.5.5.5"},
			Ordinary:      []string{"9.9.9.9"},
			Forced:        []string{"1.1.1.1"},
			AllowFallback: true,
			DirectDNS:     "223.5.5.5",
			ProtectedDNS:  "1.1.1.1",
			DirectDomains: []string{"example.cn"},
		},
	}
	sum := proxyPlan.persistentPolicy()
	if !sum.DropLANPort53 || !sum.RestrictedDNS || !sum.AllowFallbackOrd {
		t.Fatalf("unexpected persistent policy summary: %+v", sum)
	}
	if dec := proxyFallbackDecision(proxyPlan, false, false); dec.Mode != "degraded-ordinary-only" || !dec.KeepProtection || dec.RestartDAE {
		t.Fatalf("unexpected DAE-down fallback decision with AllowFallback: %+v", dec)
	}
	if dec := proxyFallbackDecision(proxyPlan, true, false); dec.Mode != "fallback-ordinary" || !dec.FallbackOrdinary || !dec.RestartDAE {
		t.Fatalf("unexpected node-down decision with active DAE: %+v", dec)
	}
	proxyPlan.Proxy.AllowFallback = false
	if dec := proxyFallbackDecision(proxyPlan, false, false); dec.Mode != "restricted" || !dec.KeepProtection || dec.FallbackOrdinary {
		t.Fatalf("forced-only policy must stay restricted when DAE is down: %+v", dec)
	}
	// CustomDAE is opaque: when down, never auto-fallback to plain upstream AND
	// core nftables must drop LAN->WAN forwarded egress while keeping input management open.
	customPlan := Plan{Config: baseCfg, CustomDAE: customDAEFile}
	customPlan.Config.LAN.Management = []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}}
	if dec := proxyFallbackDecision(customPlan, false, false); dec.Mode != "restricted" || !dec.KeepProtection || dec.FallbackOrdinary || dec.RestartDAE {
		t.Fatalf("custom_dae down must remain restricted: %+v", dec)
	}
	restrictedRules := customPlan.rulesWithProxyState(false)
	fwd := extractChain(restrictedRules, "forward")
	idxDrop := strings.Index(fwd, `iifname "eth1" oifname "eth0" counter drop comment "lrk: custom_dae restricted"`)
	idxAccept := strings.Index(fwd, `iifname "eth1" oifname "eth0" ip saddr 192.168.10.0/24`)
	if idxDrop < 0 || (idxAccept >= 0 && idxDrop > idxAccept) {
		t.Fatalf("restricted CustomDAE must block LAN->WAN forward before generic accept:\n%s", fwd)
	}
	inp := extractChain(restrictedRules, "input")
	if !strings.Contains(inp, `udp sport 68 udp dport 67 accept`) || !strings.Contains(inp, `tcp dport 8443 counter accept`) || !strings.Contains(inp, `tcp dport 22 counter accept`) {
		t.Fatalf("restricted CustomDAE must preserve LAN DHCP and management input:\n%s", inp)
	}
	healthyRules := customPlan.rulesWithProxyState(true)
	if healthyRules != customPlan.rules() || strings.Contains(healthyRules, "custom_dae restricted") {
		t.Fatalf("healthy CustomDAE rules changed unexpectedly:\n%s", healthyRules)
	}
	if core.rulesWithProxyState(false) != core.rules() {
		t.Fatal("pure core rules must not change when DAE is inactive")
	}
	if dns := customPlan.renderDNSWithExtensions(false); !strings.Contains(dns, "no-resolv") || !strings.Contains(dns, "server=127.0.0.1#15353") || strings.Contains(dns, "resolv-file=") {
		t.Fatalf("custom_dae DNS must remain restricted when inactive:\n%s", dns)
	}

	// Revoking extensions returns exact core baseline.
	revoked := Plan{Config: baseCfg}
	if revoked.rules() != core.rules() || revoked.dns() != baseDNS {
		t.Fatal("revoked plan did not match core baseline")
	}
}

func TestFallbackSkipsRestartWhenDAEInactive(t *testing.T) {
	origActive := daeIsActive
	t.Cleanup(func() { daeIsActive = origActive })
	daeIsActive = func() bool { return false }

	p := Plan{
		Proxy: &Policy{
			Direct:        []string{"223.5.5.5"},
			Ordinary:      []string{"9.9.9.9"},
			Forced:        []string{"1.1.1.1"},
			AllowFallback: true,
			DirectDNS:     "223.5.5.5",
			ProtectedDNS:  "1.1.1.1",
		},
	}
	if err := p.fallback(); err != nil {
		t.Fatalf("expected clean no-op when DAE is inactive, got: %v", err)
	}
}

func TestReconcileHomeDNSAndCustomDAEGuard(t *testing.T) {
	origRead := sysReadDNSFile
	origTest := sysTestDNSConf
	origWrite := sysWritePrivate
	origDo := sysDo
	origHome := sysHomeDNSOK
	origList := sysNFTListTable
	origActive := sysActive
	origRestrict := sysApplyRestrictedGuard
	origGuard := sysGuard
	t.Cleanup(func() {
		sysReadDNSFile = origRead
		sysTestDNSConf = origTest
		sysWritePrivate = origWrite
		sysDo = origDo
		sysHomeDNSOK = origHome
		sysNFTListTable = origList
		sysActive = origActive
		sysApplyRestrictedGuard = origRestrict
		sysGuard = origGuard
	})

	p := Plan{
		CustomDAE: customDAEFile,
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "192.168.10.1/24", DHCPStart: "192.168.10.100", DHCPEnd: "192.168.10.200"},
		},
	}
	currentDNS := renderAddonDNS(p.dns(), false)
	restarts := 0
	sysReadDNSFile = func() ([]byte, error) { return []byte(currentDNS), nil }
	sysTestDNSConf = func(string) error { return nil }
	sysWritePrivate = func(_ string, b []byte) error { currentDNS = string(b); return nil }
	sysDo = func(name string, args ...string) error {
		if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
			restarts++
		}
		return nil
	}

	// Unchanged state must not restart dnsmasq.
	sysHomeDNSOK = func() bool { return false }
	if err := reconcileHomeDNS(p); err != nil || restarts != 0 {
		t.Fatalf("unchanged home-dns restarted dnsmasq: restarts=%d err=%v", restarts, err)
	}
	// Delayed startup switches to loopback 5354.
	sysHomeDNSOK = func() bool { return true }
	if err := reconcileHomeDNS(p); err != nil || restarts != 1 || !strings.Contains(currentDNS, "127.0.0.1#5354") {
		t.Fatalf("delayed home-dns did not activate: restarts=%d err=%v dns=%s", restarts, err, currentDNS)
	}
	// Crash / unreachable falls back to local-only.
	sysHomeDNSOK = func() bool { return false }
	if err := reconcileHomeDNS(p); err != nil || restarts != 2 || !strings.Contains(currentDNS, "local=/home.arpa/local/") {
		t.Fatalf("failed home-dns did not fall back to local-only: restarts=%d err=%v dns=%s", restarts, err, currentDNS)
	}

	// CustomDAE runtime guard transitions: crash -> restrict, steady -> no-op, recover -> restore.
	restrictedApplied, guardRestored := 0, 0
	nftState := "table inet lrk {}"
	sysNFTListTable = func() (string, error) { return nftState, nil }
	sysApplyRestrictedGuard = func(Plan) error { restrictedApplied++; nftState = customDAERestrictedMarker; return nil }
	sysGuard = func(Plan) error { guardRestored++; nftState = "table inet lrk {}"; return nil }

	sysActive = func(string) bool { return false }
	if err := reconcileCustomDAEGuard(p); err != nil || restrictedApplied != 1 {
		t.Fatalf("DAE crash did not enforce restricted guard: applied=%d err=%v", restrictedApplied, err)
	}
	if err := reconcileCustomDAEGuard(p); err != nil || restrictedApplied != 1 {
		t.Fatalf("steady restricted state re-applied guard unnecessarily: applied=%d err=%v", restrictedApplied, err)
	}
	sysActive = func(string) bool { return true }
	if err := reconcileCustomDAEGuard(p); err != nil || guardRestored != 1 {
		t.Fatalf("DAE recovery did not restore healthy guard: restored=%d err=%v", guardRestored, err)
	}
}
