package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"linux-router-kit/internal/netstate"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestControlLoopDebounceUrgentAndSuppress(t *testing.T) {
	var (
		mu       sync.Mutex
		triggers []string
	)
	doneCh := make(chan string, 16)
	loop := &ControlLoop{
		Debounce:       80 * time.Millisecond,
		UrgentDelay:    15 * time.Millisecond,
		SelfSuppress:   60 * time.Millisecond,
		FallbackPeriod: 5 * time.Second,
		ReconcileFn: func(trigger string) error {
			mu.Lock()
			triggers = append(triggers, trigger)
			mu.Unlock()
			doneCh <- trigger
			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evCh := make(chan netstate.Event, 16)
	go loop.Run(ctx, evCh)

	// 1. Immediate boot reconcile.
	select {
	case tr := <-doneCh:
		if tr != "boot" {
			t.Fatalf("expected initial trigger 'boot', got %q", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for boot reconcile")
	}

	// 2. Firewall event immediately inside SelfSuppress window must be ignored.
	evCh <- netstate.Event{Kind: netstate.EventFirewall, Urgent: true, Detail: "nftables"}
	select {
	case tr := <-doneCh:
		t.Fatalf("self-induced firewall event should have been suppressed, got %q", tr)
	case <-time.After(35 * time.Millisecond):
	}

	// 3. After SelfSuppress passes, urgent firewall event must fire quickly (< 60ms).
	time.Sleep(45 * time.Millisecond)
	start := time.Now()
	evCh <- netstate.Event{Kind: netstate.EventFirewall, Urgent: true, Detail: "nftables"}
	select {
	case tr := <-doneCh:
		if tr != "firewall:nftables" {
			t.Fatalf("expected 'firewall:nftables', got %q", tr)
		}
		if elapsed := time.Since(start); elapsed > 70*time.Millisecond {
			t.Fatalf("urgent firewall trigger too slow: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for urgent firewall reconcile")
	}

	// 4. Burst of link/addr/route events must coalesce into a single debounced reconcile.
	time.Sleep(70 * time.Millisecond)
	evCh <- netstate.Event{Kind: netstate.EventLink, Detail: "ppp-wan"}
	evCh <- netstate.Event{Kind: netstate.EventAddr, Detail: "198.51.100.10/32"}
	evCh <- netstate.Event{Kind: netstate.EventRoute, Detail: "default"}
	select {
	case tr := <-doneCh:
		if tr != "link:ppp-wan" {
			t.Fatalf("expected coalesced trigger 'link:ppp-wan', got %q", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for coalesced reconcile")
	}
	// Ensure no duplicate reconcile fires from the burst.
	select {
	case tr := <-doneCh:
		t.Fatalf("unexpected extra reconcile after coalesced burst: %q", tr)
	case <-time.After(120 * time.Millisecond):
	}
}

func setupCommittedManagedStore(t *testing.T, p Plan) {
	t.Helper()
	tmp := t.TempDir()
	origStore := store
	t.Cleanup(func() { store = origStore })
	store = nettxn.Store{
		Netplan: filepath.Join(tmp, "netplan"),
		State:   filepath.Join(tmp, "state"),
	}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store.State, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store.State, 0700); err != nil {
		t.Fatal(err)
	}
	hdr, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	managedBytes := append(append([]byte("# lrk "), hdr...), []byte("\nnetwork:\n  version: 2\n")...)
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), managedBytes, 0600); err != nil {
		t.Fatal(err)
	}
	journal := map[string]any{
		"Original": map[string]any{},
		"Current": map[string]any{
			nettxn.Managed: map[string]any{
				"Data": managedBytes,
				"Mode": 0600,
			},
		},
	}
	jBytes, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), jBytes, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReconcilePurgesIPv6ConntrackOnFirewallRestore(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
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
		},
	}
	setupCommittedManagedStore(t, p)

	origDecode := sysDecode
	origCheckGuard := sysCheckGuard
	origQuiet := sysQuiet
	origGuard := sysGuard
	origLink := sysLink
	origText := sysTextFile
	origActive := sysActive
	origDo := sysDo
	origEnable := sysEnable
	origPurgeV4 := purgeInboundWANConntrack
	origPurgeV6 := purgeInboundWANConntrackV6
	origIfaceV6Pfx := dhcp6cIfaceIPv6Prefix
	origLockdown := failClosedLockdown
	t.Cleanup(func() {
		sysDecode = origDecode
		sysCheckGuard = origCheckGuard
		sysQuiet = origQuiet
		sysGuard = origGuard
		sysLink = origLink
		sysTextFile = origText
		sysActive = origActive
		sysDo = origDo
		sysEnable = origEnable
		purgeInboundWANConntrack = origPurgeV4
		purgeInboundWANConntrackV6 = origPurgeV6
		dhcp6cIfaceIPv6Prefix = origIfaceV6Pfx
		failClosedLockdown = origLockdown
	})

	sysDecode = func(nettxn.File) (Plan, error) { return p, nil }
	sysCheckGuard = func(Plan) error { return errors.New("table inet lrk missing") }
	sysQuiet = func() error { return nil }
	guardRestored := false
	sysGuard = func(Plan) error {
		guardRestored = true
		return nil
	}
	sysLink = func(Plan) error { return nil }
	sysTextFile = func(path string) string {
		if path == ipv4ForwardPath || path == ipv6ForwardPath {
			return "1"
		}
		return ""
	}
	sysActive = func(unit string) bool { return unit == dnsService || unit == dhcp6cService }
	sysDo = func(name string, args ...string) error {
		if len(args) > 0 && args[0] == "is-failed" {
			return errors.New("not failed")
		}
		return nil
	}
	sysEnable = func(Plan) error { return nil }
	failClosedLockdown = func(reason, wan string) error {
		t.Fatalf("unexpected lockdown: %s (%s)", reason, wan)
		return nil
	}

	dhcp6cIfaceIPv6Prefix = func(ifName string) []string {
		if ifName != "enp2s0" {
			t.Fatalf("unexpected interface %q", ifName)
		}
		return []string{"2001:db8:99::/64", "2001:db8:2::/64"}
	}

	var gotV6Prefixes []netip.Prefix
	purgeInboundWANConntrack = func(netip.Prefix, bool) (uint, error) { return 3, nil }
	purgeInboundWANConntrackV6 = func(prefixes []netip.Prefix) (uint, error) {
		gotV6Prefixes = append([]netip.Prefix(nil), prefixes...)
		return 5, nil
	}

	before := currentDaemonStatus()
	if err := reconcile(); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if !guardRestored {
		t.Fatal("expected guard to be restored")
	}
	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("2001:db8:2::/64"),
		netip.MustParsePrefix("fd12:3456:789a::/64"),
		netip.MustParsePrefix("2001:db8:99::/64"),
	}
	if !slices.Equal(gotV6Prefixes, wantPrefixes) {
		t.Fatalf("unexpected LAN IPv6 prefixes passed to purgeInboundWANConntrackV6: got %v, want %v", gotV6Prefixes, wantPrefixes)
	}
	after := currentDaemonStatus()
	if after.FirewallRestores != before.FirewallRestores+1 {
		t.Fatalf("expected FirewallRestores to increment by 1: before=%d after=%d", before.FirewallRestores, after.FirewallRestores)
	}
	if after.ConntrackPurged != before.ConntrackPurged+8 {
		t.Fatalf("expected ConntrackPurged to add v4(3)+v6(5)=8: before=%d after=%d", before.ConntrackPurged, after.ConntrackPurged)
	}
}

func TestReconcileFastPathChecksIPv6ForwardingAndDHCP6C(t *testing.T) {
	dualAuto := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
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
		},
	}
	setupCommittedManagedStore(t, dualAuto)

	origDecode := sysDecode
	origCheckGuard := sysCheckGuard
	origLink := sysLink
	origText := sysTextFile
	origActive := sysActive
	origDo := sysDo
	origQuiet := sysQuiet
	origEnable := sysEnable
	origStartDHCP6C := sysStartDHCP6C
	origStopDHCP6C := sysStopDHCP6C
	origLockdown := failClosedLockdown
	t.Cleanup(func() {
		sysDecode = origDecode
		sysCheckGuard = origCheckGuard
		sysLink = origLink
		sysTextFile = origText
		sysActive = origActive
		sysDo = origDo
		sysQuiet = origQuiet
		sysEnable = origEnable
		sysStartDHCP6C = origStartDHCP6C
		sysStopDHCP6C = origStopDHCP6C
		failClosedLockdown = origLockdown
	})

	activePlan := dualAuto
	sysDecode = func(nettxn.File) (Plan, error) { return activePlan, nil }
	sysCheckGuard = func(Plan) error { return nil }
	sysLink = func(Plan) error { return nil }
	var sysctlCalls []string
	sysDo = func(name string, args ...string) error {
		if len(args) > 0 && args[0] == "is-failed" {
			return errors.New("not failed")
		}
		if name == "sysctl" {
			sysctlCalls = append(sysctlCalls, args[len(args)-1])
		}
		return nil
	}
	var quietCalls int
	sysQuiet = func() error {
		quietCalls++
		return nil
	}
	var startDHCP6CCalls, stopDHCP6CCalls int
	sysStartDHCP6C = func(Plan) error {
		startDHCP6CCalls++
		return nil
	}
	sysStopDHCP6C = func() error {
		stopDHCP6CCalls++
		return nil
	}
	failClosedLockdown = func(reason, wan string) error {
		t.Fatalf("unexpected lockdown: %s (%s)", reason, wan)
		return nil
	}

	var enableCalls int
	sysEnable = func(Plan) error {
		enableCalls++
		return nil
	}

	fwd := map[string]string{
		ipv4ForwardPath: "1",
		ipv6ForwardPath: "1",
	}
	units := map[string]bool{
		dnsService:    true,
		dhcp6cService: true,
	}
	sysTextFile = func(path string) string { return fwd[path] }
	sysActive = func(unit string) bool { return units[unit] }

	// 1. All healthy -> fast path (enable not called).
	enableCalls = 0
	if err := reconcile(); err != nil {
		t.Fatalf("reconcile fast path failed: %v", err)
	}
	if enableCalls != 0 {
		t.Fatalf("expected fast path without enable(), got enableCalls=%d", enableCalls)
	}

	// 2. IPv6 forwarding dropped to 0 -> repair ONLY sysctl, never touch IPv4 (no quiet/enable).
	fwd[ipv6ForwardPath] = "0"
	enableCalls, quietCalls, sysctlCalls = 0, 0, nil
	if err := reconcile(); err != nil {
		t.Fatalf("reconcile forwarding6=0 failed: %v", err)
	}
	if enableCalls != 0 || quietCalls != 0 {
		t.Fatalf("IPv6 forwarding drift must not disrupt IPv4: enableCalls=%d quietCalls=%d", enableCalls, quietCalls)
	}
	if !slices.Contains(sysctlCalls, "net.ipv6.conf.all.forwarding=1") {
		t.Fatalf("expected direct ipv6 forwarding repair, got sysctlCalls=%v", sysctlCalls)
	}

	// 3. IPv6 forwarding is 1, but dhcp6c died -> restart ONLY dhcp6c, never touch IPv4 (no quiet/enable).
	fwd[ipv6ForwardPath] = "1"
	units[dhcp6cService] = false
	enableCalls, quietCalls, startDHCP6CCalls = 0, 0, 0
	if err := reconcile(); err != nil {
		t.Fatalf("reconcile dhcp6c inactive failed: %v", err)
	}
	if enableCalls != 0 || quietCalls != 0 {
		t.Fatalf("dhcp6c crash must not disrupt IPv4: enableCalls=%d quietCalls=%d", enableCalls, quietCalls)
	}
	if startDHCP6CCalls != 1 {
		t.Fatalf("expected isolated dhcp6c restart, got startDHCP6CCalls=%d", startDHCP6CCalls)
	}

	// 4. Router-only IPv6 expects ipv6 forwarding=0 and dhcp6c active.
	activePlan = dualAuto
	activePlan.Config.IPv6 = &router.IPv6Config{
		Enabled: true,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "disabled"},
	}
	fwd[ipv6ForwardPath] = "0"
	units[dhcp6cService] = true
	enableCalls, quietCalls, sysctlCalls = 0, 0, nil
	if err := reconcile(); err != nil {
		t.Fatalf("reconcile router-only fast path failed: %v", err)
	}
	if enableCalls != 0 || quietCalls != 0 || len(sysctlCalls) != 0 {
		t.Fatalf("expected router-only fast path without side effects, got enable=%d quiet=%d sysctl=%v", enableCalls, quietCalls, sysctlCalls)
	}

	fwd[ipv6ForwardPath] = "1"
	enableCalls, quietCalls, sysctlCalls = 0, 0, nil
	if err := reconcile(); err != nil {
		t.Fatalf("reconcile router-only forwarding6=1 failed: %v", err)
	}
	if enableCalls != 0 || quietCalls != 0 {
		t.Fatalf("router-only ipv6 forwarding drift must not disrupt IPv4: enableCalls=%d quietCalls=%d", enableCalls, quietCalls)
	}
	if !slices.Contains(sysctlCalls, "net.ipv6.conf.all.forwarding=0") {
		t.Fatalf("expected direct ipv6 forwarding=0 repair, got sysctlCalls=%v", sysctlCalls)
	}
}
