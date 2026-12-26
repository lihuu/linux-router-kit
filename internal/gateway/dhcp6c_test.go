package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func boolPtr(v bool) *bool { return &v }

func testIPv6Plan(wanMode, ipv6WANMode, ipv6LANMode string, reqPD *bool, hint uint8, lanIfs []string) Plan {
	wan := router.WAN{
		Interface: "eth0",
		Mode:      wanMode,
	}
	if wanMode == "pppoe" {
		wan.PPPoE = &router.PPPoEConfig{Username: "u@isp"}
	}
	return Plan{
		Config: router.Config{
			WAN: wan,
			LAN: router.LAN{
				Interfaces:  lanIfs,
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN: router.IPv6WAN{
					Mode:         ipv6WANMode,
					RequestPD:    reqPD,
					PDHintLength: hint,
				},
				LAN: router.IPv6LAN{
					Mode: ipv6LANMode,
				},
			},
		},
	}
}

func TestDHCP6CNeeded(t *testing.T) {
	cases := []struct {
		name string
		plan Plan
		want bool
	}{
		{
			name: "ipv6 nil",
			plan: Plan{Config: router.Config{WAN: router.WAN{Interface: "eth0", Mode: "dhcp"}, LAN: router.LAN{Interfaces: []string{"eth1"}}}},
			want: false,
		},
		{
			name: "ipv6 disabled",
			plan: func() Plan {
				p := testIPv6Plan("dhcp", "auto", "slaac", nil, 0, []string{"eth1"})
				p.Config.IPv6.Enabled = false
				return p
			}(),
			want: false,
		},
		{
			name: "link only",
			plan: func() Plan {
				p := testIPv6Plan("dhcp", "auto", "slaac", nil, 0, []string{"eth1"})
				p.LinkOnly = true
				return p
			}(),
			want: false,
		},
		{
			name: "dhcp auto default",
			plan: testIPv6Plan("dhcp", "", "slaac", nil, 0, []string{"eth1"}),
			want: true,
		},
		{
			name: "pppoe auto explicit",
			plan: testIPv6Plan("pppoe", "auto", "slaac", nil, 56, []string{"eth1", "eth2"}),
			want: true,
		},
		{
			name: "router-only auto",
			plan: testIPv6Plan("dhcp", "auto", "disabled", nil, 0, []string{"eth1"}),
			want: true,
		},
		{
			name: "static ipv6 wan",
			plan: testIPv6Plan("static", "static", "slaac", nil, 0, []string{"eth1"}),
			want: false,
		},
		{
			name: "disabled ipv6 wan",
			plan: testIPv6Plan("dhcp", "disabled", "slaac", nil, 0, []string{"eth1"}),
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := dhcp6cNeeded(tc.plan); got != tc.want {
				t.Fatalf("dhcp6cNeeded() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDHCP6CBinaryCheck(t *testing.T) {
	origBin := dhcpcdBinary
	origLookPath := dhcpcdLookPath
	t.Cleanup(func() {
		dhcpcdBinary = origBin
		dhcpcdLookPath = origLookPath
	})

	tmp := t.TempDir()
	execBin := filepath.Join(tmp, "dhcpcd")
	if err := os.WriteFile(execBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	nonExec := filepath.Join(tmp, "not-exec")
	if err := os.WriteFile(nonExec, []byte("text"), 0644); err != nil {
		t.Fatal(err)
	}

	dhcpcdBinary = execBin
	dhcpcdLookPath = func(string) (string, error) { return "", errors.New("not found") }
	if err := checkDHCP6CBinaryImpl(); err != nil {
		t.Fatalf("expected executable binary to pass, got %v", err)
	}

	dhcpcdBinary = nonExec
	if err := checkDHCP6CBinaryImpl(); err == nil {
		t.Fatal("expected non-executable binary to fail")
	}

	dhcpcdBinary = filepath.Join(tmp, "missing")
	if err := checkDHCP6CBinaryImpl(); err == nil {
		t.Fatal("expected missing binary to fail")
	}

	dhcpcdLookPath = func(name string) (string, error) {
		if name == "dhcpcd" {
			return execBin, nil
		}
		return "", errors.New("not found")
	}
	if err := checkDHCP6CBinaryImpl(); err != nil {
		t.Fatalf("expected LookPath fallback to pass, got %v", err)
	}
}

func TestRenderDHCP6CConfig(t *testing.T) {
	t.Run("dhcp single lan default pd 60", func(t *testing.T) {
		p := testIPv6Plan("dhcp", "auto", "slaac", nil, 0, []string{"eth1"})
		got := renderDHCP6CConfig(p)
		for _, want := range []string{
			"# Managed by linux-router-kit",
			"duid",
			"persistent",
			"option rapid_commit",
			"ipv6only",
			"noipv4",
			"noarp",
			"noipv4ll",
			"nohook resolv.conf,hostname,ntp.conf,timezone,wpa_supplicant,lookup-hostname",
			"script /usr/lib/linux-router-kit/dhcp6c-hook",
			"allowinterfaces eth0 eth1",
			"interface eth1\n  noipv6rs",
			"interface eth0\n  ipv6rs\n  iaid 1\n  ia_na 1\n  ia_pd 1/::/60 eth1/0/64",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q in:\n%s", want, got)
			}
		}
		if strings.Contains(got, "denyinterfaces") {
			t.Fatalf("denyinterfaces must not be emitted (breaks dhcpcd 10.3.0):\n%s", got)
		}
	})

	t.Run("pppoe bridge lan hint 56", func(t *testing.T) {
		p := testIPv6Plan("pppoe", "auto", "slaac", boolPtr(true), 56, []string{"eth1", "eth2"})
		got := renderDHCP6CConfig(p)
		for _, want := range []string{
			"allowinterfaces ppp-wan br-lan",
			"interface br-lan\n  noipv6rs",
			"interface ppp-wan\n  ipv6rs\n  iaid 1\n  ia_na 1\n  ia_pd 1/::/56 br-lan/0/64",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q in:\n%s", want, got)
			}
		}
	})

	t.Run("router-only lan disabled", func(t *testing.T) {
		p := testIPv6Plan("dhcp", "auto", "disabled", boolPtr(true), 56, []string{"eth1"})
		got := renderDHCP6CConfig(p)
		if !strings.Contains(got, "allowinterfaces eth0\n") {
			t.Fatalf("expected allowinterfaces with only WAN in router-only mode:\n%s", got)
		}
		if strings.Contains(got, "interface eth1") {
			t.Fatalf("did not expect LAN interface block in router-only mode:\n%s", got)
		}
		if strings.Contains(got, "ia_pd") {
			t.Fatalf("did not expect ia_pd in router-only mode:\n%s", got)
		}
	})

	t.Run("no-pd with lan active", func(t *testing.T) {
		p := testIPv6Plan("dhcp", "auto", "slaac", boolPtr(false), 60, []string{"eth1"})
		got := renderDHCP6CConfig(p)
		if !strings.Contains(got, "allowinterfaces eth0 eth1\n") {
			t.Fatalf("expected allowinterfaces eth0 eth1:\n%s", got)
		}
		if !strings.Contains(got, "interface eth1\n  noipv6rs") {
			t.Fatalf("expected interface eth1 noipv6rs:\n%s", got)
		}
		if strings.Contains(got, "ia_pd") {
			t.Fatalf("did not expect ia_pd when request_pd is false:\n%s", got)
		}
	})
}

func TestStartAndStopDHCP6C(t *testing.T) {
	origConf := dhcp6cConfigPath
	origState := ipv6StatePath
	origBinCheck := dhcpcdBinaryCheck
	origRun := dhcp6cRun
	origDo := dhcp6cDo
	t.Cleanup(func() {
		dhcp6cConfigPath = origConf
		ipv6StatePath = origState
		dhcpcdBinaryCheck = origBinCheck
		dhcp6cRun = origRun
		dhcp6cDo = origDo
	})

	tmp := t.TempDir()
	dhcp6cConfigPath = filepath.Join(tmp, "run", "linux-router-kit-dhcp6c.conf")
	ipv6StatePath = filepath.Join(tmp, "run", "linux-router-kit-ipv6-state.json")
	dhcpcdBinaryCheck = func() error { return nil }

	var calls []string
	unitActive := false
	dhcp6cRun = func(_ string, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
			if unitActive {
				return "active", nil
			}
			return "inactive", errors.New("inactive")
		}
		return "", nil
	}
	dhcp6cDo = func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "systemctl" && len(args) >= 2 {
			switch args[0] {
			case "restart":
				unitActive = true
			case "stop":
				unitActive = false
			case "is-failed":
				return errors.New("not failed")
			}
		}
		return nil
	}

	p := testIPv6Plan("dhcp", "auto", "slaac", nil, 60, []string{"eth1"})
	if err := startDHCP6C(p); err != nil {
		t.Fatalf("startDHCP6C failed: %v", err)
	}
	confInfo, err := os.Stat(dhcp6cConfigPath)
	if err != nil || confInfo.Mode().Perm() != 0600 {
		t.Fatalf("unexpected config file info: %v, err=%v", confInfo, err)
	}
	if !slices.Contains(calls, "systemctl restart "+dhcp6cService) {
		t.Fatalf("expected systemctl restart, got calls: %v", calls)
	}

	// Second call with identical config while unit is active must not restart dhcp6c.
	origActiveFn := dhcp6cActive
	t.Cleanup(func() { dhcp6cActive = origActiveFn })
	dhcp6cActive = func(unit string) bool { return unitActive && unit == dhcp6cService }
	calls = nil
	if err := startDHCP6C(p); err != nil {
		t.Fatalf("idempotent startDHCP6C failed: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected no restart for unchanged config while active, got calls: %v", calls)
	}

	// Write a runtime state file, then switch to IPv6 disabled -> startDHCP6C must stop and clean up.
	if err := os.WriteFile(ipv6StatePath, []byte(`{"last_event":"BOUND6"}`), 0644); err != nil {
		t.Fatal(err)
	}
	calls = nil
	p.Config.IPv6.Enabled = false
	if err := startDHCP6C(p); err != nil {
		t.Fatalf("startDHCP6C(disabled) failed: %v", err)
	}
	if !slices.Contains(calls, "systemctl stop "+dhcp6cService) {
		t.Fatalf("expected systemctl stop, got calls: %v", calls)
	}
	if _, err := os.Stat(dhcp6cConfigPath); !os.IsNotExist(err) {
		t.Fatalf("expected config file removed, err=%v", err)
	}
	if _, err := os.Stat(ipv6StatePath); !os.IsNotExist(err) {
		t.Fatalf("expected ipv6 state file removed, err=%v", err)
	}
}

func TestDHCP6CPreflight(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	origDecode := dhcp6cDecode
	origGuard := dhcp6cGuardCheck
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
		dhcp6cDecode = origDecode
		dhcp6cGuardCheck = origGuard
	})

	tmp := t.TempDir()
	store = nettxn.Store{
		Netplan: filepath.Join(tmp, "netplan"),
		State:   filepath.Join(tmp, "state"),
	}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}

	var locked bool
	var gotReason, gotWAN string
	failClosedLockdown = func(reason, wan string) error {
		locked = true
		gotReason = reason
		gotWAN = wan
		return errors.New("lockdown:" + reason)
	}

	// 1. Unconfigured host -> error, no lockdown.
	if err := runDHCP6CPreflight(); err == nil || locked {
		t.Fatalf("expected unconfigured preflight error without lockdown (err=%v, locked=%v)", err, locked)
	}

	// 2. Managed marker without journal -> fail-closed lockdown.
	if err := writeManagedMarker("eth0"); err != nil {
		t.Fatal(err)
	}
	if err := runDHCP6CPreflight(); err == nil || !locked || gotWAN != "eth0" {
		t.Fatalf("expected lockdown on missing journal (err=%v, locked=%v, wan=%q)", err, locked, gotWAN)
	}

	// 3. Expired pending transaction -> fail-closed lockdown.
	locked = false
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), []byte(`{"Pending":{"Deadline":"2020-01-01T00:00:00Z","Stopped":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runDHCP6CPreflight(); err == nil || !locked {
		t.Fatalf("expected lockdown on expired pending txn (err=%v, locked=%v)", err, locked)
	}

	// Prepare matching committed managed snapshot + journal.
	managedData := []byte("# lrk {}\nnetwork:\n  version: 2\n")
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), managedData, 0600); err != nil {
		t.Fatal(err)
	}
	snap := map[string]any{
		"Current": map[string]nettxn.File{
			nettxn.Managed: {Data: managedData, Mode: 0600},
		},
	}
	jBytes, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), jBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// 4. Tampered managed file -> fail-closed lockdown.
	locked = false
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), []byte("# tampered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runDHCP6CPreflight(); err == nil || !locked {
		t.Fatalf("expected lockdown on tampered managed file (err=%v, locked=%v)", err, locked)
	}
	// Restore matching file.
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), managedData, 0600); err != nil {
		t.Fatal(err)
	}

	// 5. Committed plan does not need dhcp6c (IPv6 disabled) -> error without lockdown.
	locked = false
	pDisabled := testIPv6Plan("dhcp", "auto", "slaac", nil, 60, []string{"eth1"})
	pDisabled.Config.IPv6.Enabled = false
	dhcp6cDecode = func(nettxn.File) (Plan, error) { return pDisabled, nil }
	if err := runDHCP6CPreflight(); err == nil || locked {
		t.Fatalf("expected refusal without lockdown when dhcp6c not needed (err=%v, locked=%v)", err, locked)
	}

	// 6. Committed plan needs dhcp6c, but firewall guard check fails -> fail-closed lockdown.
	locked = false
	pAuto := testIPv6Plan("dhcp", "auto", "slaac", nil, 60, []string{"eth1"})
	dhcp6cDecode = func(nettxn.File) (Plan, error) { return pAuto, nil }
	dhcp6cGuardCheck = func(Plan) error { return errors.New("nft table missing") }
	if err := runDHCP6CPreflight(); err == nil || !locked || !strings.Contains(gotReason, "firewall guard") {
		t.Fatalf("expected lockdown when guard check fails (err=%v, locked=%v, reason=%q)", err, locked, gotReason)
	}

	// 7. Committed plan needs dhcp6c and guard check passes -> nil.
	locked = false
	dhcp6cGuardCheck = func(Plan) error { return nil }
	if err := runDHCP6CPreflight(); err != nil || locked {
		t.Fatalf("expected preflight success, got err=%v locked=%v", err, locked)
	}
}

func TestDHCP6CHookStateTransitionsAndDNS(t *testing.T) {
	origState := ipv6StatePath
	origLive := dhcp6cLivePlan
	origRun := dhcp6cRun
	origDo := dhcp6cDo
	origNow := dhcp6cNow
	t.Cleanup(func() {
		ipv6StatePath = origState
		dhcp6cLivePlan = origLive
		dhcp6cRun = origRun
		dhcp6cDo = origDo
		dhcp6cNow = origNow
	})

	tmp := t.TempDir()
	ipv6StatePath = filepath.Join(tmp, "ipv6-state.json")
	fixedTime := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	dhcp6cNow = func() time.Time { return fixedTime }

	p := testIPv6Plan("dhcp", "auto", "slaac", boolPtr(true), 60, []string{"eth1", "eth2"})
	p.Config.IPv6.LAN.StaticPrefix = "2001:db8:99::/64"
	p.Config.IPv6.LAN.ULAEnabled = true
	p.Config.IPv6.LAN.ULAPrefix = "fd12:3456:789a::/64"
	dhcp6cLivePlan = func() (Plan, bool, error) { return p, true, nil }

	currentDNS := "Link 2 (eth0): 223.5.5.5 114.114.114.114"
	var doCalls []string
	dhcp6cRun = func(_ string, name string, args ...string) (string, error) {
		if name == "resolvectl" && len(args) >= 2 && args[0] == "dns" {
			return currentDNS, nil
		}
		return "", nil
	}
	dhcp6cDo = func(name string, args ...string) error {
		call := name + " " + strings.Join(args, " ")
		doCalls = append(doCalls, call)
		if name == "resolvectl" && len(args) >= 2 && args[0] == "dns" {
			if len(args) == 3 && args[2] == "" {
				currentDNS = "Link 2 (eth0): "
			} else {
				currentDNS = "Link 2 (eth0): " + strings.Join(args[2:], " ")
			}
		}
		return nil
	}

	runEnv := func(kv map[string]string) {
		t.Helper()
		environ := make([]string, 0, len(kv))
		for k, v := range kv {
			environ = append(environ, k+"="+v)
		}
		if err := runDHCP6CHookWithEnv(func(k string) string { return kv[k] }, environ); err != nil {
			t.Fatalf("hook(%s) failed: %v", kv["reason"], err)
		}
	}

	// 1. PREINIT -> no premature no_pd_warning.
	runEnv(map[string]string{"reason": "PREINIT", "interface": "eth0"})
	st := loadIPv6RuntimeState()
	if st.LastEvent != "PREINIT" || st.NoPDWarning {
		t.Fatalf("unexpected PREINIT state: %+v", st)
	}

	// 2. ROUTERADVERT with gateway + mixed valid/unsafe RDNSS, no PD yet -> no_pd_warning=true, IPv4 DNS preserved.
	doCalls = nil
	runEnv(map[string]string{
		"reason":    "ROUTERADVERT",
		"interface": "eth0",
		"ra1_addr":  "fe80::1",
		"new_rdnss": "2001:4860:4860::8888 ::1 :: fe80::1 ff02::1 2001:db8:99::1 fd12:3456:789a::1 bad-ip",
	})
	st = loadIPv6RuntimeState()
	if st.WANGateway != "fe80::1" || !st.NoPDWarning {
		t.Fatalf("unexpected ROUTERADVERT state: %+v", st)
	}
	if !slices.Equal(st.WANDNS, []string{"2001:4860:4860::8888"}) {
		t.Fatalf("unexpected filtered WANDNS: %v", st.WANDNS)
	}
	wantDNS := "resolvectl dns eth0 223.5.5.5 114.114.114.114 2001:4860:4860::8888"
	if !slices.Contains(doCalls, wantDNS) {
		t.Fatalf("expected %q in calls: %v", wantDNS, doCalls)
	}

	// 2b. dhcpcd 10.x ROUTERADVERT uses nd1_from and nd1_rdnss1_servers.
	doCalls = nil
	runEnv(map[string]string{
		"reason":            "ROUTERADVERT",
		"interface":         "eth0",
		"nd1_from":          "fe80::215:5dff:fe02:505",
		"nd1_rdnss1_servers": "2001:db8:1::1",
	})
	st = loadIPv6RuntimeState()
	if st.WANGateway != "fe80::215:5dff:fe02:505" {
		t.Fatalf("expected nd1_from gateway, got %+v", st)
	}
	if !slices.Equal(st.WANDNS, []string{"2001:db8:1::1"}) {
		t.Fatalf("expected nd1_rdnss1_servers DNS, got %v", st.WANDNS)
	}
	wantNDDNS := "resolvectl dns eth0 223.5.5.5 114.114.114.114 2001:db8:1::1"
	if !slices.Contains(doCalls, wantNDDNS) {
		t.Fatalf("expected %q in calls: %v", wantNDDNS, doCalls)
	}

	// 3. BOUND6 with IA_NA + IA_PD + DNS (including an address inside the delegated PD prefix!) -> clears no_pd_warning, sends SIGHUP.
	doCalls = nil
	runEnv(map[string]string{
		"reason":                         "BOUND6",
		"interface":                      "eth0",
		"new_dhcp6_ia_na1_ia_addr1":      "2001:db8:1::100",
		"new_dhcp6_ia_pd1_prefix1":       "2001:db8:2::",
		"new_dhcp6_ia_pd1_prefix1_length": "60",
		"new_dhcp6_ia_pd1_prefix1_pltime": "3600",
		"new_dhcp6_ia_pd1_prefix1_vltime": "7200",
		"new_dhcp6_name_servers":         "2400:3200::1 2001:db8:2::53",
	})
	st = loadIPv6RuntimeState()
	if !slices.Equal(st.WANAddresses, []string{"2001:db8:1::100"}) {
		t.Fatalf("unexpected WANAddresses: %v", st.WANAddresses)
	}
	if st.PDPrefix != "2001:db8:2::/60" || st.PDLength != 60 || st.PDPreferredLft != 3600 || st.PDValidLft != 7200 {
		t.Fatalf("unexpected PD fields: %+v", st)
	}
	if st.NoPDWarning {
		t.Fatalf("expected no_pd_warning cleared after receiving PD: %+v", st)
	}
	if !slices.Equal(st.WANDNS, []string{"2400:3200::1"}) {
		t.Fatalf("expected PD-local DNS filtered out, got %v", st.WANDNS)
	}
	if !slices.Contains(doCalls, "resolvectl dns eth0 223.5.5.5 114.114.114.114 2400:3200::1") {
		t.Fatalf("expected merged IPv4+IPv6 DNS call, got: %v", doCalls)
	}
	if !slices.Contains(doCalls, "systemctl kill -s HUP "+daemonService) {
		t.Fatalf("expected SIGHUP to daemon on BOUND6, got: %v", doCalls)
	}

	// 4. DELEGATED6 on br-lan -> records LAN prefix without clobbering WANAddresses, sends SIGHUP.
	doCalls = nil
	runEnv(map[string]string{
		"reason":                     "DELEGATED6",
		"interface":                  "br-lan",
		"new_delegated_dhcp6_prefix": "2001:db8:2::/64",
		"new_ip6_address":            "2001:db8:2::1/64",
	})
	st = loadIPv6RuntimeState()
	if !slices.Equal(st.WANAddresses, []string{"2001:db8:1::100"}) {
		t.Fatalf("DELEGATED6 must not overwrite WANAddresses: %v", st.WANAddresses)
	}
	if !slices.Equal(st.LANPrefixes, []string{"2001:db8:2::/64"}) {
		t.Fatalf("unexpected LANPrefixes: %v", st.LANPrefixes)
	}
	if !slices.Contains(doCalls, "systemctl kill -s HUP "+daemonService) {
		t.Fatalf("expected SIGHUP on DELEGATED6, got: %v", doCalls)
	}

	// 5. EXPIRE6 on WAN -> clears IPv6 state, removes IPv6 DNS while preserving IPv4 DNS, sends SIGHUP.
	doCalls = nil
	runEnv(map[string]string{
		"reason":    "EXPIRE6",
		"interface": "eth0",
	})
	st = loadIPv6RuntimeState()
	if len(st.WANAddresses) != 0 || st.WANGateway != "" || st.PDPrefix != "" || st.PDLength != 0 || len(st.LANPrefixes) != 0 || st.NoPDWarning {
		t.Fatalf("expected cleared IPv6 state after EXPIRE6, got: %+v", st)
	}
	if !slices.Contains(doCalls, "resolvectl dns eth0 223.5.5.5 114.114.114.114") {
		t.Fatalf("expected IPv4 DNS preserved when IPv6 expires, got: %v", doCalls)
	}
	if !slices.Contains(doCalls, "systemctl kill -s HUP "+daemonService) {
		t.Fatalf("expected SIGHUP on EXPIRE6, got: %v", doCalls)
	}
}

func TestMergeResolvectlDNSFamilyPreservation(t *testing.T) {
	origState := ipv6StatePath
	origLive := dhcp6cLivePlan
	origRun := dhcp6cRun
	origDo := dhcp6cDo
	t.Cleanup(func() {
		ipv6StatePath = origState
		dhcp6cLivePlan = origLive
		dhcp6cRun = origRun
		dhcp6cDo = origDo
	})

	ipv6StatePath = filepath.Join(t.TempDir(), "state.json")
	p := testIPv6Plan("pppoe", "auto", "slaac", nil, 60, []string{"eth1"})
	dhcp6cLivePlan = func() (Plan, bool, error) { return p, true, nil }

	currentDNS := "Link 5 (ppp-wan): 223.5.5.5 2400:3200::1"
	var lastArgs []string
	dhcp6cRun = func(_ string, name string, args ...string) (string, error) {
		if name == "resolvectl" && len(args) >= 2 && args[0] == "dns" {
			return currentDNS, nil
		}
		return "", nil
	}
	dhcp6cDo = func(name string, args ...string) error {
		lastArgs = append([]string{name}, args...)
		if name == "resolvectl" && len(args) >= 2 && args[0] == "dns" {
			if len(args) == 3 && args[2] == "" {
				currentDNS = "Link 5 (ppp-wan): "
			} else {
				currentDNS = "Link 5 (ppp-wan): " + strings.Join(args[2:], " ")
			}
		}
		return nil
	}

	// PPPv4 up updates IPv4 DNS while preserving existing IPv6 DNS and filtering LAN/loopback IPs.
	var buf bytes.Buffer
	if err := dhcp6cCommand([]string{"dhcp6c", "merge-dns", "ppp-wan", "v4", "1.1.1.1", "192.168.2.1", "127.0.0.1", "8.8.8.8"}, &buf); err != nil {
		t.Fatalf("merge-dns v4 failed: %v", err)
	}
	want := []string{"resolvectl", "dns", "ppp-wan", "1.1.1.1", "8.8.8.8", "2400:3200::1"}
	if !slices.Equal(lastArgs, want) {
		t.Fatalf("got %v, want %v", lastArgs, want)
	}

	// IPv6 update updates IPv6 DNS while preserving IPv4 DNS.
	if err := dhcp6cCommand([]string{"dhcp6c", "merge-dns", "ppp-wan", "v6", "2606:4700:4700::1111", "::1"}, &buf); err != nil {
		t.Fatalf("merge-dns v6 failed: %v", err)
	}
	want = []string{"resolvectl", "dns", "ppp-wan", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	if !slices.Equal(lastArgs, want) {
		t.Fatalf("got %v, want %v", lastArgs, want)
	}

	// Clearing v6 keeps v4 intact.
	if err := dhcp6cCommand([]string{"dhcp6c", "merge-dns", "ppp-wan", "v6"}, &buf); err != nil {
		t.Fatalf("merge-dns clear v6 failed: %v", err)
	}
	want = []string{"resolvectl", "dns", "ppp-wan", "1.1.1.1", "8.8.8.8"}
	if !slices.Equal(lastArgs, want) {
		t.Fatalf("got %v, want %v", lastArgs, want)
	}

	// Clearing v4 when no v6 remains resets resolvectl cleanly.
	if err := dhcp6cCommand([]string{"dhcp6c", "merge-dns", "ppp-wan", "v4"}, &buf); err != nil {
		t.Fatalf("merge-dns clear v4 failed: %v", err)
	}
	want = []string{"resolvectl", "dns", "ppp-wan", ""}
	if !slices.Equal(lastArgs, want) {
		t.Fatalf("got %v, want %v", lastArgs, want)
	}
}

func TestReadIPv6Status(t *testing.T) {
	origState := ipv6StatePath
	origActive := dhcp6cActive
	origRun := dhcp6cRun
	origAddrs := dhcp6cIfaceIPv6Addrs
	origPrefixes := dhcp6cIfaceIPv6Prefix
	origLive := dhcp6cLivePlan
	t.Cleanup(func() {
		ipv6StatePath = origState
		dhcp6cActive = origActive
		dhcp6cRun = origRun
		dhcp6cIfaceIPv6Addrs = origAddrs
		dhcp6cIfaceIPv6Prefix = origPrefixes
		dhcp6cLivePlan = origLive
	})

	tmp := t.TempDir()
	ipv6StatePath = filepath.Join(tmp, "state.json")
	dhcp6cRun = func(_ string, _ string, _ ...string) (string, error) { return "", errors.New("no resolvectl") }
	dhcp6cIfaceIPv6Addrs = func(string) []string { return nil }
	dhcp6cIfaceIPv6Prefix = func(string) []string { return nil }

	t.Run("disabled", func(t *testing.T) {
		dhcp6cActive = func(string) bool { return false }
		p := Plan{Config: router.Config{WAN: router.WAN{Interface: "eth0", Mode: "dhcp"}, LAN: router.LAN{Interfaces: []string{"eth1"}}}}
		st := readIPv6Status(p)
		if st.Enabled || st.NoPDWarning || st.DHCP6CActive {
			t.Fatalf("unexpected disabled status: %+v", st)
		}
	})

	t.Run("static wan and lan", func(t *testing.T) {
		dhcp6cActive = func(string) bool { return false }
		p := testIPv6Plan("static", "static", "slaac", nil, 0, []string{"eth1"})
		p.Config.IPv6.WAN.AddressCIDR = "2001:db8:1::2/64"
		p.Config.IPv6.WAN.Gateway = "2001:db8:1::1"
		p.Config.IPv6.WAN.DNS = []string{"2400:3200::1"}
		p.Config.IPv6.LAN.StaticPrefix = "2001:db8:2::/64"
		p.Config.IPv6.LAN.ULAEnabled = true
		p.Config.IPv6.LAN.ULAPrefix = "fd00:1234::/64"

		st := readIPv6Status(p)
		if !st.Enabled || st.WANMode != "static" || st.LANMode != "slaac" {
			t.Fatalf("unexpected static modes: %+v", st)
		}
		if !slices.Equal(st.WANAddresses, []string{"2001:db8:1::2/64"}) || st.WANGateway != "2001:db8:1::1" || !slices.Equal(st.WANDNS, []string{"2400:3200::1"}) {
			t.Fatalf("unexpected static WAN fields: %+v", st)
		}
		if !slices.Equal(st.LANPrefixes, []string{"2001:db8:2::/64", "fd00:1234::/64"}) {
			t.Fatalf("unexpected static LANPrefixes: %v", st.LANPrefixes)
		}
		if st.NoPDWarning {
			t.Fatal("static mode must not trigger no_pd_warning")
		}
	})

	t.Run("auto no pd warning detection", func(t *testing.T) {
		dhcp6cActive = func(u string) bool { return u == dhcp6cService }
		if err := saveIPv6RuntimeState(ipv6RuntimeState{
			WANAddresses: []string{"2001:db8:1::100"},
			WANGateway:   "fe80::1",
			LastEvent:    "BOUND6",
			UpdatedAt:    "2026-12-21T12:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
		p := testIPv6Plan("dhcp", "auto", "slaac", boolPtr(true), 60, []string{"eth1"})
		st := readIPv6Status(p)
		if !st.NoPDWarning || !st.DHCP6CActive {
			t.Fatalf("expected no_pd_warning=true and dhcp6c_active=true: %+v", st)
		}

		// Router-only mode must NOT trigger no_pd_warning.
		pRouterOnly := testIPv6Plan("dhcp", "auto", "disabled", boolPtr(true), 60, []string{"eth1"})
		stRO := readIPv6Status(pRouterOnly)
		if stRO.NoPDWarning || len(stRO.LANPrefixes) != 0 {
			t.Fatalf("router-only must suppress no_pd_warning and lan_prefixes: %+v", stRO)
		}

		// CLI status JSON encoding includes expected §5.6 fields.
		dhcp6cLivePlan = func() (Plan, bool, error) { return p, true, nil }
		var buf bytes.Buffer
		if err := dhcp6cCommand([]string{"dhcp6c", "status"}, &buf); err != nil {
			t.Fatalf("dhcp6c status failed: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON from dhcp6c status: %v (%s)", err, buf.String())
		}
		for _, key := range []string{"enabled", "wan_mode", "lan_mode", "wan_addresses", "wan_gateway", "no_pd_warning", "dhcp6c_active", "last_event", "updated_at"} {
			if _, ok := decoded[key]; !ok {
				t.Fatalf("missing JSON key %q in %s", key, buf.String())
			}
		}
	})
}

func TestDHCP6CHookRenewRebindWithdrawal(t *testing.T) {
	origState := ipv6StatePath
	origLive := dhcp6cLivePlan
	origRun := dhcp6cRun
	origDo := dhcp6cDo
	origNow := dhcp6cNow
	t.Cleanup(func() {
		ipv6StatePath = origState
		dhcp6cLivePlan = origLive
		dhcp6cRun = origRun
		dhcp6cDo = origDo
		dhcp6cNow = origNow
	})

	tmp := t.TempDir()
	ipv6StatePath = filepath.Join(tmp, "ipv6-state.json")
	dhcp6cNow = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }

	p := testIPv6Plan("dhcp", "auto", "slaac", boolPtr(true), 60, []string{"eth1"})
	dhcp6cLivePlan = func() (Plan, bool, error) { return p, true, nil }

	currentDNS := "Link 2 (eth0): 223.5.5.5 2400:3200::1"
	var doCalls []string
	dhcp6cRun = func(_ string, name string, args ...string) (string, error) {
		if name == "resolvectl" && len(args) >= 2 && args[0] == "dns" {
			return currentDNS, nil
		}
		return "", nil
	}
	dhcp6cDo = func(name string, args ...string) error {
		doCalls = append(doCalls, name+" "+strings.Join(args, " "))
		if name == "resolvectl" && len(args) >= 2 && args[0] == "dns" {
			if len(args) == 3 && args[2] == "" {
				currentDNS = "Link 2 (eth0): "
			} else {
				currentDNS = "Link 2 (eth0): " + strings.Join(args[2:], " ")
			}
		}
		return nil
	}

	runEnv := func(kv map[string]string) {
		t.Helper()
		environ := make([]string, 0, len(kv))
		for k, v := range kv {
			environ = append(environ, k+"="+v)
		}
		if err := runDHCP6CHookWithEnv(func(k string) string { return kv[k] }, environ); err != nil {
			t.Fatalf("hook(%s) failed: %v", kv["reason"], err)
		}
	}

	// Seed active PD + DNS state.
	if err := saveIPv6RuntimeState(ipv6RuntimeState{
		Interface:      "eth0",
		WANAddresses:   []string{"2001:db8:1::100"},
		WANGateway:     "fe80::1",
		WANDNS:         []string{"2400:3200::1"},
		PDPrefix:       "2001:db8:2::/60",
		PDLength:       60,
		PDPreferredLft: 3600,
		PDValidLft:     7200,
		LANPrefixes:    []string{"2001:db8:2::/64"},
		NoPDWarning:    false,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. RENEW6 without PD and with DNS withdrawn (old_dhcp6_name_servers set, new empty).
	doCalls = nil
	runEnv(map[string]string{
		"reason":                    "RENEW6",
		"interface":                 "eth0",
		"new_dhcp6_ia_na1_ia_addr1": "2001:db8:1::100",
		"old_dhcp6_name_servers":    "2400:3200::1",
	})
	st := loadIPv6RuntimeState()
	if st.PDPrefix != "" || st.PDLength != 0 || st.PDPreferredLft != 0 || st.PDValidLft != 0 || len(st.LANPrefixes) != 0 {
		t.Fatalf("expected stale PD cleared on RENEW6, got %+v", st)
	}
	if !st.NoPDWarning {
		t.Fatalf("expected NoPDWarning=true after PD withdrawal on RENEW6, got %+v", st)
	}
	if len(st.WANDNS) != 0 {
		t.Fatalf("expected WANDNS cleared on RENEW6 DNS withdrawal, got %v", st.WANDNS)
	}
	if !slices.Contains(doCalls, "resolvectl dns eth0 223.5.5.5") {
		t.Fatalf("expected IPv6 DNS cleared while preserving IPv4 DNS, got calls: %v", doCalls)
	}
	if !slices.Contains(doCalls, "systemctl kill -s HUP "+daemonService) {
		t.Fatalf("expected SIGHUP after PD withdrawal, got calls: %v", doCalls)
	}

	// 2. INFORM6 must NOT wipe PD state even when pdExpected is true and IA_PD is absent.
	if err := saveIPv6RuntimeState(ipv6RuntimeState{
		Interface:    "eth0",
		WANAddresses: []string{"2001:db8:1::100"},
		PDPrefix:     "2001:db8:2::/60",
		PDLength:     60,
		LANPrefixes:  []string{"2001:db8:2::/64"},
	}); err != nil {
		t.Fatal(err)
	}
	runEnv(map[string]string{
		"reason":    "INFORM6",
		"interface": "eth0",
	})
	st = loadIPv6RuntimeState()
	if st.PDPrefix != "2001:db8:2::/60" || len(st.LANPrefixes) != 1 {
		t.Fatalf("INFORM6 must not clear existing PD state, got %+v", st)
	}

	// 3. REBIND6 without PD also clears stale PD and sets NoPDWarning=true.
	runEnv(map[string]string{
		"reason":                    "REBIND6",
		"interface":                 "eth0",
		"new_dhcp6_ia_na1_ia_addr1": "2001:db8:1::100",
	})
	st = loadIPv6RuntimeState()
	if st.PDPrefix != "" || len(st.LANPrefixes) != 0 || !st.NoPDWarning {
		t.Fatalf("expected stale PD cleared and NoPDWarning=true on REBIND6, got %+v", st)
	}
}
