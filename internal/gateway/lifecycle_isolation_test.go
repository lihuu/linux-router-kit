package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestEnableWithOptsIsolatesOptionalComponents(t *testing.T) {
	origReady := sysReady
	origGuard := sysCheckGuard
	origWrite := sysWritePrivate
	origDo := sysDo
	origActive := sysActive
	origStopPPPoE := sysStopPPPoE
	origStopDHCP6C := sysStopDHCP6C
	origSyncTS := sysSyncTailscale
	origCfgDAE := sysConfigureDAE
	origLstat := homeDNSLinkStat
	t.Cleanup(func() {
		sysReady = origReady
		sysCheckGuard = origGuard
		sysWritePrivate = origWrite
		sysDo = origDo
		sysActive = origActive
		sysStopPPPoE = origStopPPPoE
		sysStopDHCP6C = origStopDHCP6C
		sysSyncTailscale = origSyncTS
		sysConfigureDAE = origCfgDAE
		homeDNSLinkStat = origLstat
	})

	sysReady = func(Plan) error { return nil }
	sysCheckGuard = func(Plan) error { return nil }
	sysWritePrivate = func(string, []byte) error { return nil }
	sysDo = func(string, ...string) error { return nil }
	sysActive = func(unit string) bool { return unit == "tailscaled.service" }
	sysStopPPPoE = func() error { return nil }
	sysStopDHCP6C = func() error { return nil }
	homeDNSLinkStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	tsCalled, daeCalled := false, false
	sysSyncTailscale = func(router.Config) error {
		tsCalled = true
		return errors.New("tailscale offline")
	}
	sysConfigureDAE = func(Plan) error {
		daeCalled = true
		return errors.New("dae missing")
	}

	p := Plan{
		CustomDAE: customDAEFile,
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.10.1/24",
				DHCPStart:   "192.168.10.100",
				DHCPEnd:     "192.168.10.200",
			},
			Tailscale: &router.TailscaleConfig{Enabled: true},
		},
	}
	if err := enableWithOpts(p, false); err != nil {
		t.Fatalf("optional Tailscale/DAE errors must not abort core enableWithOpts: %v", err)
	}
	if !tsCalled || !daeCalled {
		t.Fatalf("expected optional coordinators called: ts=%t dae=%t", tsCalled, daeCalled)
	}
}

func TestSharedXrayConsumerDemandAndPendingTxnGuard(t *testing.T) {
	origFile := componentConsumersFile
	origStat := componentStat
	origLook := componentLookPath
	origDo := componentDo
	origStore := store
	t.Cleanup(func() {
		componentConsumersFile = origFile
		componentStat = origStat
		componentLookPath = origLook
		componentDo = origDo
		store = origStore
	})

	dir := t.TempDir()
	componentConsumersFile = filepath.Join(dir, "consumers.json")
	store = nettxn.Store{Netplan: filepath.Join(dir, "netplan"), State: filepath.Join(dir, "state")}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store.State, 0700); err != nil {
		t.Fatal(err)
	}

	// Legacy state without consumer file keeps xray consumer states unknown.
	legacy := xrayConsumers()
	if legacy[0].State != "unknown" || legacy[1].State != "unknown" {
		t.Fatalf("expected unknown legacy consumers, got %+v", legacy)
	}

	// Fake xray binary present and record systemctl calls.
	bin := filepath.Join(dir, "xray")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	componentStat = func(p string) (os.FileInfo, error) {
		if p == "/usr/lib/linux-router-kit/xray" {
			return os.Stat(bin)
		}
		return nil, os.ErrNotExist
	}
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	var calls []string
	componentDo = func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}

	var buf bytes.Buffer
	if err := enableComponent("xray", &buf); err != nil {
		t.Fatalf("enableComponent xray failed: %v", err)
	}
	if _, err := setComponentConsumer(xrayService, "addons", true); err != nil {
		t.Fatal(err)
	}
	got := xrayConsumers()
	if got[0].State != "requested" || got[1].State != "requested" {
		t.Fatalf("expected both consumers requested, got %+v", got)
	}

	// Disabling components xray while addons still requires it must refuse stopping systemd unit.
	err := disableComponent("xray", &buf)
	if err == nil || !strings.Contains(err.Error(), "addons") {
		t.Fatalf("expected blocking consumer error mentioning addons, got %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "disable") || strings.Contains(c, "stop") {
			t.Fatalf("shared xray stopped while addons still needed it: %v", calls)
		}
	}

	// Once addons releases demand, components state reflects none and no blockers remain.
	if _, err := setComponentConsumer(xrayService, "addons", false); err != nil {
		t.Fatal(err)
	}
	if others, err := otherComponentConsumers(xrayService, "components"); err != nil || len(others) != 0 {
		t.Fatalf("expected no remaining blockers, got %v err=%v", others, err)
	}

	// Pending network transaction rejects component mutations.
	pendingJournal, err := json.Marshal(map[string]any{
		"Original": map[string]any{},
		"Current":  map[string]any{},
		"Pending": map[string]any{
			"ID":    "txn-1",
			"After": map[string]any{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), pendingJournal, 0600); err != nil {
		t.Fatal(err)
	}
	if err := enableComponent("xray", &buf); err == nil || !strings.Contains(err.Error(), "pending network transaction") {
		t.Fatalf("expected pending transaction rejection, got %v", err)
	}
}
