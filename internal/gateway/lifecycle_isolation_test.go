package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	origRestrict := sysApplyRestrictedGuard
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
		sysApplyRestrictedGuard = origRestrict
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

	tsCalled, daeCalled, restrictedApplied := false, false, false
	sysSyncTailscale = func(router.Config) error {
		tsCalled = true
		return errors.New("tailscale offline")
	}
	sysConfigureDAE = func(Plan) error {
		daeCalled = true
		return errors.New("dae missing")
	}
	sysApplyRestrictedGuard = func(p Plan) error {
		restrictedApplied = true
		if !strings.Contains(p.rulesWithProxyState(false), customDAERestrictedMarker) {
			return errors.New("missing restricted marker")
		}
		return nil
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
	if !tsCalled || !daeCalled || !restrictedApplied {
		t.Fatalf("expected optional coordinators & restricted guard applied: ts=%t dae=%t restricted=%t", tsCalled, daeCalled, restrictedApplied)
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

	// Disabling components xray while addons still requires it must refuse stopping systemd unit
	// AND must preserve the caller's existing demand unchanged.
	err := disableComponent("xray", &buf)
	if err == nil || !strings.Contains(err.Error(), "addons") {
		t.Fatalf("expected blocking consumer error mentioning addons, got %v", err)
	}
	if after := xrayConsumers(); after[0].State != "requested" || after[1].State != "requested" {
		t.Fatalf("refused disable must preserve both demands unchanged, got %+v", after)
	}
	for _, c := range calls {
		if strings.Contains(c, "disable") || strings.Contains(c, "stop") {
			t.Fatalf("shared xray stopped while addons still needed it: %v", calls)
		}
	}

	// Uninstall guards: removeComponent must abort with zero file/pkg/CA/reload side effects.
	origRemove, origRemoveAll, origUnitInst, origApt, origRunTO := componentRemove, componentRemoveAll, componentUnitInstalled, componentAptRemove, componentRunTimeout
	t.Cleanup(func() {
		componentRemove, componentRemoveAll, componentUnitInstalled, componentAptRemove, componentRunTimeout = origRemove, origRemoveAll, origUnitInst, origApt, origRunTO
	})
	var removed, aptCalled, reloadCalled bool
	componentRemove = func(string) error { removed = true; return nil }
	componentRemoveAll = func(string) error { removed = true; return nil }
	componentAptRemove = func(string) error { aptCalled = true; return nil }
	componentUnitInstalled = func(string) bool { return true }
	componentRunTimeout = func(_ time.Duration, _, _ string, _ ...string) (string, error) { removed = true; return "", nil }
	componentDo = func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "daemon-reload" {
			reloadCalled = true
		}
		return nil
	}

	// 1. Blocked by other consumer ("addons").
	if err := removeComponent("xray", true, &buf); err == nil || !strings.Contains(err.Error(), "addons") {
		t.Fatalf("expected removeComponent xray blocked by addons, got %v", err)
	}
	if removed || aptCalled || reloadCalled {
		t.Fatalf("blocked removeComponent had side effects: removed=%t apt=%t reload=%t", removed, aptCalled, reloadCalled)
	}

	// 2. Once addons releases demand, writing another unit never flips an untracked unit to "none".
	freshReg := filepath.Join(dir, "fresh-consumers.json")
	componentConsumersFile = freshReg
	if _, err := setComponentConsumer(mitmService, "components", true); err != nil {
		t.Fatal(err)
	}
	if x := xrayConsumers(); x[0].State != "unknown" || x[1].State != "unknown" {
		t.Fatalf("writing mitm demand must not mark untracked xray as none: %+v", x)
	}

	// 3. Snapshot rollback restores exact prior demand on duplicate enable failure (never flips true -> false).
	if err := withComponentLock(func() error {
		if _, _, err := setComponentConsumerLocked(xrayService, "addons", true); err != nil {
			return err
		}
		snap, _, err := setComponentConsumerLocked(xrayService, "addons", true)
		if err != nil {
			return err
		}
		if err := restoreComponentConsumerLocked(xrayService, "addons", snap); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if x := xrayConsumers(); x[1].State != "requested" {
		t.Fatalf("duplicate enable rollback wiped prior addons demand: %+v", x)
	}

	// 4. Corrupt registry aborts removeComponent with zero side effects.
	componentConsumersFile = filepath.Join(dir, "consumers.json")
	origRegBytes, err := os.ReadFile(componentConsumersFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(componentConsumersFile, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeComponent("xray", true, &buf); err == nil {
		t.Fatal("expected corrupt registry to block removeComponent")
	}
	if removed || aptCalled || reloadCalled {
		t.Fatal("corrupt registry removeComponent had side effects")
	}
	if err := os.WriteFile(componentConsumersFile, origRegBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// 5. disableComponent failure aborts removeComponent with zero file removal.
	if _, err := setComponentConsumer(xrayService, "addons", false); err != nil {
		t.Fatal(err)
	}
	componentDo = func(name string, args ...string) error {
		if len(args) > 0 && args[0] == "disable" {
			return errors.New("systemctl disable failed")
		}
		if len(args) > 0 && args[0] == "daemon-reload" {
			reloadCalled = true
		}
		return nil
	}
	if err := removeComponent("xray", true, &buf); err == nil || !strings.Contains(err.Error(), "disable failed") {
		t.Fatalf("expected disable failure to abort removeComponent, got %v", err)
	}
	if removed || reloadCalled {
		t.Fatal("disable failure did not abort removeComponent before destructive steps")
	}
	if after := xrayConsumers(); after[0].State != "requested" {
		t.Fatalf("failed disable must keep components demand intact, got %+v", after)
	}

	// 6. Pending network transaction rejects component enable and remove.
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
		t.Fatalf("expected pending transaction rejection on enable, got %v", err)
	}
	if err := removeComponent("xray", true, &buf); err == nil || !strings.Contains(err.Error(), "pending network transaction") {
		t.Fatalf("expected pending transaction rejection on remove, got %v", err)
	}
	if removed || aptCalled || reloadCalled {
		t.Fatal("pending transaction removeComponent had side effects")
	}
}
