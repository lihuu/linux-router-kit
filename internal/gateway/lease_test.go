package gateway

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func setupReconcileTestStore(t *testing.T, managedData []byte) Plan {
	t.Helper()
	tmp := t.TempDir()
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
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), managedData, 0600); err != nil {
		t.Fatal(err)
	}
	snap := nettxn.Snapshot{
		nettxn.Managed: {Data: managedData, Mode: 0600},
	}
	jBytes, err := json.Marshal(struct {
		Original nettxn.Snapshot
		Current  nettxn.Snapshot
	}{
		Original: snap,
		Current:  snap,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), jBytes, 0600); err != nil {
		t.Fatal(err)
	}
	return Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
			},
		},
		CustomDAE: customDAEFile,
	}
}

func TestReconcileTransientRuntimeErrorDoesNotLockdown(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	origDecode := sysDecode
	origCheckGuard := sysCheckGuard
	origGuard := sysGuard
	origLink := sysLink
	origQuiet := sysQuiet
	origEnable := sysEnable
	origTextFile := sysTextFile
	origActive := sysActive
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
		sysDecode = origDecode
		sysCheckGuard = origCheckGuard
		sysGuard = origGuard
		sysLink = origLink
		sysQuiet = origQuiet
		sysEnable = origEnable
		sysTextFile = origTextFile
		sysActive = origActive
	})

	plan := setupReconcileTestStore(t, []byte("# managed\nnetwork:\n  version: 2\n"))

	locked := false
	failClosedLockdown = func(reason, wan string) error {
		locked = true
		return errors.New("lockdown:" + reason)
	}
	sysDecode = func(nettxn.File) (Plan, error) { return plan, nil }
	sysCheckGuard = func(Plan) error { return nil }
	sysGuard = func(Plan) error { return nil }
	sysLink = func(Plan) error { return nil }
	sysTextFile = func(string) string { return "0" }
	sysActive = func(string) bool { return false }

	// Reproduces the 2026-12-24 outage: sysEnable fails transiently while systemd-resolved
	// and linux-router-kit units are restarting during libc6 upgrade / needrestart.
	transientErr := errors.Join(
		errors.New("no upstream DNS"),
		errors.New("systemctl [stop linux-router-kit-dhcp6c.service]: signal: hangup"),
	)
	sysQuiet = func() error { return nil }
	sysEnable = func(Plan) error { return transientErr }

	err := reconcile()
	if err == nil {
		t.Fatal("expected transient enable error to be returned")
	}
	if locked {
		t.Fatalf("transient runtime error inside Inspect callback must NOT trigger fail-closed lockdown (got %v)", err)
	}
	if !strings.Contains(err.Error(), "no upstream DNS") {
		t.Fatalf("expected original transient error to be preserved, got %v", err)
	}

	// Same contract when sysQuiet fails after firewall guard restore succeeded.
	sysCheckGuard = func(Plan) error { return errors.New("missing rule") }
	sysQuiet = func() error { return errors.New("systemctl [stop linux-router-kit-dns.service]: signal: hangup") }
	sysEnable = func(Plan) error { return nil }

	err = reconcile()
	if err == nil {
		t.Fatal("expected sysQuiet error to be returned")
	}
	if locked {
		t.Fatalf("sysQuiet error after successful firewall restore must NOT trigger fail-closed lockdown (got %v)", err)
	}
}

func TestReconcileIntegrityErrorsStillLockdown(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	origDecode := sysDecode
	origCheckGuard := sysCheckGuard
	origGuard := sysGuard
	origQuiet := sysQuiet
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
		sysDecode = origDecode
		sysCheckGuard = origCheckGuard
		sysGuard = origGuard
		sysQuiet = origQuiet
	})

	plan := setupReconcileTestStore(t, []byte("# managed\nnetwork:\n  version: 2\n"))

	var locked bool
	var gotReason, gotWAN string
	failClosedLockdown = func(reason, wan string) error {
		locked = true
		gotReason = reason
		gotWAN = wan
		return errors.New("lockdown:" + reason)
	}

	// 1. Decode failure inside callback -> must lock down.
	sysDecode = func(nettxn.File) (Plan, error) { return Plan{}, errors.New("bad header") }
	if err := reconcile(); err == nil || !locked || !strings.Contains(gotReason, "managed configuration validation failed") {
		t.Fatalf("expected lockdown on decode error: err=%v locked=%v reason=%q", err, locked, gotReason)
	}

	// 2. Guard check AND restore failure inside callback -> must lock down.
	locked, gotReason, gotWAN = false, "", ""
	sysDecode = func(nettxn.File) (Plan, error) { return plan, nil }
	sysCheckGuard = func(Plan) error { return errors.New("guard missing") }
	sysQuiet = func() error { return nil }
	sysGuard = func(Plan) error { return errors.New("nft failed") }
	if err := reconcile(); err == nil || !locked || gotWAN != "enp1s0" || !strings.Contains(gotReason, "runtime firewall check and restore failed") {
		t.Fatalf("expected lockdown on firewall restore failure: err=%v locked=%v wan=%q reason=%q", err, locked, gotWAN, gotReason)
	}

	// 3. Netplan tampering (store.Inspect fails BEFORE callback runs) -> must lock down.
	locked, gotReason = false, ""
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), []byte("# tampered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reconcile(); err == nil || !locked || !strings.Contains(gotReason, "journal integrity error") {
		t.Fatalf("expected lockdown on tampered netplan: err=%v locked=%v reason=%q", err, locked, gotReason)
	}
}

func TestNeedrestartProtected(t *testing.T) {
	origPath := needrestartDropIn
	t.Cleanup(func() { needrestartDropIn = origPath })

	// Shipped packaging drop-in must satisfy the runtime check.
	needrestartDropIn = filepath.Join("..", "..", "packaging", "needrestart-linux-router-kit.conf")
	if !needrestartProtected() {
		t.Fatal("packaging/needrestart-linux-router-kit.conf must satisfy needrestartProtected()")
	}

	tmp := t.TempDir()
	needrestartDropIn = filepath.Join(tmp, "missing.conf")
	if needrestartProtected() {
		t.Fatal("missing drop-in must return false")
	}

	partial := filepath.Join(tmp, "partial.conf")
	if err := os.WriteFile(partial, []byte("$nrconf{override_rc}{qr(^linux-router-kit)} = 0;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	needrestartDropIn = partial
	if needrestartProtected() {
		t.Fatal("incomplete drop-in must return false")
	}
}

func TestReconcileWANOutageKeepsLANAliveForAllModes(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	origDecode := sysDecode
	origCheckGuard := sysCheckGuard
	origLink := sysLink
	origLanLink := sysLanLink
	origQuiet := sysQuiet
	origSuspendWAN := sysSuspendWAN
	origEnsureLANDNS := sysEnsureLANDNS
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
		sysDecode = origDecode
		sysCheckGuard = origCheckGuard
		sysLink = origLink
		sysLanLink = origLanLink
		sysQuiet = origQuiet
		sysSuspendWAN = origSuspendWAN
		sysEnsureLANDNS = origEnsureLANDNS
	})

	for _, tc := range []struct {
		name         string
		mode         string
		linkErr      error
		lanErr       error
		wantQuiet    bool
		wantSuspend  bool
		wantLANDNS   bool
	}{
		{
			name:        "dhcp wan outage keeps lan dhcp alive",
			mode:        "dhcp",
			linkErr:     errors.New("no default route"),
			wantSuspend: true,
			wantLANDNS:  true,
		},
		{
			name:        "static wan outage keeps lan dhcp alive",
			mode:        "static",
			linkErr:     errors.New("no upstream DNS"),
			wantSuspend: true,
			wantLANDNS:  true,
		},
		{
			name:        "pppoe wan outage keeps lan dhcp alive",
			mode:        "pppoe",
			linkErr:     errors.New("pppoe link down"),
			wantSuspend: true,
			wantLANDNS:  true,
		},
		{
			name:      "wan overlaps lan still calls quiet",
			mode:      "dhcp",
			linkErr:   errors.New("WAN subnet overlaps LAN"),
			wantQuiet: true,
		},
		{
			name:      "broken lan link still calls quiet",
			mode:      "static",
			linkErr:   errors.New("no default route"),
			lanErr:    errors.New("wrong LAN address"),
			wantQuiet: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := setupReconcileTestStore(t, []byte("# managed\nnetwork:\n  version: 2\n"))
			plan.Config.WAN.Mode = tc.mode
			plan.CustomDAE = ""

			var quietCalled, suspendCalled, lanDNSCalled, locked bool
			failClosedLockdown = func(reason, wan string) error {
				locked = true
				return errors.New("lockdown:" + reason)
			}
			sysDecode = func(nettxn.File) (Plan, error) { return plan, nil }
			sysCheckGuard = func(Plan) error { return nil }
			sysLink = func(Plan) error { return tc.linkErr }
			sysLanLink = func(Plan) error { return tc.lanErr }
			sysQuiet = func() error { quietCalled = true; return nil }
			sysSuspendWAN = func() error { suspendCalled = true; return nil }
			sysEnsureLANDNS = func(Plan) error { lanDNSCalled = true; return nil }

			if err := reconcile(); err != nil {
				t.Fatalf("reconcile returned unexpected error: %v", err)
			}
			if locked {
				t.Fatal("WAN outage must not trigger lockdown")
			}
			if quietCalled != tc.wantQuiet || suspendCalled != tc.wantSuspend || lanDNSCalled != tc.wantLANDNS {
				t.Fatalf("got quiet=%v suspend=%v lanDNS=%v, want quiet=%v suspend=%v lanDNS=%v",
					quietCalled, suspendCalled, lanDNSCalled, tc.wantQuiet, tc.wantSuspend, tc.wantLANDNS)
			}
		})
	}
}
