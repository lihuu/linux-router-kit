package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
)

func TestLockdownRulesAndCheck(t *testing.T) {
	rules := lockdownRules()
	if !strings.Contains(rules, `iifname "lo" accept`) {
		t.Fatal("lockdown must preserve loopback")
	}
	if strings.Contains(rules, "22") || strings.Contains(rules, "8443") || strings.Contains(rules, "established") {
		t.Fatalf("unexpected permissive rule in lockdown:\n%s", rules)
	}
	validNFT := `table inet lrk {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		meta nfproto ipv6 counter packets 0 bytes 0 drop
		counter packets 0 bytes 0 drop
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		meta nfproto ipv6 counter packets 0 bytes 0 drop
		counter packets 0 bytes 0 drop
	}
}`
	if err := checkLockdownRules(validNFT); err != nil {
		t.Fatalf("expected valid lockdown table: %v", err)
	}
	badAccept := strings.Replace(validNFT, `iifname "lo" accept`, `iifname "eth0" tcp dport 22 accept`, 1)
	if err := checkLockdownRules(badAccept); err == nil {
		t.Fatal("expected non-loopback accept rule to fail checkLockdownRules")
	}
	missingForward := strings.Replace(validNFT, "hook forward priority filter; policy drop", "hook forward priority filter; policy accept", 1)
	if err := checkLockdownRules(missingForward); err == nil {
		t.Fatal("expected non-drop forward chain to fail checkLockdownRules")
	}
}

func TestRunGuardCleanVsMissingJournalLockdown(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
	})

	tmp := t.TempDir()
	store = nettxn.Store{
		Netplan: filepath.Join(tmp, "netplan"),
		State:   filepath.Join(tmp, "state"),
	}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}

	var called bool
	var gotReason, gotWAN string
	failClosedLockdown = func(reason, wan string) error {
		called = true
		gotReason = reason
		gotWAN = wan
		return errors.New("lockdown:" + reason)
	}

	// 1. Clean unconfigured host -> no-op, zero lockdown.
	if err := runGuard(); err != nil {
		t.Fatalf("clean host guard failed: %v", err)
	}
	if called {
		t.Fatal("lockdown must not run on clean unconfigured host")
	}

	// 2. Managed Netplan file exists without journal.json -> must lock down using WAN hint.
	managedHeader := `# lrk {"Config":{"wan":{"interface":"eth0","mode":"dhcp"},"lan":{"interfaces":["eth1"],"address_cidr":"192.168.2.1/24","dhcp_start":"192.168.2.100","dhcp_end":"192.168.2.199"}},"LinkOnly":false}` + "\nnetwork:\n  version: 2\n"
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), []byte(managedHeader), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runGuard(); err == nil || !called {
		t.Fatalf("expected fail-closed lockdown when journal.json missing (err=%v, called=%v)", err, called)
	}
	if gotWAN != "eth0" || !strings.Contains(gotReason, "without journal.json") {
		t.Fatalf("unexpected lockdown args: reason=%q wan=%q", gotReason, gotWAN)
	}

	// 3. Managed marker alone (even if Netplan managed file was removed) without journal.json -> lock down.
	called, gotReason, gotWAN = false, "", ""
	_ = os.Remove(filepath.Join(store.Netplan, nettxn.Managed))
	if err := writeManagedMarker("enp1s0"); err != nil {
		t.Fatal(err)
	}
	if err := runGuard(); err == nil || !called {
		t.Fatalf("expected fail-closed lockdown from managed marker (err=%v, called=%v)", err, called)
	}
	if gotWAN != "enp1s0" {
		t.Fatalf("expected WAN hint enp1s0 from marker, got %q", gotWAN)
	}

	// 4. Corrupt journal.json with managed artifacts -> lock down.
	called, gotReason, gotWAN = false, "", ""
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runGuard(); err == nil || !called {
		t.Fatalf("expected fail-closed lockdown on corrupt journal (err=%v, called=%v)", err, called)
	}
	if !strings.Contains(gotReason, "boot rollback failed") {
		t.Fatalf("unexpected corrupt journal reason: %q", gotReason)
	}
}

func TestReconcileMissingJournalTriggersLockdown(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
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
	var gotWAN string
	failClosedLockdown = func(reason, wan string) error {
		locked = true
		gotWAN = wan
		return errors.New("lockdown:" + reason)
	}

	// Clean host -> reconcile is a no-op.
	if err := reconcile(); err != nil || locked {
		t.Fatalf("unexpected clean reconcile result: err=%v locked=%v", err, locked)
	}

	// Managed marker present, journal missing -> runtime lockdown triggers.
	if err := writeManagedMarker("eth0"); err != nil {
		t.Fatal(err)
	}
	if err := reconcile(); err == nil || !locked || gotWAN != "eth0" {
		t.Fatalf("expected runtime lockdown on missing journal (err=%v, locked=%v, wan=%q)", err, locked, gotWAN)
	}
}

func TestPPPoEPreflightFailsWithoutJournalOrUnconfigured(t *testing.T) {
	origStore := store
	origLockdown := failClosedLockdown
	t.Cleanup(func() {
		store = origStore
		failClosedLockdown = origLockdown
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
	var gotWAN string
	failClosedLockdown = func(reason, wan string) error {
		locked = true
		gotWAN = wan
		return errors.New("lockdown:" + reason)
	}

	// Unconfigured host -> preflight must refuse dialing.
	if err := runPPPoEPreflight(); err == nil {
		t.Fatal("expected preflight failure on unconfigured host")
	}

	// Managed marker without journal.json -> preflight triggers fail-closed lockdown.
	if err := writeManagedMarker("eth0"); err != nil {
		t.Fatal(err)
	}
	if err := runPPPoEPreflight(); err == nil || !locked || gotWAN != "eth0" {
		t.Fatalf("expected preflight fail-closed lockdown (err=%v, locked=%v, wan=%q)", err, locked, gotWAN)
	}

	// Expired pending transaction in journal.json -> preflight triggers fail-closed lockdown.
	locked = false
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), []byte(`{"Pending":{"Deadline":"2020-01-01T00:00:00Z","Stopped":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runPPPoEPreflight(); err == nil || !locked {
		t.Fatalf("expected preflight fail-closed lockdown on expired pending txn (err=%v, locked=%v)", err, locked)
	}

	// Netplan file differs from committed Current in journal.json -> preflight triggers fail-closed lockdown.
	locked = false
	managedHeader := `# lrk {"Config":{"wan":{"interface":"eth0","mode":"pppoe","pppoe":{"username":"u"}},"lan":{"interfaces":["eth1"],"address_cidr":"192.168.2.1/24","dhcp_start":"192.168.2.100","dhcp_end":"192.168.2.199"}},"LinkOnly":false}` + "\nnetwork:\n  version: 2\n"
	if err := os.WriteFile(filepath.Join(store.Netplan, nettxn.Managed), []byte(managedHeader), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.State, "journal.json"), []byte(`{"Current":{"90-linux-router-kit.yaml":{"Data":"dGFtcGVyZWQ=","Mode":384}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runPPPoEPreflight(); err == nil || !locked {
		t.Fatalf("expected preflight fail-closed lockdown on tampered managed netplan (err=%v, locked=%v)", err, locked)
	}
}
