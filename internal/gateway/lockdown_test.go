package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
)

func TestLockdownRulesAndCheck(t *testing.T) {
	rules := lockdownRules()
	if !strings.Contains(rules, `iifname "lo" accept`) {
		t.Fatal("lockdown must preserve loopback")
	}
	if strings.Count(rules, "meta nfproto ipv6 counter drop") != 2 {
		t.Fatalf("lockdown must drop IPv6 in both input and forward chains:\n%s", rules)
	}
	if strings.Contains(rules, "22") || strings.Contains(rules, "8443") || strings.Contains(rules, "established") {
		t.Fatalf("unexpected permissive rule in lockdown:\n%s", rules)
	}
	if err := checkLockdownRules(rules); err != nil {
		t.Fatalf("generated lockdownRules() must pass checkLockdownRules: %v", err)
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
	missingInputV6Drop := strings.Replace(validNFT, "meta nfproto ipv6 counter packets 0 bytes 0 drop", "", 1)
	if err := checkLockdownRules(missingInputV6Drop); err == nil {
		t.Fatal("expected missing input IPv6 drop rule to fail checkLockdownRules")
	}
	idxSecond := strings.LastIndex(validNFT, "meta nfproto ipv6 counter packets 0 bytes 0 drop")
	missingForwardV6Drop := validNFT[:idxSecond] + validNFT[idxSecond+len("meta nfproto ipv6 counter packets 0 bytes 0 drop"):]
	if err := checkLockdownRules(missingForwardV6Drop); err == nil {
		t.Fatal("expected missing forward IPv6 drop rule to fail checkLockdownRules")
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

func TestApplyFailClosedLockdownStopsDHCP6CAndDisablesIPv6Forwarding(t *testing.T) {
	origStopPPPoE := lockdownStopPPPoE
	origQuiet := lockdownQuiet
	origActive := lockdownActive
	origDo := lockdownDo
	origRun := lockdownRun
	origTextFile := lockdownTextFile
	origRemoveFile := lockdownRemoveFile
	origConf := lockdownDHCP6CConf
	origState := lockdownIPv6State
	origFwd := lockdownIPv6ForwardFile
	t.Cleanup(func() {
		lockdownStopPPPoE = origStopPPPoE
		lockdownQuiet = origQuiet
		lockdownActive = origActive
		lockdownDo = origDo
		lockdownRun = origRun
		lockdownTextFile = origTextFile
		lockdownRemoveFile = origRemoveFile
		lockdownDHCP6CConf = origConf
		lockdownIPv6State = origState
		lockdownIPv6ForwardFile = origFwd
	})

	tmp := t.TempDir()
	lockdownDHCP6CConf = filepath.Join(tmp, "linux-router-kit-dhcp6c.conf")
	lockdownIPv6State = filepath.Join(tmp, "linux-router-kit-ipv6-state.json")
	lockdownIPv6ForwardFile = filepath.Join(tmp, "ipv6_forwarding")

	if err := os.WriteFile(lockdownDHCP6CConf, []byte("ipv6only\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockdownIPv6State, []byte(`{"pd_prefix":"2001:db8::/60"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockdownIPv6ForwardFile, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var cmds []string
	var appliedNFT string
	lockdownStopPPPoE = func() error {
		cmds = append(cmds, "stopPPPoE")
		return nil
	}
	lockdownQuiet = func() error {
		cmds = append(cmds, "quiet")
		return nil
	}
	lockdownActive = func(unit string) bool {
		return unit == lockdownDHCP6CService || unit == "linux-router-kit-web.service"
	}
	lockdownDo = func(name string, args ...string) error {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return nil
	}
	lockdownRun = func(input, name string, args ...string) (string, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if name == "nft" && len(args) >= 1 && args[0] == "-f" {
			appliedNFT = input
			return "", nil
		}
		if name == "nft" && strings.Join(args, " ") == "list table inet lrk" {
			return `table inet lrk {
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
}`, nil
		}
		return "", nil
	}
	lockdownTextFile = textFile
	lockdownRemoveFile = os.Remove

	err := applyFailClosedLockdown("corrupt state", "enp1s0")
	if err == nil || !strings.Contains(err.Error(), "fail-closed lockdown active (corrupt state)") {
		t.Fatalf("unexpected lockdown error: %v", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatalf("unexpected secondary errors during clean lockdown: %v", err)
	}

	for _, want := range []string{
		"systemctl stop linux-router-kit-dhcp6c.service",
		"stopPPPoE",
		"quiet",
		"sysctl -q -w net.ipv6.conf.all.forwarding=0",
		"systemctl stop linux-router-kit-web.service",
		"nft -f -",
		"nft list table inet lrk",
		"ip link set dev enp1s0 down",
	} {
		if !slices.Contains(cmds, want) {
			t.Fatalf("missing lockdown action %q in %v", want, cmds)
		}
	}
	if _, err := os.Stat(lockdownDHCP6CConf); !os.IsNotExist(err) {
		t.Fatalf("expected dhcp6c conf removed, stat err=%v", err)
	}
	if _, err := os.Stat(lockdownIPv6State); !os.IsNotExist(err) {
		t.Fatalf("expected ipv6 state removed, stat err=%v", err)
	}
	if strings.Count(appliedNFT, "meta nfproto ipv6 counter drop") != 2 {
		t.Fatalf("lockdown nft payload missing IPv6 drops:\n%s", appliedNFT)
	}

	// When dhcp6c is inactive and IPv6 forwarding is already 0, skip unnecessary stop/sysctl calls.
	cmds = nil
	if err := os.WriteFile(lockdownIPv6ForwardFile, []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	lockdownActive = func(string) bool { return false }
	_ = applyFailClosedLockdown("already off", "enp1s0")
	if slices.Contains(cmds, "systemctl stop linux-router-kit-dhcp6c.service") {
		t.Fatalf("should not stop inactive dhcp6c service: %v", cmds)
	}
	if slices.Contains(cmds, "sysctl -q -w net.ipv6.conf.all.forwarding=0") {
		t.Fatalf("should not rewrite already-0 ipv6 forwarding: %v", cmds)
	}
}
