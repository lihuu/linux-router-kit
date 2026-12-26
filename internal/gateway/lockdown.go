package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"linux-router-kit/internal/nettxn"
)

func managedMarkerPath() string { return filepath.Join(store.State, "managed") }
func journalPath() string       { return filepath.Join(store.State, "journal.json") }

type managedState struct {
	WAN  string `json:"wan"`
	Mode string `json:"mode,omitempty"`
}

func lockdownRules() string {
	return `destroy table inet lrk
table inet lrk {
 chain input {
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  meta nfproto ipv6 counter drop
  counter drop
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  meta nfproto ipv6 counter drop
  counter drop
 }
}
`
}

func checkLockdownRules(nftOut string) error {
	for _, want := range []string{
		"hook input priority filter; policy drop",
		"hook forward priority filter; policy drop",
	} {
		if !strings.Contains(nftOut, want) {
			return fmt.Errorf("lockdown missing %q", want)
		}
	}
	chain := ""
	hasInputV6Drop := false
	hasForwardV6Drop := false
	for _, line := range strings.Split(nftOut, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "chain ") && strings.HasSuffix(s, "{") {
			chain = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "chain "), "{"))
			continue
		}
		if s == "}" {
			chain = ""
			continue
		}
		if strings.HasSuffix(s, " accept") && s != `iifname "lo" accept` {
			return fmt.Errorf("unexpected accept rule in lockdown: %s", s)
		}
		if strings.HasPrefix(s, "meta nfproto ipv6 counter ") && strings.HasSuffix(s, "drop") {
			switch chain {
			case "input":
				hasInputV6Drop = true
			case "forward":
				hasForwardV6Drop = true
			}
		}
	}
	if !hasInputV6Drop {
		return errors.New(`lockdown missing "meta nfproto ipv6 counter drop" in input chain`)
	}
	if !hasForwardV6Drop {
		return errors.New(`lockdown missing "meta nfproto ipv6 counter drop" in forward chain`)
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func hasManagedArtifacts() bool {
	return fileExists(filepath.Join(store.Netplan, nettxn.Managed)) || fileExists(managedMarkerPath())
}

func writeManagedMarker(wan string) error {
	return writeManagedState(wan, "")
}

func writeManagedState(wan, mode string) error {
	if wan == "" {
		return nil
	}
	if err := os.MkdirAll(store.State, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(managedState{WAN: wan, Mode: mode})
	if err != nil {
		return err
	}
	return private(managedMarkerPath(), append(data, '\n'))
}

func syncManagedMarkerAfterTxn() {
	syncManagedMarkerAfterTxnLocked(nil)
}

func syncManagedMarkerAfterTxnLocked(ls *nettxn.LockedStore) {
	inspect := func(check func(nettxn.Snapshot, bool) error) error {
		if ls != nil {
			return ls.Inspect(check)
		}
		return store.Inspect(check)
	}
	_ = inspect(func(files nettxn.Snapshot, pending bool) error {
		if pending {
			return nil
		}
		if f, ok := files[nettxn.Managed]; ok {
			if p, err := decode(f); err == nil {
				_ = writeManagedState(p.Config.WAN.Interface, p.Config.WAN.Mode)
			}
			return nil
		}
		_ = os.Remove(managedMarkerPath())
		_ = removeSSHHardening()
		return nil
	})
}

func readManagedState() managedState {
	if data, err := os.ReadFile(managedMarkerPath()); err == nil {
		var m managedState
		if json.Unmarshal(data, &m) == nil && m.WAN != "" {
			return m
		}
	}
	if data, err := os.ReadFile(filepath.Join(store.Netplan, nettxn.Managed)); err == nil {
		line, _, _ := bytes.Cut(data, []byte("\n"))
		if bytes.HasPrefix(line, []byte("# lrk ")) {
			var p Plan
			if json.Unmarshal(line[6:], &p) == nil && p.Config.WAN.Interface != "" {
				return managedState{WAN: p.Config.WAN.Interface, Mode: p.Config.WAN.Mode}
			}
		}
	}
	return managedState{}
}

func readManagedWANHint() string {
	return readManagedState().WAN
}

func readManagedModeHint() string {
	return readManagedState().Mode
}

func shouldSkipUplinkWait(explicit bool) bool {
	return explicit || readManagedModeHint() == "pppoe"
}

const (
	lockdownDHCP6CService   = "linux-router-kit-dhcp6c.service"
	lockdownDHCP6CConfPath  = "/run/linux-router-kit-dhcp6c.conf"
	lockdownIPv6StatePath   = "/run/linux-router-kit-ipv6-state.json"
	lockdownIPv6ForwardPath = "/proc/sys/net/ipv6/conf/all/forwarding"
)

var (
	lockdownStopPPPoE       = stopPPPoE
	lockdownQuiet           = quiet
	lockdownActive          = active
	lockdownDo              = do
	lockdownRun             = run
	lockdownTextFile        = textFile
	lockdownRemoveFile      = os.Remove
	lockdownDHCP6CConf      = lockdownDHCP6CConfPath
	lockdownIPv6State       = lockdownIPv6StatePath
	lockdownIPv6ForwardFile = lockdownIPv6ForwardPath
)

func applyFailClosedLockdown(reason, wanHint string) error {
	var errs []error
	if lockdownActive(lockdownDHCP6CService) {
		if err := lockdownDo("systemctl", "stop", lockdownDHCP6CService); err != nil {
			errs = append(errs, err)
		}
	}
	_ = lockdownRemoveFile(lockdownDHCP6CConf)
	_ = lockdownRemoveFile(lockdownIPv6State)
	if err := lockdownStopPPPoE(); err != nil {
		errs = append(errs, err)
	}
	if err := lockdownQuiet(); err != nil {
		errs = append(errs, err)
	}
	if lockdownTextFile(lockdownIPv6ForwardFile) != "0" {
		_ = lockdownDo("sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=0")
	}
	if daemonRunning.Load() {
		// Stop embedded Web listener directly without self-terminating the daemon via systemctl.
		stopEmbeddedWebIfRunning()
	} else {
		for _, unit := range []string{"linux-router-kit-web.service", daemonService} {
			if lockdownActive(unit) {
				if err := lockdownDo("systemctl", "stop", unit); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if _, err := lockdownRun(lockdownRules(), "nft", "-f", "-"); err != nil {
		errs = append(errs, err)
	} else {
		out, err := lockdownRun("", "nft", "list", "table", "inet", "lrk")
		if err != nil {
			errs = append(errs, err)
		} else if err := checkLockdownRules(out); err != nil {
			errs = append(errs, err)
		}
	}
	if wanHint == "" {
		wanHint = readManagedWANHint()
	}
	if wanHint != "" {
		_ = lockdownDo("ip", "link", "set", "dev", wanHint, "down")
	}
	base := fmt.Errorf("fail-closed lockdown active (%s); inspect configuration from local console", reason)
	if len(errs) > 0 {
		return errors.Join(append([]error{base}, errs...)...)
	}
	return base
}

var failClosedLockdown = applyFailClosedLockdown

func runGuard() error {
	wanHint := readManagedWANHint()
	if _, err := os.Stat(journalPath()); os.IsNotExist(err) {
		if !hasManagedArtifacts() {
			return nil
		}
		return failClosedLockdown("managed configuration present without journal.json", wanHint)
	} else if err != nil {
		return failClosedLockdown("unable to stat journal.json: "+err.Error(), wanHint)
	}

	if err := store.Recover("", true, runtime{boot: true}); err != nil {
		return failClosedLockdown("boot rollback failed: "+err.Error(), wanHint)
	}

	var lockedReason string
	inspectErr := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		if pending {
			lockedReason = "unconfirmed pending transaction"
			return errors.New(lockedReason)
		}
		f, ok := files[nettxn.Managed]
		if !ok {
			_ = os.Remove(managedMarkerPath())
			return nil
		}
		p, err := decode(f)
		if err != nil {
			lockedReason = "managed configuration validation failed: " + err.Error()
			return errors.New(lockedReason)
		}
		wanHint = p.Config.WAN.Interface
		_ = writeManagedState(wanHint, p.Config.WAN.Mode)
		if err := guard(p); err != nil {
			lockedReason = "firewall activation failed: " + err.Error()
			return errors.New(lockedReason)
		}
		return nil
	})
	if inspectErr != nil {
		reason := lockedReason
		if reason == "" {
			reason = inspectErr.Error()
		}
		return failClosedLockdown(reason, wanHint)
	}
	return nil
}

type preflightJournal struct {
	Current nettxn.Snapshot `json:"Current"`
	Pending *struct {
		Deadline time.Time `json:"Deadline"`
		Stopped  bool      `json:"Stopped"`
	} `json:"Pending"`
}

func runPPPoEPreflight() error {
	wanHint := readManagedWANHint()
	jData, err := os.ReadFile(journalPath())
	if os.IsNotExist(err) {
		if !hasManagedArtifacts() {
			return errors.New("router not configured for PPPoE")
		}
		return failClosedLockdown("managed configuration present without journal.json", wanHint)
	} else if err != nil {
		return failClosedLockdown("unable to read journal.json: "+err.Error(), wanHint)
	}
	var j preflightJournal
	if err := json.Unmarshal(jData, &j); err != nil {
		return failClosedLockdown("corrupt journal.json: "+err.Error(), wanHint)
	}
	if j.Pending != nil {
		if j.Pending.Stopped {
			return failClosedLockdown("automatic recovery stopped", wanHint)
		}
		if time.Now().After(j.Pending.Deadline) {
			return failClosedLockdown("expired unconfirmed pending transaction", wanHint)
		}
	}
	files, err := store.Snapshot()
	if err != nil {
		return failClosedLockdown("unable to read netplan snapshot: "+err.Error(), wanHint)
	}
	f, ok := files[nettxn.Managed]
	if !ok {
		if len(j.Current) > 0 {
			return failClosedLockdown("managed netplan file missing", wanHint)
		}
		return errors.New("router not configured for PPPoE")
	}
	if j.Pending == nil {
		if cur, hasCur := j.Current[nettxn.Managed]; !hasCur || f.Mode != cur.Mode || !bytes.Equal(f.Data, cur.Data) {
			return failClosedLockdown("managed netplan differs from committed journal", wanHint)
		}
	}
	p, err := decode(f)
	if err != nil {
		return failClosedLockdown("managed configuration validation failed: "+err.Error(), wanHint)
	}
	wanHint = p.Config.WAN.Interface
	if p.Config.WAN.Mode != "pppoe" || p.LinkOnly {
		return errors.New("router WAN mode is not PPPoE")
	}
	if err := checkGuard(p); err != nil {
		return failClosedLockdown("firewall guard check failed before PPPoE dial: "+err.Error(), wanHint)
	}
	return nil
}
