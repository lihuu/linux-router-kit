package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

const (
	tsSubprocessHelperEnv = "LRK_TS_LOCK_HELPER"
	tsSubprocessActionEnv = "LRK_TS_LOCK_ACTION"
	tsSubprocessDirEnv    = "LRK_TS_LOCK_DIR"
	tsSubprocessReadyEnv  = "LRK_TS_LOCK_READY"
)

func runTailscaleHelperProcess(t *testing.T, action, dir, readyPath string, timeout time.Duration) (string, error, bool, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTailscaleComponentSubprocessHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		tsSubprocessHelperEnv+"=1",
		tsSubprocessActionEnv+"="+action,
		tsSubprocessDirEnv+"="+dir,
	)
	if readyPath != "" {
		cmd.Env = append(cmd.Env, tsSubprocessReadyEnv+"="+readyPath)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	if readyPath != "" {
		deadline := time.Now().Add(3 * time.Second)
		for {
			if _, err := os.Stat(readyPath); err == nil {
				break
			}
			select {
			case err := <-done:
				return out.String(), fmt.Errorf("helper exited before acquiring lock: %v", err), false, cmd.Process.Pid
			default:
			}
			if time.Now().After(deadline) {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				_ = cmd.Process.Kill()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatalf("helper process %d could not be reaped before ready timeout; output:\n%s", cmd.Process.Pid, out.String())
				}
				t.Fatalf("helper never signaled lock acquisition; output:\n%s", out.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return out.String(), err, false, cmd.Process.Pid
	case <-timer.C:
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("helper process %d could not be reaped after timeout; output:\n%s", cmd.Process.Pid, out.String())
			}
		}
		return out.String(), fmt.Errorf("helper timed out after %s", timeout), true, cmd.Process.Pid
	}
}

func TestTailscaleComponentLifecycleSubprocessNoDeadlock(t *testing.T) {
	for _, action := range []string{"enable", "disable", "remove"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			out, err, timedOut, _ := runTailscaleHelperProcess(t, action, dir, "", 15*time.Second)
			if timedOut {
				t.Fatalf("subprocess %s timed out (reentrant/unreleased lock); output:\n%s", action, out)
			}
			if err != nil {
				t.Fatalf("subprocess %s failed: %v\n%s", action, err, out)
			}
		})
	}
}

func TestTailscaleSubprocessTimeoutCleansUpProcessAndLock(t *testing.T) {
	dir := t.TempDir()
	readyPath := filepath.Join(dir, "helper-ready")
	out, err, timedOut, pid := runTailscaleHelperProcess(t, "hang", dir, readyPath, 250*time.Millisecond)
	if !timedOut {
		t.Fatalf("expected helper to time out while holding the store lock (err=%v), output:\n%s", err, out)
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unexpected timeout error: %v", err)
	}
	// The helper has been killed and reaped before returning; it must no longer exist.
	if killErr := syscall.Kill(pid, 0); !errors.Is(killErr, syscall.ESRCH) {
		t.Fatalf("helper process %d still alive after timeout cleanup: %v", pid, killErr)
	}
	// Process death must release the OS flock; verify the temp store lock is reclaimable.
	st := nettxn.Store{Netplan: filepath.Join(dir, "netplan"), State: filepath.Join(dir, "state")}
	done := make(chan error, 1)
	go func() {
		done <- st.WithLocked(func(*nettxn.LockedStore) error { return nil })
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("store lock not released after helper timeout cleanup: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("store lock still held after helper timeout cleanup")
	}
}

func TestTailscaleComponentSubprocessHelper(t *testing.T) {
	if os.Getenv(tsSubprocessHelperEnv) != "1" {
		t.Skip("subprocess helper only")
	}
	action := os.Getenv(tsSubprocessActionEnv)
	dir := os.Getenv(tsSubprocessDirEnv)
	if action == "" || dir == "" {
		t.Fatal("helper missing action or directory")
	}

	netplanDir := filepath.Join(dir, "netplan")
	stateDir := filepath.Join(dir, "state")
	rootDir := filepath.Join(dir, "run")
	for _, d := range []string{netplanDir, stateDir, rootDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	store = nettxn.Store{Netplan: netplanDir, State: stateDir}
	componentConsumersFile = filepath.Join(dir, "component-consumers.json")
	componentOwnershipFile = filepath.Join(dir, "component-ownership.json")
	cloud = filepath.Join(dir, "cloud.cfg")
	checkRootDir = rootDir

	if action == "hang" {
		if err := store.WithLocked(func(*nettxn.LockedStore) error {
			ready := os.Getenv(tsSubprocessReadyEnv)
			if ready != "" {
				if err := os.WriteFile(ready, []byte("locked\n"), 0600); err != nil {
					return err
				}
			}
			time.Sleep(time.Hour)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return
	}

	basePlan := tailscaleLifecyclePlanWithoutSection()
	if action == "disable" || action == "remove" {
		basePlan = tailscaleLifecyclePlan(true, true)
	}
	managedFile, err := encodeManagedPlanForTest(basePlan)
	if err != nil {
		t.Fatal(err)
	}
	managedPath := filepath.Join(netplanDir, nettxn.Managed)
	if err := os.WriteFile(managedPath, managedFile.Data, managedFile.Mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(managedPath, managedFile.Mode); err != nil {
		t.Fatal(err)
	}
	journalDoc, err := json.Marshal(map[string]any{
		"Original": nettxn.Snapshot{nettxn.Managed: managedFile},
		"Current":  nettxn.Snapshot{nettxn.Managed: managedFile},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "journal.json"), journalDoc, 0600); err != nil {
		t.Fatal(err)
	}

	// Keep the real Prepare/runtime transaction path. Only isolate low-level
	// system commands, device discovery, and system paths.
	inventory := router.Inventory{ListenersVerified: true, L2IsolationConfirmed: true}
	for _, iface := range []struct {
		name string
		mac  string
	}{
		{"wan0", "02:00:00:00:00:01"},
		{"lan0", "02:00:00:00:00:02"},
	} {
		inventory.Interfaces = append(inventory.Interfaces, router.Interface{
			Name: iface.name, MAC: iface.mac, Ownership: "managed",
		})
	}
	sysDiscover = func(context.Context) (router.Inventory, error) { return inventory, nil }
	sysMatches = func(router.Config) error { return nil }
	sysGlob = func(string) ([]string, error) { return nil, nil }
	sysActive = func(unit string) bool {
		switch unit {
		case "systemd-networkd", "systemd-resolved", "tailscaled.service", "linux-router-kit-guard.service", dnsService:
			return true
		default:
			return false
		}
	}
	sysTextFile = func(path string) string {
		switch path {
		case "/etc/ufw/ufw.conf":
			return "ENABLED=no"
		case ipv4ForwardPath:
			return "1"
		default:
			return ""
		}
	}
	sysRun = func(_ string, name string, args ...string) (string, error) {
		switch name {
		case "networkctl":
			if len(args) >= 2 {
				return fmt.Sprintf(`{"NetworkFile":"/run/systemd/network/10-netplan-%s.network"}`, args[1]), nil
			}
		case "systemctl":
			if len(args) >= 2 && args[0] == "show" {
				return "123", nil
			}
		case "ss":
			return "udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:((\"dnsmasq\",pid=123,fd=1))", nil
		}
		return "", nil
	}
	sysDo = func(string, ...string) error { return nil }
	sysReady = func(Plan) error { return nil }
	sysCheckGuard = func(Plan) error { return nil }
	sysWritePrivate = func(string, []byte) error { return nil }
	sysQuiet = func() error { return nil }
	sysStopPPPoE = func() error { return nil }
	sysStopDHCP6C = func() error { return nil }
	sysStartDHCP6C = func(Plan) error { return nil }
	sysGuard = func(Plan) error { return nil }
	sysLink = func(Plan) error { return nil }
	sysLanLink = func(Plan) error { return nil }
	sysSyncTailscale = func(router.Config) error { return nil }
	homeDNSLinkStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	unitEnabled, unitActive := false, false
	if action == "disable" || action == "remove" {
		unitEnabled, unitActive = true, true
	}
	var tsCalls []string
	tsInstalled = func() bool { return true }
	tsUnitEnabled = func(string) bool { return unitEnabled }
	tsUnitActive = func(string) bool { return unitActive }
	tsRunTimeout = func(_ time.Duration, _ string, name string, args ...string) (string, error) {
		if name == "tailscale" && len(args) > 0 {
			switch args[0] {
			case "debug":
				return `{"AdvertiseRoutes":[]}`, nil
			case "status":
				return `{"BackendState":"Running"}`, nil
			}
		}
		return "", nil
	}
	tsDo = func(name string, args ...string) error {
		tsCalls = append(tsCalls, name+" "+strings.Join(args, " "))
		return nil
	}
	aptCalled := false
	removeCalled := false
	componentAptRemove = func(string) error {
		aptCalled = true
		return nil
	}
	componentRemove = func(string) error {
		removeCalled = true
		return nil
	}
	componentRemoveAll = func(string) error {
		removeCalled = true
		return nil
	}

	var actErr error
	switch action {
	case "enable":
		actErr = enableComponent("tailscale", io.Discard)
	case "disable":
		actErr = disableComponent("tailscale", io.Discard)
	case "remove":
		if err := recordComponentOwnership("tailscale", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      "apt:pkgs.tailscale.com",
			Package:     "tailscale",
		}); err != nil {
			t.Fatalf("seed tailscale ownership: %v", err)
		}
		actErr = removeComponent("tailscale", false, io.Discard)
	default:
		t.Fatalf("unknown helper action %q", action)
	}
	if actErr != nil {
		t.Fatalf("%s failed: %v", action, actErr)
	}

	rawPlan, err := os.ReadFile(managedPath)
	if err != nil {
		t.Fatal(err)
	}
	current, err := decode(nettxn.File{Data: rawPlan, Mode: managedFile.Mode})
	if err != nil {
		t.Fatalf("decode committed plan: %v", err)
	}
	switch action {
	case "enable":
		if current.Config.Tailscale == nil || !current.Config.Tailscale.Enabled {
			t.Fatalf("enable did not persist Tailscale enabled: %+v", current.Config.Tailscale)
		}
		if !strings.Contains(strings.Join(tsCalls, "\n"), "systemctl enable tailscaled.service") ||
			!strings.Contains(strings.Join(tsCalls, "\n"), "systemctl start tailscaled.service") {
			t.Fatalf("missing enable/start side-effect calls: %v", tsCalls)
		}
		if state := consumerState(tailscaleUnit, "external-integration"); state != "requested" {
			t.Fatalf("expected consumer requested, got %q", state)
		}
	case "disable", "remove":
		if current.Config.Tailscale == nil || current.Config.Tailscale.Enabled {
			t.Fatalf("%s did not persist Tailscale disabled: %+v", action, current.Config.Tailscale)
		}
		if current.Config.LAN.TailscaleManagement {
			t.Fatalf("%s did not clear TailscaleManagement", action)
		}
		if !strings.Contains(strings.Join(tsCalls, "\n"), "systemctl stop tailscaled.service") ||
			!strings.Contains(strings.Join(tsCalls, "\n"), "systemctl disable tailscaled.service") {
			t.Fatalf("missing stop/disable side-effect calls: %v", tsCalls)
		}
		if state := consumerState(tailscaleUnit, "external-integration"); state != "none" {
			t.Fatalf("expected consumer none, got %q", state)
		}
		if action == "remove" && (!aptCalled || removeCalled) {
			t.Fatalf("remove side effects unexpected: apt=%t remove=%t", aptCalled, removeCalled)
		}
		if action == "remove" {
			if m, _, err := loadComponentOwnershipLocked(); err != nil {
				t.Fatalf("load ownership manifest after remove: %v", err)
			} else if _, exists := m["tailscale"]; exists {
				t.Fatalf("expected tailscale ownership cleared after remove, got %+v", m)
			}
		}
	}
	if err := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		if pending {
			return errors.New("subprocess left pending transaction")
		}
		if _, ok := files[nettxn.Managed]; !ok {
			return errors.New("subprocess left no managed plan")
		}
		return nil
	}); err != nil {
		t.Fatalf("post-action store consistency check failed: %v", err)
	}
}
