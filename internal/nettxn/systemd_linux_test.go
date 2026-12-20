//go:build linux

package nettxn

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/router"
)

// This opt-in lab changes only files inside a new temporary root. Even the
// activation and restore probes use generate --root-dir, never netplan apply.
type isolated struct{ root string }

func generate(root string) error {
	out, e := exec.Command("netplan", "generate", "--root-dir", root).CombinedOutput()
	if e != nil {
		return fmt.Errorf("generate: %w: %s", e, out)
	}
	return nil
}
func (i isolated) Check(files Snapshot) error {
	d, e := os.MkdirTemp(i.root, "syntax-")
	if e != nil {
		return e
	}
	dir := filepath.Join(d, "etc/netplan")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	for k, f := range files {
		if e = atomic(filepath.Join(dir, k), f); e != nil {
			return e
		}
	}
	return generate(d)
}
func (i isolated) Verify() error   { return generate(i.root) }
func (i isolated) Activate() error { return generate(i.root) }
func (i isolated) Restore() error  { return generate(i.root) }
func (i isolated) Arm(token string, deadline time.Time) error {
	bin, e := os.Executable()
	if e != nil {
		return e
	}
	cmd := exec.Command("systemd-run", "--unit=lrk-test-"+token, "--collect", "--on-active="+fmt.Sprint(time.Until(deadline).Milliseconds()+100)+"ms", "--timer-property=AccuracySec=100ms", "--setenv=LRK_TEST_ROOT="+i.root, "--setenv=LRK_TEST_RECOVER="+token, bin, "-test.run=^TestLabChild$")
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("arm: %w: %s", e, out)
	}
	return nil
}
func labStore(root string) Store {
	return Store{filepath.Join(root, "etc/netplan"), filepath.Join(root, "state")}
}
func TestLabChild(t *testing.T) {
	root := os.Getenv("LRK_TEST_ROOT")
	if root == "" {
		t.Skip("lab helper")
	}
	if !strings.HasPrefix(root, "/run/lrk-txn-") || filepath.Dir(root) != "/run" || filepath.Clean(root) != root {
		t.Fatal("invalid test root")
	}
	s := labStore(root)
	r := isolated{root}
	if token := os.Getenv("LRK_TEST_RECOVER"); token != "" {
		must(t, s.Recover(token, false, r))
		return
	}
	b, e := s.Snapshot()
	must(t, e)
	mac, e := os.ReadFile("/sys/class/net/eth0/address")
	must(t, e)
	lan, e := os.ReadFile("/sys/class/net/eth1/address")
	must(t, e)
	wanMAC := strings.TrimSpace(string(mac))
	rest, e := Detach(b[src].Data, map[string]string{"eth0": wanMAC})
	must(t, e)
	if rest != nil {
		t.Fatal("unexpected source contents")
	}
	c := router.Config{WAN: router.WAN{Interface: "eth0", Mode: "dhcp"}, LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "10.77.0.1/24", DHCPStart: "10.77.0.20", DHCPEnd: "10.77.0.200"}}
	// Synthetic target inventory after the reviewed source is detached.
	inv := router.Inventory{Interfaces: []router.Interface{{Name: "eth0", MAC: wanMAC, Ownership: "idle"}, {Name: "eth1", MAC: strings.TrimSpace(string(lan)), Ownership: "idle"}}}
	data, e := router.NetplanCandidate(c, inv)
	must(t, e)
	_, e = s.Begin(b, Snapshot{Managed: File{data, 0600}}, src, time.Now().Add(4*time.Second), r)
	must(t, e)
	os.Exit(42) // intentionally skip confirmation and all deferred cleanup
}
func TestSystemdRecovery(t *testing.T) {
	if os.Getenv("LRK_CLOUD_TEST") != "yes" {
		t.Skip("Cloud Image only")
	}
	host, e := os.Hostname()
	must(t, e)
	if host != "lrk-router-2604" || os.Geteuid() != 0 {
		t.Fatal("wrong lab")
	}
	root, e := os.MkdirTemp("/run", "lrk-txn-")
	must(t, e)
	t.Log(root)
	s := labStore(root)
	must(t, os.MkdirAll(s.Netplan, 0700))
	must(t, os.Mkdir(s.State, 0700))
	original, e := read("/etc/netplan/" + src)
	must(t, e)
	must(t, atomic(filepath.Join(s.Netplan, src), original))
	bin, e := os.Executable()
	must(t, e)
	cmd := exec.Command(bin, "-test.run=^TestLabChild$")
	cmd.Env = append(os.Environ(), "LRK_TEST_ROOT="+root)
	out, e := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 42 {
		t.Fatalf("child: %v %s", e, out)
	}
	live, e := s.Snapshot()
	must(t, e)
	if len(live) != 1 || !bytes.Contains(live[Managed].Data, []byte("10.77.0.1/24")) {
		t.Fatal("no candidate")
	}
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); {
		time.Sleep(200 * time.Millisecond)
		e = s.locked(func(j *journal) error {
			if j.Pending != nil {
				return fmt.Errorf("pending")
			}
			return s.expect(Snapshot{src: original})
		})
		if e == nil {
			return
		}
	}
	t.Fatal(e)
}
