package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHAuditParsersAndKeyDiscovery(t *testing.T) {
	permitRoot, passAuth := parseSSHDT("port 22\npermitrootlogin prohibit-password\npasswordauthentication yes\n")
	if permitRoot != "prohibit-password" || passAuth != "yes" {
		t.Fatalf("unexpected parseSSHDT result: root=%q pass=%q", permitRoot, passAuth)
	}

	passwd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"sync:x:4:65534:sync:/bin:/bin/sync",
		"alice:x:1000:1000:alice:/home/alice:/bin/bash",
		"ubuntu:x:1001:1001:Ubuntu:/home/ubuntu:/bin/zsh",
	}, "\n")

	tmp := t.TempDir()
	for _, dir := range []string{filepath.Join(tmp, "alice", ".ssh"), filepath.Join(tmp, "ubuntu", ".ssh")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "alice", ".ssh", "authorized_keys"), []byte("# comment\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest alice@example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "ubuntu", ".ssh", "authorized_keys"), []byte("# only comment\n\n"), 0600); err != nil {
		t.Fatal(err)
	}

	users := findNonRootAuthorizedKeyUsers(passwd, func(home string) ([]byte, error) {
		rel := filepath.Base(home)
		return os.ReadFile(filepath.Join(tmp, rel, ".ssh", "authorized_keys"))
	})
	if len(users) != 1 || users[0] != "alice" {
		t.Fatalf("expected [alice], got %v", users)
	}
}

func TestRenderSSHHardeningDropInAndGuard(t *testing.T) {
	if _, err := buildSSHHardeningConfig(false, []string{"alice"}); err == nil {
		t.Fatal("expected error when confirmKeys is false")
	}
	if _, err := buildSSHHardeningConfig(true, nil); err == nil {
		t.Fatal("expected error when no non-root authorized_keys exist")
	}
	cfg, err := buildSSHHardeningConfig(true, []string{"alice"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"PermitRootLogin no", "PasswordAuthentication no", "KbdInteractiveAuthentication no"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("missing %q in hardening config:\n%s", want, cfg)
		}
	}

	if err := verifyEffectiveSSHHardening("no", "no"); err != nil {
		t.Fatalf("expected effective hardening valid: %v", err)
	}
	if err := verifyEffectiveSSHHardening("no", "yes"); err == nil {
		t.Fatal("expected shadowed PasswordAuthentication yes to fail")
	}
	pwCfg := buildSSHPasswordConfig()
	if !strings.Contains(pwCfg, "PermitRootLogin no") || !strings.Contains(pwCfg, "PasswordAuthentication yes") {
		t.Fatalf("unexpected password toggle config:\n%s", pwCfg)
	}
	if err := verifyRootDisabled("no", "yes"); err != nil {
		t.Fatalf("expected verifyRootDisabled ok when PermitRootLogin=no: %v", err)
	}
	if err := verifyRootDisabled("prohibit-password", "yes"); err == nil {
		t.Fatal("expected verifyRootDisabled to fail when PermitRootLogin!=no")
	}
	addrs := parseSSHListenAddrs("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\ntcp LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))\n")
	if len(addrs) != 2 || addrs[0] != "0.0.0.0:22" || addrs[1] != "[::]:22" {
		t.Fatalf("unexpected listen addrs: %v", addrs)
	}
	if base := filepath.Base(sshHardeningDropIn); !strings.HasPrefix(base, "00-") {
		t.Fatalf("sshHardeningDropIn must sort before distro drop-ins like 50-cloud-init.conf, got %q", base)
	}
}
