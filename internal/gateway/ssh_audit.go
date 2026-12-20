package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Use 00- prefix so OpenSSH first-match-wins Include /etc/ssh/sshd_config.d/*.conf
// takes precedence over distro drop-ins such as 50-cloud-init.conf.
const (
	sshHardeningDropIn       = "/etc/ssh/sshd_config.d/00-linux-router-kit.conf"
	legacySSHHardeningDropIn = "/etc/ssh/sshd_config.d/90-linux-router-kit.conf"
)

type sshAuditReport struct {
	PermitRootLogin        string   `json:"permit_root_login"`
	PasswordAuthentication string   `json:"password_authentication"`
	SocketActive           bool     `json:"socket_active"`
	ListenAddrs            []string `json:"listen_addrs,omitempty"`
	NonRootKeyUsers        []string `json:"non_root_key_users"`
	HardeningDropIn        bool     `json:"hardening_drop_in"`
	Hardened               bool     `json:"hardened"`
	WANFirewallProtected   bool     `json:"wan_firewall_protected"`
	Warnings               []string `json:"warnings,omitempty"`
}

func parseSSHDT(raw string) (permitRoot, passwordAuth string) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "permitrootlogin":
			permitRoot = strings.ToLower(fields[1])
		case "passwordauthentication":
			passwordAuth = strings.ToLower(fields[1])
		}
	}
	return permitRoot, passwordAuth
}

func parseSSHListenAddrs(raw string) []string {
	var addrs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 {
			continue
		}
		addr := fields[4]
		if addr != "" && !seen[addr] {
			seen[addr] = true
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

func verifyEffectiveSSHHardening(permitRoot, passAuth string) error {
	if permitRoot != "no" || passAuth != "no" {
		return fmt.Errorf("SSH hardening drop-in shadowed by an earlier sshd config (effective PermitRootLogin=%q PasswordAuthentication=%q)", permitRoot, passAuth)
	}
	return nil
}

func verifyRootDisabled(permitRoot, _ string) error {
	if permitRoot != "no" {
		return fmt.Errorf("SSH drop-in shadowed by an earlier sshd config (effective PermitRootLogin=%q)", permitRoot)
	}
	return nil
}

func buildSSHPasswordConfig() string {
	return `# Managed by linux-router-kit (UI SSH password toggle; root remains disabled)
PermitRootLogin no
PasswordAuthentication yes
KbdInteractiveAuthentication no
`
}

func hasUsableAuthorizedKeys(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		return true
	}
	return false
}

func findNonRootAuthorizedKeyUsers(passwdData string, readKeys func(home string) ([]byte, error)) []string {
	var users []string
	for _, line := range strings.Split(passwdData, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		name, uidRaw, home, shell := parts[0], parts[2], parts[5], parts[6]
		uid, err := strconv.Atoi(uidRaw)
		if err != nil || uid == 0 || uid == 65534 {
			continue
		}
		if strings.HasSuffix(shell, "/nologin") || strings.HasSuffix(shell, "/false") || strings.HasSuffix(shell, "/sync") {
			continue
		}
		if home == "" || !filepath.IsAbs(home) {
			continue
		}
		data, err := readKeys(home)
		if err == nil && hasUsableAuthorizedKeys(data) {
			users = append(users, name)
		}
	}
	return users
}

func buildSSHHardeningConfig(confirmKeys bool, nonRootKeyUsers []string) (string, error) {
	if !confirmKeys {
		return "", errors.New("explicit --confirm-keys flag is required")
	}
	if len(nonRootKeyUsers) == 0 {
		return "", errors.New("refusing SSH hardening: no non-root user with authorized_keys found")
	}
	return `# Managed by linux-router-kit (explicit ssh harden)
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
`, nil
}

func auditSSH() sshAuditReport {
	rep := sshAuditReport{
		SocketActive:    active("ssh.socket"),
		HardeningDropIn: fileExists(sshHardeningDropIn),
	}
	if raw, err := run("", "sshd", "-T"); err == nil {
		rep.PermitRootLogin, rep.PasswordAuthentication = parseSSHDT(raw)
	} else {
		rep.Warnings = append(rep.Warnings, "unable to inspect effective sshd -T settings")
	}
	if ssOut, err := run("", "ss", "-Hlnutp", "(", "sport", "=", ":22", ")"); err == nil {
		rep.ListenAddrs = parseSSHListenAddrs(ssOut)
	}
	if passwdRaw, err := os.ReadFile("/etc/passwd"); err == nil {
		rep.NonRootKeyUsers = findNonRootAuthorizedKeyUsers(string(passwdRaw), func(home string) ([]byte, error) {
			return os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
		})
	}
	if nftOut, err := run("", "nft", "list", "table", "inet", "lrk"); err == nil {
		rep.WANFirewallProtected = strings.Contains(nftOut, "hook input priority filter; policy drop")
	}
	if !rep.WANFirewallProtected {
		rep.Warnings = append(rep.Warnings, "table inet lrk input policy drop is not active")
	}
	if rep.PermitRootLogin != "no" {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("PermitRootLogin is %q (recommended: no via `router-kit ssh harden --confirm-keys`)", rep.PermitRootLogin))
	}
	if rep.PasswordAuthentication != "no" {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("PasswordAuthentication is %q (recommended: no via `router-kit ssh harden --confirm-keys`)", rep.PasswordAuthentication))
	}
	if len(rep.NonRootKeyUsers) == 0 {
		rep.Warnings = append(rep.Warnings, "no non-root user with ~/.ssh/authorized_keys detected")
	}
	rep.Hardened = rep.PermitRootLogin == "no" && rep.PasswordAuthentication == "no" && len(rep.NonRootKeyUsers) > 0
	return rep
}

func applySSHDropIn(cfg string, verify func(permitRoot, passAuth string) error) error {
	if err := os.MkdirAll(filepath.Dir(sshHardeningDropIn), 0755); err != nil {
		return err
	}
	prev, prevErr := os.ReadFile(sshHardeningDropIn)
	if err := private(sshHardeningDropIn, []byte(cfg)); err != nil {
		return err
	}
	_ = os.Chmod(sshHardeningDropIn, 0644)
	_ = os.Remove(legacySSHHardeningDropIn)
	rollbackDropIn := func() {
		if prevErr == nil {
			_ = private(sshHardeningDropIn, prev)
			_ = os.Chmod(sshHardeningDropIn, 0644)
		} else {
			_ = os.Remove(sshHardeningDropIn)
		}
	}
	if err := do("sshd", "-t"); err != nil {
		rollbackDropIn()
		return fmt.Errorf("sshd -t rejected SSH drop-in: %w", err)
	}
	if verify != nil {
		if raw, err := run("", "sshd", "-T"); err == nil {
			pr, pa := parseSSHDT(raw)
			if vErr := verify(pr, pa); vErr != nil {
				rollbackDropIn()
				return vErr
			}
		}
	}
	if active("ssh.service") {
		return do("systemctl", "reload", "ssh.service")
	}
	return nil
}

func hardenSSH(confirmKeys bool) error {
	rep := auditSSH()
	cfg, err := buildSSHHardeningConfig(confirmKeys, rep.NonRootKeyUsers)
	if err != nil {
		return err
	}
	return applySSHDropIn(cfg, verifyEffectiveSSHHardening)
}

func allowSSHPassword() error {
	return applySSHDropIn(buildSSHPasswordConfig(), verifyRootDisabled)
}

func removeSSHHardening() error {
	removed := false
	for _, p := range []string{sshHardeningDropIn, legacySSHHardeningDropIn} {
		if fileExists(p) {
			if err := os.Remove(p); err != nil {
				return err
			}
			removed = true
		}
	}
	if !removed {
		return nil
	}
	if active("ssh.service") {
		_ = do("systemctl", "reload", "ssh.service")
	}
	return nil
}

func sshCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("ssh audit|harden --confirm-keys")
	}
	switch args[1] {
	case "audit":
		return json.NewEncoder(out).Encode(auditSSH())
	case "harden":
		confirm := len(args) == 3 && args[2] == "--confirm-keys"
		if len(args) > 3 || (len(args) == 3 && !confirm) {
			return errors.New("ssh harden --confirm-keys")
		}
		if err := hardenSSH(confirm); err != nil {
			return err
		}
		fmt.Fprintln(out, "SSH hardening enabled (PermitRootLogin no, PasswordAuthentication no)")
		return nil
	case "allow-password":
		if len(args) != 2 {
			return errors.New("ssh allow-password")
		}
		if err := allowSSHPassword(); err != nil {
			return err
		}
		fmt.Fprintln(out, "SSH password auth re-enabled for non-root users (PermitRootLogin remains no)")
		return nil
	default:
		return errors.New("ssh audit|harden --confirm-keys|allow-password")
	}
}
