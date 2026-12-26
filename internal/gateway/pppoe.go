package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

const (
	pppoeInterface   = router.PPPoEInterface
	pppoeService     = "linux-router-kit-pppoe.service"
	pppoeRemoteName  = "lrk-wan"
	pppoeIPParam     = "linux-router-kit"
	pppoeSecretBegin = "# BEGIN linux-router-kit"
	pppoeSecretEnd   = "# END linux-router-kit"
)

var (
	pppoeSecretFile       = "/etc/linux-router-kit/pppoe.secret"
	pppoeDraftFile        = "/etc/linux-router-kit/pppoe.draft.json"
	pppoePeerFile         = "/etc/ppp/peers/linux-router-kit"
	pppoePAPSecretsFile   = "/etc/ppp/pap-secrets"
	pppoeCHAPSecretsFile  = "/etc/ppp/chap-secrets"
	pppoeWaitOnlineDropIn = "/etc/systemd/system/systemd-networkd-wait-online.service.d/90-linux-router-kit.conf"
	pppoeBinaryCheck      = checkPPPoEBinariesImpl
)

type pppoeSecretPayload struct {
	Password string `json:"password"`
}

type pppoeDraftPayload struct {
	Username string `json:"username,omitempty"`
	MTU      uint16 `json:"mtu,omitempty"`
}

type pppoeStatus struct {
	Enabled          bool     `json:"enabled"`
	SecretConfigured bool     `json:"secret_configured"`
	ServiceEnabled   bool     `json:"service_enabled"`
	UnitActive       bool     `json:"unit_active"`
	Interface        string   `json:"interface,omitempty"`
	Username         string   `json:"username,omitempty"`
	MTU              uint16   `json:"mtu,omitempty"`
	LocalIP          string   `json:"local_ip,omitempty"`
	PeerIP           string   `json:"peer_ip,omitempty"`
	DNS              []string `json:"dns,omitempty"`
	DiagnosisCode    string   `json:"diagnosis_code,omitempty"`
	DiagnosisText    string   `json:"diagnosis_text,omitempty"`
	Logs             string   `json:"logs,omitempty"`
}

func validatePPPoEPassword(pw string) error {
	if len(pw) == 0 || len(pw) > 128 {
		return errors.New("PPPoE password must be 1–128 bytes")
	}
	for i := 0; i < len(pw); i++ {
		if pw[i] < 0x20 || pw[i] == 0x7f {
			return errors.New("PPPoE password contains control characters")
		}
	}
	return nil
}

func savePPPoESecret(pw string) error {
	if err := validatePPPoEPassword(pw); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(pppoeSecretFile), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(pppoeSecretPayload{Password: pw})
	if err != nil {
		return err
	}
	if err := private(pppoeSecretFile, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(pppoeSecretFile, 0600)
}

func readPPPoESecret() (string, error) {
	info, err := os.Lstat(pppoeSecretFile)
	if err != nil {
		return "", errors.New("PPPoE password not configured (set secret first)")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", errors.New("pppoe.secret must be a 0600 regular file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 && st.Uid != 0 {
		return "", errors.New("pppoe.secret must be owned by root")
	}
	data, err := os.ReadFile(pppoeSecretFile)
	if err != nil {
		return "", err
	}
	var payload pppoeSecretPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", errors.New("invalid pppoe.secret format")
	}
	if err := validatePPPoEPassword(payload.Password); err != nil {
		return "", err
	}
	return payload.Password, nil
}

func validatePPPoEDraftUsername(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return errors.New("PPPoE username must be 1–128 bytes")
	}
	for _, ch := range name {
		if ch <= 0x20 || ch == 0x7f || ch == '"' || ch == '\\' || ch == '#' {
			return errors.New("PPPoE username contains whitespace, quotes, backslash, #, or control characters")
		}
	}
	return nil
}

func savePPPoEDraft(username string, mtu uint16) error {
	username = strings.TrimSpace(username)
	if err := validatePPPoEDraftUsername(username); err != nil {
		return err
	}
	if mtu != 0 && (mtu < 576 || mtu > router.DefaultPPPoEMTU) {
		return fmt.Errorf("PPPoE MTU must be between 576 and %d", router.DefaultPPPoEMTU)
	}
	if mtu == 0 {
		mtu = router.DefaultPPPoEMTU
	}
	if err := os.MkdirAll(filepath.Dir(pppoeDraftFile), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(pppoeDraftPayload{Username: username, MTU: mtu})
	if err != nil {
		return err
	}
	if err := private(pppoeDraftFile, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(pppoeDraftFile, 0600)
}

func readPPPoEDraft() pppoeDraftPayload {
	data, err := os.ReadFile(pppoeDraftFile)
	if err != nil {
		return pppoeDraftPayload{}
	}
	var payload pppoeDraftPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return pppoeDraftPayload{}
	}
	return payload
}

func hasPPPoESecret() bool {
	_, err := readPPPoESecret()
	return err == nil
}

func escapePPPSecret(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func renderPPPoEPeer(c router.Config) string {
	username := ""
	if c.WAN.PPPoE != nil {
		username = c.WAN.PPPoE.Username
	}
	mtu := c.WAN.EffectiveMTU()
	ipv6Lines := "noipv6"
	if c.IPv6Enabled() && c.IPv6.WAN.EffectiveMode(c.WAN.Mode) != "disabled" {
		ipv6Lines = "+ipv6\nipv6cp-accept-local\nipv6cp-accept-remote"
	}
	return fmt.Sprintf(`plugin rp-pppoe.so
nic-%s
unit 0
ifname %s
user %s
remotename %s
ipparam %s
mtu %d
mru %d
noauth
noipdefault
usepeerdns
defaultroute
replacedefaultroute
%s
lcp-echo-interval 10
lcp-echo-failure 3
persist
maxfail 0
holdoff 10
nodetach
`, c.WAN.Interface, pppoeInterface, escapePPPSecret(username), pppoeRemoteName, pppoeIPParam, mtu, mtu, ipv6Lines)
}

func splitLinesKeepEnding(s string) []string {
	if s == "" {
		return nil
	}
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func removePPPSecretsBlockChecked(existing string) (cleaned string, changed bool, err error) {
	if existing == "" {
		return "", false, nil
	}
	var out []string
	inBlock := false
	sawMarker := false
	for i, line := range splitLinesKeepEnding(existing) {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case pppoeSecretBegin:
			if inBlock {
				return existing, false, fmt.Errorf("malformed PPP secrets file: nested %q at line %d", pppoeSecretBegin, i+1)
			}
			inBlock = true
			sawMarker = true
			continue
		case pppoeSecretEnd:
			if !inBlock {
				return existing, false, fmt.Errorf("malformed PPP secrets file: unexpected %q at line %d", pppoeSecretEnd, i+1)
			}
			inBlock = false
			sawMarker = true
			continue
		}
		if !inBlock {
			out = append(out, line)
		}
	}
	if inBlock {
		return existing, false, fmt.Errorf("malformed PPP secrets file: unclosed %q marker", pppoeSecretBegin)
	}
	if !sawMarker {
		return existing, false, nil
	}
	return strings.Join(out, ""), true, nil
}

func removePPPSecretsBlock(existing string) string {
	cleaned, _, err := removePPPSecretsBlockChecked(existing)
	if err != nil {
		return existing
	}
	return cleaned
}

func mergePPPSecretsBlockChecked(existing, username, password string) (string, error) {
	base, _, err := removePPPSecretsBlockChecked(existing)
	if err != nil {
		return "", err
	}
	block := fmt.Sprintf("%s\n%s %s %s *\n%s\n",
		pppoeSecretBegin,
		escapePPPSecret(username),
		pppoeRemoteName,
		escapePPPSecret(password),
		pppoeSecretEnd,
	)
	if base == "" {
		return block, nil
	}
	if !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return base + block, nil
}

func mergePPPSecretsBlock(existing, username, password string) string {
	updated, err := mergePPPSecretsBlockChecked(existing, username, password)
	if err != nil {
		return existing
	}
	return updated
}

func checkPPPoEBinariesImpl() error {
	if _, err := exec.LookPath("pppd"); err != nil {
		if _, statErr := os.Stat("/usr/sbin/pppd"); statErr != nil {
			return errors.New("pppd binary not installed (install package ppp)")
		}
	}
	matches, err := filepath.Glob("/usr/lib/pppd/*/rp-pppoe.so")
	if err != nil || len(matches) == 0 {
		return errors.New("rp-pppoe.so plugin not found under /usr/lib/pppd")
	}
	return nil
}

func syncPPPoEFiles(c router.Config) error {
	if c.WAN.Mode != "pppoe" || c.WAN.PPPoE == nil {
		return errors.New("PPPoE configuration missing")
	}
	pw, err := readPPPoESecret()
	if err != nil {
		return err
	}
	type pendingSecretWrite struct {
		path string
		data []byte
	}
	secretWrites := make([]pendingSecretWrite, 0, 2)
	for _, secretPath := range []string{pppoePAPSecretsFile, pppoeCHAPSecretsFile} {
		raw, err := os.ReadFile(secretPath)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		updated, err := mergePPPSecretsBlockChecked(string(raw), c.WAN.PPPoE.Username, pw)
		if err != nil {
			return fmt.Errorf("%s: %w", secretPath, err)
		}
		secretWrites = append(secretWrites, pendingSecretWrite{path: secretPath, data: []byte(updated)})
	}
	if err := os.MkdirAll(filepath.Dir(pppoePeerFile), 0755); err != nil {
		return err
	}
	if err := private(pppoePeerFile, []byte(renderPPPoEPeer(c))); err != nil {
		return err
	}
	if err := os.Chmod(pppoePeerFile, 0600); err != nil {
		return err
	}
	for _, sw := range secretWrites {
		if err := os.MkdirAll(filepath.Dir(sw.path), 0755); err != nil {
			return err
		}
		if err := private(sw.path, sw.data); err != nil {
			return err
		}
		if err := os.Chmod(sw.path, 0600); err != nil {
			return err
		}
	}
	lanIf := ""
	if len(c.LAN.Interfaces) > 1 {
		lanIf = router.Bridge
	} else if len(c.LAN.Interfaces) == 1 {
		lanIf = c.LAN.Interfaces[0]
	}
	if lanIf != "" {
		dropIn := fmt.Sprintf("[Service]\nExecStart=\nExecStart=/lib/systemd/systemd-networkd-wait-online -i %s:routable\n", lanIf)
		if textFile(pppoeWaitOnlineDropIn) != strings.TrimSpace(dropIn) {
			if err := os.MkdirAll(filepath.Dir(pppoeWaitOnlineDropIn), 0755); err != nil {
				return err
			}
			if err := private(pppoeWaitOnlineDropIn, []byte(dropIn)); err != nil {
				return err
			}
			if err := os.Chmod(pppoeWaitOnlineDropIn, 0644); err != nil {
				return err
			}
			if fileExists("/run/systemd/system") {
				_ = do("systemctl", "daemon-reload")
			}
		}
	}
	return nil
}

func cleanupPPPoEFiles() error {
	var errs []error
	if err := os.Remove(pppoePeerFile); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	if err := os.Remove(pppoeWaitOnlineDropIn); err == nil {
		if fileExists("/run/systemd/system") {
			_ = do("systemctl", "daemon-reload")
		}
	} else if !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	for _, secretPath := range []string{pppoePAPSecretsFile, pppoeCHAPSecretsFile} {
		raw, err := os.ReadFile(secretPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cleaned, changed, err := removePPPSecretsBlockChecked(string(raw))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", secretPath, err))
			continue
		}
		if !changed {
			continue
		}
		if err := private(secretPath, []byte(cleaned)); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Chmod(secretPath, 0600); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stopPPPoE() error {
	var errs []error
	if stateOut, err := run("", "systemctl", "is-active", pppoeService); err == nil || stateOut == "activating" || stateOut == "reloading" {
		if err := do("systemctl", "stop", pppoeService); err != nil {
			errs = append(errs, err)
		}
	}
	if do("systemctl", "is-enabled", "--quiet", pppoeService) == nil {
		if err := do("systemctl", "disable", pppoeService); err != nil {
			errs = append(errs, err)
		}
	}
	if do("systemctl", "is-failed", "--quiet", pppoeService) == nil {
		_ = do("systemctl", "reset-failed", pppoeService)
	}
	if err := cleanupPPPoEFiles(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func startPPPoE(c router.Config) error {
	if err := pppoeBinaryCheck(); err != nil {
		return err
	}
	if err := syncPPPoEFiles(c); err != nil {
		return err
	}
	if do("systemctl", "is-enabled", "--quiet", pppoeService) != nil {
		if err := do("systemctl", "enable", pppoeService); err != nil {
			return err
		}
	}
	return do("systemctl", "restart", pppoeService)
}

func readPPPoEAddresses() (localIP, peerIP string) {
	dev, err := net.InterfaceByName(pppoeInterface)
	if err != nil {
		return "", ""
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return "", ""
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr().Is4() {
			localIP = p.Addr().String()
			break
		}
	}
	out, err := run("", "ip", "-4", "addr", "show", "dev", pppoeInterface)
	if err == nil {
		fields := strings.Fields(out)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "peer" {
				rawPeer := strings.Split(fields[i+1], "/")[0]
				if addr, err := netip.ParseAddr(rawPeer); err == nil && addr.Is4() {
					peerIP = addr.String()
					break
				}
			}
		}
	}
	return localIP, peerIP
}

func readPPPoEDNS() []string {
	out, err := run("", "resolvectl", "dns", pppoeInterface)
	if err != nil {
		return nil
	}
	_, servers, _ := strings.Cut(out, ": ")
	var list []string
	for _, f := range strings.Fields(servers) {
		if addr, err := netip.ParseAddr(f); err == nil && addr.Is4() {
			list = append(list, addr.String())
		}
	}
	return list
}

func diagnosePPPoE(st pppoeStatus) (code, text string) {
	if !st.Enabled {
		return "disabled", "当前未使用 PPPoE 拨号模式"
	}
	if !st.SecretConfigured {
		return "no_secret", "尚未设置宽带密码，请先填写并保存宽带密码"
	}
	if st.LocalIP != "" {
		return "connected", fmt.Sprintf("拨号成功 · 已通过 %s 获取 IP %s", pppoeInterface, st.LocalIP)
	}
	lower := strings.ToLower(st.Logs)
	if strings.Contains(lower, "chap authentication failed") || strings.Contains(lower, "pap authentication failed") || strings.Contains(lower, "authentication failed") {
		return "auth_failed", "宽带账号或密码认证失败（CHAP/PAP）：请核对账号后缀与密码，重填保存后点击“立即重拨”"
	}
	if strings.Contains(lower, "timeout waiting for pado") {
		return "no_pado", "未收到光猫 PPPoE 响应（PADO 超时）：请检查光猫是否已改为桥接模式，以及网线是否接在光猫正确网口"
	}
	if strings.Contains(lower, "modem hangup") || strings.Contains(lower, "connection terminated") || strings.Contains(lower, "lcp: timeout") {
		return "reconnecting", "PPPoE 链路已断开，后台正在自动重试重拨（约每 10 秒一次）"
	}
	if st.UnitActive {
		return "dialing", "正在与光猫/运营商局端协商拨号中，请稍候…"
	}
	return "stopped", "PPPoE 拨号服务未运行，可点击“立即重拨”或检查防护状态"
}

func readPPPoEStatus(p Plan) pppoeStatus {
	st := pppoeStatus{
		Enabled:          p.Config.WAN.Mode == "pppoe",
		SecretConfigured: hasPPPoESecret(),
		ServiceEnabled:   do("systemctl", "is-enabled", "--quiet", pppoeService) == nil,
		UnitActive:       active(pppoeService),
		Interface:        pppoeInterface,
		MTU:              p.Config.WAN.EffectiveMTU(),
	}
	if p.Config.WAN.PPPoE != nil {
		st.Username = p.Config.WAN.PPPoE.Username
	} else if draft := readPPPoEDraft(); draft.Username != "" {
		st.Username = draft.Username
		if draft.MTU != 0 {
			st.MTU = draft.MTU
		}
	}
	st.LocalIP, st.PeerIP = readPPPoEAddresses()
	st.DNS = readPPPoEDNS()
	if logs, err := runTimeout(5*time.Second, "", "journalctl", "--no-pager", "-o", "short-iso", "-n", "30", "-u", pppoeService); err == nil {
		st.Logs = redactSecrets(logs)
	}
	st.DiagnosisCode, st.DiagnosisText = diagnosePPPoE(st)
	return st
}

func redialPPPoE() (pppoeStatus, error) {
	var plan Plan
	err := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		if pending {
			return errors.New("pending network transaction")
		}
		f, ok := files[nettxn.Managed]
		if !ok {
			return errors.New("configure router first")
		}
		p, err := decode(f)
		if err != nil {
			return err
		}
		if p.Config.WAN.Mode != "pppoe" {
			return errors.New("WAN mode is not pppoe")
		}
		if err := checkGuard(p); err != nil {
			return err
		}
		if err := syncPPPoEFiles(p.Config); err != nil {
			return err
		}
		plan = p
		return nil
	})
	if err != nil {
		return pppoeStatus{}, err
	}
	if err := do("systemctl", "restart", pppoeService); err != nil {
		return pppoeStatus{}, err
	}
	return readPPPoEStatus(plan), nil
}

func pppoeCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("pppoe status|set-secret|redial|preflight")
	}
	switch args[1] {
	case "preflight":
		return runPPPoEPreflight()
	case "status":
		p, _, err := live()
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(readPPPoEStatus(p))
	case "set-secret":
		if len(args) != 3 || args[2] != "--stdin" {
			return errors.New("pppoe set-secret --stdin")
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 256))
		if err != nil {
			return err
		}
		pw := strings.TrimRight(string(b), "\r\n")
		if err := savePPPoESecret(pw); err != nil {
			return err
		}
		fmt.Fprintln(out, "pppoe secret updated")
		return nil
	case "redial":
		st, err := redialPPPoE()
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(st)
	default:
		return errors.New("pppoe status|set-secret|redial|preflight")
	}
}
