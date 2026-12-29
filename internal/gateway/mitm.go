package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linux-router-kit/internal/router"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	mitmService            = "linux-router-kit-mitm.service"
	mitmConfigDir          = "/etc/lrk-mitm"
	mitmConfigFile         = "/etc/lrk-mitm/config.toml"
	mitmModulesDir         = "/etc/lrk-mitm/modules"
	mitmCADir              = "/var/lib/lrk-mitm/ca"
	mitmStoreFile          = "/var/lib/lrk-mitm/persistent_store.json"
	mitmExampleDir         = "/usr/share/linux-router-kit/mitm/examples"
	mitmDefaultAddr        = "127.0.0.1:8888"
	mitmDefaultInspectAddr = "127.0.0.1:8889"
	mitmMaxRemoteFetchByte = 2 * 1024 * 1024
)

var mitmBinaryCandidates = []string{
	"/usr/lib/linux-router-kit/lrk-mitm",
	"/usr/local/bin/lrk-mitm",
	"/usr/bin/lrk-mitm",
}

var mitmSafeBaseRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type mitmPaths struct {
	configDir  string
	configFile string
	modulesDir string
	caDir      string
	storeFile  string
	exampleDir string
}

func defaultMITMPaths() mitmPaths {
	return mitmPaths{
		configDir:  mitmConfigDir,
		configFile: mitmConfigFile,
		modulesDir: mitmModulesDir,
		caDir:      mitmCADir,
		storeFile:  mitmStoreFile,
		exampleDir: mitmExampleDir,
	}
}

func resolveMITMExecutable() string {
	return resolveBinary(mitmBinaryCandidates, "lrk-mitm")
}

type mitmConfig struct {
	Listen            string   `json:"listen"`
	InspectListen     string   `json:"inspect_listen"`
	CaptureEnabled    bool     `json:"capture_enabled"`
	CADir             string   `json:"ca_dir"`
	AllowedClients    []string `json:"allowed_clients"`
	AllowedDomains    []string `json:"allowed_domains"`
	AllowWildcardMITM bool     `json:"allow_wildcard_mitm"`
	MaxBodyBytes      int      `json:"max_body_bytes"`
	JSTimeoutMS       int      `json:"js_timeout_ms"`
	Modules           []string `json:"modules"`
	StorePath         string   `json:"store_path"`
}

type mitmModuleEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type mitmLANDevice struct {
	IP       string `json:"ip"`
	CIDR     string `json:"cidr"`
	MAC      string `json:"mac,omitempty"`
	Hostname string `json:"hostname"`
	Static   bool   `json:"static"`
	Trusted  bool   `json:"trusted"`
	Source   string `json:"source"`
}

func defaultMITMConfig(p mitmPaths) mitmConfig {
	return mitmConfig{
		Listen:            mitmDefaultAddr,
		InspectListen:     mitmDefaultInspectAddr,
		CaptureEnabled:    false,
		CADir:             p.caDir,
		AllowedClients:    []string{"127.0.0.1/32"},
		AllowedDomains:    []string{},
		AllowWildcardMITM: false,
		MaxBodyBytes:      2 * 1024 * 1024,
		JSTimeoutMS:       100,
		Modules:           []string{p.modulesDir},
		StorePath:         p.storeFile,
	}
}

func (c mitmConfig) normalizeAndValidate(p mitmPaths) (mitmConfig, error) {
	out := c
	out.Listen = strings.TrimSpace(out.Listen)
	if out.Listen == "" {
		out.Listen = mitmDefaultAddr
	}
	ap, err := netip.ParseAddrPort(out.Listen)
	if err != nil {
		return out, fmt.Errorf("invalid listen address %q: %w", out.Listen, err)
	}
	if ap.Addr().IsUnspecified() {
		return out, errors.New("listen address cannot be 0.0.0.0 or :: (use 127.0.0.1:8888 or explicit LAN IP)")
	}
	if ap.Port() == 0 {
		return out, errors.New("listen port must be 1-65535")
	}
	out.Listen = ap.String()

	out.InspectListen = strings.TrimSpace(out.InspectListen)
	if out.InspectListen == "" {
		out.InspectListen = mitmDefaultInspectAddr
	}
	iap, err := netip.ParseAddrPort(out.InspectListen)
	if err != nil {
		return out, fmt.Errorf("invalid inspect_listen address %q: %w", out.InspectListen, err)
	}
	if !iap.Addr().IsLoopback() {
		return out, errors.New("inspect_listen must bind strictly to loopback (e.g. 127.0.0.1:8889)")
	}
	if iap.Port() == 0 {
		return out, errors.New("inspect_listen port must be 1-65535")
	}
	out.InspectListen = iap.String()

	clients := make([]string, 0, len(out.AllowedClients))
	seenClient := map[string]bool{}
	for _, raw := range out.AllowedClients {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(item); err == nil {
			norm := pfx.Masked().String()
			if !seenClient[norm] {
				seenClient[norm] = true
				clients = append(clients, norm)
			}
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			norm := netip.PrefixFrom(addr, addr.BitLen()).String()
			if !seenClient[norm] {
				seenClient[norm] = true
				clients = append(clients, norm)
			}
			continue
		}
		return out, fmt.Errorf("invalid allowed_clients entry %q (expected IP or CIDR)", raw)
	}
	if len(clients) == 0 {
		clients = []string{"127.0.0.1/32"}
	}
	out.AllowedClients = clients

	domains := make([]string, 0, len(out.AllowedDomains))
	seenDom := map[string]bool{}
	for _, raw := range out.AllowedDomains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, " \t\r\n\"'\\,") {
			return out, fmt.Errorf("invalid character in allowed_domains entry %q", raw)
		}
		if !seenDom[d] {
			seenDom[d] = true
			domains = append(domains, d)
		}
	}
	out.AllowedDomains = domains

	if out.MaxBodyBytes == 0 {
		out.MaxBodyBytes = 2 * 1024 * 1024
	}
	if out.MaxBodyBytes < 65536 || out.MaxBodyBytes > 32*1024*1024 {
		return out, errors.New("max_body_bytes must be between 65536 (64 KiB) and 33554432 (32 MiB)")
	}
	if out.JSTimeoutMS == 0 {
		out.JSTimeoutMS = 100
	}
	if out.JSTimeoutMS < 10 || out.JSTimeoutMS > 5000 {
		return out, errors.New("js_timeout_ms must be between 10 and 5000")
	}

	out.CADir = p.caDir
	out.StorePath = p.storeFile
	out.Modules = []string{p.modulesDir}
	return out, nil
}

func (c mitmConfig) renderTOML() string {
	var b strings.Builder
	b.WriteString("# Managed by linux-router-kit\n")
	fmt.Fprintf(&b, "listen = %s\n", strconv.Quote(c.Listen))
	if strings.TrimSpace(c.InspectListen) != "" {
		fmt.Fprintf(&b, "inspect_listen = %s\n", strconv.Quote(c.InspectListen))
	}
	fmt.Fprintf(&b, "capture_enabled = %t\n", c.CaptureEnabled)
	fmt.Fprintf(&b, "ca_dir = %s\n", strconv.Quote(c.CADir))
	fmt.Fprintf(&b, "allowed_clients = %s\n", formatTOMLStringList(c.AllowedClients))
	fmt.Fprintf(&b, "allowed_domains = %s\n", formatTOMLStringList(c.AllowedDomains))
	fmt.Fprintf(&b, "allow_wildcard_mitm = %t\n", c.AllowWildcardMITM)
	fmt.Fprintf(&b, "max_body_bytes = %d\n", c.MaxBodyBytes)
	fmt.Fprintf(&b, "js_timeout_ms = %d\n", c.JSTimeoutMS)
	fmt.Fprintf(&b, "modules = %s\n", formatTOMLStringList(c.Modules))
	fmt.Fprintf(&b, "store_path = %s\n", strconv.Quote(c.StorePath))
	return b.String()
}

func formatTOMLStringList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func parseMITMTOML(raw string, p mitmPaths) mitmConfig {
	cfg := defaultMITMConfig(p)
	lines := strings.Split(raw, "\n")
	for i := 0; i < len(lines); i++ {
		line := stripTOMLComment(lines[i])
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		// Support multi-line array values.
		for strings.HasPrefix(val, "[") && !strings.HasSuffix(val, "]") && i+1 < len(lines) {
			i++
			next := stripTOMLComment(lines[i])
			if next != "" {
				val += " " + next
			}
		}
		switch key {
		case "listen":
			if s, err := parseTOMLString(val); err == nil && s != "" {
				cfg.Listen = s
			}
		case "inspect_listen":
			if s, err := parseTOMLString(val); err == nil && s != "" {
				cfg.InspectListen = s
			}
		case "capture_enabled":
			if b, err := strconv.ParseBool(val); err == nil {
				cfg.CaptureEnabled = b
			}
		case "allowed_clients":
			if arr, err := parseTOMLStringArray(val); err == nil {
				cfg.AllowedClients = arr
			}
		case "allowed_domains":
			if arr, err := parseTOMLStringArray(val); err == nil {
				cfg.AllowedDomains = arr
			}
		case "allow_wildcard_mitm":
			if b, err := strconv.ParseBool(val); err == nil {
				cfg.AllowWildcardMITM = b
			}
		case "max_body_bytes":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.MaxBodyBytes = n
			}
		case "js_timeout_ms":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.JSTimeoutMS = n
			}
		}
	}
	return cfg
}

func stripTOMLComment(s string) string {
	inQuote := false
	escaped := false
	for i, r := range s {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' && inQuote {
			escaped = true
			continue
		}
		if r == '"' {
			inQuote = !inQuote
			continue
		}
		if r == '#' && !inQuote {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func parseTOMLString(val string) (string, error) {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "'") && strings.HasSuffix(val, "'") && len(val) >= 2 {
		return val[1 : len(val)-1], nil
	}
	return strconv.Unquote(val)
}

func parseTOMLStringArray(val string) ([]string, error) {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, errors.New("expected TOML array")
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return []string{}, nil
	}
	var out []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for _, r := range inner {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && inQuote {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if r == '"' {
			inQuote = !inQuote
			cur.WriteRune(r)
			continue
		}
		if r == ',' && !inQuote {
			tok := strings.TrimSpace(cur.String())
			if tok != "" {
				s, err := parseTOMLString(tok)
				if err != nil {
					return nil, err
				}
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if tok := strings.TrimSpace(cur.String()); tok != "" {
		s, err := parseTOMLString(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func loadMITMConfig(p mitmPaths) mitmConfig {
	raw, err := os.ReadFile(p.configFile)
	if err != nil {
		return defaultMITMConfig(p)
	}
	return parseMITMTOML(string(raw), p)
}

func saveMITMConfig(p mitmPaths, cfg mitmConfig) (mitmConfig, error) {
	norm, err := cfg.normalizeAndValidate(p)
	if err != nil {
		return norm, err
	}
	if err := ensureMITMDirs(p); err != nil {
		return norm, err
	}
	tmp := p.configFile + ".tmp"
	if err := writeMITMReadableFile(tmp, []byte(norm.renderTOML())); err != nil {
		return norm, err
	}
	if err := os.Rename(tmp, p.configFile); err != nil {
		_ = os.Remove(tmp)
		return norm, err
	}
	fixMITMReadableFilePerms(p.configFile)
	if bin := resolveMITMExecutable(); bin != "" {
		if out, err := runTimeout(15*time.Second, "", bin, "validate", "--config", p.configFile); err != nil {
			if strings.TrimSpace(out) != "" {
				return norm, fmt.Errorf("lrk-mitm validate failed: %s", strings.TrimSpace(out))
			}
			return norm, err
		}
	}
	return norm, nil
}

func ensureMITMDirs(p mitmPaths) error {
	scriptsDir := filepath.Join(p.modulesDir, "scripts")
	for _, dir := range []string{p.configDir, p.modulesDir, scriptsDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		_ = os.Chmod(dir, 0755)
		chgrpLRKMITM(dir)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					fixMITMReadableFilePerms(filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	if err := os.MkdirAll(p.caDir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(p.caDir, 0700)
	chownLRKMITM(p.caDir)
	return nil
}

func lookupLRKMITMIDs() (int, int, bool) {
	u, err1 := user.Lookup("lrk-mitm")
	if err1 != nil {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, false
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

func chownLRKMITM(path string) {
	uid, gid, ok := lookupLRKMITMIDs()
	if !ok {
		return
	}
	_ = os.Chown(path, uid, gid)
}

func chgrpLRKMITM(path string) {
	_, gid, ok := lookupLRKMITMIDs()
	if !ok {
		return
	}
	_ = os.Chown(path, -1, gid)
}

func fixMITMReadableFilePerms(path string) {
	// Override service UMask=0027 so unprivileged User=lrk-mitm can always read config & modules.
	_ = os.Chmod(path, 0644)
	chgrpLRKMITM(path)
}

func writeMITMReadableFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}
	fixMITMReadableFilePerms(path)
	return nil
}

func validateMITMModuleName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" || strings.Contains(clean, "..") || strings.Contains(clean, "\\") || strings.HasPrefix(clean, "/") {
		return "", errors.New("invalid module filename")
	}
	if strings.HasPrefix(clean, "scripts/") {
		base := strings.TrimPrefix(clean, "scripts/")
		if !mitmSafeBaseRe.MatchString(base) || !strings.HasSuffix(strings.ToLower(base), ".js") {
			return "", errors.New("script filename must match scripts/<name>.js")
		}
		return "scripts/" + base, nil
	}
	if !mitmSafeBaseRe.MatchString(clean) {
		return "", errors.New("module filename must contain only [A-Za-z0-9._-]")
	}
	lower := strings.ToLower(clean)
	if !strings.HasSuffix(lower, ".sgmodule") && !strings.HasSuffix(lower, ".plugin") && !strings.HasSuffix(lower, ".conf") {
		return "", errors.New("module filename must end with .sgmodule, .plugin, or .conf")
	}
	return clean, nil
}

func listMITMModules(p mitmPaths) []mitmModuleEntry {
	out := []mitmModuleEntry{}
	entries, err := os.ReadDir(p.modulesDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, err := validateMITMModuleName(e.Name()); err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, mitmModuleEntry{Name: e.Name(), Size: info.Size()})
	}
	if scripts, err := os.ReadDir(filepath.Join(p.modulesDir, "scripts")); err == nil {
		for _, e := range scripts {
			if e.IsDir() {
				continue
			}
			rel := "scripts/" + e.Name()
			if _, err := validateMITMModuleName(rel); err != nil {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, mitmModuleEntry{Name: rel, Size: info.Size()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func saveMITMModule(p mitmPaths, name, content string) error {
	rel, err := validateMITMModuleName(name)
	if err != nil {
		return err
	}
	if err := ensureMITMDirs(p); err != nil {
		return err
	}
	target := filepath.Join(p.modulesDir, rel)
	prev, hadPrev := os.ReadFile(target)
	if err := writeMITMReadableFile(target, []byte(content)); err != nil {
		return err
	}
	if bin := resolveMITMExecutable(); bin != "" {
		if _, err := os.Stat(p.configFile); err != nil {
			// Ensure config exists before running validate if needed.
			_, _ = saveMITMConfig(p, loadMITMConfig(p))
		}
		if out, err := runTimeout(15*time.Second, "", bin, "validate", "--module", p.modulesDir); err != nil {
			if hadPrev == nil {
				_ = writeMITMReadableFile(target, prev)
			} else {
				_ = os.Remove(target)
			}
			if strings.TrimSpace(out) != "" {
				return fmt.Errorf("module validation failed: %s", strings.TrimSpace(out))
			}
			return err
		}
	}
	return nil
}

func deleteMITMModule(p mitmPaths, name string) error {
	rel, err := validateMITMModuleName(name)
	if err != nil {
		return err
	}
	target := filepath.Join(p.modulesDir, rel)
	if err := os.Remove(target); err != nil {
		return err
	}
	return nil
}

func readMITMModule(p mitmPaths, name string) (string, error) {
	rel, err := validateMITMModuleName(name)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(filepath.Join(p.modulesDir, rel))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

const fallbackDemoModule = `#!name=LRK Demo Adblock Module
#!desc=Sample module for lrk-mitm

[Rule]
DOMAIN,ads.example.com,REJECT
DOMAIN-SUFFIX,tracker.example.net,REJECT

[MITM]
hostname = %APPEND% api.example.com

[URL Rewrite]
^https://api\.example\.com/v1/splash$ - reject-dict
^https://api\.example\.com/v1/pixel\.gif$ - reject-tinygif

[Script]
clean_feed = type=http-response,pattern=^https://api\.example\.com/v1/feed$,requires-body=1,timeout=100,script-path=scripts/clean-feed.js
`

const fallbackDemoScript = `const payload = JSON.parse($response.body);
const items = payload?.items ?? [];
payload.items = items.filter((item) => !item?.is_ad);
$done({ body: JSON.stringify(payload) });
`

func importMITMExample(p mitmPaths) error {
	modContent := fallbackDemoModule
	if b, err := os.ReadFile(filepath.Join(p.exampleDir, "demo-adblock.sgmodule")); err == nil {
		modContent = string(b)
	}
	jsContent := fallbackDemoScript
	if b, err := os.ReadFile(filepath.Join(p.exampleDir, "scripts", "clean-feed.js")); err == nil {
		jsContent = string(b)
	}
	if err := ensureMITMDirs(p); err != nil {
		return err
	}
	if err := writeMITMReadableFile(filepath.Join(p.modulesDir, "scripts", "clean-feed.js"), []byte(jsContent)); err != nil {
		return err
	}
	return saveMITMModule(p, "demo-adblock.sgmodule", modContent)
}

func readMITMCAInfo(p mitmPaths, bin string) (bool, map[string]any) {
	certPath := filepath.Join(p.caDir, "ca.crt")
	keyPath := filepath.Join(p.caDir, "ca.key")
	if !filesExist(certPath, keyPath) {
		return false, nil
	}
	if bin == "" {
		return true, map[string]any{"cert_path": certPath}
	}
	out, err := runTimeout(10*time.Second, "", bin, "ca", "info", "--ca-dir", p.caDir)
	if err != nil {
		return true, map[string]any{"cert_path": certPath, "error": err.Error()}
	}
	var parsed map[string]any
	if json.Unmarshal([]byte(out), &parsed) != nil {
		return true, map[string]any{"cert_path": certPath}
	}
	return true, parsed
}

func exportMITMDAE(p mitmPaths, bin string, cfg mitmConfig) (string, error) {
	if bin == "" {
		return "", errors.New("optional component 'lrk-mitm' is not installed")
	}
	mods := listMITMModules(p)
	if len(mods) == 0 && len(cfg.AllowedDomains) == 0 {
		return "# 暂无模块文件或精确域名，请先在下方导入或新建 .sgmodule 规则模块。\n", nil
	}
	args := []string{"export-dae", "--listen", cfg.Listen}
	if len(mods) > 0 {
		args = append(args, "--module", p.modulesDir)
	}
	for _, ip := range cfg.AllowedClients {
		args = append(args, "--allow-ip", ip)
	}
	for _, dom := range cfg.AllowedDomains {
		args = append(args, "--allow-domain", dom)
	}
	if cfg.AllowWildcardMITM {
		args = append(args, "--allow-wildcard")
	}
	out, err := runTimeout(15*time.Second, "", bin, args...)
	if err != nil {
		return "", err
	}
	return out, nil
}

func mitmStatusPayload() (any, error) {
	p := defaultMITMPaths()
	bin := resolveMITMExecutable()
	unitPresent := unitInstalled(mitmService)
	enabled := unitPresent && unitEnabled(mitmService)
	act := unitPresent && active(mitmService)
	cfg := loadMITMConfig(p)
	caReady, caInfo := readMITMCAInfo(p, bin)
	mods := listMITMModules(p)
	daeSnippet := ""
	if bin != "" {
		if out, err := exportMITMDAE(p, bin, cfg); err == nil {
			daeSnippet = out
		}
	}
	daeSync := inspectDAESyncStatus(p, cfg)
	lanDevices := collectMITMLANDevices(cfg)
	captureState := inspectCaptureStatusBestEffort(cfg, act)
	logs, err := run("", "journalctl", "--no-pager", "-o", "short-iso", "-n", "50", "-u", mitmService)
	if err != nil && logs == "" {
		logs = ""
	}
	return map[string]any{
		"installed":     bin != "",
		"binary":        bin,
		"unit_present":  unitPresent,
		"enabled":       enabled,
		"active":        act,
		"config":        cfg,
		"ca_ready":      caReady,
		"ca_info":       caInfo,
		"modules":       mods,
		"dae_snippet":   daeSnippet,
		"dae_sync":      daeSync,
		"lan_devices":   lanDevices,
		"capture_state": captureState,
		"logs":          redactSecrets(logs),
	}, nil
}

func isMITMClientTrusted(allowed []string, addr netip.Addr) bool {
	for _, raw := range allowed {
		item := strings.TrimSpace(raw)
		if pfx, err := netip.ParsePrefix(item); err == nil {
			if !pfx.Addr().IsLoopback() && pfx.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			if !a.IsLoopback() && a == addr {
				return true
			}
		}
	}
	return false
}

func buildMITMLANDevices(cfg mitmConfig, leases []leaseEntry, static []router.StaticLease) []mitmLANDevice {
	return buildMITMLANDevicesWithNDP(cfg, leases, static, nil)
}

func buildMITMLANDevicesWithNDP(cfg mitmConfig, leases []leaseEntry, static []router.StaticLease, ndp []neighEntry) []mitmLANDevice {
	byIP := map[string]*mitmLANDevice{}
	macName := map[string]string{}
	for _, l := range leases {
		if l.MAC != "" && l.Hostname != "" {
			macName[strings.ToLower(strings.TrimSpace(l.MAC))] = l.Hostname
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(l.IP))
		if err != nil || addr.IsLoopback() {
			continue
		}
		ip := addr.String()
		byIP[ip] = &mitmLANDevice{
			IP:       ip,
			CIDR:     netip.PrefixFrom(addr, addr.BitLen()).String(),
			MAC:      l.MAC,
			Hostname: l.Hostname,
			Static:   l.Static,
			Trusted:  isMITMClientTrusted(cfg.AllowedClients, addr),
			Source:   "dhcp",
		}
	}
	for _, s := range static {
		if s.MAC != "" && s.Name != "" {
			macName[strings.ToLower(strings.TrimSpace(s.MAC))] = s.Name
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(s.IP))
		if err != nil || addr.IsLoopback() {
			continue
		}
		ip := addr.String()
		if dev, ok := byIP[ip]; ok {
			dev.Static = true
			if dev.Hostname == "" && s.Name != "" {
				dev.Hostname = s.Name
			}
			continue
		}
		byIP[ip] = &mitmLANDevice{
			IP:       ip,
			CIDR:     netip.PrefixFrom(addr, addr.BitLen()).String(),
			MAC:      strings.ToLower(strings.TrimSpace(s.MAC)),
			Hostname: s.Name,
			Static:   true,
			Trusted:  isMITMClientTrusted(cfg.AllowedClients, addr),
			Source:   "static",
		}
	}
	// Surface global and ULA IPv6 NDP neighbors (skipping link-local/loopback/multicast).
	for _, n := range ndp {
		addr, err := netip.ParseAddr(strings.TrimSpace(n.IP))
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		ip := addr.String()
		if _, exists := byIP[ip]; exists {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(n.MAC))
		byIP[ip] = &mitmLANDevice{
			IP:       ip,
			CIDR:     netip.PrefixFrom(addr, addr.BitLen()).String(),
			MAC:      mac,
			Hostname: macName[mac],
			Trusted:  isMITMClientTrusted(cfg.AllowedClients, addr),
			Source:   "ndp",
		}
	}
	for _, raw := range cfg.AllowedClients {
		item := strings.TrimSpace(raw)
		if pfx, err := netip.ParsePrefix(item); err == nil {
			if pfx.Addr().IsLoopback() {
				continue
			}
			if pfx.IsSingleIP() {
				ip := pfx.Addr().String()
				if _, exists := byIP[ip]; exists {
					continue
				}
				byIP[ip] = &mitmLANDevice{
					IP:       ip,
					CIDR:     pfx.Masked().String(),
					Hostname: "手动白名单",
					Trusted:  true,
					Source:   "allowlist",
				}
			}
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil && !addr.IsLoopback() {
			ip := addr.String()
			if _, exists := byIP[ip]; !exists {
				byIP[ip] = &mitmLANDevice{
					IP:       ip,
					CIDR:     netip.PrefixFrom(addr, addr.BitLen()).String(),
					Hostname: "手动白名单",
					Trusted:  true,
					Source:   "allowlist",
				}
			}
		}
	}
	out := make([]mitmLANDevice, 0, len(byIP))
	for _, d := range byIP {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Trusted != out[j].Trusted {
			return out[i].Trusted
		}
		ai, ei := netip.ParseAddr(out[i].IP)
		aj, ej := netip.ParseAddr(out[j].IP)
		if ei == nil && ej == nil {
			return ai.Compare(aj) < 0
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func collectMITMLANDevices(cfg mitmConfig) []mitmLANDevice {
	var static []router.StaticLease
	var p Plan
	hasPlan := false
	if cur, _, err := webPlan(); err == nil {
		p = cur
		static = cur.Config.LAN.StaticLeases
		hasPlan = true
	}
	leases := parseLeases(textFile(leaseFile), static)
	var ndp []neighEntry
	if hasPlan && p.lan() != "" {
		if tel, ok := readLiveTelemetry(p); ok {
			ndp = ipv6NeighEntriesFromNetstate(tel.Snapshot.Neighbors, p.lan())
		} else if out, err := run("", "ip", "-6", "-j", "neigh", "show", "dev", p.lan()); err == nil {
			ndp = parseIP6Neigh(out)
		}
	}
	return buildMITMLANDevicesWithNDP(cfg, leases, static, ndp)
}

func toggleMITMDeviceTrust(p mitmPaths, ipStr string, trust bool) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return fmt.Errorf("invalid device IP %q", ipStr)
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("refusing to toggle system/loopback address %s", addr)
	}
	targetCIDR := netip.PrefixFrom(addr, addr.BitLen()).String()
	cfg := loadMITMConfig(p)

	next := make([]string, 0, len(cfg.AllowedClients)+1)
	hasLoopback := false
	hasTarget := false
	for _, raw := range cfg.AllowedClients {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(item); err == nil {
			norm := pfx.Masked().String()
			if norm == "127.0.0.1/32" || norm == "::1/128" {
				if norm == "127.0.0.1/32" {
					hasLoopback = true
				}
				next = append(next, norm)
				continue
			}
			if !trust && norm == targetCIDR {
				continue
			}
			if trust && !pfx.Addr().IsLoopback() && pfx.Contains(addr) {
				hasTarget = true
			}
			next = append(next, norm)
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			norm := netip.PrefixFrom(a, a.BitLen()).String()
			if norm == "127.0.0.1/32" || norm == "::1/128" {
				if norm == "127.0.0.1/32" {
					hasLoopback = true
				}
				next = append(next, norm)
				continue
			}
			if !trust && norm == targetCIDR {
				continue
			}
			if trust && a == addr {
				hasTarget = true
			}
			next = append(next, norm)
		}
	}
	if !hasLoopback {
		next = append([]string{"127.0.0.1/32"}, next...)
	}
	if trust {
		if !hasTarget {
			next = append(next, targetCIDR)
		}
	} else {
		for _, item := range next {
			if pfx, err := netip.ParsePrefix(item); err == nil && !pfx.Addr().IsLoopback() && pfx.Contains(addr) {
				return fmt.Errorf("设备 %s 被更宽网段 %s 覆盖，请在高级配置 allowed_clients 中移除该网段", addr, pfx)
			}
		}
	}
	cfg.AllowedClients = next
	_, err = saveMITMConfig(p, cfg)
	return err
}

type mitmURLFetcher func(rawURL string, maxBytes int64) ([]byte, error)

func fetchHTTPSBytes(rawURL string, maxBytes int64) ([]byte, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, errors.New("仅支持 https:// 开头的远程模块或脚本链接")
	}
	host := parsed.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
			return nil, errors.New("拒绝访问内网或回环地址的远程链接")
		}
	} else if strings.EqualFold(host, "localhost") {
		return nil, errors.New("拒绝访问 localhost 远程链接")
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(parsed.String())
	if err != nil {
		return nil, fmt.Errorf("下载失败 (%s): %w", parsed.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("远程返回 HTTP %d (%s)", resp.StatusCode, parsed.String())
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("远程文件超过大小限制 (%d bytes)", maxBytes)
	}
	return data, nil
}

type mitmRemoteScriptRef struct {
	URL      string
	FileName string
}

var (
	mitmSurgeScriptPathRe = regexp.MustCompile(`(?i)script-path\s*=\s*"?(https://[^",\s]+)"?`)
	mitmQXScriptPathRe    = regexp.MustCompile(`(?i)\bscript-(?:request|response)-(?:body|header)\s+(https://\S+)`)
)

func remoteScriptBasename(rawURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid script URL %q", rawURL)
	}
	p := parsed.Path
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		p = p[idx+1:]
	}
	p = strings.TrimSpace(p)
	if !mitmSafeBaseRe.MatchString(p) || !strings.HasSuffix(strings.ToLower(p), ".js") {
		return "", fmt.Errorf("unsafe or non-.js remote script filename %q", p)
	}
	return p, nil
}

func extractRemoteScriptRefs(content string) []mitmRemoteScriptRef {
	seen := map[string]bool{}
	var refs []mitmRemoteScriptRef
	for _, re := range []*regexp.Regexp{mitmSurgeScriptPathRe, mitmQXScriptPathRe} {
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			if len(m) < 2 {
				continue
			}
			u := strings.TrimSpace(m[1])
			if seen[u] {
				continue
			}
			seen[u] = true
			if base, err := remoteScriptBasename(u); err == nil {
				refs = append(refs, mitmRemoteScriptRef{URL: u, FileName: base})
			}
		}
	}
	return refs
}

func sanitizeRemoteModuleFilename(rawURL, customName string) (string, error) {
	if strings.TrimSpace(customName) != "" {
		return validateMITMModuleName(customName)
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", errors.New("无效的模块 URL")
	}
	base := parsed.Path
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	base = strings.TrimSpace(base)
	if base == "" {
		base = "imported.sgmodule"
	}
	// Replace unsafe chars so community URLs with %20 or Chinese names still import cleanly.
	var b strings.Builder
	for _, r := range base {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	clean := strings.TrimLeft(b.String(), "._-")
	if clean == "" {
		clean = "imported"
	}
	lower := strings.ToLower(clean)
	if !strings.HasSuffix(lower, ".sgmodule") && !strings.HasSuffix(lower, ".plugin") && !strings.HasSuffix(lower, ".conf") {
		clean += ".sgmodule"
	}
	if len(clean) > 64 {
		ext := filepath.Ext(clean)
		clean = clean[:64-len(ext)] + ext
	}
	return validateMITMModuleName(clean)
}

func importMITMModuleFromURL(p mitmPaths, fetcher mitmURLFetcher, rawURL, customName string) (string, int, error) {
	modName, err := sanitizeRemoteModuleFilename(rawURL, customName)
	if err != nil {
		return "", 0, err
	}
	body, err := fetcher(rawURL, mitmMaxRemoteFetchByte)
	if err != nil {
		return "", 0, err
	}
	if err := ensureMITMDirs(p); err != nil {
		return "", 0, err
	}

	type writtenBackup struct {
		path    string
		hadPrev bool
		prev    []byte
	}
	var backups []writtenBackup
	rollback := func() {
		for i := len(backups) - 1; i >= 0; i-- {
			b := backups[i]
			if b.hadPrev {
				_ = writeMITMReadableFile(b.path, b.prev)
			} else {
				_ = os.Remove(b.path)
			}
		}
	}

	refs := extractRemoteScriptRefs(string(body))
	for _, ref := range refs {
		jsBytes, err := fetcher(ref.URL, mitmMaxRemoteFetchByte)
		if err != nil {
			rollback()
			return "", 0, fmt.Errorf("拉取远程脚本 %s 失败: %w", ref.FileName, err)
		}
		target := filepath.Join(p.modulesDir, "scripts", ref.FileName)
		prev, errRead := os.ReadFile(target)
		backups = append(backups, writtenBackup{path: target, hadPrev: errRead == nil, prev: prev})
		if err := writeMITMReadableFile(target, jsBytes); err != nil {
			rollback()
			return "", 0, err
		}
	}

	if err := saveMITMModule(p, modName, string(body)); err != nil {
		rollback()
		return "", 0, err
	}
	return modName, len(refs), nil
}

func fetchMITMScriptsForModules(p mitmPaths, fetcher mitmURLFetcher, moduleName string) (int, error) {
	var contents []string
	if strings.TrimSpace(moduleName) != "" {
		c, err := readMITMModule(p, moduleName)
		if err != nil {
			return 0, err
		}
		contents = append(contents, c)
	} else {
		for _, m := range listMITMModules(p) {
			if strings.HasPrefix(m.Name, "scripts/") {
				continue
			}
			if c, err := readMITMModule(p, m.Name); err == nil {
				contents = append(contents, c)
			}
		}
	}
	if err := ensureMITMDirs(p); err != nil {
		return 0, err
	}
	seenURL := map[string]bool{}
	downloaded := 0
	for _, c := range contents {
		for _, ref := range extractRemoteScriptRefs(c) {
			if seenURL[ref.URL] {
				continue
			}
			seenURL[ref.URL] = true
			jsBytes, err := fetcher(ref.URL, mitmMaxRemoteFetchByte)
			if err != nil {
				return downloaded, fmt.Errorf("拉取 %s 失败: %w", ref.FileName, err)
			}
			target := filepath.Join(p.modulesDir, "scripts", ref.FileName)
			if err := writeMITMReadableFile(target, jsBytes); err != nil {
				return downloaded, err
			}
			downloaded++
		}
	}
	if bin := resolveMITMExecutable(); bin != "" && downloaded > 0 {
		if out, err := runTimeout(15*time.Second, "", bin, "validate", "--module", p.modulesDir); err != nil {
			return downloaded, fmt.Errorf("脚本校验失败: %s", strings.TrimSpace(out))
		}
	}
	return downloaded, nil
}

func callMITMInspect(cfg mitmConfig, method, path string) (any, error) {
	addrStr := strings.TrimSpace(cfg.InspectListen)
	if addrStr == "" {
		addrStr = mitmDefaultInspectAddr
	}
	ap, err := netip.ParseAddrPort(addrStr)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, errors.New("inspect_listen 必须为合法的本机回环地址")
	}
	req, err := http.NewRequest(method, "http://"+ap.String()+path, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("无法连接 lrk-mitm 抓包接口 (%s): %w", ap.String(), err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("解析抓包响应失败: %w", err)
	}
	if resp.StatusCode >= 400 {
		if m, ok := out.(map[string]any); ok {
			if em, _ := m["error"].(string); em != "" {
				return nil, errors.New(em)
			}
		}
		return nil, fmt.Errorf("抓包接口返回 HTTP %d", resp.StatusCode)
	}
	return out, nil
}

func inspectCaptureStatusBestEffort(cfg mitmConfig, svcActive bool) map[string]any {
	fallback := map[string]any{
		"enabled":  cfg.CaptureEnabled,
		"count":    0,
		"capacity": 200,
		"live":     false,
	}
	if !svcActive {
		return fallback
	}
	res, err := callMITMInspect(cfg, http.MethodGet, "/status")
	if err != nil {
		return fallback
	}
	if m, ok := res.(map[string]any); ok {
		m["live"] = true
		return m
	}
	return fallback
}

func restartMITMAndSyncIfActive() error {
	if !unitInstalled(mitmService) || !active(mitmService) {
		return nil
	}
	if err := do("systemctl", "restart", mitmService); err != nil {
		return err
	}
	if _, err := syncDAEMITM(true); err != nil {
		return err
	}
	return nil
}

func handleMITMOp(q request) (any, error) {
	return handleMITMOpWithSync(q, syncDAEMITM)
}

func handleMITMOpWithSync(q request, syncDAE func(bool) (daeSyncStatus, error)) (any, error) {
	p := defaultMITMPaths()
	bin := resolveMITMExecutable()
	switch q.MITMAction {
	case "", "status":
		return mitmStatusPayload()
	case "save_config":
		if q.MITMConfig == nil {
			return nil, errors.New("missing mitm_config")
		}
		if _, err := saveMITMConfig(p, *q.MITMConfig); err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "enable":
		if bin == "" {
			return nil, errors.New("optional component 'lrk-mitm' is not installed")
		}
		if !unitInstalled(mitmService) {
			return nil, errors.New("systemd unit linux-router-kit-mitm.service is not installed")
		}
		cfg := loadMITMConfig(p)
		if q.MITMConfig != nil {
			cfg = *q.MITMConfig
		}
		if _, err := saveMITMConfig(p, cfg); err != nil {
			return nil, err
		}
		if ready, _ := readMITMCAInfo(p, bin); !ready {
			if _, err := runTimeout(15*time.Second, "", bin, "ca", "init", "--ca-dir", p.caDir); err != nil {
				return nil, err
			}
			chownLRKMITM(p.caDir)
			chownLRKMITM(filepath.Join(p.caDir, "ca.crt"))
			chownLRKMITM(filepath.Join(p.caDir, "ca.key"))
		}
		if err := do("systemctl", "enable", mitmService); err != nil {
			return nil, err
		}
		if err := do("systemctl", "restart", mitmService); err != nil {
			return nil, err
		}
		if _, err := syncDAE(true); err != nil {
			_ = do("systemctl", "disable", "--now", mitmService)
			return nil, err
		}
		return mitmStatusPayload()
	case "disable":
		if _, err := syncDAE(false); err != nil {
			return nil, err
		}
		if unitInstalled(mitmService) {
			if err := do("systemctl", "disable", "--now", mitmService); err != nil {
				return nil, err
			}
		}
		return mitmStatusPayload()
	case "restart":
		if bin == "" || !unitInstalled(mitmService) {
			return nil, errors.New("optional component 'lrk-mitm' is not installed")
		}
		if _, err := saveMITMConfig(p, loadMITMConfig(p)); err != nil {
			return nil, err
		}
		if err := do("systemctl", "restart", mitmService); err != nil {
			return nil, err
		}
		if _, err := syncDAE(true); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "sync_dae":
		if _, err := syncDAE(unitInstalled(mitmService) && active(mitmService)); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "ca_init":
		if bin == "" {
			return nil, errors.New("optional component 'lrk-mitm' is not installed")
		}
		if err := ensureMITMDirs(p); err != nil {
			return nil, err
		}
		if _, err := runTimeout(15*time.Second, "", bin, "ca", "init", "--ca-dir", p.caDir, "--force"); err != nil {
			return nil, err
		}
		chownLRKMITM(p.caDir)
		chownLRKMITM(filepath.Join(p.caDir, "ca.crt"))
		chownLRKMITM(filepath.Join(p.caDir, "ca.key"))
		if active(mitmService) {
			_ = do("systemctl", "restart", mitmService)
		}
		return mitmStatusPayload()
	case "ca_cert":
		certBytes, err := os.ReadFile(filepath.Join(p.caDir, "ca.crt"))
		if err != nil {
			return nil, errors.New("Root CA certificate not found; initialize CA first")
		}
		return map[string]string{
			"filename": "lrk-mitm-ca.crt",
			"pem":      string(certBytes),
		}, nil
	case "ca_destroy":
		if bin == "" {
			return nil, errors.New("optional component 'lrk-mitm' is not installed")
		}
		if _, err := syncDAE(false); err != nil {
			return nil, err
		}
		if unitInstalled(mitmService) && active(mitmService) {
			if err := do("systemctl", "stop", mitmService); err != nil {
				return nil, err
			}
		}
		if _, err := runTimeout(15*time.Second, "", bin, "ca", "destroy", "--ca-dir", p.caDir, "--yes"); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "read_module":
		content, err := readMITMModule(p, q.MITMModuleName)
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": q.MITMModuleName, "content": content}, nil
	case "save_module":
		if err := saveMITMModule(p, q.MITMModuleName, q.MITMModuleContent); err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "delete_module":
		if err := deleteMITMModule(p, q.MITMModuleName); err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "import_example":
		if err := importMITMExample(p); err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "export_dae":
		cfg := loadMITMConfig(p)
		if q.MITMConfig != nil {
			var err error
			cfg, err = q.MITMConfig.normalizeAndValidate(p)
			if err != nil {
				return nil, err
			}
		}
		snippet, err := exportMITMDAE(p, bin, cfg)
		if err != nil {
			return nil, err
		}
		return map[string]string{"snippet": snippet}, nil
	case "trust_device":
		if err := toggleMITMDeviceTrust(p, q.MITMClientIP, true); err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "untrust_device":
		if err := toggleMITMDeviceTrust(p, q.MITMClientIP, false); err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		return mitmStatusPayload()
	case "import_url":
		modName, scriptCount, err := importMITMModuleFromURL(p, fetchHTTPSBytes, q.MITMURL, q.MITMModuleName)
		if err != nil {
			return nil, err
		}
		if err := restartMITMAndSyncIfActive(); err != nil {
			return nil, err
		}
		payload, err := mitmStatusPayload()
		if err != nil {
			return nil, err
		}
		if m, ok := payload.(map[string]any); ok {
			m["imported_module"] = modName
			m["imported_scripts"] = scriptCount
		}
		return payload, nil
	case "fetch_scripts":
		scriptCount, err := fetchMITMScriptsForModules(p, fetchHTTPSBytes, q.MITMModuleName)
		if err != nil {
			return nil, err
		}
		if scriptCount > 0 {
			if err := restartMITMAndSyncIfActive(); err != nil {
				return nil, err
			}
		}
		payload, err := mitmStatusPayload()
		if err != nil {
			return nil, err
		}
		if m, ok := payload.(map[string]any); ok {
			m["imported_scripts"] = scriptCount
		}
		return payload, nil
	case "flows":
		cfg := loadMITMConfig(p)
		act := unitInstalled(mitmService) && active(mitmService)
		if !act {
			return map[string]any{
				"active":        false,
				"capture_state": inspectCaptureStatusBestEffort(cfg, false),
				"flows":         []any{},
			}, nil
		}
		flows, err := callMITMInspect(cfg, http.MethodGet, "/flows")
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"active":        true,
			"capture_state": inspectCaptureStatusBestEffort(cfg, true),
			"flows":         flows,
		}, nil
	case "flow_detail":
		if q.MITMFlowID == 0 {
			return nil, errors.New("missing mitm_flow_id")
		}
		cfg := loadMITMConfig(p)
		return callMITMInspect(cfg, http.MethodGet, fmt.Sprintf("/flows/%d", q.MITMFlowID))
	case "clear_flows":
		cfg := loadMITMConfig(p)
		return callMITMInspect(cfg, http.MethodPost, "/clear")
	case "toggle_capture":
		cfg := loadMITMConfig(p)
		cfg.CaptureEnabled = q.MITMCapture
		norm, err := saveMITMConfig(p, cfg)
		if err != nil {
			return nil, err
		}
		if unitInstalled(mitmService) && active(mitmService) {
			endpoint := "/capture/disable"
			if norm.CaptureEnabled {
				endpoint = "/capture/enable"
			}
			_, _ = callMITMInspect(norm, http.MethodPost, endpoint)
		}
		return mitmStatusPayload()
	default:
		return nil, errors.New("unsupported MITM operation")
	}
}

func mitmCommand(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: router-kit mitm sync-dae|unsync-dae")
	}
	var st daeSyncStatus
	var err error
	switch args[1] {
	case "sync-dae":
		st, err = syncDAEMITM(unitInstalled(mitmService) && active(mitmService))
	case "unsync-dae":
		st, err = syncDAEMITM(false)
	default:
		return errors.New("usage: router-kit mitm sync-dae|unsync-dae")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s\n", st.Message)
	return nil
}
