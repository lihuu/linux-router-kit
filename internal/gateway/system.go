package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

const state = "/var/lib/linux-router-kit"
const bin = "/usr/bin/router-kit"

var cloud = "/etc/cloud/cloud.cfg.d/99-linux-router-kit.cfg"

const cloudOff = "network: {config: disabled}\n"
const dnsPath = "/run/linux-router-kit.conf"
const dnsService = "linux-router-kit-dns.service"
const ipv4ForwardPath = "/proc/sys/net/ipv4/ip_forward"
const ipv6ForwardPath = "/proc/sys/net/ipv6/conf/all/forwarding"

var store = nettxn.Store{Netplan: "/etc/netplan", State: state}

var (
	sysRun           = run
	sysDo            = do
	sysDiscover      = router.Discover
	checkRootDir     = "/run"
	sysTextFile      = textFile
	sysActive        = active
	sysGlob          = filepath.Glob
	sysReadlink      = os.Readlink
	sysMatches       = matches
	sysIfaceAddrs    = ifaceAddrsImpl
	sysDecode        = decode
	sysLive          = live
	sysGuard         = guard
	sysCheckGuard    = checkGuard
	sysLink          = link
	sysLanLink       = lanLink
	sysReady         = ready
	sysQuiet         = quiet
	sysSuspendWAN    = suspendWAN
	sysEnsureLANDNS  = ensureLANDNS
	sysEnable        = enable
	sysStartPPPoE    = startPPPoE
	sysStopPPPoE     = stopPPPoE
	sysStartDHCP6C   = startDHCP6C
	sysStopDHCP6C    = stopDHCP6C
	sysSyncTailscale = syncTailscalePrefs
	sysConfigureDAE  = func(p Plan) error { return p.configureDAE() }
	sysRestoreKernel = restoreKernel
	sysWritePrivate  = private
)

func ifaceAddrsImpl(name string) ([]netip.Prefix, error) {
	it, e := net.InterfaceByName(name)
	if e != nil {
		return nil, e
	}
	raw, e := it.Addrs()
	if e != nil {
		return nil, e
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		pfx, pe := netip.ParsePrefix(r.String())
		if pe != nil {
			return nil, fmt.Errorf("invalid address %q on %s: %w", r.String(), name, pe)
		}
		out = append(out, pfx)
	}
	return out, nil
}

func run(input, name string, args ...string) (string, error) {
	out, err := runWithOutput(input, name, args...)
	if err != nil {
		return "", err
	}
	return out, nil
}

// systemctl show can return observations for some units alongside a failure.
func runWithOutput(input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	if e != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("%s %v: %w %s", name, args, e, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}
func do(name string, args ...string) error { _, e := run("", name, args...); return e }
func textFile(path string) string          { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) }
func active(unit string) bool              { return do("systemctl", "is-active", "--quiet", unit) == nil }

func isTailscaleOnlyFirewall(tables, rules string) bool {
	allowedTables := map[string]bool{
		"table ip filter":  true,
		"table ip nat":     true,
		"table ip6 filter": true,
		"table ip6 nat":    true,
		"table ip mangle":  true,
		"table ip6 mangle": true,
	}
	for _, line := range strings.Split(tables, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !allowedTables[line] {
			return false
		}
	}
	if !strings.Contains(rules, "chain ts-input") {
		return false
	}
	chain := ""
	for _, line := range strings.Split(rules, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "table ") {
			continue
		}
		if s == "}" {
			chain = ""
			continue
		}
		if strings.HasPrefix(s, "chain ") && strings.HasSuffix(s, "{") {
			chain = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "chain "), "{"))
			switch chain {
			case "ts-input", "ts-forward", "ts-postrouting", "INPUT", "FORWARD", "POSTROUTING", "PREROUTING", "OUTPUT":
			default:
				return false
			}
			continue
		}
		if strings.Contains(s, "policy ") && !strings.Contains(s, "policy accept;") {
			return false
		}
		switch chain {
		case "INPUT":
			if !strings.HasPrefix(s, "type filter ") && !strings.Contains(s, "jump ts-input") {
				return false
			}
		case "FORWARD":
			if !strings.HasPrefix(s, "type filter ") && !strings.Contains(s, "jump ts-forward") {
				return false
			}
		case "POSTROUTING":
			if !strings.HasPrefix(s, "type nat ") && !strings.Contains(s, "jump ts-postrouting") {
				return false
			}
		case "PREROUTING", "OUTPUT":
			if !strings.HasPrefix(s, "type ") && !strings.Contains(s, "0xff0000") {
				return false
			}
		}
	}
	return true
}
func private(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".lrk-")
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(data); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func matches(c router.Config) error {
	for _, n := range append([]string{c.WAN.Interface}, c.LAN.Interfaces...) {
		v, e := net.InterfaceByName(n)
		if e != nil {
			return e
		}
		if !strings.EqualFold(c.ExpectedMAC[n], v.HardwareAddr.String()) || len(v.HardwareAddr) != 6 {
			return fmt.Errorf("expected_mac required or changed: %s", n)
		}
	}
	return nil
}
func encode(p Plan, inv router.Inventory) (nettxn.File, error) {
	if p.Proxy != nil && p.CustomDAE != "" {
		return nettxn.File{}, errors.New("cannot combine policy proxy and custom_dae")
	}
	if p.Proxy != nil && p.Config.IPv6Enabled() {
		return nettxn.File{}, errors.New("policy proxy mode does not support IPv6 dual-stack; use custom_dae or disable IPv6")
	}
	if p.CustomDAE != "" {
		if p.LinkOnly {
			return nettxn.File{}, errors.New("proxy needs router mode")
		}
		if p.CustomDAE != customDAEFile {
			return nettxn.File{}, errors.New("unsupported custom dae path")
		}
	}
	if p.Proxy != nil {
		if p.LinkOnly {
			return nettxn.File{}, errors.New("proxy needs router mode")
		}
		if e := p.Proxy.validate(); e != nil {
			return nettxn.File{}, e
		}
	}
	data, e := router.NetplanCandidate(p.Config, inv)
	if e != nil {
		return nettxn.File{}, e
	}
	header, e := json.Marshal(p)
	if e != nil {
		return nettxn.File{}, e
	}
	return nettxn.File{Mode: 0600, Data: append(append([]byte("# lrk "), header...), append([]byte("\n"), data...)...)}, nil
}
func decode(f nettxn.File) (Plan, error) {
	var p Plan
	line, _, _ := bytes.Cut(f.Data, []byte("\n"))
	if !bytes.HasPrefix(line, []byte("# lrk ")) {
		if configDBActiveManaged() {
			return decodeFromSQLite(f)
		}
		return p, nettxn.ErrConflict
	}
	if e := json.Unmarshal(line[6:], &p); e != nil {
		return p, e
	}
	var inv router.Inventory
	for n, mac := range p.Config.ExpectedMAC {
		inv.Interfaces = append(inv.Interfaces, router.Interface{Name: n, MAC: mac, Ownership: "managed"})
	}
	again, e := encode(p, inv)
	if e != nil || !bytes.Equal(f.Data, again.Data) {
		return p, nettxn.ErrConflict
	}
	return p, sysMatches(p.Config)
}
func checkSources() error {
	for _, glob := range []string{"/run/netplan/*.yaml", "/lib/netplan/*.yaml", "/etc/systemd/network/*.network", "/etc/NetworkManager/system-connections/*"} {
		files, e := sysGlob(glob)
		if e != nil || len(files) > 0 {
			return fmt.Errorf("additional writer %s", glob)
		}
	}
	for _, unit := range []string{"NetworkManager", "firewalld", "dnsmasq", "nftables", "dhcpcd"} {
		if sysActive(unit) {
			return fmt.Errorf("conflicting service %s", unit)
		}
	}
	if !sysActive("systemd-networkd") || !sysActive("systemd-resolved") {
		return errors.New("networkd and resolved required")
	}
	if strings.Contains(sysTextFile("/etc/ufw/ufw.conf"), "ENABLED=yes") {
		return errors.New("ufw enabled")
	}
	return nil
}
func networkFile(n string) (string, error) {
	out, e := sysRun("", "networkctl", "status", n, "--json=short")
	if e != nil {
		return "", e
	}
	var v struct {
		NetworkFile        string
		NetworkFileDropins []string
	}
	if json.Unmarshal([]byte(out), &v) != nil || len(v.NetworkFileDropins) > 0 {
		return "", fmt.Errorf("ambiguous networkd writer: %s", n)
	}
	return v.NetworkFile, nil
}

type Preview struct {
	Digest        string
	Source        string
	Before, After nettxn.Snapshot
	Plan          Plan
}

func Prepare(p Plan) (Preview, error) {
	var v Preview
	c := p.Config
	if e := checkSources(); e != nil {
		return v, e
	}
	if e := sysMatches(c); e != nil {
		return v, e
	}
	b, e := store.Snapshot()
	if e != nil {
		return v, e
	}
	inv, e := sysDiscover(context.Background())
	if e != nil {
		return v, e
	}
	if len(c.LAN.Interfaces) == 0 {
		return v, errors.New("LAN required")
	}
	if c.TailscaleEnabled() && !sysActive("tailscaled.service") {
		return v, errors.New("tailscaled.service required for tailscale")
	}
	if c.WAN.Mode == "pppoe" {
		if _, e := readPPPoESecret(); e != nil {
			return v, e
		}
		if e := pppoeBinaryCheck(); e != nil {
			return v, e
		}
	}
	if dhcp6cNeeded(p) {
		if e := dhcpcdBinaryCheck(); e != nil {
			return v, e
		}
	}
	_, owned := b[nettxn.Managed]
	if len(b) > 1 {
		return v, errors.New("multiple Netplan sources require review")
	}
	source := ""
	for n := range b {
		if !owned {
			source = n
		}
	}
	prevMode := ""
	if !owned {
		if source != "50-cloud-init.yaml" && source != "00-installer-config.yaml" {
			return v, errors.New("unrecognized initial source")
		}
		if _, e := os.Lstat(cloud); !os.IsNotExist(e) {
			return v, errors.New("cloud-init override already present")
		}
		if sysTextFile("/proc/sys/net/ipv4/ip_forward") != "0" {
			return v, errors.New("existing forwarding")
		}
		rules, e := sysRun("", "nft", "list", "ruleset")
		if e != nil {
			return v, errors.New("existing or unreadable firewall")
		}
		if rules != "" {
			tables, te := sysRun("", "nft", "list", "tables")
			if te != nil || !c.LAN.TailscaleManagement || !sysActive("tailscaled.service") || !isTailscaleOnlyFirewall(tables, rules) {
				return v, errors.New("existing or unreadable firewall")
			}
		}
	} else {
		prev, e := decode(b[nettxn.Managed])
		if e != nil {
			return v, e
		}
		prevMode = prev.Config.WAN.Mode
		if prev.Config.WAN.Interface != c.WAN.Interface || !slices.Equal(prev.Config.LAN.Interfaces, c.LAN.Interfaces) {
			return v, errors.New("restore before changing interface roles")
		}
	}
	var writers []string
	for i := range inv.Interfaces {
		it := &inv.Interfaces[i]
		if it.Name == "lo" {
			continue
		}
		n := it.Name
		if n == "dae0" && owned && sysActive(daeService) {
			continue
		}
		if n == "tailscale0" && c.TailscaleEnabled() && sysActive("tailscaled.service") {
			continue
		}
		if n == pppoeInterface && (c.WAN.Mode == "pppoe" || prevMode == "pppoe") {
			continue
		}
		if n == router.Bridge && owned && len(c.LAN.Interfaces) > 1 {
			if it.Kind != "bridge" {
				return v, nettxn.ErrConflict
			}
			it.Ownership = "managed"
		} else if n != c.WAN.Interface && !slices.Contains(c.LAN.Interfaces, n) {
			return v, fmt.Errorf("unmanaged device %s on dedicated router", n)
		}
		f, e := networkFile(n)
		if e != nil {
			return v, e
		}
		writers = append(writers, f, sysTextFile(f))
		if owned || n == c.WAN.Interface {
			if f != "/run/systemd/network/10-netplan-"+n+".network" {
				return v, fmt.Errorf("unexpected network file %s", f)
			}
		} else if f != "" {
			if f != "/run/systemd/network/zzzz-dracut-default.network" || !strings.Contains(sysTextFile(f), "DHCP=yes") {
				return v, fmt.Errorf("unrecognized LAN fallback %s", f)
			}
			for _, a := range it.Addresses {
				if !strings.HasPrefix(a, "fe80:") {
					return v, fmt.Errorf("LAN already has address %s", a)
				}
			}
		}
		it.Ownership = "managed"
		if !owned {
			it.Ownership = "migratable"
			it.LosslessMigration = true
			it.Sources = []string{f}
		}
	}
	if owned && sysActive(dnsService) {
		if e := attributeDNS(&inv); e != nil {
			return v, e
		}
	}
	a := nettxn.Snapshot{}
	if !owned {
		rest, e := nettxn.Detach(b[source].Data, map[string]string{c.WAN.Interface: c.ExpectedMAC[c.WAN.Interface]})
		if e != nil {
			return v, e
		}
		if len(rest) != 0 {
			return v, errors.New("additional definitions require review")
		}
	}
	a[nettxn.Managed], e = encode(p, inv)
	if e != nil {
		return v, e
	}
	digest, _ := json.Marshal([]any{b, a, writers, inv.Interfaces})
	return Preview{fmt.Sprintf("%x", sha256.Sum256(digest)), source, b, a, p}, nil
}
func isLoopbackSSAddr(addr string) bool {
	return strings.HasPrefix(addr, "127.") ||
		strings.HasPrefix(addr, "[::1]:") ||
		strings.HasPrefix(addr, "[::1]%") ||
		strings.HasPrefix(addr, "::1:") ||
		strings.HasPrefix(addr, "::1%")
}

func attributeDNS(inv *router.Inventory) error {
	pid, e := sysRun("", "systemctl", "show", "-p", "MainPID", "--value", dnsService)
	if e != nil || pid == "0" || pid == "" {
		return errors.New("DNS service not ready")
	}
	out, e := sysRun("", "ss", "-Hlnutp", "( sport = :53 or sport = :67 or sport = :547 )")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			return errors.New("cannot identify listener")
		}
		if isLoopbackSSAddr(f[4]) {
			continue
		}
		if !strings.Contains(line, "pid="+pid+",") {
			return errors.New("foreign DNS or DHCP listener")
		}
	}
	for i, l := range inv.Listeners {
		if l.Port == 53 || l.Port == 67 || l.Port == 547 {
			inv.Listeners[i].ProjectOwned = true
		}
	}
	return nil
}

type runtime struct {
	preview        *Preview
	boot           bool
	skipUplinkWait bool
}

func (r runtime) Check(a nettxn.Snapshot) error {
	if r.preview != nil {
		v, e := Prepare(r.preview.Plan)
		if e != nil {
			return e
		}
		if v.Digest != r.preview.Digest {
			return nettxn.ErrConflict
		}
	}
	root, e := os.MkdirTemp(checkRootDir, "lrk-check-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	dir := filepath.Join(root, "etc/netplan")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	for n, f := range a {
		if e = private(filepath.Join(dir, n), f.Data); e != nil {
			return e
		}
	}
	if e = sysDo("netplan", "generate", "--root-dir", root); e != nil {
		return e
	}
	if f, ok := a[nettxn.Managed]; ok {
		p, e := decode(f)
		if e != nil {
			return e
		}
		if _, e = sysRun(p.rules(), "nft", "--check", "-f", "-"); e != nil {
			return e
		}
		if p.Proxy != nil {
			text, e := p.daeConfig()
			if e != nil {
				return e
			}
			path := filepath.Join(root, "check.dae")
			if e = private(path, []byte(text)); e != nil {
				return e
			}
			bin := resolveDAEExecutable()
			if bin == "" {
				return errors.New("optional component 'dae' is not installed")
			}
			if sysDo(bin, "validate", "-c", path) != nil {
				return errors.New("dae rejected private configuration")
			}
		} else if p.CustomDAE != "" {
			bin := resolveDAEExecutable()
			if bin == "" {
				return errors.New("optional component 'dae' is not installed")
			}
			if p.CustomDAE != customDAEFile || sysDo(bin, "validate", "-c", customDAEFile) != nil {
				return errors.New("dae rejected custom configuration")
			}
		}
		if p.Config.WAN.Mode == "pppoe" {
			if _, e = readPPPoESecret(); e != nil {
				return e
			}
			if e = pppoeBinaryCheck(); e != nil {
				return e
			}
		}
		if dhcp6cNeeded(p) {
			if e = dhcpcdBinaryCheck(); e != nil {
				return e
			}
		}
		if !p.LinkOnly {
			_, e = sysRun(addonDNS(p.dns()), "dnsmasq", "--test", "--conf-file=-")
			return e
		}
	}
	return nil
}
func (r runtime) Arm(token string, end time.Time) error {
	if !sysActive("linux-router-kit-guard.service") {
		return errors.New("install boot recovery first")
	}
	if e := capture(token); e != nil {
		return e
	}
	return sysDo("systemd-run", "--collect", "--unit=lrk-rollback-"+token, "--on-active="+fmt.Sprint(time.Until(end).Milliseconds()+250)+"ms", "--timer-property=AccuracySec=100ms", bin, "recover", token)
}
func capture(token string) error {
	m := map[string]string{}
	for _, cmd := range []string{"ip -j address", "ip -j route show table all", "nft list ruleset", "netplan get", "systemctl list-unit-files --type=service", "systemctl list-units --type=service --all", "sysctl net.ipv4.ip_forward net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects net.ipv6.conf.all.forwarding"} {
		a := strings.Fields(cmd)
		out, e := sysRun("", a[0], a[1:]...)
		if e != nil {
			return e
		}
		m[cmd] = out
	}
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	return private(filepath.Join(store.State, token+".json"), b)
}
func suspendWAN() error {
	if sysTextFile(ipv4ForwardPath) != "0" {
		if e := sysDo("sysctl", "-q", "-w", "net.ipv4.ip_forward=0"); e != nil {
			return e
		}
	}
	if v6 := sysTextFile(ipv6ForwardPath); v6 != "" && v6 != "0" {
		if e := sysDo("sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=0"); e != nil {
			return e
		}
	}
	if e := sysStopDHCP6C(); e != nil {
		return e
	}
	if sysActive(daeService) {
		if e := sysDo("systemctl", "stop", daeService); e != nil {
			return e
		}
	}
	return sysRestoreKernel()
}

func quiet() error {
	if e := sysSuspendWAN(); e != nil {
		return e
	}
	if sysActive(dnsService) {
		return sysDo("systemctl", "stop", dnsService)
	}
	return nil
}
func guard(p Plan) error {
	daeOK := true
	if p.CustomDAE != "" {
		daeOK = sysActive(daeService)
	}
	if _, e := run(p.rulesWithProxyState(daeOK), "nft", "-f", "-"); e != nil {
		return e
	}
	return checkGuard(p)
}
func checkGuard(p Plan) error {
	out, e := run("", "nft", "list", "table", "inet", "lrk")
	if e != nil {
		return e
	}
	return checkGuardRules(p, out)
}

func parseNFTChains(out string) map[string][]string {
	chains := map[string][]string{}
	chain := ""
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "chain ") && strings.HasSuffix(s, "{") {
			chain = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "chain "), "{"))
			if _, ok := chains[chain]; !ok {
				chains[chain] = nil
			}
			continue
		}
		if s == "}" {
			chain = ""
			continue
		}
		if chain != "" {
			chains[chain] = append(chains[chain], s)
		}
	}
	return chains
}

func hasIPv6DropRule(lines []string) bool {
	for _, s := range lines {
		if strings.HasPrefix(s, "meta nfproto ipv6 counter ") && strings.HasSuffix(s, "drop") {
			return true
		}
	}
	return false
}

func hasChainLineContaining(lines []string, subs ...string) bool {
	for _, s := range lines {
		ok := true
		for _, sub := range subs {
			if !strings.Contains(s, sub) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func hasChainDropRule(lines []string, subs ...string) bool {
	for _, s := range lines {
		if !strings.HasSuffix(s, " drop") && s != "drop" {
			continue
		}
		ok := true
		for _, sub := range subs {
			if !strings.Contains(s, sub) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func hasIPv6PinholeRule(forwardLines []string, matchMode, target, proto, portExpr string) bool {
	portNeedle := proto + " dport " + portExpr + " "
	for _, line := range forwardLines {
		if !strings.HasSuffix(line, " accept") || !strings.Contains(line, portNeedle) {
			continue
		}
		if matchMode == "address" {
			if strings.Contains(line, "ip6 daddr "+target+" ") {
				return true
			}
			continue
		}
		if strings.Contains(line, "ip6 daddr & ::ffff:ffff:ffff:ffff == "+target+" ") ||
			strings.Contains(line, "ip6 daddr and ::ffff:ffff:ffff:ffff == "+target+" ") {
			return true
		}
	}
	return false
}

func checkTailscaleWANDirectRule(inputLines []string) error {
	sawPort := false
	for _, line := range inputLines {
		if !strings.Contains(line, "udp dport 41641") || !strings.HasSuffix(line, " accept") {
			continue
		}
		sawPort = true
		padded := " " + line + " "
		if strings.Contains(padded, " ip ") ||
			strings.Contains(padded, " ip6 ") ||
			strings.Contains(line, "meta nfproto ipv4") ||
			strings.Contains(line, "meta nfproto ipv6") {
			continue
		}
		return nil
	}
	if sawPort {
		return errors.New("Tailscale WAN UDP 41641 rule must not be restricted to a single IP family")
	}
	return errors.New("missing Tailscale WAN UDP 41641 rule")
}

func checkGuardRules(p Plan, out string) error {
	for _, s := range []string{"hook input priority filter; policy drop", "hook forward priority filter; policy drop"} {
		if !strings.Contains(out, s) {
			return fmt.Errorf("missing filter %s", s)
		}
	}
	chains := parseNFTChains(out)
	inputLines := chains["input"]
	forwardLines := chains["forward"]

	ipv6Enabled := p.Config.IPv6Enabled()
	lanIPv6Active := p.Config.LANIPv6Active()
	if !ipv6Enabled {
		if !hasIPv6DropRule(inputLines) {
			return errors.New("missing IPv6 drop rule in input chain")
		}
		if !hasIPv6DropRule(forwardLines) {
			return errors.New("missing IPv6 drop rule in forward chain")
		}
	} else if !lanIPv6Active {
		if hasIPv6DropRule(inputLines) {
			return errors.New("unexpected IPv6 drop rule in input chain for router-only IPv6")
		}
		if !hasIPv6DropRule(forwardLines) {
			return errors.New("missing IPv6 drop rule in forward chain for router-only IPv6")
		}
	} else {
		if hasIPv6DropRule(inputLines) {
			return errors.New("unexpected IPv6 drop rule in input chain for dual-stack IPv6")
		}
		if hasIPv6DropRule(forwardLines) {
			return errors.New("unexpected IPv6 drop rule in forward chain for dual-stack IPv6")
		}
	}

	if p.Proxy != nil {
		protectLines, ok := chains["protect_output"]
		if !ok || !hasChainDropRule(protectLines, "ip daddr") {
			return errors.New("missing independent proxy protection")
		}
		if !hasChainDropRule(forwardLines, "ip daddr !=") || !hasChainDropRule(forwardLines, "th dport 53") {
			return errors.New("missing independent proxy protection")
		}
	}
	if p.CustomDAE != "" {
		subs := []string{"th dport 53"}
		if len(p.Config.LAN.Interfaces) > 0 {
			subs = append(subs, fmt.Sprintf("iifname %q", p.lan()))
		}
		if !hasChainDropRule(forwardLines, subs...) {
			return errors.New("missing independent DNS bypass protection")
		}
	}
	if !p.LinkOnly && !hasChainLineContaining(chains["postrouting"], "masquerade") {
		return errors.New("missing NAT")
	}
	if !p.LinkOnly && p.Config.WAN.Mode == "pppoe" {
		mss4 := int(p.Config.WAN.EffectiveMTU()) - 40
		wantMSS4 := fmt.Sprintf("maxseg size set %d", mss4)
		if lanIPv6Active {
			mss6 := int(p.Config.WAN.EffectiveMTU()) - 60
			wantMSS6 := fmt.Sprintf("maxseg size set %d", mss6)
			if !hasChainLineContaining(forwardLines, "meta nfproto ipv4", wantMSS4) {
				return errors.New("missing PPPoE IPv4 MSS clamp")
			}
			if !hasChainLineContaining(forwardLines, "meta nfproto ipv6", wantMSS6) {
				return errors.New("missing PPPoE IPv6 MSS clamp")
			}
		} else if ipv6Enabled {
			if !hasChainLineContaining(forwardLines, "meta nfproto ipv4", wantMSS4) {
				return errors.New("missing PPPoE IPv4 MSS clamp")
			}
		} else if !strings.Contains(out, "maxseg size set") {
			return errors.New("missing PPPoE MSS clamp")
		}
	}
	if !p.LinkOnly && hasActivePortForward(p.Config.PortForwards) {
		natLines, ok := chains["prerouting_nat"]
		if !ok || !hasChainLineContaining(natLines, "dnat") {
			return errors.New("missing port forwarding DNAT")
		}
	}
	if !p.LinkOnly && lanIPv6Active {
		for _, rule := range p.Config.IPv6Rules {
			if rule.Disabled {
				continue
			}
			addr, err := netip.ParseAddr(rule.Target)
			if err != nil {
				return fmt.Errorf("invalid IPv6 pinhole target %q: %w", rule.Target, err)
			}
			target := addr.String()
			portExpr := fmt.Sprintf("%d", rule.Port)
			if rule.PortEnd != 0 && rule.PortEnd != rule.Port {
				portExpr = fmt.Sprintf("%d-%d", rule.Port, rule.PortEnd)
			}
			for _, proto := range forwardProtos(rule.Protocol) {
				if !hasIPv6PinholeRule(forwardLines, rule.EffectiveMatchMode(), target, proto, portExpr) {
					return fmt.Errorf("missing IPv6 pinhole rule for %s %s %s", target, proto, portExpr)
				}
			}
		}
	}
	if !p.LinkOnly && p.Config.Tailscale != nil && p.Config.Tailscale.Enabled && p.Config.Tailscale.AllowWANDirect {
		if err := checkTailscaleWANDirectRule(inputLines); err != nil {
			return err
		}
	}
	return nil
}
func live() (Plan, bool, error) {
	b, e := store.Snapshot()
	if e != nil {
		return Plan{}, false, e
	}
	f, ok := b[nettxn.Managed]
	if !ok {
		return Plan{}, false, nil
	}
	p, e := decode(f)
	return p, true, e
}
func isPPPoEDefaultRoute(route string) bool {
	for _, line := range strings.Split(route, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "default ") {
			return true
		}
	}
	return false
}

func hasIPv6DefaultRouteVia(routeOut, wantGateway string) bool {
	want, err := netip.ParseAddr(strings.TrimSpace(wantGateway))
	if err != nil || !want.Is6() || want.Is4In6() {
		return false
	}
	for _, line := range strings.Split(routeOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "default" && fields[1] == "via" {
			gwStr := fields[2]
			if idx := strings.IndexByte(gwStr, '%'); idx >= 0 {
				gwStr = gwStr[:idx]
			}
			if got, perr := netip.ParseAddr(gwStr); perr == nil && got == want {
				return true
			}
		}
	}
	return false
}

func configuredLANIPv6Prefixes(c router.Config) (staticPfx, ulaPfx netip.Prefix) {
	if c.IPv6 == nil {
		return netip.Prefix{}, netip.Prefix{}
	}
	if c.IPv6.LAN.StaticPrefix != "" {
		if pfx, err := netip.ParsePrefix(c.IPv6.LAN.StaticPrefix); err == nil && pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			staticPfx = pfx.Masked()
		}
	}
	if c.IPv6.LAN.ULAEnabled && c.IPv6.LAN.ULAPrefix != "" {
		if pfx, err := netip.ParsePrefix(c.IPv6.LAN.ULAPrefix); err == nil && pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			ulaPfx = pfx.Masked()
		}
	}
	return staticPfx, ulaPfx
}

func lanLink(p Plan) error {
	if e := sysMatches(p.Config); e != nil {
		return e
	}
	c := p.Config
	if len(c.LAN.Interfaces) > 1 {
		for _, name := range c.LAN.Interfaces {
			master, e := sysReadlink("/sys/class/net/" + name + "/master")
			if e != nil || filepath.Base(master) != router.Bridge {
				return fmt.Errorf("bridge member missing: %s", name)
			}
			addresses, e := sysIfaceAddrs(name)
			if e != nil || len(addresses) != 0 {
				return fmt.Errorf("unexpected L3 on %s", name)
			}
		}
	}
	prefix := netip.MustParsePrefix(c.LAN.AddressCIDR)
	addrs, e := sysIfaceAddrs(p.lan())
	if e != nil {
		return e
	}
	if !c.LANIPv6Active() {
		if len(addrs) != 1 {
			return fmt.Errorf("unexpected addresses on %s: %v", p.lan(), addrs)
		}
		if !addrs[0].Addr().Is4() {
			return errors.New("expected IPv4 only")
		}
		if addrs[0] != prefix {
			return errors.New("wrong LAN address")
		}
		return nil
	}

	var v4Addrs, v6Addrs []netip.Prefix
	for _, a := range addrs {
		if a.Addr().Is4() {
			v4Addrs = append(v4Addrs, a)
		} else if a.Addr().Is6() && !a.Addr().Is4In6() {
			addr := a.Addr()
			if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
				return fmt.Errorf("unexpected IPv6 address on %s: %s", p.lan(), a)
			}
			v6Addrs = append(v6Addrs, a)
		} else {
			return fmt.Errorf("unexpected address on %s: %s", p.lan(), a)
		}
	}
	if len(v4Addrs) != 1 {
		return fmt.Errorf("unexpected IPv4 addresses on %s: %v", p.lan(), v4Addrs)
	}
	if v4Addrs[0] != prefix {
		return errors.New("wrong LAN address")
	}
	staticPfx, ulaPfx := configuredLANIPv6Prefixes(c)
	if c.IPv6.LAN.StaticPrefix != "" {
		wantGW := router.PrefixGatewayAddr(staticPfx)
		if !wantGW.IsValid() || !slices.Contains(v6Addrs, wantGW) {
			return fmt.Errorf("missing LAN static IPv6 address %s on %s", wantGW, p.lan())
		}
	}
	if c.IPv6.LAN.ULAEnabled && c.IPv6.LAN.ULAPrefix != "" {
		wantULA := router.PrefixGatewayAddr(ulaPfx)
		if !wantULA.IsValid() || !slices.Contains(v6Addrs, wantULA) {
			return fmt.Errorf("missing LAN ULA IPv6 address %s on %s", wantULA, p.lan())
		}
	}
	return nil
}

func link(p Plan) error {
	if e := sysLanLink(p); e != nil {
		return e
	}
	c := p.Config
	prefix := netip.MustParsePrefix(c.LAN.AddressCIDR)
	if c.WAN.Mode == "pppoe" {
		physAddrs, e := sysIfaceAddrs(p.wanPhysical())
		if e != nil {
			return e
		}
		if len(physAddrs) != 0 {
			return fmt.Errorf("unexpected L3 addresses on PPPoE physical WAN %s: %v", p.wanPhysical(), physAddrs)
		}
		if physRoute, _ := sysRun("", "ip", "-4", "route", "show", "default", "dev", p.wanPhysical()); strings.TrimSpace(physRoute) != "" {
			return fmt.Errorf("unexpected default route on PPPoE physical WAN %s: %q", p.wanPhysical(), physRoute)
		}
	}
	wanIf := p.wanL3()
	addrs, e := sysIfaceAddrs(wanIf)
	if e != nil {
		return e
	}

	var wanV4 netip.Prefix
	var wanV6 []netip.Prefix
	if !c.IPv6Enabled() {
		if len(addrs) != 1 {
			return fmt.Errorf("unexpected addresses on %s: %v", wanIf, addrs)
		}
		if !addrs[0].Addr().Is4() {
			return errors.New("expected IPv4 only")
		}
		wanV4 = addrs[0]
	} else {
		var v4Addrs []netip.Prefix
		for _, a := range addrs {
			if a.Addr().Is4() {
				v4Addrs = append(v4Addrs, a)
			} else if a.Addr().Is6() && !a.Addr().Is4In6() {
				wanV6 = append(wanV6, a)
			} else {
				return fmt.Errorf("unexpected address on %s: %s", wanIf, a)
			}
		}
		if len(v4Addrs) != 1 {
			return fmt.Errorf("unexpected IPv4 addresses on %s: %v", wanIf, v4Addrs)
		}
		wanV4 = v4Addrs[0]
	}
	if wanV4.Overlaps(prefix) {
		return errors.New("WAN lease overlaps LAN")
	}
	if c.WAN.Mode == "static" && wanV4.String() != c.WAN.AddressCIDR {
		return errors.New("wrong WAN address")
	}
	route, e := sysRun("", "ip", "-4", "route", "show", "default", "dev", wanIf)
	if c.WAN.Mode == "pppoe" {
		if e != nil || !isPPPoEDefaultRoute(route) {
			return fmt.Errorf("unexpected PPPoE default route %q", route)
		}
	} else if e != nil || !strings.HasPrefix(route, "default via ") || c.WAN.Mode == "static" && !strings.HasPrefix(route, "default via "+c.WAN.Gateway+" ") {
		return fmt.Errorf("unexpected default route %q", route)
	}

	staticLAN6, ulaLAN6 := configuredLANIPv6Prefixes(c)
	if c.IPv6Enabled() {
		for _, a := range wanV6 {
			if a.Addr().IsLinkLocalUnicast() {
				continue
			}
			if staticLAN6.IsValid() && a.Overlaps(staticLAN6) {
				return errors.New("WAN IPv6 address overlaps LAN static prefix")
			}
			if ulaLAN6.IsValid() && a.Overlaps(ulaLAN6) {
				return errors.New("WAN IPv6 address overlaps LAN ULA prefix")
			}
		}
		wan6Mode := c.IPv6.WAN.EffectiveMode(c.WAN.Mode)
		if wan6Mode == "static" {
			wantWAN6, perr := netip.ParsePrefix(c.IPv6.WAN.AddressCIDR)
			if perr != nil || !wantWAN6.Addr().Is6() || !slices.Contains(wanV6, wantWAN6) {
				return fmt.Errorf("missing static WAN IPv6 address %s on %s", c.IPv6.WAN.AddressCIDR, wanIf)
			}
			route6, rerr := sysRun("", "ip", "-6", "route", "show", "default", "dev", wanIf)
			if rerr != nil || !hasIPv6DefaultRouteVia(route6, c.IPv6.WAN.Gateway) {
				return fmt.Errorf("unexpected IPv6 default route %q", route6)
			}
		}
	}

	dns, e := sysRun("", "resolvectl", "dns", wanIf)
	if e != nil {
		return e
	}
	_, servers, _ := strings.Cut(dns, ": ")
	fields := strings.Fields(servers)
	if len(fields) == 0 {
		return errors.New("no upstream DNS")
	}
	if !c.IPv6Enabled() {
		for _, s := range fields {
			ip, e := netip.ParseAddr(s)
			if e != nil || !ip.Is4() || ip.IsLoopback() || prefix.Contains(ip) {
				return errors.New("unsafe upstream DNS")
			}
		}
		return nil
	}
	for _, s := range fields {
		if host, _, hasHash := strings.Cut(s, "#"); hasHash {
			s = host
		}
		ip, e := netip.ParseAddr(s)
		if e != nil {
			return errors.New("unsafe upstream DNS")
		}
		if ip.Is4() {
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || prefix.Contains(ip) {
				return errors.New("unsafe upstream DNS")
			}
			continue
		}
		if ip.Is6() && !ip.Is4In6() && ip.Zone() == "" {
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
				ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
				return errors.New("unsafe upstream DNS")
			}
			if (staticLAN6.IsValid() && staticLAN6.Contains(ip)) || (ulaLAN6.IsValid() && ulaLAN6.Contains(ip)) {
				return errors.New("unsafe upstream DNS")
			}
			continue
		}
		return errors.New("unsafe upstream DNS")
	}
	return nil
}
func ready(p Plan) error {
	attempts := 30
	delay := 400 * time.Millisecond
	if p.Config.WAN.Mode == "pppoe" {
		attempts = 12
		delay = 500 * time.Millisecond
	}
	var e error
	for i := 0; i < attempts; i++ {
		if e = link(p); e == nil {
			return nil
		}
		time.Sleep(delay)
	}
	return e
}

func isPPPoEOverlapErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "overlaps LAN")
}

func verifyPPPoEOfflineState(p Plan, linkErr error, pppoeEnabled bool, forwarding string, dnsActive, daeActive bool) error {
	if isPPPoEOverlapErr(linkErr) {
		return linkErr
	}
	if !pppoeEnabled {
		return errors.New("PPPoE service is not enabled")
	}
	if forwarding != "0" || !dnsActive || daeActive {
		return errors.New("PPPoE offline forwarding/DNS/DAE state mismatch")
	}
	return nil
}
func ensureLANDNS(p Plan) error {
	if p.LinkOnly {
		return nil
	}
	next := addonDNS(p.dns())
	if textFile(dnsPath) == strings.TrimSpace(next) && active(dnsService) {
		return nil
	}
	if e := private(dnsPath, []byte(next)); e != nil {
		return e
	}
	if active(dnsService) {
		return do("systemctl", "restart", dnsService)
	}
	return do("systemctl", "start", dnsService)
}

func routingSysctls(p Plan, exists func(string) bool) []string {
	settings := []string{
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.all.accept_redirects=0",
		"net.ipv4.conf.default.accept_redirects=0",
		"net.ipv4.conf.all.send_redirects=0",
		"net.ipv4.conf.default.send_redirects=0",
		"net.ipv4.conf.all.accept_source_route=0",
		"net.ipv4.conf.default.accept_source_route=0",
	}
	seen := map[string]bool{}
	for _, dev := range []string{p.lan(), p.wanPhysical(), p.wanL3()} {
		if dev == "" || seen[dev] {
			continue
		}
		seen[dev] = true
		if exists("/proc/sys/net/ipv4/conf/" + dev) {
			settings = append(settings,
				"net.ipv4.conf."+dev+".accept_redirects=0",
				"net.ipv4.conf."+dev+".send_redirects=0",
				"net.ipv4.conf."+dev+".accept_source_route=0",
			)
		}
	}
	if exists("/proc/sys/net/netfilter/nf_conntrack_helper") {
		settings = append(settings, "net.netfilter.nf_conntrack_helper=0")
	}
	if !p.Config.IPv6Enabled() {
		settings = append(settings,
			"net.ipv6.conf.all.forwarding=0",
			"net.ipv6.conf.default.forwarding=0",
		)
	} else if !p.Config.LANIPv6Active() {
		settings = append(settings,
			"net.ipv6.conf.all.forwarding=0",
			"net.ipv6.conf.default.forwarding=0",
		)
		if wan := p.wanL3(); wan != "" && exists("/proc/sys/net/ipv6/conf/"+wan) {
			settings = append(settings,
				"net.ipv6.conf."+wan+".disable_ipv6=0",
				"net.ipv6.conf."+wan+".accept_ra=0",
				"net.ipv6.conf."+wan+".accept_redirects=0",
			)
		}
		if lan := p.lan(); lan != "" && exists("/proc/sys/net/ipv6/conf/"+lan) {
			settings = append(settings,
				"net.ipv6.conf."+lan+".disable_ipv6=1",
			)
		}
	} else {
		settings = append(settings,
			"net.ipv6.conf.all.forwarding=1",
			"net.ipv6.conf.default.forwarding=1",
			"net.ipv6.conf.all.accept_redirects=0",
			"net.ipv6.conf.default.accept_redirects=0",
		)
		if lan := p.lan(); lan != "" && exists("/proc/sys/net/ipv6/conf/"+lan) {
			settings = append(settings,
				"net.ipv6.conf."+lan+".disable_ipv6=0",
				"net.ipv6.conf."+lan+".forwarding=1",
				"net.ipv6.conf."+lan+".accept_ra=0",
				"net.ipv6.conf."+lan+".accept_redirects=0",
			)
		}
		if wan := p.wanL3(); wan != "" && exists("/proc/sys/net/ipv6/conf/"+wan) {
			settings = append(settings,
				"net.ipv6.conf."+wan+".disable_ipv6=0",
				"net.ipv6.conf."+wan+".forwarding=1",
				"net.ipv6.conf."+wan+".accept_ra=0",
				"net.ipv6.conf."+wan+".accept_redirects=0",
			)
		}
		if p.Config.WAN.Mode == "pppoe" {
			if phys := p.wanPhysical(); phys != "" && exists("/proc/sys/net/ipv6/conf/"+phys) {
				settings = append(settings, "net.ipv6.conf."+phys+".disable_ipv6=1")
			}
		}
		if len(p.Config.LAN.Interfaces) > 1 {
			for _, m := range p.Config.LAN.Interfaces {
				if exists("/proc/sys/net/ipv6/conf/" + m) {
					settings = append(settings, "net.ipv6.conf."+m+".disable_ipv6=1")
				}
			}
		}
	}
	return settings
}

func applyRoutingSysctls(p Plan) error {
	args := append([]string{"-q", "-w"}, routingSysctls(p, func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	})...)
	return sysDo("sysctl", args...)
}

func flushIPv6GlobalAddrs(ifaces ...string) {
	seen := map[string]bool{}
	for _, dev := range ifaces {
		if dev == "" || seen[dev] {
			continue
		}
		seen[dev] = true
		_ = sysDo("ip", "-6", "addr", "flush", "dev", dev, "scope", "global")
	}
}

func enable(p Plan) error {
	return enableWithOpts(p, false)
}

var sysApplyRestrictedGuard = func(p Plan) error {
	_, err := run(p.rulesWithProxyState(false), "nft", "-f", "-")
	return err
}

func enableWithOpts(p Plan, forcePPPoERestart bool) error {
	if !p.LinkOnly && p.Config.WAN.Mode == "pppoe" {
		if forcePPPoERestart || !sysActive(pppoeService) || sysDo("systemctl", "is-enabled", "--quiet", pppoeService) != nil {
			if e := sysStartPPPoE(p.Config); e != nil {
				return e
			}
		} else if e := syncPPPoEFiles(p.Config); e != nil {
			return e
		}
	} else {
		if e := sysStopPPPoE(); e != nil {
			return e
		}
	}
	if e := sysReady(p); e != nil {
		if !p.LinkOnly && p.Config.WAN.Mode == "pppoe" && !isPPPoEOverlapErr(e) {
			if le := sysLanLink(p); le != nil {
				return le
			}
			if ge := sysCheckGuard(p); ge != nil {
				return ge
			}
			if se := sysSuspendWAN(); se != nil {
				return se
			}
			return sysEnsureLANDNS(p)
		}
		return e
	}
	if e := sysCheckGuard(p); e != nil {
		return e
	}
	if p.LinkOnly {
		return sysStopDHCP6C()
	}
	if e := sysWritePrivate(dnsPath, []byte(addonDNS(p.dns()))); e != nil {
		return e
	}
	if e := sysDo("systemctl", "start", dnsService); e != nil {
		return e
	}
	if p.Proxy != nil || p.CustomDAE != "" {
		// Enforce CustomDAE egress protection BEFORE opening forwarding whenever
		// the opaque proxy component cannot be started cleanly.
		if e := sysConfigureDAE(p); e != nil {
			dec := proxyFallbackDecision(p, false, false)
			if p.CustomDAE != "" {
				if ge := sysApplyRestrictedGuard(p); ge != nil {
					fmt.Fprintf(os.Stderr, "warning: failed to apply restricted CustomDAE guard: %v\n", ge)
					return errors.Join(e, ge)
				}
			}
			fmt.Fprintf(os.Stderr, "warning: optional DAE unavailable (core LAN/management kept up, mode=%s): %v\n", dec.Mode, e)
		}
	}
	if e := applyRoutingSysctls(p); e != nil {
		return e
	}
	if dhcp6cNeeded(p) {
		if e := sysStartDHCP6C(p); e != nil {
			// IPv6 dhcp6c failures must never block IPv4 DNS, Tailscale, or DAE startup.
			fmt.Fprintln(os.Stderr, "warning: IPv6 dhcp6c failed to start (IPv4 unaffected):", e)
		}
	} else {
		if e := sysStopDHCP6C(); e != nil {
			fmt.Fprintln(os.Stderr, "warning: failed to stop IPv6 dhcp6c:", e)
		}
	}
	if p.Config.Tailscale != nil && p.Config.Tailscale.Enabled && sysActive("tailscaled.service") {
		if e := sysSyncTailscale(p.Config); e != nil {
			// External Tailscale linkage failures must not roll back core routing.
			fmt.Fprintln(os.Stderr, "warning: failed to sync Tailscale prefs (core routing unaffected):", e)
		}
	}
	return nil
}
func (r runtime) Activate() error { return r.apply() }
func (r runtime) Restore() error  { return r.apply() }
func (r runtime) apply() error {
	p, ok, e := sysLive()
	if e != nil {
		return e
	}
	if !r.boot {
		if e = sysQuiet(); e != nil {
			return e
		}
		if e = sysStopPPPoE(); e != nil {
			return e
		}
		if e = sysStopDHCP6C(); e != nil {
			return e
		}
	}
	if ok {
		if e = sysGuard(p); e != nil {
			return e
		}
		if data, e := os.ReadFile(cloud); os.IsNotExist(e) {
			if e = private(cloud, []byte(cloudOff)); e != nil {
				return e
			}
		} else if e != nil || string(data) != cloudOff {
			return nettxn.ErrConflict
		}
	} else {
		if e = sysStopPPPoE(); e != nil {
			return e
		}
		if e = sysStopDHCP6C(); e != nil {
			return e
		}
		if data, e := os.ReadFile(cloud); e == nil {
			if string(data) != cloudOff {
				return nettxn.ErrConflict
			}
			if e = os.Rename(cloud, cloud+".inactive"); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	if r.boot {
		return sysDo("netplan", "generate")
	}
	args := []string{"apply"}
	if !ok {
		if _, err := net.InterfaceByName(router.Bridge); err == nil {
			if _, err = os.Stat(state + "/bridge/etc/netplan/" + nettxn.Managed); err != nil {
				return errors.New("bridge restore requires previous managed definition")
			}
			args = append(args, "--state", state+"/bridge")
		}
	}
	if ok && len(p.Config.LAN.Interfaces) > 1 {
		dir := state + "/bridge/etc/netplan"
		if e = os.MkdirAll(dir, 0700); e != nil {
			return e
		}
		data, err := os.ReadFile("/etc/netplan/" + nettxn.Managed)
		if err != nil {
			return err
		}
		if err = private(dir+"/"+nettxn.Managed, data); err != nil {
			return err
		}
	}
	if e = sysDo("netplan", args...); e != nil {
		return e
	}
	if ok {
		if !p.Config.IPv6Enabled() {
			if e = sysStopDHCP6C(); e != nil {
				return e
			}
			if v6 := sysTextFile(ipv6ForwardPath); v6 != "" && v6 != "0" {
				if e = sysDo("sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=0"); e != nil {
					return e
				}
			}
			flushIPv6GlobalAddrs(p.lan(), p.wanL3(), p.wanPhysical())
		} else if !p.Config.LANIPv6Active() {
			flushIPv6GlobalAddrs(p.lan())
		}
		if p.Config.WAN.Mode == "pppoe" {
			// Ensure physical PPPoE interface has no stale IPv6 (including fe80::) left from DHCP mode.
			if phys := p.wanPhysical(); phys != "" {
				_ = sysDo("ip", "-6", "addr", "flush", "dev", phys)
			}
		}
		return enableWithOpts(p, !r.boot)
	}
	if shouldSkipUplinkWait(r.skipUplinkWait) {
		_ = waitOriginalFor(5 * time.Second)
	} else if e = waitOriginal(); e != nil {
		return e
	}
	return sysDo("nft", "destroy", "table", "inet", "lrk")
}
func waitOriginalFor(d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		out, e := run("", "ip", "-4", "route", "show", "default")
		if e == nil && strings.Contains(out, " via ") {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("original default route unavailable")
		}
		time.Sleep(time.Second)
	}
}
func waitOriginal() error {
	return waitOriginalFor(30 * time.Second)
}

var errDHCP6CNotActive = errors.New("DHCPv6 client service is not active")

func verifyIPv6State(p Plan, fwd6 string, dhcp6cRunning bool) error {
	wantV6 := "0"
	if !p.LinkOnly && p.Config.LANIPv6Active() {
		wantV6 = "1"
	}
	if wantV6 == "1" {
		if fwd6 != "1" {
			return errors.New("IPv6 forwarding state mismatch")
		}
	} else if fwd6 != "" && fwd6 != "0" {
		return errors.New("IPv6 forwarding state mismatch")
	}
	if dhcp6cNeeded(p) && !dhcp6cRunning {
		return errDHCP6CNotActive
	}
	if !dhcp6cNeeded(p) && dhcp6cRunning {
		return errors.New("unexpected DHCPv6 client service active")
	}
	return nil
}

func (r runtime) Verify() error {
	p, ok, e := sysLive()
	if e != nil {
		return e
	}
	if !ok {
		if shouldSkipUplinkWait(r.skipUplinkWait) {
			_ = waitOriginalFor(5 * time.Second)
			return nil
		}
		return waitOriginal()
	}
	if p.Config.WAN.Mode == "pppoe" && !p.LinkOnly {
		if e = sysLanLink(p); e != nil {
			return e
		}
		if e = sysCheckGuard(p); e != nil {
			return e
		}
		if e = sysLink(p); e != nil {
			return verifyPPPoEOfflineState(p, e, sysDo("systemctl", "is-enabled", "--quiet", pppoeService) == nil, sysTextFile(ipv4ForwardPath), sysActive(dnsService), sysActive(daeService))
		}
	} else {
		if e = sysLink(p); e != nil {
			return e
		}
		if e = sysCheckGuard(p); e != nil {
			return e
		}
	}
	want := "1"
	if p.LinkOnly {
		want = "0"
	}
	if sysTextFile(ipv4ForwardPath) != want || sysActive(dnsService) == p.LinkOnly {
		return errors.New("forwarding/DNS state mismatch")
	}
	if e = verifyIPv6State(p, sysTextFile(ipv6ForwardPath), sysActive(dhcp6cService)); e != nil {
		// Do not fail verification / roll back IPv4 solely because dhcp6c is down while IPv6 is enabled.
		if errors.Is(e, errDHCP6CNotActive) {
			fmt.Fprintln(os.Stderr, "warning:", e, "(IPv4 unaffected)")
		} else {
			return e
		}
	}
	if e = p.verifyProxy(sysActive(daeService)); e != nil {
		// Optional DAE mismatch must not roll back verified core IPv4/IPv6 routing.
		// Persistent firewall/DNS restrictions stay in place until DAE recovers or plan changes.
		dec := proxyFallbackDecision(p, sysActive(daeService), false)
		fmt.Fprintf(os.Stderr, "warning: %v (core routing unaffected, mode=%s)\n", e, dec.Mode)
	}
	return nil
}

func (p Plan) verifyProxy(running bool) error {
	if (p.Proxy != nil || p.CustomDAE != "") != running {
		return errors.New("DAE service state does not match proxy configuration")
	}
	return nil
}
