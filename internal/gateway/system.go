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
const cloud = "/etc/cloud/cloud.cfg.d/99-linux-router-kit.cfg"
const cloudOff = "network: {config: disabled}\n"
const dnsPath = "/run/linux-router-kit.conf"
const dnsService = "linux-router-kit-dns.service"

var store = nettxn.Store{Netplan: "/etc/netplan", State: state}

func run(input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	if e != nil {
		return "", fmt.Errorf("%s %v: %w %s", name, args, e, stderr.String())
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
	return p, matches(p.Config)
}
func checkSources() error {
	for _, glob := range []string{"/run/netplan/*.yaml", "/lib/netplan/*.yaml", "/etc/systemd/network/*.network", "/etc/NetworkManager/system-connections/*"} {
		files, e := filepath.Glob(glob)
		if e != nil || len(files) > 0 {
			return fmt.Errorf("additional writer %s", glob)
		}
	}
	for _, unit := range []string{"NetworkManager", "firewalld", "dnsmasq", "nftables"} {
		if active(unit) {
			return fmt.Errorf("conflicting service %s", unit)
		}
	}
	if !active("systemd-networkd") || !active("systemd-resolved") {
		return errors.New("networkd and resolved required")
	}
	if strings.Contains(textFile("/etc/ufw/ufw.conf"), "ENABLED=yes") {
		return errors.New("ufw enabled")
	}
	return nil
}
func networkFile(n string) (string, error) {
	out, e := run("", "networkctl", "status", n, "--json=short")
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
	if e := matches(c); e != nil {
		return v, e
	}
	b, e := store.Snapshot()
	if e != nil {
		return v, e
	}
	inv, e := router.Discover(context.Background())
	if e != nil {
		return v, e
	}
	if len(c.LAN.Interfaces) == 0 {
		return v, errors.New("LAN required")
	}
	if c.TailscaleEnabled() && !active("tailscaled.service") {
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
		if textFile("/proc/sys/net/ipv4/ip_forward") != "0" {
			return v, errors.New("existing forwarding")
		}
		rules, e := run("", "nft", "list", "ruleset")
		if e != nil {
			return v, errors.New("existing or unreadable firewall")
		}
		if rules != "" {
			tables, te := run("", "nft", "list", "tables")
			if te != nil || !c.LAN.TailscaleManagement || !active("tailscaled.service") || !isTailscaleOnlyFirewall(tables, rules) {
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
		if n == "dae0" && owned && active(daeService) {
			continue
		}
		if n == "tailscale0" && c.TailscaleEnabled() && active("tailscaled.service") {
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
		writers = append(writers, f, textFile(f))
		if owned || n == c.WAN.Interface {
			if f != "/run/systemd/network/10-netplan-"+n+".network" {
				return v, fmt.Errorf("unexpected network file %s", f)
			}
		} else if f != "" {
			if f != "/run/systemd/network/zzzz-dracut-default.network" || !strings.Contains(textFile(f), "DHCP=yes") {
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
	if owned && active(dnsService) {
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
func attributeDNS(inv *router.Inventory) error {
	pid, e := run("", "systemctl", "show", "-p", "MainPID", "--value", dnsService)
	if e != nil || pid == "0" {
		return errors.New("DNS service not ready")
	}
	out, e := run("", "ss", "-Hlnutp", "( sport = :53 or sport = :67 )")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			return errors.New("cannot identify listener")
		}
		if strings.HasPrefix(f[4], "127.") {
			continue
		}
		if !strings.Contains(line, "pid="+pid+",") {
			return errors.New("foreign DNS or DHCP listener")
		}
	}
	for i, l := range inv.Listeners {
		if l.Port == 53 || l.Port == 67 {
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
	root, e := os.MkdirTemp("/run", "lrk-check-")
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
	if e = do("netplan", "generate", "--root-dir", root); e != nil {
		return e
	}
	if f, ok := a[nettxn.Managed]; ok {
		p, e := decode(f)
		if e != nil {
			return e
		}
		if _, e = run(p.rules(), "nft", "--check", "-f", "-"); e != nil {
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
			if do(bin, "validate", "-c", path) != nil {
				return errors.New("dae rejected private configuration")
			}
		} else if p.CustomDAE != "" {
			bin := resolveDAEExecutable()
			if bin == "" {
				return errors.New("optional component 'dae' is not installed")
			}
			if p.CustomDAE != customDAEFile || do(bin, "validate", "-c", customDAEFile) != nil {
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
		if !p.LinkOnly {
			_, e = run(addonDNS(p.dns()), "dnsmasq", "--test", "--conf-file=-")
			return e
		}
	}
	return nil
}
func (r runtime) Arm(token string, end time.Time) error {
	if !active("linux-router-kit-guard.service") {
		return errors.New("install boot recovery first")
	}
	if e := capture(token); e != nil {
		return e
	}
	return do("systemd-run", "--collect", "--unit=lrk-rollback-"+token, "--on-active="+fmt.Sprint(time.Until(end).Milliseconds()+250)+"ms", "--timer-property=AccuracySec=100ms", bin, "recover", token)
}
func capture(token string) error {
	m := map[string]string{}
	for _, cmd := range []string{"ip -j address", "ip -j route show table all", "nft list ruleset", "netplan get", "systemctl list-unit-files --type=service", "systemctl list-units --type=service --all", "sysctl net.ipv4.ip_forward net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects net.ipv6.conf.all.forwarding"} {
		a := strings.Fields(cmd)
		out, e := run("", a[0], a[1:]...)
		if e != nil {
			return e
		}
		m[cmd] = out
	}
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	return private(state+"/"+token+".json", b)
}
func suspendWAN() error {
	if textFile("/proc/sys/net/ipv4/ip_forward") != "0" {
		if e := do("sysctl", "-q", "-w", "net.ipv4.ip_forward=0"); e != nil {
			return e
		}
	}
	if active(daeService) {
		if e := do("systemctl", "stop", daeService); e != nil {
			return e
		}
	}
	return restoreKernel()
}

func quiet() error {
	if e := suspendWAN(); e != nil {
		return e
	}
	if active(dnsService) {
		return do("systemctl", "stop", dnsService)
	}
	return nil
}
func guard(p Plan) error {
	if _, e := run(p.rules(), "nft", "-f", "-"); e != nil {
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

func checkGuardRules(p Plan, out string) error {
	for _, s := range []string{"hook input priority filter; policy drop", "hook forward priority filter; policy drop"} {
		if !strings.Contains(out, s) {
			return fmt.Errorf("missing filter %s", s)
		}
	}
	if p.Proxy != nil && (!strings.Contains(out, "chain protect_output") || !strings.Contains(out, "ip daddr !=")) {
		return errors.New("missing independent proxy protection")
	}
	if p.CustomDAE != "" && !strings.Contains(out, "th dport 53") {
		return errors.New("missing independent DNS bypass protection")
	}
	if !p.LinkOnly && !strings.Contains(out, "masquerade") {
		return errors.New("missing NAT")
	}
	if !p.LinkOnly && p.Config.WAN.Mode == "pppoe" && !strings.Contains(out, "maxseg size set") {
		return errors.New("missing PPPoE MSS clamp")
	}
	if !p.LinkOnly && hasActivePortForward(p.Config.PortForwards) && (!strings.Contains(out, "chain prerouting_nat") || !strings.Contains(out, "dnat")) {
		return errors.New("missing port forwarding DNAT")
	}
	if !p.LinkOnly && p.Config.Tailscale != nil && p.Config.Tailscale.Enabled && p.Config.Tailscale.AllowWANDirect && !strings.Contains(out, "udp dport 41641") {
		return errors.New("missing Tailscale WAN UDP 41641 rule")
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

func lanLink(p Plan) error {
	if e := matches(p.Config); e != nil {
		return e
	}
	c := p.Config
	if len(c.LAN.Interfaces) > 1 {
		for _, name := range c.LAN.Interfaces {
			master, e := os.Readlink("/sys/class/net/" + name + "/master")
			if e != nil || filepath.Base(master) != router.Bridge {
				return fmt.Errorf("bridge member missing: %s", name)
			}
			dev, e := net.InterfaceByName(name)
			if e != nil {
				return e
			}
			addresses, e := dev.Addrs()
			if e != nil || len(addresses) != 0 {
				return fmt.Errorf("unexpected L3 on %s", name)
			}
		}
	}
	prefix := netip.MustParsePrefix(c.LAN.AddressCIDR)
	it, e := net.InterfaceByName(p.lan())
	if e != nil {
		return e
	}
	addrs, e := it.Addrs()
	if e != nil {
		return e
	}
	if len(addrs) != 1 {
		return fmt.Errorf("unexpected addresses on %s: %v", p.lan(), addrs)
	}
	a, e := netip.ParsePrefix(addrs[0].String())
	if e != nil || !a.Addr().Is4() {
		return errors.New("expected IPv4 only")
	}
	if a != prefix {
		return errors.New("wrong LAN address")
	}
	return nil
}

func link(p Plan) error {
	if e := lanLink(p); e != nil {
		return e
	}
	c := p.Config
	prefix := netip.MustParsePrefix(c.LAN.AddressCIDR)
	if c.WAN.Mode == "pppoe" {
		phys, e := net.InterfaceByName(p.wanPhysical())
		if e != nil {
			return e
		}
		physAddrs, e := phys.Addrs()
		if e != nil {
			return e
		}
		if len(physAddrs) != 0 {
			return fmt.Errorf("unexpected L3 addresses on PPPoE physical WAN %s: %v", p.wanPhysical(), physAddrs)
		}
		if physRoute, _ := run("", "ip", "-4", "route", "show", "default", "dev", p.wanPhysical()); strings.TrimSpace(physRoute) != "" {
			return fmt.Errorf("unexpected default route on PPPoE physical WAN %s: %q", p.wanPhysical(), physRoute)
		}
	}
	wanIf := p.wanL3()
	it, e := net.InterfaceByName(wanIf)
	if e != nil {
		return e
	}
	addrs, e := it.Addrs()
	if e != nil {
		return e
	}
	if len(addrs) != 1 {
		return fmt.Errorf("unexpected addresses on %s: %v", wanIf, addrs)
	}
	a, e := netip.ParsePrefix(addrs[0].String())
	if e != nil || !a.Addr().Is4() {
		return errors.New("expected IPv4 only")
	}
	if a.Overlaps(prefix) {
		return errors.New("WAN lease overlaps LAN")
	}
	if c.WAN.Mode == "static" && a.String() != c.WAN.AddressCIDR {
		return errors.New("wrong WAN address")
	}
	route, e := run("", "ip", "-4", "route", "show", "default", "dev", wanIf)
	if c.WAN.Mode == "pppoe" {
		if e != nil || !isPPPoEDefaultRoute(route) {
			return fmt.Errorf("unexpected PPPoE default route %q", route)
		}
	} else if e != nil || !strings.HasPrefix(route, "default via ") || c.WAN.Mode == "static" && !strings.HasPrefix(route, "default via "+c.WAN.Gateway+" ") {
		return fmt.Errorf("unexpected default route %q", route)
	}
	dns, e := run("", "resolvectl", "dns", wanIf)
	if e != nil {
		return e
	}
	_, servers, _ := strings.Cut(dns, ": ")
	if len(strings.Fields(servers)) == 0 {
		return errors.New("no upstream DNS")
	}
	for _, s := range strings.Fields(servers) {
		ip, e := netip.ParseAddr(s)
		if e != nil || !ip.Is4() || ip.IsLoopback() || prefix.Contains(ip) {
			return errors.New("unsafe upstream DNS")
		}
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
	return settings
}

func applyRoutingSysctls(p Plan) error {
	args := append([]string{"-q", "-w"}, routingSysctls(p, func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	})...)
	return do("sysctl", args...)
}

func enable(p Plan) error {
	return enableWithOpts(p, false)
}

func enableWithOpts(p Plan, forcePPPoERestart bool) error {
	if !p.LinkOnly && p.Config.WAN.Mode == "pppoe" {
		if forcePPPoERestart || !active(pppoeService) || do("systemctl", "is-enabled", "--quiet", pppoeService) != nil {
			if e := startPPPoE(p.Config); e != nil {
				return e
			}
		} else if e := syncPPPoEFiles(p.Config); e != nil {
			return e
		}
	} else {
		if e := stopPPPoE(); e != nil {
			return e
		}
	}
	if e := ready(p); e != nil {
		if !p.LinkOnly && p.Config.WAN.Mode == "pppoe" && !isPPPoEOverlapErr(e) {
			if le := lanLink(p); le != nil {
				return le
			}
			if ge := checkGuard(p); ge != nil {
				return ge
			}
			if se := suspendWAN(); se != nil {
				return se
			}
			return ensureLANDNS(p)
		}
		return e
	}
	if e := checkGuard(p); e != nil {
		return e
	}
	if p.LinkOnly {
		return nil
	}
	if e := private(dnsPath, []byte(addonDNS(p.dns()))); e != nil {
		return e
	}
	if e := do("systemctl", "start", dnsService); e != nil {
		return e
	}
	if e := applyRoutingSysctls(p); e != nil {
		return e
	}
	if p.Config.Tailscale != nil && p.Config.Tailscale.Enabled && active("tailscaled.service") {
		if e := syncTailscalePrefs(p.Config); e != nil {
			return e
		}
	}
	if p.Proxy != nil || p.CustomDAE != "" {
		return p.configureDAE()
	}
	return nil
}
func (r runtime) Activate() error { return r.apply() }
func (r runtime) Restore() error  { return r.apply() }
func (r runtime) apply() error {
	p, ok, e := live()
	if e != nil {
		return e
	}
	if !r.boot {
		if e = quiet(); e != nil {
			return e
		}
		if e = stopPPPoE(); e != nil {
			return e
		}
	}
	if ok {
		if e = guard(p); e != nil {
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
		if e = stopPPPoE(); e != nil {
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
		return do("netplan", "generate")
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
	if e = do("netplan", args...); e != nil {
		return e
	}
	if ok {
		return enableWithOpts(p, !r.boot)
	}
	if shouldSkipUplinkWait(r.skipUplinkWait) {
		_ = waitOriginalFor(5 * time.Second)
	} else if e = waitOriginal(); e != nil {
		return e
	}
	return do("nft", "destroy", "table", "inet", "lrk")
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
func (r runtime) Verify() error {
	p, ok, e := live()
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
		if e = lanLink(p); e != nil {
			return e
		}
		if e = checkGuard(p); e != nil {
			return e
		}
		if e = link(p); e != nil {
			return verifyPPPoEOfflineState(p, e, do("systemctl", "is-enabled", "--quiet", pppoeService) == nil, textFile("/proc/sys/net/ipv4/ip_forward"), active(dnsService), active(daeService))
		}
	} else {
		if e = link(p); e != nil {
			return e
		}
		if e = checkGuard(p); e != nil {
			return e
		}
	}
	want := "1"
	if p.LinkOnly {
		want = "0"
	}
	if textFile("/proc/sys/net/ipv4/ip_forward") != want || active(dnsService) == p.LinkOnly {
		return errors.New("forwarding/DNS state mismatch")
	}
	return p.verifyProxy(active(daeService))
}

func (p Plan) verifyProxy(running bool) error {
	if (p.Proxy != nil || p.CustomDAE != "") != running {
		return errors.New("DAE service state does not match proxy configuration")
	}
	return nil
}
