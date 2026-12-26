package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"linux-router-kit/internal/nettxn"
)

const dhcp6cService = "linux-router-kit-dhcp6c.service"

var (
	dhcp6cConfigPath = "/run/linux-router-kit-dhcp6c.conf"
	dhcp6cHookPath   = "/usr/lib/linux-router-kit/dhcp6c-hook"
	ipv6StatePath    = "/run/linux-router-kit-ipv6-state.json"
	dhcpcdBinary     = "/usr/sbin/dhcpcd"

	dhcpcdBinaryCheck = checkDHCP6CBinaryImpl
	dhcpcdLookPath    = exec.LookPath

	dhcp6cRun             = run
	dhcp6cDo              = do
	dhcp6cActive          = active
	dhcp6cGuardCheck      = checkGuard
	dhcp6cDecode          = decode
	dhcp6cLivePlan        = live
	dhcp6cNow             = time.Now
	dhcp6cIfaceIPv6Addrs  = readIfaceIPv6AddrsImpl
	dhcp6cIfaceIPv6Prefix = readIfaceIPv6PrefixesImpl
)

type ipv6Status struct {
	Enabled        bool     `json:"enabled"`
	WANMode        string   `json:"wan_mode,omitempty"`
	LANMode        string   `json:"lan_mode,omitempty"`
	WANAddresses   []string `json:"wan_addresses,omitempty"`
	WANGateway     string   `json:"wan_gateway,omitempty"`
	WANDNS         []string `json:"wan_dns,omitempty"`
	PDPrefix       string   `json:"pd_prefix,omitempty"`
	PDLength       int      `json:"pd_length,omitempty"`
	PDPreferredLft int      `json:"pd_preferred_lft,omitempty"`
	PDValidLft     int      `json:"pd_valid_lft,omitempty"`
	LANPrefixes    []string `json:"lan_prefixes,omitempty"`
	NoPDWarning    bool     `json:"no_pd_warning"`
	DHCP6CActive   bool     `json:"dhcp6c_active"`
	LastEvent      string   `json:"last_event,omitempty"`
	UpdatedAt      string   `json:"updated_at,omitempty"`
}

type ipv6RuntimeState struct {
	Interface      string   `json:"interface,omitempty"`
	WANAddresses   []string `json:"wan_addresses,omitempty"`
	WANGateway     string   `json:"wan_gateway,omitempty"`
	WANDNS         []string `json:"wan_dns,omitempty"`
	PDPrefix       string   `json:"pd_prefix,omitempty"`
	PDLength       int      `json:"pd_length,omitempty"`
	PDPreferredLft int      `json:"pd_preferred_lft,omitempty"`
	PDValidLft     int      `json:"pd_valid_lft,omitempty"`
	LANPrefixes    []string `json:"lan_prefixes,omitempty"`
	NoPDWarning    bool     `json:"no_pd_warning"`
	LastEvent      string   `json:"last_event,omitempty"`
	UpdatedAt      string   `json:"updated_at,omitempty"`
}

func dhcp6cNeeded(p Plan) bool {
	return !p.LinkOnly && p.Config.IPv6Enabled() && p.Config.IPv6.WAN.EffectiveMode(p.Config.WAN.Mode) == "auto"
}

func checkDHCP6CBinaryImpl() error {
	if dhcpcdBinary != "" {
		if info, err := os.Stat(dhcpcdBinary); err == nil && !info.IsDir() && info.Mode().Perm()&0111 != 0 {
			return nil
		}
	}
	if dhcpcdLookPath != nil {
		if p, err := dhcpcdLookPath("dhcpcd"); err == nil {
			if info, statErr := os.Stat(p); statErr == nil && !info.IsDir() && info.Mode().Perm()&0111 != 0 {
				return nil
			}
		}
	}
	return errors.New("dhcpcd binary not installed (install package dhcpcd-base)")
}

func renderDHCP6CConfig(p Plan) string {
	wan := p.wanL3()
	lanActive := p.Config.LANIPv6Active()
	lan := ""
	if lanActive && len(p.Config.LAN.Interfaces) > 0 {
		lan = p.lan()
	}

	var b strings.Builder
	b.WriteString("# Managed by linux-router-kit\n")
	b.WriteString("duid\n")
	b.WriteString("persistent\n")
	b.WriteString("option rapid_commit\n")
	b.WriteString("ipv6only\n")
	b.WriteString("noipv4\n")
	b.WriteString("noarp\n")
	b.WriteString("noipv4ll\n")
	b.WriteString("nohook resolv.conf,hostname,ntp.conf,timezone,wpa_supplicant,lookup-hostname\n")
	fmt.Fprintf(&b, "script %s\n", dhcp6cHookPath)
	if lanActive && lan != "" {
		fmt.Fprintf(&b, "allowinterfaces %s %s\n\n", wan, lan)
	} else {
		fmt.Fprintf(&b, "allowinterfaces %s\n\n", wan)
	}

	if lanActive && lan != "" {
		fmt.Fprintf(&b, "interface %s\n", lan)
		b.WriteString("  noipv6rs\n\n")
	}

	fmt.Fprintf(&b, "interface %s\n", wan)
	b.WriteString("  ipv6rs\n")
	b.WriteString("  iaid 1\n")
	b.WriteString("  ia_na 1\n")
	if lanActive && lan != "" && p.Config.IPv6 != nil && p.Config.IPv6.WAN.EffectiveRequestPD() {
		hintLen := p.Config.IPv6.WAN.EffectivePDHintLength()
		fmt.Fprintf(&b, "  ia_pd 1/::/%d %s/0/64\n", hintLen, lan)
	}
	return b.String()
}

func startDHCP6C(p Plan) error {
	if !dhcp6cNeeded(p) {
		return stopDHCP6C()
	}
	if err := dhcpcdBinaryCheck(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dhcp6cConfigPath), 0755); err != nil {
		return err
	}
	cfg := renderDHCP6CConfig(p)
	prevCfg, prevErr := os.ReadFile(dhcp6cConfigPath)
	if err := private(dhcp6cConfigPath, []byte(cfg)); err != nil {
		return err
	}
	if err := os.Chmod(dhcp6cConfigPath, 0600); err != nil {
		return err
	}
	// Avoid unnecessary restarts when the config is unchanged and dhcp6c is already running.
	if prevErr == nil && string(prevCfg) == cfg && dhcp6cActive(dhcp6cService) {
		return nil
	}
	return dhcp6cDo("systemctl", "restart", dhcp6cService)
}

func stopDHCP6C() error {
	var errs []error
	if stateOut, err := dhcp6cRun("", "systemctl", "is-active", dhcp6cService); err == nil || stateOut == "activating" || stateOut == "reloading" {
		if err := dhcp6cDo("systemctl", "stop", dhcp6cService); err != nil {
			errs = append(errs, err)
		}
	}
	if dhcp6cDo("systemctl", "is-failed", "--quiet", dhcp6cService) == nil {
		_ = dhcp6cDo("systemctl", "reset-failed", dhcp6cService)
	}
	for _, path := range []string{dhcp6cConfigPath, ipv6StatePath} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func runDHCP6CPreflight() error {
	wanHint := readManagedWANHint()
	jData, err := os.ReadFile(journalPath())
	if os.IsNotExist(err) {
		if !hasManagedArtifacts() {
			return errors.New("router not configured for DHCPv6")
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
		if dhcp6cNow().After(j.Pending.Deadline) {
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
		return errors.New("router not configured for DHCPv6")
	}
	if j.Pending == nil {
		if cur, hasCur := j.Current[nettxn.Managed]; !hasCur || f.Mode != cur.Mode || !bytes.Equal(f.Data, cur.Data) {
			return failClosedLockdown("managed netplan differs from committed journal", wanHint)
		}
	}
	p, err := dhcp6cDecode(f)
	if err != nil {
		return failClosedLockdown("managed configuration validation failed: "+err.Error(), wanHint)
	}
	wanHint = p.Config.WAN.Interface
	if !dhcp6cNeeded(p) {
		return errors.New("router is not configured for managed DHCPv6")
	}
	if err := dhcp6cGuardCheck(p); err != nil {
		return failClosedLockdown("firewall guard check failed before DHCPv6 start: "+err.Error(), wanHint)
	}
	return nil
}

func loadIPv6RuntimeState() ipv6RuntimeState {
	data, err := os.ReadFile(ipv6StatePath)
	if err != nil {
		return ipv6RuntimeState{}
	}
	var st ipv6RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return ipv6RuntimeState{}
	}
	return st
}

func saveIPv6RuntimeState(st ipv6RuntimeState) error {
	if err := os.MkdirAll(filepath.Dir(ipv6StatePath), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := private(ipv6StatePath, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(ipv6StatePath, 0644)
}

func collectLANIPv6Prefixes(p Plan, hasPlan bool, st ipv6RuntimeState) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	add := func(raw string) {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
			return
		}
		pfx = pfx.Masked()
		if !seen[pfx] {
			seen[pfx] = true
			out = append(out, pfx)
		}
	}
	if hasPlan && p.Config.IPv6 != nil {
		if p.Config.IPv6.LAN.StaticPrefix != "" {
			add(p.Config.IPv6.LAN.StaticPrefix)
		}
		if p.Config.IPv6.LAN.ULAEnabled && p.Config.IPv6.LAN.ULAPrefix != "" {
			add(p.Config.IPv6.LAN.ULAPrefix)
		}
	}
	if st.PDPrefix != "" {
		add(st.PDPrefix)
	}
	for _, lp := range st.LANPrefixes {
		add(lp)
	}
	return out
}

func filterUpstreamIPv6DNS(raw []string, lanPrefixes []netip.Prefix) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		for _, tok := range strings.Fields(item) {
			if host, _, hasHash := strings.Cut(tok, "#"); hasHash {
				tok = host
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(tok))
			if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
				continue
			}
			if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
				addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
				continue
			}
			inLAN := false
			for _, pfx := range lanPrefixes {
				if pfx.Contains(addr) {
					inLAN = true
					break
				}
			}
			if inLAN {
				continue
			}
			s := addr.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func filterUpstreamIPv4DNS(raw []string, lanPrefix netip.Prefix) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		for _, tok := range strings.Fields(item) {
			if host, _, hasHash := strings.Cut(tok, "#"); hasHash {
				tok = host
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(tok))
			if err != nil || !addr.Is4() {
				continue
			}
			if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
				addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
				continue
			}
			if lanPrefix.IsValid() && lanPrefix.Contains(addr) {
				continue
			}
			s := addr.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func parseResolvectlDNS(out string) (v4 []string, v6 []string) {
	_, servers, ok := strings.Cut(out, ": ")
	if !ok {
		_, servers, _ = strings.Cut(out, ":")
	}
	seen4 := map[string]bool{}
	seen6 := map[string]bool{}
	for _, tok := range strings.Fields(servers) {
		if host, _, hasHash := strings.Cut(tok, "#"); hasHash {
			tok = host
		}
		addr, err := netip.ParseAddr(tok)
		if err != nil {
			continue
		}
		if addr.Is4() {
			s := addr.String()
			if !seen4[s] {
				seen4[s] = true
				v4 = append(v4, s)
			}
		} else if addr.Is6() && !addr.Is4In6() && addr.Zone() == "" {
			s := addr.String()
			if !seen6[s] {
				seen6[s] = true
				v6 = append(v6, s)
			}
		}
	}
	return v4, v6
}

func mergeResolvectlDNS(iface, family string, servers []string) error {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return errors.New("interface is required")
	}
	if family != "v4" && family != "v6" {
		return fmt.Errorf("unsupported DNS family %q (expected v4 or v6)", family)
	}

	curOut, _ := dhcp6cRun("", "resolvectl", "dns", iface)
	curV4, curV6 := parseResolvectlDNS(curOut)

	p, owned, err := dhcp6cLivePlan()
	hasPlan := err == nil && owned
	st := loadIPv6RuntimeState()

	var merged []string
	switch family {
	case "v4":
		var lanV4 netip.Prefix
		if hasPlan && p.Config.LAN.AddressCIDR != "" {
			if pfx, parseErr := netip.ParsePrefix(p.Config.LAN.AddressCIDR); parseErr == nil && pfx.Addr().Is4() {
				lanV4 = pfx.Masked()
			}
		}
		nextV4 := filterUpstreamIPv4DNS(servers, lanV4)
		merged = append(merged, nextV4...)
		merged = append(merged, curV6...)
	case "v6":
		lanV6 := collectLANIPv6Prefixes(p, hasPlan, st)
		nextV6 := filterUpstreamIPv6DNS(servers, lanV6)
		merged = append(merged, curV4...)
		merged = append(merged, nextV6...)
	}

	if len(merged) == 0 {
		if (family == "v4" && len(curV4) > 0) || (family == "v6" && len(curV6) > 0) {
			return dhcp6cDo("resolvectl", "dns", iface, "")
		}
		return nil
	}
	args := append([]string{"dns", iface}, merged...)
	return dhcp6cDo("resolvectl", args...)
}

func parseIPv6AddrOrCIDR(raw string) (addr netip.Addr, formatted string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, "", false
	}
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		a := pfx.Addr()
		if !a.Is6() || a.Is4In6() || a.Zone() != "" ||
			a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
			a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
			return netip.Addr{}, "", false
		}
		return a, pfx.String(), true
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" ||
		a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return netip.Addr{}, "", false
	}
	return a, a.String(), true
}

func parseIPv6Gateway(raw string) string {
	for _, tok := range strings.Fields(raw) {
		if i := strings.IndexByte(tok, '%'); i >= 0 {
			tok = tok[:i]
		}
		a, err := netip.ParseAddr(strings.TrimSpace(tok))
		if err != nil || !a.Is6() || a.Is4In6() {
			continue
		}
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			continue
		}
		return a.String()
	}
	return ""
}

func parseIPv6PrefixWithLen(rawPrefix, rawLen string) (string, int, bool) {
	rawPrefix = strings.TrimSpace(rawPrefix)
	if rawPrefix == "" {
		return "", 0, false
	}
	if pfx, err := netip.ParsePrefix(rawPrefix); err == nil {
		a := pfx.Addr()
		if !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			return "", 0, false
		}
		masked := pfx.Masked()
		return masked.String(), masked.Bits(), true
	}
	a, err := netip.ParseAddr(rawPrefix)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return "", 0, false
	}
	bits, err := strconv.Atoi(strings.TrimSpace(rawLen))
	if err != nil || bits < 1 || bits > 128 {
		return a.String(), 0, true
	}
	pfx := netip.PrefixFrom(a, bits).Masked()
	return pfx.String(), pfx.Bits(), true
}

func mergeIPv6Addresses(existing, incoming []string) []string {
	byAddr := map[netip.Addr]string{}
	var order []netip.Addr
	add := func(raw string) {
		a, text, ok := parseIPv6AddrOrCIDR(raw)
		if !ok {
			return
		}
		prev, exists := byAddr[a]
		if !exists {
			byAddr[a] = text
			order = append(order, a)
			return
		}
		// Prefer CIDR notation over bare address for the same IP.
		if !strings.Contains(prev, "/") && strings.Contains(text, "/") {
			byAddr[a] = text
		}
	}
	for _, s := range existing {
		add(s)
	}
	for _, s := range incoming {
		add(s)
	}
	if len(order) == 0 {
		return nil
	}
	out := make([]string, 0, len(order))
	for _, a := range order {
		out = append(out, byAddr[a])
	}
	return out
}

func mergeStringsUnique(groups ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, g := range groups {
		for _, s := range g {
			s = strings.TrimSpace(s)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func parseNonNegativeInt(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	if v < 0 {
		v = 0
	}
	return v, true
}

func collectIANAAddresses(getenv func(string) string, environ []string) []string {
	var keys []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "new_dhcp6_ia_na") && strings.Contains(k, "_ia_addr") {
			// Skip lifetime/meta suffixes like _pltime/_vltime
			suffix := k[strings.LastIndex(k, "_ia_addr")+len("_ia_addr"):]
			if suffix != "" && !strings.Contains(suffix, "_") {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	var raw []string
	for _, k := range keys {
		raw = append(raw, strings.Fields(getenv(k))...)
	}
	if v := getenv("new_ip6_address"); v != "" {
		raw = append(raw, strings.Fields(v)...)
	}
	return mergeIPv6Addresses(nil, raw)
}

func runDHCP6CHook() error {
	return runDHCP6CHookWithEnv(os.Getenv, os.Environ())
}

func runDHCP6CHookWithEnv(getenv func(string) string, environ []string) error {
	reason := strings.TrimSpace(getenv("reason"))
	iface := strings.TrimSpace(getenv("interface"))
	if reason == "" {
		return nil
	}

	p, owned, planErr := dhcp6cLivePlan()
	hasPlan := planErr == nil && owned

	st := loadIPv6RuntimeState()
	prevPDPrefix := st.PDPrefix

	wanIf := ""
	lanIf := ""
	if hasPlan {
		wanIf = p.wanL3()
		if len(p.Config.LAN.Interfaces) > 0 {
			lanIf = p.lan()
		}
	}
	if wanIf == "" {
		if st.Interface != "" {
			wanIf = st.Interface
		} else if reason != "DELEGATED6" {
			wanIf = iface
		}
	}

	isLANEvent := reason == "DELEGATED6" || (lanIf != "" && iface == lanIf)
	pdExpected := hasPlan && !p.LinkOnly && p.Config.IPv6Enabled() &&
		p.Config.IPv6.WAN.EffectiveMode(p.Config.WAN.Mode) == "auto" &&
		p.Config.IPv6.WAN.EffectiveRequestPD() &&
		p.Config.LANIPv6Active()

	extractPD := func() bool {
		rawPfx := getenv("new_dhcp6_ia_pd1_prefix1")
		rawLen := getenv("new_dhcp6_ia_pd1_prefix1_length")
		if pfx, bits, ok := parseIPv6PrefixWithLen(rawPfx, rawLen); ok {
			st.PDPrefix = pfx
			st.PDLength = bits
			if v, ok := parseNonNegativeInt(getenv("new_dhcp6_ia_pd1_prefix1_pltime")); ok {
				st.PDPreferredLft = v
			}
			if v, ok := parseNonNegativeInt(getenv("new_dhcp6_ia_pd1_prefix1_vltime")); ok {
				st.PDValidLft = v
			}
			return true
		}
		return false
	}

	extractDNS := func() []string {
		out := []string{
			getenv("new_dhcp6_name_servers"),
			getenv("new_rdnss"),
			getenv("ra1_rdnss"),
		}
		var ndKeys []string
		for _, kv := range environ {
			k, _, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			// dhcpcd 10.x emits RDNSS servers as nd<N>_rdnss<M>_servers.
			if strings.HasPrefix(k, "nd") && strings.Contains(k, "_rdnss") && strings.HasSuffix(k, "_servers") {
				ndKeys = append(ndKeys, k)
			}
		}
		sort.Strings(ndKeys)
		for _, k := range ndKeys {
			out = append(out, getenv(k))
		}
		return out
	}

	var dnsToSync []string
	syncDNS := false
	clearDNS := false

	switch reason {
	case "ROUTERADVERT":
		if !isLANEvent {
			if iface != "" {
				st.Interface = iface
			}
			if gw := parseIPv6Gateway(getenv("nd1_from")); gw != "" {
				st.WANGateway = gw
			} else if gw := parseIPv6Gateway(getenv("ra1_addr")); gw != "" {
				st.WANGateway = gw
			} else if gw := parseIPv6Gateway(getenv("new_routers")); gw != "" {
				st.WANGateway = gw
			}
			if addrs := mergeIPv6Addresses(nil, strings.Fields(getenv("new_ip6_address"))); len(addrs) > 0 {
				st.WANAddresses = mergeIPv6Addresses(st.WANAddresses, addrs)
			}
			rawDNS := extractDNS()
			lanV6 := collectLANIPv6Prefixes(p, hasPlan, st)
			if filtered := filterUpstreamIPv6DNS(rawDNS, lanV6); len(filtered) > 0 {
				st.WANDNS = filtered
				dnsToSync = filtered
				syncDNS = true
			}
		}

	case "BOUND6", "RENEW6", "REBIND6", "REBOOT6", "INFORM6":
		if !isLANEvent {
			if iface != "" {
				st.Interface = iface
			}
			if addrs := collectIANAAddresses(getenv, environ); len(addrs) > 0 {
				st.WANAddresses = addrs
			}
			if gw := parseIPv6Gateway(getenv("nd1_from")); gw != "" {
				st.WANGateway = gw
			} else if gw := parseIPv6Gateway(getenv("ra1_addr")); gw != "" {
				st.WANGateway = gw
			} else if gw := parseIPv6Gateway(getenv("new_routers")); gw != "" {
				st.WANGateway = gw
			}
			if extractPD() {
				st.NoPDWarning = false
			} else if pdExpected && reason != "INFORM6" {
				st.PDPrefix = ""
				st.PDLength = 0
				st.PDPreferredLft = 0
				st.PDValidLft = 0
				st.LANPrefixes = nil
			}
			rawDNS := extractDNS()
			lanV6 := collectLANIPv6Prefixes(p, hasPlan, st)
			if filtered := filterUpstreamIPv6DNS(rawDNS, lanV6); len(filtered) > 0 {
				st.WANDNS = filtered
				dnsToSync = filtered
				syncDNS = true
			} else if (reason == "RENEW6" || reason == "REBIND6") && strings.TrimSpace(getenv("old_dhcp6_name_servers")) != "" {
				st.WANDNS = nil
				clearDNS = true
			}
		}

	case "DELEGATED6":
		hasExplicitPD := extractPD()
		var delegatedLAN []string
		for _, envKey := range []string{"new_delegated_dhcp6_prefix", "new_ip6_prefix", "new_ip6_address"} {
			for _, tok := range strings.Fields(getenv(envKey)) {
				if pfx, err := netip.ParsePrefix(tok); err == nil && pfx.Addr().Is6() && !pfx.Addr().Is4In6() && !pfx.Addr().IsLinkLocalUnicast() {
					delegatedLAN = append(delegatedLAN, pfx.Masked().String())
					if !hasExplicitPD && st.PDPrefix == "" {
						st.PDPrefix = pfx.Masked().String()
						st.PDLength = pfx.Masked().Bits()
					}
				}
			}
		}
		if len(delegatedLAN) == 0 && st.PDPrefix != "" {
			if pfx, err := netip.ParsePrefix(st.PDPrefix); err == nil && pfx.Bits() <= 64 {
				delegatedLAN = append(delegatedLAN, netip.PrefixFrom(pfx.Masked().Addr(), 64).String())
			} else {
				delegatedLAN = append(delegatedLAN, st.PDPrefix)
			}
		}
		if len(delegatedLAN) > 0 {
			st.LANPrefixes = mergeStringsUnique(delegatedLAN)
		}
		if st.PDPrefix != "" || len(st.LANPrefixes) > 0 {
			st.NoPDWarning = false
		}

	case "EXPIRE6", "RELEASE6", "STOP6", "STOP", "STOPPED", "NOCARRIER", "DEPARTED", "FAIL":
		if isLANEvent {
			st.PDPrefix = ""
			st.PDLength = 0
			st.PDPreferredLft = 0
			st.PDValidLft = 0
			st.LANPrefixes = nil
		} else {
			st.WANAddresses = nil
			st.WANGateway = ""
			st.WANDNS = nil
			st.PDPrefix = ""
			st.PDLength = 0
			st.PDPreferredLft = 0
			st.PDValidLft = 0
			st.LANPrefixes = nil
			st.NoPDWarning = false
			clearDNS = true
		}

	case "PREINIT", "CARRIER":
		if !isLANEvent && iface != "" {
			st.Interface = iface
		}
	}

	// Compute no_pd_warning consistently after applying the event.
	if pdExpected {
		if st.PDPrefix != "" {
			st.NoPDWarning = false
		} else if len(st.WANAddresses) > 0 || st.WANGateway != "" {
			st.NoPDWarning = true
		}
	} else {
		st.NoPDWarning = false
	}

	st.LastEvent = reason
	st.UpdatedAt = dhcp6cNow().UTC().Format(time.RFC3339)

	if err := saveIPv6RuntimeState(st); err != nil {
		return err
	}

	if wanIf != "" {
		if syncDNS {
			_ = mergeResolvectlDNS(wanIf, "v6", dnsToSync)
			if wanIf == pppoeInterface {
				_ = dhcp6cDo("resolvectl", "domain", wanIf, "~.")
			}
		} else if clearDNS {
			_ = mergeResolvectlDNS(wanIf, "v6", nil)
		}
	}

	shouldNotify := reason == "DELEGATED6" || reason == "EXPIRE6" || reason == "STOP6" || reason == "STOPPED" || prevPDPrefix != st.PDPrefix
	if shouldNotify {
		_ = dhcp6cDo("systemctl", "kill", "-s", "HUP", daemonService)
	}
	return nil
}

func readIfaceIPv6AddrsImpl(ifName string) []string {
	dev, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if _, formatted, ok := parseIPv6AddrOrCIDR(a.String()); ok {
			out = append(out, formatted)
		}
	}
	return out
}

func readIfaceIPv6PrefixesImpl(ifName string) []string {
	dev, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		pfx, err := netip.ParsePrefix(a.String())
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || pfx.Addr().Zone() != "" {
			continue
		}
		if pfx.Addr().IsUnspecified() || pfx.Addr().IsLoopback() || pfx.Addr().IsMulticast() || pfx.Addr().IsLinkLocalUnicast() {
			continue
		}
		s := pfx.Masked().String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func readIPv6Status(p Plan) ipv6Status {
	if !p.Config.IPv6Enabled() {
		return ipv6Status{
			Enabled:      false,
			DHCP6CActive: dhcp6cActive(dhcp6cService),
		}
	}

	wanMode := p.Config.IPv6.WAN.EffectiveMode(p.Config.WAN.Mode)
	lanMode := p.Config.IPv6.LAN.EffectiveMode()
	st := ipv6Status{
		Enabled:      true,
		WANMode:      wanMode,
		LANMode:      lanMode,
		DHCP6CActive: dhcp6cActive(dhcp6cService),
	}

	rt := loadIPv6RuntimeState()
	st.WANAddresses = append([]string(nil), rt.WANAddresses...)
	st.WANGateway = rt.WANGateway
	st.WANDNS = append([]string(nil), rt.WANDNS...)
	st.PDPrefix = rt.PDPrefix
	st.PDLength = rt.PDLength
	st.PDPreferredLft = rt.PDPreferredLft
	st.PDValidLft = rt.PDValidLft
	st.LANPrefixes = append([]string(nil), rt.LANPrefixes...)
	st.NoPDWarning = rt.NoPDWarning
	st.LastEvent = rt.LastEvent
	st.UpdatedAt = rt.UpdatedAt

	switch wanMode {
	case "static":
		if len(st.WANAddresses) == 0 && p.Config.IPv6.WAN.AddressCIDR != "" {
			st.WANAddresses = []string{p.Config.IPv6.WAN.AddressCIDR}
		}
		if st.WANGateway == "" && p.Config.IPv6.WAN.Gateway != "" {
			st.WANGateway = p.Config.IPv6.WAN.Gateway
		}
		if len(st.WANDNS) == 0 && len(p.Config.IPv6.WAN.DNS) > 0 {
			st.WANDNS = append([]string(nil), p.Config.IPv6.WAN.DNS...)
		}
	case "auto":
		wanIf := p.wanL3()
		if len(st.WANAddresses) == 0 && wanIf != "" {
			st.WANAddresses = dhcp6cIfaceIPv6Addrs(wanIf)
		}
		if len(st.WANDNS) == 0 && wanIf != "" {
			if out, err := dhcp6cRun("", "resolvectl", "dns", wanIf); err == nil {
				_, v6 := parseResolvectlDNS(out)
				st.WANDNS = v6
			}
		}
	}

	if p.Config.LANIPv6Active() {
		var configured []string
		if p.Config.IPv6.LAN.StaticPrefix != "" {
			configured = append(configured, p.Config.IPv6.LAN.StaticPrefix)
		}
		if p.Config.IPv6.LAN.ULAEnabled && p.Config.IPv6.LAN.ULAPrefix != "" {
			configured = append(configured, p.Config.IPv6.LAN.ULAPrefix)
		}
		var liveLAN []string
		if len(p.Config.LAN.Interfaces) > 0 {
			liveLAN = dhcp6cIfaceIPv6Prefix(p.lan())
		}
		st.LANPrefixes = mergeStringsUnique(st.LANPrefixes, liveLAN, configured)
	} else {
		st.LANPrefixes = nil
	}

	pdExpected := !p.LinkOnly && wanMode == "auto" && p.Config.IPv6.WAN.EffectiveRequestPD() && p.Config.LANIPv6Active()
	if !pdExpected || st.PDPrefix != "" {
		st.NoPDWarning = false
	} else {
		hasWANIPv6 := len(st.WANAddresses) > 0 || st.WANGateway != ""
		st.NoPDWarning = st.NoPDWarning || hasWANIPv6
	}

	return st
}

func dhcp6cCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("dhcp6c preflight|hook|status|merge-dns")
	}
	switch args[1] {
	case "preflight":
		return runDHCP6CPreflight()
	case "hook":
		return runDHCP6CHook()
	case "status":
		p, _, err := dhcp6cLivePlan()
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(readIPv6Status(p))
	case "merge-dns":
		if len(args) < 4 {
			return errors.New("dhcp6c merge-dns <iface> <v4|v6> [dns...]")
		}
		var servers []string
		for _, a := range args[4:] {
			servers = append(servers, strings.Fields(a)...)
		}
		return mergeResolvectlDNS(args[2], args[3], servers)
	default:
		return errors.New("dhcp6c preflight|hook|status|merge-dns")
	}
}
