// Package configgen renders candidate Core, DAE, and MITM artifacts
// unidirectionally from a consistent configdb.Snapshot without host side effects.
package configgen

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/router"
)

const (
	DefaultRuntimeDir    = "/run/linux-router-kit"
	DefaultDAEConfigPath = "/etc/dae/config.dae"
	MITMNodeName         = "mitm_local"
)

// MITMDescriptor matches the versioned JSON output of `lrk-mitm describe`.
type MITMDescriptor struct {
	SchemaVersion     int      `json:"schema_version"`
	ModuleNames       []string `json:"module_names"`
	ExactDomains      []string `json:"exact_domains"`
	WildcardSuffixes  []string `json:"wildcard_suffixes"`
	ExcludedDomains   []string `json:"excluded_domains"`
	SkippedWildcards  []string `json:"skipped_wildcards"`
	DNSRejectDomains  []string `json:"dns_reject_domains"`
	DNSRejectSuffixes []string `json:"dns_reject_suffixes"`
	DNSRejectKeywords []string `json:"dns_reject_keywords"`
	ScriptPaths       []string `json:"script_paths"`
	UnsupportedItems  []string `json:"unsupported_items"`
}

// CandidateFile represents one generated file in memory with its target path, mode, and digest.
type CandidateFile struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"`
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
}

// CoreArtifacts holds generated Netplan, nftables, and dnsmasq candidate outputs.
type CoreArtifacts struct {
	NetplanYAML   string            `json:"netplan_yaml"`
	NFTablesRules string            `json:"nftables_rules"`
	DNSMasqConf   string            `json:"dnsmasq_conf"`
	Digests       map[string]string `json:"digests"`
	Warnings      []string          `json:"warnings,omitempty"`
}

// MITMArtifacts holds generated mitm.toml and materialized module/script files.
type MITMArtifacts struct {
	Enabled    bool            `json:"enabled"`
	ModulesDir string          `json:"modules_dir"`
	TOML       string          `json:"toml"`
	Files      []CandidateFile `json:"files"`
	Descriptor MITMDescriptor  `json:"descriptor"`
	Warnings   []string        `json:"warnings,omitempty"`
}

// DAEArtifacts holds the generated DAE config text and derivation summary.
type DAEArtifacts struct {
	Mode            string   `json:"mode"`
	TargetPath      string   `json:"target_path,omitempty"`
	ConfigText      string   `json:"config_text,omitempty"`
	SHA256          string   `json:"sha256,omitempty"`
	RuleCount       int      `json:"rule_count"`
	MITMRoutingCnt  int      `json:"mitm_routing_count"`
	MITMDNSCnt      int      `json:"mitm_dns_count"`
	SkippedWildcard []string `json:"skipped_wildcards,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

var (
	mitmSafeBaseRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	scriptPathRe   = regexp.MustCompile(`(?i)script-path\s*=\s*([^\s,]+)`)
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return slices.Compact(out)
}

func lanDev(c router.Config) string {
	if len(c.LAN.Interfaces) > 1 {
		return router.Bridge
	}
	if len(c.LAN.Interfaces) == 1 {
		return c.LAN.Interfaces[0]
	}
	return ""
}

func wanL3(c router.Config) string {
	if c.WAN.Mode == "pppoe" {
		return router.PPPoEInterface
	}
	return c.WAN.Interface
}

// GenerateCore renders pure Netplan YAML (without embedded JSON header),
// dnsmasq.conf, and nftables rules from a consistent Snapshot.
func GenerateCore(snap configdb.Snapshot, inv router.Inventory, homeDNSReady, daeActive bool) (CoreArtifacts, error) {
	if !snap.Network.Configured {
		return CoreArtifacts{}, errors.New("network configuration not initialized")
	}
	c := snap.Network.Router
	if len(c.LAN.Interfaces) == 0 {
		return CoreArtifacts{}, errors.New("LAN interfaces required")
	}
	if len(inv.Interfaces) == 0 {
		for n, mac := range c.ExpectedMAC {
			inv.Interfaces = append(inv.Interfaces, router.Interface{Name: n, MAC: mac, Ownership: "managed"})
		}
	}
	netplanBytes, err := router.NetplanCandidate(c, inv)
	if err != nil {
		return CoreArtifacts{}, err
	}
	netplanYAML := string(netplanBytes)
	nftRules := renderCoreNFTables(snap, daeActive)
	dnsConf := renderCoreDNSMasq(snap, homeDNSReady)

	return CoreArtifacts{
		NetplanYAML:   netplanYAML,
		NFTablesRules: nftRules,
		DNSMasqConf:   dnsConf,
		Digests: map[string]string{
			"netplan": sha256Hex(netplanYAML),
			"nft":     sha256Hex(nftRules),
			"dnsmasq": sha256Hex(dnsConf),
		},
	}, nil
}

func forwardProtos(proto string) []string {
	if proto == "both" {
		return []string{"tcp", "udp"}
	}
	if proto == "tcp" || proto == "udp" {
		return []string{proto}
	}
	return nil
}

func renderCoreDNSMasq(snap configdb.Snapshot, homeDNSReady bool) string {
	c := snap.Network.Router
	l := c.LAN
	lan := lanDev(c)
	ip := netip.MustParsePrefix(l.AddressCIDR).Addr()

	var b strings.Builder
	fmt.Fprintf(&b, "interface=%s\nexcept-interface=lo\nbind-dynamic\nno-hosts\ndomain-needed\nbogus-priv\n", lan)
	switch snap.DAE.Mode {
	case "builtin":
		b.WriteString("no-resolv\nserver=127.0.0.1#15353\n")
		for _, name := range snap.DNS.DirectDomains {
			fmt.Fprintf(&b, "server=/%s/%s\n", name, snap.DNS.DirectDNS)
		}
	case "managed_custom", "external":
		b.WriteString("no-resolv\ncache-size=0\nserver=127.0.0.1#15353\n")
	default:
		b.WriteString("resolv-file=/run/systemd/resolve/resolv.conf\n")
	}
	fmt.Fprintf(&b, "dhcp-range=%s,%s,12h\ndhcp-option=option:router,%s\ndhcp-option=option:dns-server,%s\ndhcp-leasefile=/var/lib/linux-router-kit/dnsmasq.leases\n",
		l.DHCPStart, l.DHCPEnd, ip, ip)
	for _, sl := range l.StaticLeases {
		mac := sl.MAC
		if parsed, err := net.ParseMAC(sl.MAC); err == nil {
			mac = parsed.String()
		}
		if sl.Name != "" {
			fmt.Fprintf(&b, "dhcp-host=%s,%s,%s\n", mac, sl.IP, sl.Name)
		} else {
			fmt.Fprintf(&b, "dhcp-host=%s,%s\n", mac, sl.IP)
		}
	}
	if !snap.Network.LinkOnly && c.LANIPv6Active() {
		fmt.Fprintf(&b, "enable-ra\ndhcp-range=::,constructor:%s,ra-stateless,ra-names,12h\ndhcp-option=option6:dns-server,[::]\nra-param=%s,10,600\n", lan, lan)
	}
	if homeDNSReady && snap.DNS.HomeDNSEnabled {
		b.WriteString("server=/home.arpa/local/127.0.0.1#5354\n")
	} else {
		b.WriteString("local=/home.arpa/local/\n")
	}
	return b.String()
}

func renderCoreNFTables(snap configdb.Snapshot, daeActive bool) string {
	c := snap.Network.Router
	w, l := wanL3(c), lanDev(c)
	ipv6Enabled := c.IPv6Enabled()
	lanIPv6Active := c.LANIPv6Active()
	prefix := netip.MustParsePrefix(c.LAN.AddressCIDR)
	subnet, ip := prefix.Masked(), prefix.Addr()
	linkOnly := snap.Network.LinkOnly

	var b strings.Builder
	b.WriteString("destroy table inet lrk\ntable inet lrk {\n")
	if !linkOnly {
		b.WriteString(" set client_up {\n  type ipv4_addr\n  size 1024\n  flags dynamic,timeout\n  timeout 7d\n }\n set client_down {\n  type ipv4_addr\n  size 1024\n  flags dynamic,timeout\n  timeout 7d\n }\n")
		if lanIPv6Active {
			b.WriteString(" set client_up6 {\n  type ipv6_addr\n  size 1024\n  flags dynamic,timeout\n  timeout 7d\n }\n set client_down6 {\n  type ipv6_addr\n  size 1024\n  flags dynamic,timeout\n  timeout 7d\n }\n")
		}
	}
	b.WriteString(" chain input {\n type filter hook input priority filter; policy drop;\n iifname \"lo\" accept\n")
	if !ipv6Enabled {
		b.WriteString(" meta nfproto ipv6 counter drop\n")
	}
	b.WriteString(" ct state invalid drop\n ct state established,related counter accept\n")
	if ipv6Enabled {
		b.WriteString(" icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter accept\n")
		if lanIPv6Active {
			fmt.Fprintf(&b, " iifname %q ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld2-listener-report } accept\n", l)
			fmt.Fprintf(&b, " iifname %q icmpv6 type echo-request accept\n", l)
		}
		wanV6Mode := c.IPv6.WAN.EffectiveMode(c.WAN.Mode)
		if wanV6Mode != "disabled" {
			fmt.Fprintf(&b, " iifname %q ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n", w)
		}
		if !linkOnly && wanV6Mode == "auto" {
			fmt.Fprintf(&b, " iifname %q ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n", w)
		}
		if !linkOnly && lanIPv6Active {
			fmt.Fprintf(&b, " iifname %q ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept\n", l)
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 accept\n", l)
		}
	}
	if c.WAN.Mode == "dhcp" {
		fmt.Fprintf(&b, " iifname %q udp sport 67 udp dport 68 accept\n", c.WAN.Interface)
	}
	fmt.Fprintf(&b, " iifname %q ip saddr %s ip protocol icmp accept\n", l, subnet)
	if !linkOnly {
		fmt.Fprintf(&b, " iifname %q udp sport 68 udp dport 67 accept\n iifname %q ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 accept\n", l, l, subnet, ip)
	}
	for _, svc := range c.LAN.Management {
		fmt.Fprintf(&b, " iifname %q ip saddr %s ip daddr %s %s dport %d counter accept\n", l, subnet, ip, svc.Protocol, svc.Port)
	}
	if !linkOnly && lanIPv6Active {
		for _, svc := range c.LAN.Management {
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv6 fib daddr type local meta l4proto %s th dport %d counter accept\n", l, svc.Protocol, svc.Port)
		}
	}
	if c.LAN.TailscaleManagement {
		b.WriteString(" iifname \"tailscale0\" ip saddr 100.64.0.0/10 ip protocol icmp accept\n")
		for _, svc := range c.LAN.Management {
			fmt.Fprintf(&b, " iifname \"tailscale0\" ip saddr 100.64.0.0/10 %s dport %d counter accept\n", svc.Protocol, svc.Port)
		}
		if lanIPv6Active {
			b.WriteString(" iifname \"tailscale0\" ip6 saddr fd7a:115c:a1e0::/48 icmpv6 type echo-request accept\n")
			for _, svc := range c.LAN.Management {
				fmt.Fprintf(&b, " iifname \"tailscale0\" ip6 saddr fd7a:115c:a1e0::/48 %s dport %d counter accept\n", svc.Protocol, svc.Port)
			}
		}
	}
	tsEnabled := c.Tailscale != nil && c.Tailscale.Enabled
	if !linkOnly && tsEnabled && c.Tailscale.AllowWANDirect {
		fmt.Fprintf(&b, " iifname %q udp dport 41641 counter accept\n", w)
	}
	b.WriteString(" counter drop\n }\n chain forward {\n type filter hook forward priority filter; policy drop;\n")
	if !lanIPv6Active {
		b.WriteString(" meta nfproto ipv6 counter drop\n")
	}
	b.WriteString(" ct state invalid drop\n")
	if !linkOnly && c.WAN.Mode == "pppoe" {
		mss := int(c.WAN.EffectiveMTU()) - 40
		if !ipv6Enabled {
			fmt.Fprintf(&b, " oifname %q tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter\n", w, mss, mss)
			fmt.Fprintf(&b, " iifname %q tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter\n", w, mss, mss)
		} else {
			fmt.Fprintf(&b, " oifname %q meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter\n", w, mss, mss)
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter\n", w, mss, mss)
			if lanIPv6Active {
				mss6 := int(c.WAN.EffectiveMTU()) - 60
				fmt.Fprintf(&b, " oifname %q meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter\n", w, mss6, mss6)
				fmt.Fprintf(&b, " iifname %q meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter\n", w, mss6, mss6)
			}
		}
	}
	switch snap.DAE.Mode {
	case "builtin":
		allowed := append([]string{}, snap.DAE.ProxyDirect...)
		if snap.DAE.ProxyAllowFallback {
			allowed = append(allowed, snap.DAE.ProxyOrdinary...)
		}
		if len(allowed) == 0 {
			fmt.Fprintf(&b, " iifname %q oifname %q counter drop\n iifname %q meta l4proto {tcp, udp} th dport 53 counter drop\n", l, w, l)
		} else {
			fmt.Fprintf(&b, " iifname %q oifname %q ip daddr != { %s } counter drop\n iifname %q meta l4proto {tcp, udp} th dport 53 counter drop\n", l, w, strings.Join(allowed, ", "), l)
		}
	case "managed_custom", "external":
		fmt.Fprintf(&b, " iifname %q meta l4proto {tcp, udp} th dport 53 counter drop\n", l)
		if !daeActive {
			fmt.Fprintf(&b, " iifname %q oifname %q counter drop comment \"lrk: custom_dae restricted\"\n", l, w)
		}
	}
	if !linkOnly {
		fmt.Fprintf(&b, " iifname %q oifname %q ip daddr %s ct state established,related counter accept\n iifname %q oifname %q ip saddr %s ip daddr != %s counter accept\n", w, l, subnet, l, w, subnet, subnet)
		for _, pf := range c.PortForwards {
			if pf.Disabled {
				continue
			}
			for _, proto := range forwardProtos(pf.Protocol) {
				fmt.Fprintf(&b, " iifname %q oifname %q ip daddr %s %s dport %d ct state new counter accept\n", w, l, pf.InternalIP, proto, pf.EffectiveInternalPort())
			}
		}
		for _, rt := range c.Routes {
			if rt.EffectiveScope() == "lan" {
				fmt.Fprintf(&b, " iifname %q oifname %q ip saddr %s ip daddr %s counter accept\n iifname %q oifname %q ip saddr %s ip daddr %s ct state established,related counter accept\n", l, l, subnet, rt.To, l, l, rt.To, subnet)
			}
		}
		if lanIPv6Active {
			fmt.Fprintf(&b, " iifname %q oifname %q ip6 saddr { fe80::/10, fc00::/7, ::1/128, ff00::/8 } counter drop\n", l, w)
			fmt.Fprintf(&b, " iifname %q oifname %q meta nfproto ipv6 counter accept\n", l, w)
			fmt.Fprintf(&b, " iifname %q oifname %q meta nfproto ipv6 ct state established,related counter accept\n", w, l)
			fmt.Fprintf(&b, " iifname %q oifname %q icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } ct state established,related counter accept\n", w, l)
			for _, rule := range c.IPv6Rules {
				if rule.Disabled {
					continue
				}
				target := netip.MustParseAddr(rule.Target).String()
				portExpr := fmt.Sprintf("%d", rule.Port)
				if rule.PortEnd != 0 && rule.PortEnd != rule.Port {
					portExpr = fmt.Sprintf("%d-%d", rule.Port, rule.PortEnd)
				}
				for _, proto := range forwardProtos(rule.Protocol) {
					if rule.EffectiveMatchMode() == "address" {
						fmt.Fprintf(&b, " iifname %q oifname %q ip6 daddr %s %s dport %s ct state new counter accept\n", w, l, target, proto, portExpr)
					} else {
						fmt.Fprintf(&b, " iifname %q oifname %q ip6 daddr != { fe80::/10, fc00::/7, ff00::/8 } ip6 daddr & ::ffff:ffff:ffff:ffff == %s %s dport %s ct state new counter accept\n", w, l, target, proto, portExpr)
					}
				}
			}
		}
	}
	b.WriteString(" counter drop\n }\n")
	if !linkOnly {
		hasPF := false
		for _, pf := range c.PortForwards {
			if !pf.Disabled {
				hasPF = true
				break
			}
		}
		if hasPF {
			b.WriteString(" chain prerouting_nat {\n type nat hook prerouting priority dstnat; policy accept;\n")
			for _, pf := range c.PortForwards {
				if pf.Disabled {
					continue
				}
				for _, proto := range forwardProtos(pf.Protocol) {
					fmt.Fprintf(&b, " iifname %q %s dport %d counter dnat ip to %s:%d\n", w, proto, pf.ExternalPort, pf.InternalIP, pf.EffectiveInternalPort())
				}
			}
			b.WriteString(" }\n")
		}
		fmt.Fprintf(&b, " chain postrouting {\n type nat hook postrouting priority srcnat; policy accept;\n oifname %q ip saddr %s counter masquerade\n", w, subnet)
		if tsEnabled && c.Tailscale.ExitNode {
			fmt.Fprintf(&b, " oifname %q ip saddr 100.64.0.0/10 counter masquerade\n", w)
			if lanIPv6Active {
				fmt.Fprintf(&b, " oifname %q ip6 saddr fd7a:115c:a1e0::/48 counter masquerade\n", w)
			}
		}
		b.WriteString(" }\n")
	}
	if snap.DAE.Mode == "builtin" && len(snap.DAE.ProxyForced) > 0 {
		fmt.Fprintf(&b, " chain protect_output {\n type filter hook output priority filter; policy accept;\n oifname %q ip daddr { %s } counter drop\n }\n", w, strings.Join(snap.DAE.ProxyForced, ", "))
	}
	return b.String() + "}\n"
}

// DescribeMITMModulesPureGo parses enabled MITM modules and configured domains
// in memory with identical semantics to `lrk-mitm describe` v1.
func DescribeMITMModulesPureGo(snap configdb.Snapshot) MITMDescriptor {
	desc := MITMDescriptor{
		SchemaVersion:     1,
		ModuleNames:       []string{},
		ExactDomains:      []string{},
		WildcardSuffixes:  []string{},
		ExcludedDomains:   []string{},
		SkippedWildcards:  []string{},
		DNSRejectDomains:  []string{},
		DNSRejectSuffixes: []string{},
		DNSRejectKeywords: []string{},
		ScriptPaths:       []string{},
		UnsupportedItems:  []string{},
	}

	var rawHostnames []string
	rawHostnames = append(rawHostnames, snap.MITM.AllowedDomains...)
	for _, ex := range snap.MITM.ExcludedDomains {
		ex = strings.TrimSpace(ex)
		if ex != "" {
			if !strings.HasPrefix(ex, "-") {
				ex = "-" + ex
			}
			rawHostnames = append(rawHostnames, ex)
		}
	}

	for _, mod := range snap.MITMModules {
		if !mod.Enabled {
			continue
		}
		section := ""
		for _, rawLine := range strings.Split(strings.ReplaceAll(mod.Content, "\r\n", "\n"), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "#!name=") {
				desc.ModuleNames = append(desc.ModuleNames, strings.TrimSpace(strings.TrimPrefix(line, "#!name=")))
				continue
			}
			if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
				continue
			}
			switch section {
			case "mitm":
				if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "hostname") {
					v = strings.TrimSpace(v)
					v = strings.TrimSpace(strings.TrimPrefix(v, "%APPEND%"))
					v = strings.TrimSpace(strings.TrimPrefix(v, "%INSERT%"))
					for _, item := range strings.Split(v, ",") {
						h := strings.Trim(strings.TrimSpace(item), `"'`)
						if h != "" {
							rawHostnames = append(rawHostnames, h)
						}
					}
				}
			case "rule":
				parts := strings.Split(line, ",")
				if len(parts) < 3 {
					continue
				}
				kind := strings.ToUpper(strings.TrimSpace(parts[0]))
				pat := strings.ToLower(strings.TrimSpace(parts[1]))
				pol := strings.ToUpper(strings.TrimSpace(parts[2]))
				if pat == "" || !strings.HasPrefix(pol, "REJECT") {
					continue
				}
				switch kind {
				case "DOMAIN", "HOST":
					desc.DNSRejectDomains = append(desc.DNSRejectDomains, pat)
				case "DOMAIN-SUFFIX", "HOST-SUFFIX":
					desc.DNSRejectSuffixes = append(desc.DNSRejectSuffixes, pat)
				case "DOMAIN-KEYWORD", "HOST-KEYWORD":
					desc.DNSRejectKeywords = append(desc.DNSRejectKeywords, pat)
				}
			case "script":
				if m := scriptPathRe.FindStringSubmatch(line); len(m) == 2 {
					sp := strings.Trim(strings.TrimSpace(m[1]), `"'`)
					if sp != "" {
						desc.ScriptPaths = append(desc.ScriptPaths, sp)
					}
				}
			}
		}
	}

	var exact, wildcards, excluded, skipped []string
	for _, raw := range rawHostnames {
		item := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "-") {
			exc := strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(item, "-")), "*.")
			if exc != "" {
				excluded = append(excluded, exc)
			}
			continue
		}
		if strings.HasPrefix(item, "*.") || strings.HasPrefix(item, ".") || item == "*" {
			suffix := strings.TrimLeft(item, "*.")
			if snap.MITM.AllowWildcardMITM && suffix != "" {
				wildcards = append(wildcards, suffix)
			} else {
				skipped = append(skipped, item)
			}
			continue
		}
		exact = append(exact, item)
	}

	excluded = dedupSorted(excluded)
	exact = dedupSorted(exact)
	wildcards = dedupSorted(wildcards)
	skipped = dedupSorted(skipped)
	exactFiltered := make([]string, 0, len(exact))
	for _, d := range exact {
		if !slices.Contains(excluded, d) {
			exactFiltered = append(exactFiltered, d)
		}
	}

	desc.ExactDomains = exactFiltered
	desc.WildcardSuffixes = wildcards
	desc.ExcludedDomains = excluded
	desc.SkippedWildcards = skipped
	desc.DNSRejectDomains = dedupSorted(desc.DNSRejectDomains)
	desc.DNSRejectSuffixes = dedupSorted(desc.DNSRejectSuffixes)
	desc.DNSRejectKeywords = dedupSorted(desc.DNSRejectKeywords)
	desc.ScriptPaths = dedupSorted(desc.ScriptPaths)
	for _, w := range skipped {
		desc.UnsupportedItems = append(desc.UnsupportedItems, "wildcard_skipped:"+w)
	}
	return desc
}

func validateMITMFilename(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" || strings.Contains(clean, "..") || strings.Contains(clean, "\\") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("invalid MITM filename %q", name)
	}
	if strings.HasPrefix(clean, "scripts/") {
		base := strings.TrimPrefix(clean, "scripts/")
		if !mitmSafeBaseRe.MatchString(base) || !strings.HasSuffix(strings.ToLower(base), ".js") {
			return "", fmt.Errorf("invalid MITM script filename %q", name)
		}
		return "scripts/" + base, nil
	}
	if !mitmSafeBaseRe.MatchString(clean) {
		return "", fmt.Errorf("invalid MITM module filename %q", name)
	}
	lower := strings.ToLower(clean)
	if !strings.HasSuffix(lower, ".sgmodule") && !strings.HasSuffix(lower, ".plugin") && !strings.HasSuffix(lower, ".conf") {
		return "", fmt.Errorf("invalid MITM module extension %q", name)
	}
	return clean, nil
}

func normalizeAllowedClients(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			norm := pfx.Masked().String()
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			norm := netip.PrefixFrom(addr, addr.BitLen()).String()
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
			continue
		}
		return nil, fmt.Errorf("invalid allowed_clients entry %q", item)
	}
	if len(out) == 0 {
		out = []string{"127.0.0.1/32"}
	}
	return out, nil
}

func nonLoopbackClients(clients []string) []string {
	var out []string
	for _, item := range clients {
		if pfx, err := netip.ParsePrefix(item); err == nil {
			if !pfx.Addr().IsLoopback() {
				out = append(out, pfx.Masked().String())
			}
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			if !addr.IsLoopback() {
				out = append(out, addr.String())
			}
		}
	}
	return out
}

// GenerateMITM validates and renders mitm.toml plus all enabled module/script files
// under runtimeBaseDir/mitm without touching the host filesystem.
func GenerateMITM(snap configdb.Snapshot, runtimeBaseDir string) (MITMArtifacts, error) {
	if runtimeBaseDir == "" {
		runtimeBaseDir = DefaultRuntimeDir
	}
	cfg := snap.MITM
	ap, err := netip.ParseAddrPort(strings.TrimSpace(cfg.Listen))
	if err != nil {
		return MITMArtifacts{}, fmt.Errorf("invalid MITM listen %q: %w", cfg.Listen, err)
	}
	if ap.Addr().IsUnspecified() || ap.Port() == 0 {
		return MITMArtifacts{}, errors.New("MITM listen cannot be unspecified or port 0")
	}
	iap, err := netip.ParseAddrPort(strings.TrimSpace(cfg.InspectListen))
	if err != nil {
		return MITMArtifacts{}, fmt.Errorf("invalid MITM inspect_listen %q: %w", cfg.InspectListen, err)
	}
	if !iap.Addr().IsLoopback() || iap.Port() == 0 {
		return MITMArtifacts{}, errors.New("MITM inspect_listen must bind strictly to loopback with port 1-65535")
	}
	clients, err := normalizeAllowedClients(cfg.AllowedClients)
	if err != nil {
		return MITMArtifacts{}, err
	}
	if cfg.MaxBodyBytes < 65536 || cfg.MaxBodyBytes > 32*1024*1024 {
		return MITMArtifacts{}, errors.New("MITM max_body_bytes out of range (64KiB..32MiB)")
	}
	if cfg.JSTimeoutMS < 10 || cfg.JSTimeoutMS > 5000 {
		return MITMArtifacts{}, errors.New("MITM js_timeout_ms out of range (10..5000)")
	}

	mitmDir := filepath.Join(runtimeBaseDir, "mitm")
	modulesDir := filepath.Join(mitmDir, "modules")
	tomlPath := filepath.Join(runtimeBaseDir, "mitm.toml")

	// Index scripts and validate filenames.
	scriptsByName := map[string]configdb.MITMScript{}
	var files []CandidateFile
	for _, sc := range snap.MITMScripts {
		rel, err := validateMITMFilename(sc.Filename)
		if err != nil || !strings.HasPrefix(rel, "scripts/") {
			return MITMArtifacts{}, fmt.Errorf("invalid MITM script %q", sc.Filename)
		}
		scriptsByName[rel] = sc
		files = append(files, CandidateFile{
			Path:    filepath.Join(modulesDir, rel),
			Mode:    0644,
			Content: sc.Content,
			SHA256:  sha256Hex(sc.Content),
		})
	}

	// Validate modules and their script references.
	for _, mod := range snap.MITMModules {
		rel, err := validateMITMFilename(mod.Filename)
		if err != nil || strings.HasPrefix(rel, "scripts/") {
			return MITMArtifacts{}, fmt.Errorf("invalid MITM module %q", mod.Filename)
		}
		if !mod.Enabled {
			continue
		}
		for _, m := range scriptPathRe.FindAllStringSubmatch(mod.Content, -1) {
			if len(m) == 2 {
				sp := strings.Trim(strings.TrimSpace(m[1]), `"'`)
				if strings.HasPrefix(sp, "scripts/") {
					if _, ok := scriptsByName[sp]; !ok {
						return MITMArtifacts{}, fmt.Errorf("MITM module %q references missing script %q", rel, sp)
					}
				}
			}
		}
		files = append(files, CandidateFile{
			Path:    filepath.Join(modulesDir, rel),
			Mode:    0644,
			Content: mod.Content,
			SHA256:  sha256Hex(mod.Content),
		})
	}

	// Render mitm.toml
	var b strings.Builder
	b.WriteString("# Generated from SQLite by linux-router-kit (read-only artifact)\n")
	fmt.Fprintf(&b, "listen = %s\n", strconv.Quote(ap.String()))
	fmt.Fprintf(&b, "inspect_listen = %s\n", strconv.Quote(iap.String()))
	fmt.Fprintf(&b, "capture_enabled = %t\n", cfg.CaptureEnabled)
	fmt.Fprintf(&b, "ca_dir = %s\n", strconv.Quote(cfg.CADir))
	fmt.Fprintf(&b, "allowed_clients = %s\n", formatTOMLList(clients))
	fmt.Fprintf(&b, "allowed_domains = %s\n", formatTOMLList(cfg.AllowedDomains))
	fmt.Fprintf(&b, "allow_wildcard_mitm = %t\n", cfg.AllowWildcardMITM)
	fmt.Fprintf(&b, "max_body_bytes = %d\n", cfg.MaxBodyBytes)
	fmt.Fprintf(&b, "js_timeout_ms = %d\n", cfg.JSTimeoutMS)
	fmt.Fprintf(&b, "modules = %s\n", formatTOMLList([]string{modulesDir}))
	fmt.Fprintf(&b, "store_path = %s\n", strconv.Quote(cfg.StorePath))
	tomlText := b.String()

	allFiles := append([]CandidateFile{{
		Path:    tomlPath,
		Mode:    0644,
		Content: tomlText,
		SHA256:  sha256Hex(tomlText),
	}}, files...)

	desc := DescribeMITMModulesPureGo(snap)
	return MITMArtifacts{
		Enabled:    cfg.ServiceEnabled,
		ModulesDir: modulesDir,
		TOML:       tomlText,
		Files:      allFiles,
		Descriptor: desc,
	}, nil
}

func formatTOMLList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// buildMITMDerivedLines assembles DAE DNS and HTTPS redirect rules in Go strictly
// from MITMConfig + MITMDescriptor. Excluded domains are NEVER emitted as global
// `-> direct`; instead they are omitted from exact matches and negated inline on
// matching wildcard rules so excluded traffic continues to normal routing.
func buildMITMDerivedLines(cfg configdb.MITMConfig, desc MITMDescriptor) (dnsLines, routingLines []string, needNode bool) {
	if !cfg.ServiceEnabled {
		return nil, nil, false
	}
	if cfg.DAEDNSIntercept {
		for _, chunk := range chunkStrings(desc.DNSRejectDomains, 20) {
			dnsLines = append(dnsLines, fmt.Sprintf("qname(%s) -> reject", joinPrefixed("full: ", chunk)))
		}
		for _, chunk := range chunkStrings(desc.DNSRejectSuffixes, 20) {
			dnsLines = append(dnsLines, fmt.Sprintf("qname(%s) -> reject", joinPrefixed("suffix: ", chunk)))
		}
		for _, chunk := range chunkStrings(desc.DNSRejectKeywords, 20) {
			dnsLines = append(dnsLines, fmt.Sprintf("qname(%s) -> reject", joinPrefixed("keyword: ", chunk)))
		}
	}
	if cfg.DAEHTTPSRedirect {
		clients, err := normalizeAllowedClients(cfg.AllowedClients)
		if err != nil {
			return dnsLines, nil, false
		}
		lanClients := nonLoopbackClients(clients)
		if len(lanClients) > 0 && (len(desc.ExactDomains) > 0 || len(desc.WildcardSuffixes) > 0) {
			sipExpr := strings.Join(lanClients, ", ")
			for _, chunk := range chunkStrings(desc.ExactDomains, 20) {
				routingLines = append(routingLines, fmt.Sprintf("sip(%s) && domain(%s) -> %s",
					sipExpr, joinPrefixed("full: ", chunk), MITMNodeName))
			}
			for _, suffix := range desc.WildcardSuffixes {
				var exclForSuffix []string
				for _, ex := range desc.ExcludedDomains {
					if ex == suffix || strings.HasSuffix(ex, "."+suffix) {
						exclForSuffix = append(exclForSuffix, ex)
					}
				}
				if len(exclForSuffix) > 0 {
					routingLines = append(routingLines, fmt.Sprintf("sip(%s) && domain(suffix: %s) && !domain(%s) -> %s",
						sipExpr, suffix, joinPrefixed("full: ", exclForSuffix), MITMNodeName))
				} else {
					routingLines = append(routingLines, fmt.Sprintf("sip(%s) && domain(suffix: %s) -> %s",
						sipExpr, suffix, MITMNodeName))
				}
			}
			needNode = len(routingLines) > 0
		}
	}
	return dnsLines, routingLines, needNode
}

func chunkStrings(items []string, size int) [][]string {
	var out [][]string
	for i := 0; i < len(items); i += size {
		end := i + size
		if end > len(items) {
			end = len(items)
		}
		out = append(out, items[i:end])
	}
	return out
}

func joinPrefixed(prefix string, items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = prefix + s
	}
	return strings.Join(parts, ", ")
}

// GenerateDAE unidirectionally renders a candidate DAE configuration from Snapshot
// plus an optional MITMDescriptor (defaults to pure-Go description of snap modules).
func GenerateDAE(snap configdb.Snapshot, desc *MITMDescriptor, builtinNodeURI, runtimeBaseDir string) (DAEArtifacts, error) {
	targetPath := DefaultDAEConfigPath
	if runtimeBaseDir != "" && runtimeBaseDir != DefaultRuntimeDir {
		targetPath = filepath.Join(runtimeBaseDir, "config.dae")
	}
	if runtimeBaseDir == "" {
		runtimeBaseDir = DefaultRuntimeDir
	}
	switch snap.DAE.Mode {
	case "", "disabled":
		return DAEArtifacts{Mode: "disabled"}, nil
	case "external":
		return DAEArtifacts{
			Mode:       "external",
			TargetPath: snap.DAE.CustomPath,
			Warnings:   []string{"DAE is in external mode; router-kit will not rewrite or inject into external config files"},
		}, nil
	}

	var mitmDesc MITMDescriptor
	if desc != nil {
		mitmDesc = *desc
	} else {
		mitmDesc = DescribeMITMModulesPureGo(snap)
	}
	mitmDNSLines, mitmRoutingLines, needMITMNode := buildMITMDerivedLines(snap.MITM, mitmDesc)
	mitmNodeURL := "socks5://" + strings.TrimSpace(snap.MITM.Listen)

	lan := snap.DAE.LANInterface
	if lan == "" {
		lan = lanDev(snap.Network.Router)
	}
	if lan == "" {
		return DAEArtifacts{}, errors.New("DAE requires lan_interface")
	}

	if snap.DAE.Mode == "builtin" {
		if strings.TrimSpace(builtinNodeURI) == "" {
			return DAEArtifacts{}, errors.New("builtin proxy mode requires SOCKS5 node URI from node.url")
		}
		if strings.ContainsAny(builtinNodeURI, "'\r\n\\\x00") {
			return DAEArtifacts{}, errors.New("builtin node URI contains illegal characters")
		}
		lanIP := ""
		if pfx, err := netip.ParsePrefix(snap.Network.Router.LAN.AddressCIDR); err == nil {
			lanIP = pfx.Addr().String()
		}
		var dnsBuf strings.Builder
		for _, l := range mitmDNSLines {
			fmt.Fprintf(&dnsBuf, "      %s\n", l)
		}
		for _, d := range snap.DNS.DirectDomains {
			fmt.Fprintf(&dnsBuf, "      qname(suffix:%s) -> plain\n", d)
		}
		mitmNodeLine, proxyFilter, mitmGroup, mitmRouting := "", "", "", ""
		if needMITMNode {
			mitmNodeLine = fmt.Sprintf("\n  %s: '%s'", MITMNodeName, mitmNodeURL)
			proxyFilter = fmt.Sprintf("\n    filter: !name(%s)", MITMNodeName)
			mitmGroup = fmt.Sprintf("\n  %s {\n    filter: name(%s)\n    policy: fixed(0)\n  }", MITMNodeName, MITMNodeName)
			var r strings.Builder
			for _, line := range mitmRoutingLines {
				fmt.Fprintf(&r, "  %s\n", line)
			}
			mitmRouting = r.String()
		}
		directTargets := lanIP
		if len(snap.DAE.ProxyDirect) > 0 {
			if directTargets != "" {
				directTargets += "," + strings.Join(snap.DAE.ProxyDirect, ",")
			} else {
				directTargets = strings.Join(snap.DAE.ProxyDirect, ",")
			}
		}
		cfg := fmt.Sprintf(`# Generated from SQLite by linux-router-kit (unidirectional artifact)
global {
  lan_interface: %s
  auto_config_kernel_parameter: false
  disable_waiting_network: true
  dial_mode: ip
  log_level: warn
  tcp_check_url: 'http://check.invalid:8080,%s'
  udp_check_dns: 'check.invalid:53,%s'
}
node {
  '%s'%s
}
dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    localdns: 'tcp+udp://127.0.0.1:5354'
    plain: 'udp://%s:53'
    safe: 'udp://%s:53'
  }
  routing {
    request {
      qname(suffix: home.arpa, suffix: local) -> localdns
%s      fallback: safe
    }
  }
}
group {
  proxy {%s
    policy: fixed(0)
  }%s
}
routing {
  dip(127.0.0.1) -> direct
%s  dip(%s) -> direct
  fallback: proxy
}
`, lan, snap.DNS.ProtectedDNS, snap.DNS.ProtectedDNS, builtinNodeURI, mitmNodeLine, snap.DNS.DirectDNS, snap.DNS.ProtectedDNS, dnsBuf.String(), proxyFilter, mitmGroup, mitmRouting, directTargets)
		return DAEArtifacts{
			Mode:            "builtin",
			TargetPath:      targetPath,
			ConfigText:      cfg,
			SHA256:          sha256Hex(cfg),
			RuleCount:       2 + len(mitmRoutingLines),
			MITMRoutingCnt:  len(mitmRoutingLines),
			MITMDNSCnt:      len(mitmDNSLines),
			SkippedWildcard: mitmDesc.SkippedWildcards,
		}, nil
	}

	// managed_custom mode: full unidirectional assembly from SQLite snapshot.
	validGroups := map[string]bool{}
	for _, g := range snap.DAEGroups {
		validGroups[g.Name] = true
	}
	checkOutbound := func(out string) error {
		if configdb.IsBuiltinOutbound(out) || validGroups[out] {
			return nil
		}
		if out == "reject" {
			return errors.New(`outbound "reject" is not a built-in DAE routing action (dae uses "block" in routing{} and "reject" in dns{}); define a group named "reject" or use "block"`)
		}
		return fmt.Errorf("dangling DAE outbound reference %q (not a builtin or defined group)", out)
	}
	if err := checkOutbound(snap.DAE.FallbackOutbound); err != nil {
		return DAEArtifacts{}, err
	}

	subByID := map[int64]configdb.DAESubscription{}
	for _, s := range snap.DAESubscriptions {
		subByID[s.ID] = s
	}
	nodeByID := map[int64]configdb.DAENode{}
	for _, n := range snap.DAENodes {
		nodeByID[n.ID] = n
	}

	var b strings.Builder
	b.WriteString("# Generated from SQLite by linux-router-kit (unidirectional artifact)\n")
	fmt.Fprintf(&b, "global {\n  lan_interface: %s\n  auto_config_kernel_parameter: %t\n  disable_waiting_network: %t\n  dial_mode: %s\n  log_level: %s\n",
		lan, snap.DAE.AutoConfigKernelParameter, snap.DAE.DisableWaitingNetwork, snap.DAE.DialMode, snap.DAE.LogLevel)
	for _, extra := range snap.DAE.ExtraGlobalLines {
		line := strings.TrimSpace(extra)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fmt.Fprintf(&b, "  %s\n", line)
	}
	b.WriteString("}\n\n")

	// Subscriptions
	hasEnabledSubs := false
	for _, s := range snap.DAESubscriptions {
		if s.Enabled {
			hasEnabledSubs = true
			break
		}
	}
	if hasEnabledSubs {
		b.WriteString("subscription {\n")
		for _, s := range snap.DAESubscriptions {
			if !s.Enabled {
				continue
			}
			if strings.ContainsAny(s.URL, "'\r\n\\\x00") {
				return DAEArtifacts{}, fmt.Errorf("subscription %q URL contains illegal quote or control characters", s.Name)
			}
			if strings.HasPrefix(s.URL, "file:///") {
				return DAEArtifacts{}, fmt.Errorf("subscription %q URL uses an absolute file:/// path which dae rejects at runtime; use a relative file://<path> under /etc/dae (e.g. file://persist.d/sub.txt)", s.Name)
			}
			if strings.HasPrefix(s.URL, "file://") {
				rel := strings.TrimPrefix(s.URL, "file://")
				clean := filepath.Clean(rel)
				if clean == "." || clean == "" || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
					return DAEArtifacts{}, fmt.Errorf("subscription %q has invalid relative file:// path %q", s.Name, s.URL)
				}
			}
			fmt.Fprintf(&b, "  %s: '%s'\n", s.Name, s.URL)
		}
		b.WriteString("}\n\n")
	}

	// Nodes (+ derived mitm_local node when active)
	b.WriteString("node {\n")
	for _, n := range snap.DAENodes {
		if !n.Enabled {
			continue
		}
		if strings.ContainsAny(n.URI, "'\r\n\\\x00") {
			return DAEArtifacts{}, fmt.Errorf("node %q URI contains illegal quote or control characters", n.Name)
		}
		fmt.Fprintf(&b, "  %s: '%s'\n", n.Name, n.URI)
	}
	if needMITMNode {
		fmt.Fprintf(&b, "  %s: '%s'\n", MITMNodeName, mitmNodeURL)
	}
	b.WriteString("}\n\n")

	// DNS
	bindAddr := snap.DNS.BindAddr
	if bindAddr == "" {
		bindAddr = "tcp+udp://127.0.0.1:15353"
	}
	b.WriteString("dns {\n")
	fmt.Fprintf(&b, "  bind: '%s'\n", bindAddr)
	for _, opt := range snap.DNS.ExtraOptions {
		line := strings.TrimSpace(opt)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fmt.Fprintf(&b, "  %s\n", line)
	}
	if len(snap.DNS.FixedDomainTTL) > 0 {
		keys := make([]string, 0, len(snap.DNS.FixedDomainTTL))
		for k := range snap.DNS.FixedDomainTTL {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("  fixed_domain_ttl {\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "    %s: %d\n", k, snap.DNS.FixedDomainTTL[k])
		}
		b.WriteString("  }\n")
	}
	if snap.DNS.FakeIPEnabled {
		b.WriteString("  fakeip {\n    enabled: true\n")
		if snap.DNS.FakeIPInet4Range != "" {
			fmt.Fprintf(&b, "    inet4_range: %s\n", snap.DNS.FakeIPInet4Range)
		}
		if snap.DNS.FakeIPTTL > 0 {
			fmt.Fprintf(&b, "    ttl: %d\n", snap.DNS.FakeIPTTL)
		}
		if snap.DNS.FakeIPStore != "" {
			fmt.Fprintf(&b, "    store: %s\n", snap.DNS.FakeIPStore)
		}
		if snap.DNS.FakeIPDirectUpstream != "" {
			fmt.Fprintf(&b, "    direct_upstream: %s\n", snap.DNS.FakeIPDirectUpstream)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("  upstream {\n")
	upstreams := snap.DNS.Upstreams
	if len(upstreams) == 0 {
		upstreams = []configdb.DNSUpstream{
			{Name: "localdns", URL: "tcp+udp://127.0.0.1:5354"},
			{Name: "cn", URL: "udp://223.5.5.5:53"},
		}
	}
	for _, u := range upstreams {
		fmt.Fprintf(&b, "    %s: '%s'\n", u.Name, u.URL)
	}
	b.WriteString("  }\n  routing {\n    request {\n")
	for _, line := range mitmDNSLines {
		fmt.Fprintf(&b, "      %s\n", line)
	}
	hasLocalDNSRule := false
	for _, r := range snap.DNSRules {
		if r.Enabled && r.Target == "localdns" && strings.Contains(r.Value, "home.arpa") {
			hasLocalDNSRule = true
			break
		}
	}
	if !hasLocalDNSRule {
		b.WriteString("      qname(suffix: home.arpa, suffix: local) -> localdns\n")
	}
	for _, r := range snap.DNSRules {
		if !r.Enabled {
			continue
		}
		fmt.Fprintf(&b, "      %s -> %s\n", renderDNSRuleMatcher(r), r.Target)
	}
	fbUpstream := snap.DNS.FallbackUpstream
	if fbUpstream == "" {
		fbUpstream = upstreams[len(upstreams)-1].Name
	}
	fmt.Fprintf(&b, "      fallback: %s\n", fbUpstream)
	b.WriteString("    }\n  }\n}\n\n")

	// Groups (+ derived mitm_local group)
	b.WriteString("group {\n")
	for _, g := range snap.DAEGroups {
		fmt.Fprintf(&b, "  %s {\n", g.Name)
		hasPositiveMember := false
		for _, m := range g.Members {
			if m.MemberKind == "subscription" {
				if sub, ok := subByID[m.SubscriptionID]; ok && sub.Enabled {
					fmt.Fprintf(&b, "    filter: subtag(%s)\n", sub.Name)
					hasPositiveMember = true
				}
			} else if m.MemberKind == "node" {
				if node, ok := nodeByID[m.NodeID]; ok && node.Enabled {
					fmt.Fprintf(&b, "    filter: name(%s)\n", node.Name)
					hasPositiveMember = true
				}
			}
		}
		for _, ef := range g.ExtraFilters {
			fmt.Fprintf(&b, "    filter: %s\n", ef)
		}
		for _, eo := range g.ExtraOptions {
			line := strings.TrimSpace(eo)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "primary:") || strings.HasPrefix(line, "fallback:") {
				hasPositiveMember = true
			}
			fmt.Fprintf(&b, "    %s\n", line)
		}
		if needMITMNode && !hasPositiveMember {
			fmt.Fprintf(&b, "    filter: !name(%s)\n", MITMNodeName)
		}
		fmt.Fprintf(&b, "    policy: %s\n  }\n", g.Policy)
	}
	if needMITMNode {
		fmt.Fprintf(&b, "  %s {\n    filter: name(%s)\n    policy: fixed(0)\n  }\n", MITMNodeName, MITMNodeName)
	}
	b.WriteString("}\n\n")

	// Routing: MITM derived HTTPS redirect (if enabled) -> manual rules & active rulesets
	// interleaved by shared position (manual before ruleset on equal position) -> fallback.
	var warnings []string
	ruleCount := 0
	b.WriteString("routing {\n")
	for _, line := range mitmRoutingLines {
		fmt.Fprintf(&b, "  %s\n", line)
		ruleCount++
	}
	type routingItem struct {
		pos     int
		isRS    bool
		ruleIdx int
		rsIdx   int
	}
	items := make([]routingItem, 0, len(snap.DAERules)+len(snap.DAERulesets))
	for i, r := range snap.DAERules {
		if !r.Enabled {
			continue
		}
		items = append(items, routingItem{pos: r.Position, isRS: false, ruleIdx: i})
	}
	for i, rs := range snap.DAERulesets {
		if !rs.Enabled {
			continue
		}
		items = append(items, routingItem{pos: rs.Position, isRS: true, rsIdx: i})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].pos != items[j].pos {
			return items[i].pos < items[j].pos
		}
		return !items[i].isRS && items[j].isRS
	})
	for _, it := range items {
		if !it.isRS {
			r := snap.DAERules[it.ruleIdx]
			if err := checkOutbound(r.Outbound); err != nil {
				return DAEArtifacts{}, err
			}
			fmt.Fprintf(&b, "  %s\n", configdb.RenderDAERule(r))
			ruleCount++
			continue
		}
		rs := snap.DAERulesets[it.rsIdx]
		if err := checkOutbound(rs.DefaultOutbound); err != nil {
			return DAEArtifacts{}, err
		}
		entries := snap.DAERulesetEntries[rs.ID]
		if len(entries) == 0 {
			warnings = append(warnings, fmt.Sprintf("ruleset %q has no active entries (gen=%d)", rs.Name, rs.ActiveGeneration))
			continue
		}
		protoSuffix := ""
		if rs.Proto == "tcp" || rs.Proto == "udp" {
			protoSuffix = " && l4proto(" + rs.Proto + ")"
		}
		for _, e := range entries {
			out := rs.DefaultOutbound
			if e.OutboundOverride != "" {
				if err := checkOutbound(e.OutboundOverride); err != nil {
					return DAEArtifacts{}, err
				}
				out = e.OutboundOverride
			}
			matcher := configdb.RenderDAEMatcher(e.Kind, e.Value, e.RawExpr)
			if protoSuffix != "" && !strings.Contains(matcher, "l4proto(") {
				matcher += protoSuffix
			}
			fmt.Fprintf(&b, "  %s -> %s\n", matcher, out)
			ruleCount++
		}
	}
	fmt.Fprintf(&b, "  fallback: %s\n}\n", snap.DAE.FallbackOutbound)

	cfgText := b.String()
	return DAEArtifacts{
		Mode:            "managed_custom",
		TargetPath:      targetPath,
		ConfigText:      cfgText,
		SHA256:          sha256Hex(cfgText),
		RuleCount:       ruleCount,
		MITMRoutingCnt:  len(mitmRoutingLines),
		MITMDNSCnt:      len(mitmDNSLines),
		SkippedWildcard: mitmDesc.SkippedWildcards,
		Warnings:        warnings,
	}, nil
}

func renderDNSRuleMatcher(r configdb.DNSRule) string {
	switch r.Kind {
	case "qname_full":
		return "qname(full: " + r.Value + ")"
	case "qname_suffix":
		return "qname(suffix: " + r.Value + ")"
	case "qname_keyword":
		return "qname(keyword: " + r.Value + ")"
	case "qname_geosite":
		return "qname(geosite: " + r.Value + ")"
	default:
		return r.Value
	}
}
