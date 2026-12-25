package gateway

import (
	"fmt"
	"linux-router-kit/internal/router"
	"net"
	"net/netip"
	"strings"
)

type Plan struct {
	Config    router.Config
	LinkOnly  bool
	Proxy     *Policy `json:",omitempty"`
	CustomDAE string  `json:"custom_dae,omitempty"`
}

func (p Plan) lan() string {
	if len(p.Config.LAN.Interfaces) > 1 {
		return router.Bridge
	}
	return p.Config.LAN.Interfaces[0]
}

func (p Plan) wanPhysical() string {
	return p.Config.WAN.Interface
}

func (p Plan) wanL3() string {
	if p.Config.WAN.Mode == "pppoe" {
		return pppoeInterface
	}
	return p.Config.WAN.Interface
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

func hasActivePortForward(list []router.PortForward) bool {
	for _, pf := range list {
		if !pf.Disabled {
			return true
		}
	}
	return false
}

type tailscaleForwardTarget struct {
	cidr  string
	outIf string
	ipv6  bool
}

func (p Plan) tailscaleAdvertiseTargets() []tailscaleForwardTarget {
	c := p.Config
	if c.Tailscale == nil || !c.Tailscale.Enabled {
		return nil
	}
	lanSubnet := netip.MustParsePrefix(c.LAN.AddressCIDR).Masked().String()
	routeOut := map[string]string{}
	for _, rt := range c.Routes {
		if rt.EffectiveScope() == "wan" {
			routeOut[rt.To] = p.wanL3()
		} else {
			routeOut[rt.To] = p.lan()
		}
	}
	var out []tailscaleForwardTarget
	seen := map[string]bool{}
	add := func(cidr, outIf string) {
		if cidr == "" {
			return
		}
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return
		}
		pfx = pfx.Masked()
		canon := pfx.String()
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, tailscaleForwardTarget{
			cidr:  canon,
			outIf: outIf,
			ipv6:  pfx.Addr().Is6() && !pfx.Addr().Is4In6(),
		})
	}
	if c.Tailscale.AdvertiseLAN {
		add(lanSubnet, p.lan())
		if c.LANIPv6Active() {
			if c.IPv6.LAN.StaticPrefix != "" {
				add(c.IPv6.LAN.StaticPrefix, p.lan())
			}
			if c.IPv6.LAN.ULAEnabled && c.IPv6.LAN.ULAPrefix != "" {
				add(c.IPv6.LAN.ULAPrefix, p.lan())
			}
		}
	}
	for _, raw := range c.Tailscale.AdvertiseRoutes {
		outIf := p.lan()
		if iface, ok := routeOut[raw]; ok {
			outIf = iface
		} else if pfx, err := netip.ParsePrefix(raw); err == nil {
			if iface, ok := routeOut[pfx.Masked().String()]; ok {
				outIf = iface
			}
		}
		add(raw, outIf)
	}
	return out
}

// Only called on a validated configuration.
func (p Plan) rules() string {
	return p.rulesWithProxyState(true)
}

// rulesWithProxyState renders core nftables policy for the given optional proxy
// runtime state. When an opaque CustomDAE configuration is inactive, core blocks
// unclassified LAN->WAN forwarding while keeping LAN DHCP, ICMP, and management
// reachable in chain input so the router remains recoverable without leaking traffic.
func (p Plan) rulesWithProxyState(daeActive bool) string {
	c := p.Config
	w, l := p.wanL3(), p.lan()
	ipv6Enabled := c.IPv6Enabled()
	lanIPv6Active := c.LANIPv6Active()
	prefix := netip.MustParsePrefix(c.LAN.AddressCIDR)
	subnet, ip := prefix.Masked(), prefix.Addr()
	var b strings.Builder
	b.WriteString("destroy table inet lrk\ntable inet lrk {\n")
	if !p.LinkOnly {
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
		if !p.LinkOnly && wanV6Mode == "auto" {
			fmt.Fprintf(&b, " iifname %q ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n", w)
		}
		if !p.LinkOnly && lanIPv6Active {
			fmt.Fprintf(&b, " iifname %q ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept\n", l)
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 accept\n", l)
		}
	}
	if c.WAN.Mode == "dhcp" {
		fmt.Fprintf(&b, " iifname %q udp sport 67 udp dport 68 accept\n", p.wanPhysical())
	}
	fmt.Fprintf(&b, " iifname %q ip saddr %s ip protocol icmp accept\n", l, subnet)
	if !p.LinkOnly {
		fmt.Fprintf(&b, " iifname %q udp sport 68 udp dport 67 accept\n iifname %q ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 accept\n", l, l, subnet, ip)
	}
	for _, svc := range c.LAN.Management {
		fmt.Fprintf(&b, " iifname %q ip saddr %s ip daddr %s %s dport %d counter accept\n", l, subnet, ip, svc.Protocol, svc.Port)
	}
	if !p.LinkOnly && lanIPv6Active {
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
	if !p.LinkOnly && tsEnabled && c.Tailscale.AllowWANDirect {
		fmt.Fprintf(&b, " iifname %q udp dport 41641 counter accept\n", w)
	}
	b.WriteString(" counter drop\n }\n chain forward {\n type filter hook forward priority filter; policy drop;\n")
	if !lanIPv6Active {
		b.WriteString(" meta nfproto ipv6 counter drop\n")
	}
	b.WriteString(" ct state invalid drop\n")
	if !p.LinkOnly && c.WAN.Mode == "pppoe" {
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
	// Persistent proxy constraints survive component crash/removal; only an
	// explicit configuration change can lift them.
	if p.Proxy != nil {
		fmt.Fprintf(&b, " iifname %q oifname %q ip daddr != { %s } counter drop\n iifname %q meta l4proto {tcp, udp} th dport 53 counter drop\n", l, w, p.Proxy.allowed(), l)
	} else if p.CustomDAE != "" {
		fmt.Fprintf(&b, " iifname %q meta l4proto {tcp, udp} th dport 53 counter drop\n", l)
		if !daeActive {
			// Opaque CustomDAE semantics cannot be safely classified as direct.
			// Block LAN->WAN forwarded egress (new and established) until DAE recovers
			// or the operator explicitly changes configuration.
			fmt.Fprintf(&b, " iifname %q oifname %q counter drop comment \"lrk: custom_dae restricted\"\n", l, w)
		}
	}
	if !p.LinkOnly {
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
		if tsEnabled {
			for _, tgt := range p.tailscaleAdvertiseTargets() {
				if tgt.ipv6 {
					if lanIPv6Active {
						fmt.Fprintf(&b, " iifname \"tailscale0\" oifname %q ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr %s counter accept\n iifname %q oifname \"tailscale0\" ip6 saddr %s ip6 daddr fd7a:115c:a1e0::/48 counter accept\n", tgt.outIf, tgt.cidr, tgt.outIf, tgt.cidr)
					}
				} else {
					fmt.Fprintf(&b, " iifname \"tailscale0\" oifname %q ip saddr 100.64.0.0/10 ip daddr %s counter accept\n iifname %q oifname \"tailscale0\" ip saddr %s ip daddr 100.64.0.0/10 counter accept\n", tgt.outIf, tgt.cidr, tgt.outIf, tgt.cidr)
				}
			}
			if c.Tailscale.ExitNode {
				fmt.Fprintf(&b, " iifname \"tailscale0\" oifname %q ip saddr 100.64.0.0/10 ip daddr != %s counter accept\n iifname %q oifname \"tailscale0\" ip daddr 100.64.0.0/10 ct state established,related counter accept\n", w, subnet, w)
				if lanIPv6Active {
					fmt.Fprintf(&b, " iifname \"tailscale0\" oifname %q ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr != { fe80::/10, fc00::/7, ::1/128, ff00::/8 } counter accept\n iifname %q oifname \"tailscale0\" ip6 daddr fd7a:115c:a1e0::/48 ct state established,related counter accept\n", w, w)
				}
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
	if !p.LinkOnly {
		if hasActivePortForward(c.PortForwards) {
			fmt.Fprintf(&b, " chain prerouting_nat {\n type nat hook prerouting priority dstnat; policy accept;\n")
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
		fmt.Fprintf(&b, " chain acct_up {\n type filter hook prerouting priority mangle; policy accept;\n iifname %q ip saddr %s ip saddr != %s ip daddr != %s ip daddr != 224.0.0.0/3 update @client_up { ip saddr counter }\n", l, subnet, ip, subnet)
		if lanIPv6Active {
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv6 ip6 saddr != { fe80::/10, ::/128, ::1/128, ff00::/8 } ip6 daddr != { fe80::/10, ff00::/8 } update @client_up6 { ip6 saddr counter }\n", l)
		}
		b.WriteString(" }\n")
		fmt.Fprintf(&b, " chain acct_down {\n type filter hook postrouting priority filter; policy accept;\n oifname %q ip daddr %s ip daddr != %s ip saddr != %s ip saddr != 224.0.0.0/3 update @client_down { ip daddr counter }\n", l, subnet, ip, subnet)
		if lanIPv6Active {
			fmt.Fprintf(&b, " oifname %q meta nfproto ipv6 ip6 daddr != { fe80::/10, ::/128, ::1/128, ff00::/8 } ip6 saddr != { fe80::/10, ff00::/8 } update @client_down6 { ip6 daddr counter }\n", l)
		}
		b.WriteString(" }\n")
	}
	if p.Proxy != nil {
		fmt.Fprintf(&b, " chain protect_output {\n type filter hook output priority filter; policy accept;\n oifname %q ip daddr { %s } counter drop\n }\n", w, strings.Join(p.Proxy.Forced, ", "))
	}
	return b.String() + "}\n"
}
func (p Plan) baseDNS() string {
	l := p.Config.LAN
	ip := netip.MustParsePrefix(l.AddressCIDR).Addr()
	conf := fmt.Sprintf(`interface=%s
except-interface=lo
bind-dynamic
no-hosts
domain-needed
bogus-priv
resolv-file=/run/systemd/resolve/resolv.conf
dhcp-range=%s,%s,12h
dhcp-option=option:router,%s
dhcp-option=option:dns-server,%s
dhcp-leasefile=/var/lib/linux-router-kit/dnsmasq.leases
`, p.lan(), l.DHCPStart, l.DHCPEnd, ip, ip)
	for _, sl := range l.StaticLeases {
		mac := sl.MAC
		if parsed, err := net.ParseMAC(sl.MAC); err == nil {
			mac = parsed.String()
		}
		if sl.Name != "" {
			conf += fmt.Sprintf("dhcp-host=%s,%s,%s\n", mac, sl.IP, sl.Name)
		} else {
			conf += fmt.Sprintf("dhcp-host=%s,%s\n", mac, sl.IP)
		}
	}
	if !p.LinkOnly && p.Config.LANIPv6Active() {
		lan := p.lan()
		conf += fmt.Sprintf("enable-ra\ndhcp-range=::,constructor:%s,ra-stateless,ra-names,12h\ndhcp-option=option6:dns-server,[::]\nra-param=%s,10,600\n", lan, lan)
	}
	return conf
}

func (p Plan) dns() string {
	conf := p.baseDNS()
	if p.Proxy != nil {
		conf = strings.Replace(conf, "resolv-file=/run/systemd/resolve/resolv.conf\n", p.Proxy.dns(), 1)
	} else if p.CustomDAE != "" {
		conf = strings.Replace(conf, "resolv-file=/run/systemd/resolve/resolv.conf\n", "no-resolv\ncache-size=0\nserver=127.0.0.1#15353\n", 1)
	}
	return conf
}

// renderDNSWithExtensions combines base DNS, persistent proxy constraints, and
// runtime component extensions. When home-dns is unavailable, local domains stay
// local instead of leaking to public upstream resolvers.
func (p Plan) renderDNSWithExtensions(homeDNSReady bool) string {
	return renderAddonDNS(p.dns(), homeDNSReady)
}

// PersistentPolicySummary describes security constraints enforced by core
// nftables/dnsmasq regardless of whether optional proxy processes are running.
type PersistentPolicySummary struct {
	HasProxy         bool
	CustomDAE        bool
	DropLANPort53    bool
	ForcedBlocked    []string
	AllowedDirect    []string
	RestrictedDNS    bool
	AllowFallbackOrd bool
}

func (p Plan) persistentPolicy() PersistentPolicySummary {
	sum := PersistentPolicySummary{
		HasProxy:      p.Proxy != nil,
		CustomDAE:     p.CustomDAE != "",
		DropLANPort53: p.Proxy != nil || p.CustomDAE != "",
		RestrictedDNS: p.Proxy != nil || p.CustomDAE != "",
	}
	if p.Proxy != nil {
		sum.ForcedBlocked = append([]string{}, p.Proxy.Forced...)
		sum.AllowedDirect = append([]string{}, p.Proxy.Direct...)
		if p.Proxy.AllowFallback {
			sum.AllowedDirect = append(sum.AllowedDirect, p.Proxy.Ordinary...)
			sum.AllowFallbackOrd = len(p.Proxy.Ordinary) > 0
		}
	}
	return sum
}
