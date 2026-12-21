package router

import (
	"fmt"
	"net"
	"strings"
)

// NetplanCandidate renders a Netplan preview only. Pending confirmations
// still gate the transaction. Rendering never grants permission to apply.
func NetplanCandidate(c Config, inv Inventory) ([]byte, error) {
	report := Validate(c, inv)
	if len(report.Errors) > 0 {
		return nil, fmt.Errorf("expected valid router configuration: %v", report.Errors)
	}
	for _, h := range report.Handoffs {
		if h.Decision == "refuse" {
			return nil, fmt.Errorf("ownership unresolved: %s", h.Interface)
		}
	}
	var b strings.Builder
	var lanRoutes, wanRoutes []StaticRoute
	for _, rt := range c.Routes {
		if rt.EffectiveScope() == "wan" {
			wanRoutes = append(wanRoutes, rt)
		} else {
			lanRoutes = append(lanRoutes, rt)
		}
	}
	writeAddresses := func(indent string, addrs []string) {
		quoted := make([]string, len(addrs))
		for i, a := range addrs {
			quoted[i] = fmt.Sprintf("%q", a)
		}
		fmt.Fprintf(&b, "%saddresses: [%s]\n", indent, strings.Join(quoted, ", "))
	}
	writeRoutes := func(indent string, list []StaticRoute) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(&b, "%sroutes:\n", indent)
		for _, rt := range list {
			fmt.Fprintf(&b, "%s  - to: %q\n%s    via: %q\n", indent, rt.To, indent, rt.Via)
		}
	}
	writeNameservers := func(indent string, dns []string) {
		if len(dns) == 0 {
			return
		}
		fmt.Fprintf(&b, "%snameservers:\n%s  addresses:\n", indent, indent)
		for _, ip := range dns {
			fmt.Fprintf(&b, "%s    - %q\n", indent, ip)
		}
	}

	ipv6Enabled := c.IPv6Enabled()
	lan6Active := c.LANIPv6Active()
	wan6Mode := ""
	if ipv6Enabled {
		wan6Mode = c.IPv6.WAN.EffectiveMode(c.WAN.Mode)
	}
	wan6Static := ipv6Enabled && wan6Mode == "static"

	lanAddrs := []string{c.LAN.AddressCIDR}
	if lan6Active {
		if c.IPv6.LAN.StaticPrefix != "" {
			lanAddrs = append(lanAddrs, PrefixGatewayAddr(v6Prefix(c.IPv6.LAN.StaticPrefix)).String())
		}
		if c.IPv6.LAN.ULAEnabled && c.IPv6.LAN.ULAPrefix != "" {
			lanAddrs = append(lanAddrs, PrefixGatewayAddr(v6Prefix(c.IPv6.LAN.ULAPrefix)).String())
		}
	}
	lanLinkLocal := "[]"
	if lan6Active {
		lanLinkLocal = "[ipv6]"
	}
	wanLinkLocal := "[]"
	if ipv6Enabled && c.WAN.Mode != "pppoe" && wan6Mode != "disabled" {
		wanLinkLocal = "[ipv6]"
	}

	b.WriteString("network:\n  version: 2\n  ethernets:\n")
	seen := map[string]bool{}
	for _, name := range append([]string{c.WAN.Interface}, c.LAN.Interfaces...) {
		var mac net.HardwareAddr
		for _, i := range inv.Interfaces {
			if i.Name == name {
				mac, _ = net.ParseMAC(i.MAC)
			}
		}
		if len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || seen[mac.String()] {
			return nil, fmt.Errorf("missing, invalid or duplicate MAC for %s", name)
		}
		seen[mac.String()] = true
		linkLocal := "[]"
		switch {
		case name == c.WAN.Interface:
			linkLocal = wanLinkLocal
		case len(c.LAN.Interfaces) == 1:
			linkLocal = lanLinkLocal
		}
		fmt.Fprintf(&b, "    %q:\n      renderer: networkd\n      match:\n        name: %q\n        macaddress: %q\n      dhcp6: false\n      accept-ra: false\n      link-local: %s\n", name, name, mac.String(), linkLocal)
		switch {
		case name != c.WAN.Interface && len(c.LAN.Interfaces) > 1:
			b.WriteString("      dhcp4: false\n")
		case name != c.WAN.Interface:
			b.WriteString("      dhcp4: false\n")
			writeAddresses("      ", lanAddrs)
			writeRoutes("      ", lanRoutes)
		case c.WAN.Mode == "dhcp":
			b.WriteString("      dhcp4: true\n")
			if wan6Static {
				writeAddresses("      ", []string{c.IPv6.WAN.AddressCIDR})
				fmt.Fprintf(&b, "      routes:\n        - to: \"::/0\"\n          via: %q\n", c.IPv6.WAN.Gateway)
				for _, rt := range wanRoutes {
					fmt.Fprintf(&b, "        - to: %q\n          via: %q\n", rt.To, rt.Via)
				}
				writeNameservers("      ", c.IPv6.WAN.DNS)
			} else {
				writeRoutes("      ", wanRoutes)
			}
		case c.WAN.Mode == "pppoe":
			// Physical WAN stays L2-only while pppd manages ppp-wan L3/DNS/default route.
			b.WriteString("      dhcp4: false\n      optional: true\n")
		default:
			wanAddrs := []string{c.WAN.AddressCIDR}
			if wan6Static {
				wanAddrs = append(wanAddrs, c.IPv6.WAN.AddressCIDR)
			}
			b.WriteString("      dhcp4: false\n")
			writeAddresses("      ", wanAddrs)
			fmt.Fprintf(&b, "      routes:\n        - to: default\n          via: %q\n", c.WAN.Gateway)
			if wan6Static {
				fmt.Fprintf(&b, "        - to: \"::/0\"\n          via: %q\n", c.IPv6.WAN.Gateway)
			}
			for _, rt := range wanRoutes {
				fmt.Fprintf(&b, "        - to: %q\n          via: %q\n", rt.To, rt.Via)
			}
			var dns []string
			dns = append(dns, c.WAN.DNS...)
			if wan6Static {
				dns = append(dns, c.IPv6.WAN.DNS...)
			}
			writeNameservers("      ", dns)
		}
	}
	if len(c.LAN.Interfaces) > 1 {
		fmt.Fprintf(&b, "  bridges:\n    %s:\n      renderer: networkd\n      dhcp4: false\n      dhcp6: false\n      accept-ra: false\n      link-local: %s\n", Bridge, lanLinkLocal)
		writeAddresses("      ", lanAddrs)
		writeRoutes("      ", lanRoutes)
		b.WriteString("      interfaces:\n")
		for _, name := range c.LAN.Interfaces {
			fmt.Fprintf(&b, "        - %q\n", name)
		}
	}
	return []byte(b.String()), nil
}
