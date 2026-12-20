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
	writeRoutes := func(indent string, list []StaticRoute) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(&b, "%sroutes:\n", indent)
		for _, rt := range list {
			fmt.Fprintf(&b, "%s  - to: %q\n%s    via: %q\n", indent, rt.To, indent, rt.Via)
		}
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
		fmt.Fprintf(&b, "    %q:\n      renderer: networkd\n      match:\n        name: %q\n        macaddress: %q\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n", name, name, mac.String())
		switch {
		case name != c.WAN.Interface && len(c.LAN.Interfaces) > 1:
			b.WriteString("      dhcp4: false\n")
		case name != c.WAN.Interface:
			fmt.Fprintf(&b, "      dhcp4: false\n      addresses: [%q]\n", c.LAN.AddressCIDR)
			writeRoutes("      ", lanRoutes)
		case c.WAN.Mode == "dhcp":
			b.WriteString("      dhcp4: true\n")
			writeRoutes("      ", wanRoutes)
		case c.WAN.Mode == "pppoe":
			// Physical WAN stays L2-only while pppd manages ppp-wan L3/DNS/default route.
			b.WriteString("      dhcp4: false\n      optional: true\n")
		default:
			fmt.Fprintf(&b, "      dhcp4: false\n      addresses: [%q]\n      routes:\n        - to: default\n          via: %q\n", c.WAN.AddressCIDR, c.WAN.Gateway)
			for _, rt := range wanRoutes {
				fmt.Fprintf(&b, "        - to: %q\n          via: %q\n", rt.To, rt.Via)
			}
			if len(c.WAN.DNS) > 0 {
				b.WriteString("      nameservers:\n        addresses:\n")
				for _, ip := range c.WAN.DNS {
					fmt.Fprintf(&b, "          - %q\n", ip)
				}
			}
		}
	}
	if len(c.LAN.Interfaces) > 1 {
		fmt.Fprintf(&b, "  bridges:\n    %s:\n      renderer: networkd\n      dhcp4: false\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n      addresses: [%q]\n", Bridge, c.LAN.AddressCIDR)
		writeRoutes("      ", lanRoutes)
		b.WriteString("      interfaces:\n")
		for _, name := range c.LAN.Interfaces {
			fmt.Fprintf(&b, "        - %q\n", name)
		}
	}
	return []byte(b.String()), nil
}
