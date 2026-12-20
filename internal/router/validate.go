package router

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
)

var leaseName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func Validate(c Config, inv Inventory) Report {
	r := Report{Errors: []Issue{}, Pending: []Issue{}, Handoffs: []Handoff{}}
	invalid := func(f, k, m string) { r.Errors = append(r.Errors, Issue{f, k, m}) }
	pending := func(f, k, m string) { r.Pending = append(r.Pending, Issue{f, k, m}) }
	by := map[string]Interface{}
	for _, i := range inv.Interfaces {
		if _, ok := by[i.Name]; ok {
			invalid("inventory.interfaces", "duplicate", "duplicate inventory entry: "+i.Name)
		}
		by[i.Name] = i
	}
	seen := map[string]string{}
	selectIF := func(f, n string, lan bool) {
		if !ifaceName.MatchString(n) || n == Bridge {
			invalid(f, "interface_name", "select a valid, non-reserved Linux interface")
			return
		}
		if other, ok := seen[n]; ok {
			invalid(f, "duplicate", "same interface as "+other)
			return
		}
		seen[n] = f
		beforeErrors := len(r.Errors)
		i, ok := by[n]
		if !ok {
			invalid(f, "missing", "interface not present in inventory")
			return
		}
		if i.Kind == "loopback" || i.Kind == "bridge" || i.Kind == "bond" || (i.Master != "" && !(lan && i.Master == Bridge && len(c.LAN.Interfaces) > 1 && i.Ownership == "managed" && by[Bridge].Ownership == "managed")) {
			invalid(f, "ineligible", "interface is loopback, a bridge/bond, or belongs to another master")
		}
		if mac, ok := c.ExpectedMAC[n]; ok && !equalMAC(i.MAC, mac) {
			invalid(f, "identity_changed", "MAC differs from configured identity or cannot be verified")
		}
		h := Handoff{Interface: n, Decision: "refuse", Sources: i.Sources}
		switch {
		case len(i.Managers) > 1:
			invalid(f, "multiple_managers", "multiple interface writers in inventory")
		case i.Ownership == "managed":
			h.Decision = "already_managed"
		case i.Ownership == "idle" && len(i.Sources) == 0 && len(i.Managers) == 0 && len(i.Addresses) == 0:
			h.Decision = "configure"
		case i.Ownership == "migratable" && i.LosslessMigration && len(i.Sources) == 1:
			h.Decision = "confirm_migration"
			pending(f, "migration_confirmation", "review and explicitly confirm migration from "+i.Sources[0])
		case i.Ownership == "unknown" || i.Ownership == "":
			pending(f, "ownership_unverified", "inspect source configuration and writers; do not apply")
		default:
			invalid(f, "unsafe_handoff", "configuration cannot be handed off without loss")
		}
		if len(r.Errors) != beforeErrors {
			h.Decision = "refuse"
		}
		r.Handoffs = append(r.Handoffs, h)
	}
	selectIF("wan.interface", c.WAN.Interface, false)
	if len(c.LAN.Interfaces) == 0 {
		invalid("lan.interfaces", "required", "select at least one LAN interface")
	}
	for i, n := range c.LAN.Interfaces {
		selectIF(fmt.Sprintf("lan.interfaces[%d]", i), n, true)
	}
	macKeys := make([]string, 0, len(c.ExpectedMAC))
	for n := range c.ExpectedMAC {
		macKeys = append(macKeys, n)
	}
	sort.Strings(macKeys)
	for _, n := range macKeys {
		if _, ok := seen[n]; !ok {
			invalid("expected_mac."+n, "unselected", "MAC assertion names an unselected interface")
		}
	}
	dev := ""
	if len(c.LAN.Interfaces) > 1 {
		dev = Bridge
		if b, ok := by[Bridge]; ok && (b.Kind != "bridge" || b.Ownership != "managed" || len(b.Managers) > 1) {
			invalid("lan.interfaces", "bridge_occupied", Bridge+" exists and is not a verified project bridge")
		}
		for _, i := range inv.Interfaces {
			if i.Master == Bridge && !slices.Contains(c.LAN.Interfaces, i.Name) {
				pending("lan.interfaces", "bridge_member_change", "review removal of existing bridge member "+i.Name)
			}
		}
	} else if len(c.LAN.Interfaces) == 1 {
		dev = c.LAN.Interfaces[0]
	}
	lp := v4Prefix(c.LAN.AddressCIDR)
	if !lp.IsValid() || lp.Bits() == 0 || lp.Bits() > 30 || !host(lp, lp.Addr()) {
		invalid("lan.address_cidr", "lan_cidr", "use a usable IPv4 address with prefix length /1–/30")
	}
	low, high := v4(c.LAN.DHCPStart), v4(c.LAN.DHCPEnd)
	if !host(lp, low) {
		invalid("lan.dhcp_start", "pool_address", "must be a usable address in the LAN subnet")
	}
	if !host(lp, high) {
		invalid("lan.dhcp_end", "pool_address", "must be a usable address in the LAN subnet")
	}
	if low.IsValid() && high.IsValid() {
		if low.Compare(high) > 0 {
			invalid("lan.dhcp_end", "pool_order", "must be greater than or equal to pool start")
		}
		if lp.IsValid() && low.Compare(lp.Addr()) <= 0 && high.Compare(lp.Addr()) >= 0 {
			invalid("lan.dhcp_start", "pool_gateway", "pool must exclude the LAN gateway")
		}
	}
	leaseMACs := map[string]bool{}
	leaseIPs := map[netip.Addr]bool{}
	for i, sl := range c.LAN.StaticLeases {
		field := fmt.Sprintf("lan.static_leases[%d]", i)
		mac, err := net.ParseMAC(sl.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			invalid(field+".mac", "static_lease_mac", "invalid unicast Ethernet MAC")
		} else if leaseMACs[mac.String()] {
			invalid(field+".mac", "static_lease_duplicate", "duplicate static lease MAC")
		} else {
			leaseMACs[mac.String()] = true
		}
		addr := v4(sl.IP)
		if !host(lp, addr) || addr == lp.Addr() {
			invalid(field+".ip", "static_lease_ip", "static lease IP must be a usable host address outside the gateway")
		} else if low.IsValid() && high.IsValid() && addr.Compare(low) >= 0 && addr.Compare(high) <= 0 {
			invalid(field+".ip", "static_lease_pool_overlap", "static lease IP must be outside dynamic DHCP pool")
		} else if leaseIPs[addr] {
			invalid(field+".ip", "static_lease_duplicate", "duplicate static lease IP")
		} else {
			leaseIPs[addr] = true
		}
		if sl.Name != "" && !leaseName.MatchString(sl.Name) {
			invalid(field+".name", "static_lease_name", "invalid static lease hostname")
		}
	}
	if c.WAN.Mode != "pppoe" && c.WAN.PPPoE != nil {
		invalid("wan.pppoe", "mixed_modes", "PPPoE settings are only allowed in pppoe mode")
	}
	switch c.WAN.Mode {
	case "static":
		wp := v4Prefix(c.WAN.AddressCIDR)
		if !host(wp, wp.Addr()) || wp.Bits() == 0 || wp.Bits() == 32 {
			invalid("wan.address_cidr", "wan_cidr", "use a usable IPv4 address and an on-link prefix")
		}
		g := v4(c.WAN.Gateway)
		if !host(wp, g) || g == wp.Addr() {
			invalid("wan.gateway", "gateway", "gateway must be a different usable on-link IPv4 address")
		}
		if lp.Overlaps(wp) {
			invalid("lan.address_cidr", "subnet_overlap", "LAN overlaps desired WAN subnet")
		}
		if len(c.WAN.DNS) == 0 {
			invalid("wan.dns", "required", "provide at least one upstream DNS address")
		}
		for i, s := range c.WAN.DNS {
			a := v4(s)
			if !unicast(a) || a == lp.Addr() || a == wp.Addr() {
				invalid(fmt.Sprintf("wan.dns[%d]", i), "dns", "must be a usable upstream IPv4 address, not the router itself")
			}
		}
	case "dhcp":
		if c.WAN.AddressCIDR != "" || c.WAN.Gateway != "" || len(c.WAN.DNS) > 0 {
			invalid("wan.mode", "mixed_modes", "static WAN fields are not allowed in DHCP mode")
		}
		found := false
		for _, s := range by[c.WAN.Interface].Addresses {
			p := v4Prefix(s)
			if p.IsValid() && unicast(p.Addr()) {
				found = true
				if lp.Overlaps(p) {
					invalid("lan.address_cidr", "subnet_overlap", "LAN overlaps observed WAN address "+s)
				}
			}
		}
		if !found {
			pending("wan.interface", "dhcp_unverified", "no usable WAN IPv4 address observed")
		}
		pending("wan.mode", "dhcp_renewal", "verify actual DHCP lease, upstream DNS and overlap after renewal in the lab")
	case "pppoe":
		if c.WAN.AddressCIDR != "" || c.WAN.Gateway != "" || len(c.WAN.DNS) > 0 {
			invalid("wan.mode", "mixed_modes", "static WAN fields are not allowed in PPPoE mode")
		}
		if c.WAN.PPPoE == nil {
			invalid("wan.pppoe", "required", "PPPoE configuration is required in pppoe mode")
		} else {
			validatePPPoEUsername("wan.pppoe.username", c.WAN.PPPoE.Username, invalid)
			if c.WAN.PPPoE.MTU != 0 && (c.WAN.PPPoE.MTU < 576 || c.WAN.PPPoE.MTU > DefaultPPPoEMTU) {
				invalid("wan.pppoe.mtu", "pppoe_mtu", fmt.Sprintf("PPPoE MTU must be between 576 and %d", DefaultPPPoEMTU))
			}
		}
		for _, s := range by[PPPoEInterface].Addresses {
			p := v4Prefix(s)
			if p.IsValid() && unicast(p.Addr()) && lp.Overlaps(p) {
				invalid("lan.address_cidr", "subnet_overlap", "LAN overlaps observed PPPoE WAN address "+s)
			}
		}
	default:
		invalid("wan.mode", "mode", "mode must be dhcp, static, or pppoe")
	}
	seenRoutes := map[netip.Prefix]bool{}
	for i, rt := range c.Routes {
		field := fmt.Sprintf("routes[%d]", i)
		p := v4Prefix(rt.To)
		if !p.IsValid() || p.Bits() == 0 || p.Masked() != p {
			invalid(field+".to", "route_to", "must be a canonical non-default IPv4 network CIDR")
		} else if lp.IsValid() && p.Overlaps(lp) {
			invalid(field+".to", "route_lan_overlap", "static route destination must not overlap the LAN subnet")
		} else if seenRoutes[p] {
			invalid(field+".to", "route_duplicate", "duplicate static route destination")
		} else {
			seenRoutes[p] = true
		}
		via := v4(rt.Via)
		switch rt.Scope {
		case "", "lan":
			if !host(lp, via) || via == lp.Addr() {
				invalid(field+".via", "route_via", "LAN route next-hop must be a usable LAN IP outside the router itself")
			}
		case "wan":
			if c.WAN.Mode == "pppoe" {
				invalid(field+".scope", "route_wan_pppoe", "WAN-scoped static routes are not supported in PPPoE mode")
			} else if c.WAN.Mode == "static" {
				wp := v4Prefix(c.WAN.AddressCIDR)
				if !host(wp, via) || via == wp.Addr() {
					invalid(field+".via", "route_via", "WAN route next-hop must be a usable on-link WAN IP")
				}
			} else if !unicast(via) || (lp.IsValid() && lp.Contains(via)) {
				invalid(field+".via", "route_via", "WAN route next-hop must be a usable unicast IPv4 address outside LAN")
			}
		default:
			invalid(field+".scope", "route_scope", "route scope must be lan or wan")
		}
		validateRuleName(field+".name", "route_name", "route name", rt.Name, invalid)
	}
	seenPF := map[Service]bool{}
	for i, pf := range c.PortForwards {
		field := fmt.Sprintf("port_forwards[%d]", i)
		validateRuleName(field+".name", "port_forward_name", "port forward name", pf.Name, invalid)
		var protos []string
		switch pf.Protocol {
		case "tcp":
			protos = []string{"tcp"}
		case "udp":
			protos = []string{"udp"}
		case "both":
			protos = []string{"tcp", "udp"}
		default:
			invalid(field+".protocol", "port_forward_protocol", "protocol must be tcp, udp, or both")
		}
		if pf.ExternalPort == 0 {
			invalid(field+".external_port", "port_forward_port", "external port must be 1–65535")
		} else if c.WAN.Mode == "dhcp" && pf.ExternalPort == 68 && slices.Contains(protos, "udp") {
			invalid(field+".external_port", "port_forward_reserved", "cannot forward udp/68 while WAN uses DHCP")
		}
		target := v4(pf.InternalIP)
		if !host(lp, target) || target == lp.Addr() {
			invalid(field+".internal_ip", "port_forward_ip", "internal IP must be a usable LAN host outside the router itself")
		}
		for _, proto := range protos {
			if pf.ExternalPort == 0 {
				continue
			}
			key := Service{proto, pf.ExternalPort}
			if seenPF[key] {
				invalid(field+".external_port", "port_forward_duplicate", fmt.Sprintf("duplicate port forward for %s/%d", proto, pf.ExternalPort))
			} else {
				seenPF[key] = true
			}
		}
	}
	if ts := c.Tailscale; ts != nil {
		if !ts.Enabled && c.LAN.TailscaleManagement {
			invalid("tailscale.enabled", "tailscale_conflict", "disable tailscale_management before disabling Tailscale component")
		}
		tsCGNAT := netip.MustParsePrefix("100.64.0.0/10")
		seenTS := map[netip.Prefix]bool{}
		for i, raw := range ts.AdvertiseRoutes {
			field := fmt.Sprintf("tailscale.advertise_routes[%d]", i)
			p := v4Prefix(raw)
			if !p.IsValid() || p.Bits() == 0 || p.Masked() != p {
				invalid(field, "tailscale_route", "must be a canonical non-default IPv4 CIDR")
			} else if p.Overlaps(tsCGNAT) {
				invalid(field, "tailscale_cgnat", "advertised route must not overlap 100.64.0.0/10")
			} else if seenTS[p] {
				invalid(field, "tailscale_route_duplicate", "duplicate advertised Tailscale route")
			} else {
				seenTS[p] = true
			}
		}
	}
	// Reject overlapping connected networks we do not own. A selected LAN
	// member or verified existing bridge is intentionally part of the same LAN.
	for _, i := range inv.Interfaces {
		if i.Name == c.WAN.Interface || slices.Contains(c.LAN.Interfaces, i.Name) || (i.Name == dev && i.Ownership == "managed") || i.Kind == "loopback" || (c.WAN.Mode == "pppoe" && i.Name == PPPoEInterface) {
			continue
		}
		for _, s := range i.Addresses {
			if lp.Overlaps(v4Prefix(s)) {
				invalid("lan.address_cidr", "unmanaged_overlap", "LAN overlaps connected address on "+i.Name+": "+s)
			}
		}
	}
	required := []Service{{"tcp", 53}, {"udp", 53}, {"udp", 67}}
	check := map[Service]bool{}
	for _, s := range required {
		check[s] = true
	}
	mgmt := map[Service]bool{}
	for i, s := range c.LAN.Management {
		if (s.Protocol != "tcp" && s.Protocol != "udp") || s.Port == 0 || check[s] || mgmt[s] {
			invalid(fmt.Sprintf("lan.management[%d]", i), "management_service", "choose a unique non-DHCP/DNS TCP or UDP service")
		}
		mgmt[s] = true
	}
	// Only DHCP/DNS listeners are started by this suite. Management entries
	// describe filter exceptions for existing services, not new listeners.
	for _, l := range inv.Listeners {
		if !check[Service{l.Protocol, l.Port}] || l.ProjectOwned || (l.Interface != "" && l.Interface != dev && !slices.Contains(c.LAN.Interfaces, l.Interface)) {
			continue
		}
		a, err := netip.ParseAddr(l.Address)
		if err != nil || l.Address == "" {
			pending("inventory.listeners", "bind_unknown", fmt.Sprintf("cannot verify %s/%d listener bind", l.Protocol, l.Port))
		} else if a.IsUnspecified() || a.Unmap() == lp.Addr() || (l.Port == 67 && l.Interface != "") {
			invalid("lan", "port_conflict", fmt.Sprintf("%s/%d already bound at %s", l.Protocol, l.Port, l.Address))
		}
	}
	if !inv.ListenersVerified {
		pending("inventory.listeners", "listeners_unverified", "listener ownership/scope not fully verified")
	}
	if !inv.L2IsolationConfirmed {
		pending("lan.interfaces", "l2_unverified", "confirm WAN/LAN switching isolation in the VM console")
	}
	r.Status = "valid"
	if len(r.Pending) > 0 {
		r.Status = "needs_verification"
	}
	if len(r.Errors) > 0 {
		r.Status = "invalid"
	}
	return r
}

func validateRuleName(field, code, label, name string, invalid func(string, string, string)) {
	if len(name) > 64 {
		invalid(field, code, label+" must be at most 64 bytes")
		return
	}
	for _, ch := range name {
		if ch < 0x20 || ch == 0x7f {
			invalid(field, code, label+" contains control characters")
			return
		}
	}
}

func validatePPPoEUsername(field, name string, invalid func(string, string, string)) {
	if len(name) == 0 || len(name) > 128 {
		invalid(field, "pppoe_username", "PPPoE username must be 1–128 bytes")
		return
	}
	for _, ch := range name {
		if ch <= 0x20 || ch == 0x7f || ch == '"' || ch == '\\' || ch == '#' {
			invalid(field, "pppoe_username", "PPPoE username contains whitespace, quotes, backslash, #, or control characters")
			return
		}
	}
}
