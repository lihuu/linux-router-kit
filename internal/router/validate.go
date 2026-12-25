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
		tsULA := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
		tsLinkLocal := netip.MustParsePrefix("fe80::/10")
		tsLoopback := netip.MustParsePrefix("::1/128")
		tsMulticast := netip.MustParsePrefix("ff00::/8")
		tsUnspecified := netip.MustParsePrefix("::/128")
		seenTS := map[netip.Prefix]bool{}
		for i, raw := range ts.AdvertiseRoutes {
			field := fmt.Sprintf("tailscale.advertise_routes[%d]", i)
			if p := v4Prefix(raw); p.IsValid() {
				if p.Bits() == 0 || p.Masked() != p {
					invalid(field, "tailscale_route", "must be a canonical non-default IPv4 or IPv6 CIDR")
				} else if p.Overlaps(tsCGNAT) {
					invalid(field, "tailscale_cgnat", "advertised route must not overlap 100.64.0.0/10")
				} else if seenTS[p] {
					invalid(field, "tailscale_route_duplicate", "duplicate advertised Tailscale route")
				} else {
					seenTS[p] = true
				}
			} else if p := v6Prefix(raw); p.IsValid() {
				switch {
				case p.Bits() == 0 || p.Masked() != p:
					invalid(field, "tailscale_route", "must be a canonical non-default IPv4 or IPv6 CIDR")
				case p.Overlaps(tsULA):
					invalid(field, "tailscale_ipv6_ula", "advertised IPv6 route must not overlap fd7a:115c:a1e0::/48")
				case p.Overlaps(tsLinkLocal):
					invalid(field, "tailscale_ipv6_reserved", "advertised IPv6 route must not overlap fe80::/10")
				case p.Overlaps(tsLoopback):
					invalid(field, "tailscale_ipv6_reserved", "advertised IPv6 route must not overlap ::1/128")
				case p.Overlaps(tsMulticast):
					invalid(field, "tailscale_ipv6_reserved", "advertised IPv6 route must not overlap ff00::/8")
				case p.Overlaps(tsUnspecified):
					invalid(field, "tailscale_ipv6_reserved", "advertised IPv6 route must not overlap ::/128")
				case ts.Enabled && !c.LANIPv6Active():
					invalid(field, "tailscale_ipv6_disabled", "IPv6 advertised route requires IPv6 enabled with LAN IPv6 active")
				case seenTS[p]:
					invalid(field, "tailscale_route_duplicate", "duplicate advertised Tailscale route")
				default:
					seenTS[p] = true
				}
			} else {
				invalid(field, "tailscale_route", "must be a canonical non-default IPv4 or IPv6 CIDR")
			}
		}
	}
	var lanStaticGW, lanULAGW netip.Addr
	if c.IPv6 != nil {
		lanStaticGW, lanULAGW = validateIPv6(c, invalid)
	}
	validateIPv6Rules(c, invalid)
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
	if c.LANIPv6Active() {
		required = append(required, Service{"udp", 547})
	}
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
		} else {
			unmapped := a.Unmap()
			conflict := a.IsUnspecified() || unmapped == lp.Addr() || ((l.Port == 67 || l.Port == 547) && l.Interface != "")
			if c.LANIPv6Active() && ((lanStaticGW.IsValid() && unmapped == lanStaticGW) || (lanULAGW.IsValid() && unmapped == lanULAGW)) {
				conflict = true
			}
			if conflict {
				invalid("lan", "port_conflict", fmt.Sprintf("%s/%d already bound at %s", l.Protocol, l.Port, l.Address))
			}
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

func validateIPv6(c Config, invalid func(string, string, string)) (lanStaticGW, lanULAGW netip.Addr) {
	v6cfg := c.IPv6

	// Basic format checks always run when c.IPv6 != nil so dirty config cannot be saved,
	// even when ipv6.enabled is false.
	switch v6cfg.WAN.Mode {
	case "", "auto", "static", "disabled":
	default:
		invalid("ipv6.wan.mode", "ipv6_wan_mode", "IPv6 WAN mode must be auto, static, or disabled")
	}
	if v6cfg.WAN.PDHintLength != 0 && (v6cfg.WAN.PDHintLength < 48 || v6cfg.WAN.PDHintLength > 64) {
		invalid("ipv6.wan.pd_hint_length", "ipv6_pd_hint_length", "PD hint length must be 0 or between 48 and 64")
	}

	var wp6 netip.Prefix
	wp6Valid := false
	if v6cfg.WAN.AddressCIDR != "" {
		wp6 = v6Prefix(v6cfg.WAN.AddressCIDR)
		if !v6Host(wp6, wp6.Addr()) {
			invalid("ipv6.wan.address_cidr", "ipv6_wan_cidr", "use a usable global unicast IPv6 address with prefix length /1–/126")
		} else {
			wp6Valid = true
		}
	}

	switch v6cfg.LAN.Mode {
	case "", "slaac", "disabled":
	default:
		invalid("ipv6.lan.mode", "ipv6_lan_mode", "IPv6 LAN mode must be slaac or disabled")
	}

	var lanStaticPfx netip.Prefix
	lanStaticValid := false
	if v6cfg.LAN.StaticPrefix != "" {
		lanStaticPfx = v6Prefix(v6cfg.LAN.StaticPrefix)
		if !lanStaticPfx.IsValid() || lanStaticPfx.Bits() != 64 || lanStaticPfx.Masked() != lanStaticPfx || !v6GlobalUnicast(lanStaticPfx.Addr()) {
			invalid("ipv6.lan.static_prefix", "ipv6_lan_static_prefix", "static_prefix must be a canonical /64 global unicast IPv6 prefix")
		} else {
			lanStaticValid = true
			lanStaticGW = PrefixGatewayAddr(lanStaticPfx).Addr()
		}
	}

	var lanULAPfx netip.Prefix
	if v6cfg.LAN.ULAPrefix != "" {
		lanULAPfx = v6Prefix(v6cfg.LAN.ULAPrefix)
		if !lanULAPfx.IsValid() || lanULAPfx.Bits() != 64 || lanULAPfx.Masked() != lanULAPfx || !v6ULA(lanULAPfx.Addr()) {
			invalid("ipv6.lan.ula_prefix", "ipv6_lan_ula_prefix", "ula_prefix must be a canonical /64 prefix inside fd00::/8")
		} else if v6cfg.LAN.ULAEnabled {
			lanULAGW = PrefixGatewayAddr(lanULAPfx).Addr()
		}
	}

	if v6cfg.WAN.Gateway != "" {
		gw := v6(v6cfg.WAN.Gateway)
		ok := gw.IsValid() && (gw.IsLinkLocalUnicast() || (v6GlobalUnicast(gw) && (!wp6Valid || (gw != wp6.Addr() && wp6.Contains(gw)))))
		if !ok {
			invalid("ipv6.wan.gateway", "ipv6_wan_gateway", "gateway must be a link-local fe80::/10 address or a different on-link global unicast IPv6 address")
		}
	}

	for i, s := range v6cfg.WAN.DNS {
		a := v6(s)
		self := (wp6Valid && a == wp6.Addr()) || (lanStaticGW.IsValid() && a == lanStaticGW) || (lanULAGW.IsValid() && a == lanULAGW)
		if !v6Unicast(a) || self {
			invalid(fmt.Sprintf("ipv6.wan.dns[%d]", i), "ipv6_wan_dns", "must be a usable upstream unicast IPv6 address, not the router itself")
		}
	}

	if !c.IPv6Enabled() {
		return netip.Addr{}, netip.Addr{}
	}

	effWAN6 := v6cfg.WAN.EffectiveMode(c.WAN.Mode)
	effLAN6 := v6cfg.LAN.EffectiveMode()

	switch c.WAN.Mode {
	case "pppoe":
		if effWAN6 == "static" || effWAN6 == "disabled" {
			invalid("ipv6.wan.mode", "ipv6_wan_pppoe_mode", "PPPoE WAN only allows auto IPv6 mode")
		}
	case "static":
		if effWAN6 == "auto" {
			invalid("ipv6.wan.mode", "ipv6_wan_static_mode", "static WAN requires ipv6.wan.mode to be static or disabled")
		}
	}

	switch effWAN6 {
	case "static":
		if v6cfg.WAN.AddressCIDR == "" {
			invalid("ipv6.wan.address_cidr", "required", "static IPv6 WAN requires address_cidr")
		}
		if v6cfg.WAN.Gateway == "" {
			invalid("ipv6.wan.gateway", "required", "static IPv6 WAN requires gateway")
		}
		if len(v6cfg.WAN.DNS) == 0 {
			invalid("ipv6.wan.dns", "required", "provide at least one upstream IPv6 DNS address")
		}
	case "auto":
		if v6cfg.WAN.AddressCIDR != "" || v6cfg.WAN.Gateway != "" || len(v6cfg.WAN.DNS) > 0 {
			invalid("ipv6.wan.mode", "mixed_modes", "static IPv6 WAN fields are not allowed in auto mode")
		}
	case "disabled":
		if v6cfg.WAN.AddressCIDR != "" || v6cfg.WAN.Gateway != "" || len(v6cfg.WAN.DNS) > 0 {
			invalid("ipv6.wan.mode", "mixed_modes", "static IPv6 WAN fields are not allowed when IPv6 WAN is disabled")
		}
	}

	switch effLAN6 {
	case "disabled":
		if effWAN6 == "disabled" {
			invalid("ipv6.lan.mode", "ipv6_both_disabled", "WAN and LAN IPv6 cannot both be disabled; disable ipv6.enabled instead")
		}
		if v6cfg.LAN.StaticPrefix != "" {
			invalid("ipv6.lan.static_prefix", "ipv6_lan_disabled_conflict", "static_prefix is not allowed when ipv6.lan.mode is disabled")
		}
		if v6cfg.LAN.ULAEnabled {
			invalid("ipv6.lan.ula_enabled", "ipv6_lan_disabled_conflict", "ula_enabled is not allowed when ipv6.lan.mode is disabled")
		}
		for i, rule := range c.IPv6Rules {
			if !rule.Disabled {
				invalid(fmt.Sprintf("ipv6_rules[%d]", i), "ipv6_lan_disabled_conflict", "active IPv6 firewall rules are not allowed when ipv6.lan.mode is disabled")
			}
		}
	case "slaac":
		if effWAN6 == "static" && wp6Valid && lanStaticValid && lanStaticPfx.Overlaps(wp6) {
			invalid("ipv6.lan.static_prefix", "ipv6_subnet_overlap", "LAN static IPv6 prefix overlaps static WAN IPv6 subnet")
		}
		if v6cfg.LAN.ULAEnabled && v6cfg.LAN.ULAPrefix == "" {
			invalid("ipv6.lan.ula_prefix", "required", "ula_prefix is required when ula_enabled is true")
		}
		if effWAN6 == "disabled" && !v6cfg.LAN.ULAEnabled && v6cfg.LAN.StaticPrefix == "" {
			invalid("ipv6.lan.mode", "ipv6_no_prefix_source", "LAN IPv6 requires a prefix source (WAN auto/static, static_prefix, or ula_enabled)")
		}
	}

	return lanStaticGW, lanULAGW
}

func validateIPv6Rules(c Config, invalid func(string, string, string)) {
	type ruleKey struct {
		proto  string
		mode   string
		target string
	}
	type portRange struct {
		start uint16
		end   uint16
	}
	seen := map[ruleKey][]portRange{}

	for i, rule := range c.IPv6Rules {
		field := fmt.Sprintf("ipv6_rules[%d]", i)
		validateRuleName(field+".name", "ipv6_rule_name", "IPv6 rule name", rule.Name, invalid)

		var protos []string
		switch rule.Protocol {
		case "tcp":
			protos = []string{"tcp"}
		case "udp":
			protos = []string{"udp"}
		case "both":
			protos = []string{"tcp", "udp"}
		default:
			invalid(field+".protocol", "ipv6_rule_protocol", "protocol must be tcp, udp, or both")
		}

		portOK := true
		if rule.Port == 0 {
			invalid(field+".port", "ipv6_rule_port", "port must be 1–65535")
			portOK = false
		}
		if rule.PortEnd != 0 && rule.PortEnd < rule.Port {
			invalid(field+".port_end", "ipv6_rule_port_end", "port_end must be 0 or greater than or equal to port")
			portOK = false
		}

		var normalizedTarget string
		targetOK := false
		matchMode := rule.EffectiveMatchMode()
		switch rule.MatchMode {
		case "", "suffix":
			if a, ok := v6SuffixAddr(rule.Target); !ok {
				invalid(field+".target", "ipv6_rule_target", "suffix target must be a non-zero 64-bit IPv6 interface ID (high 64 bits zero)")
			} else {
				normalizedTarget = a.String()
				targetOK = true
			}
		case "address":
			a := v6(rule.Target)
			if !v6GlobalUnicast(a) {
				invalid(field+".target", "ipv6_rule_target", "address target must be a global unicast IPv6 address (ULA, link-local, multicast, loopback, unspecified, and IPv4-mapped are rejected)")
			} else {
				normalizedTarget = a.String()
				targetOK = true
			}
		default:
			invalid(field+".match_mode", "ipv6_rule_match_mode", "match_mode must be suffix or address")
		}

		if rule.Disabled || !portOK || !targetOK || len(protos) == 0 {
			continue
		}
		cur := portRange{start: rule.Port, end: rule.EffectivePortEnd()}
		for _, proto := range protos {
			key := ruleKey{proto: proto, mode: matchMode, target: normalizedTarget}
			overlapped := false
			for _, prev := range seen[key] {
				if cur.start <= prev.end && prev.start <= cur.end {
					invalid(field+".port", "ipv6_rule_overlap", fmt.Sprintf("overlapping IPv6 rule port range for %s %s %s (%d–%d)", proto, matchMode, normalizedTarget, cur.start, cur.end))
					overlapped = true
					break
				}
			}
			if !overlapped {
				seen[key] = append(seen[key], cur)
			}
		}
	}
}
