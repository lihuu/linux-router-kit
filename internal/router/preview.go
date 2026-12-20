package router

import (
	"fmt"
	"slices"
)

type Change struct {
	Target    string `json:"target"`
	Operation string `json:"operation"`
	Before    any    `json:"before,omitempty"`
	After     any    `json:"after,omitempty"`
	Evidence  string `json:"evidence"`
}

type Preview struct {
	ReadOnly bool     `json:"read_only"`
	Report   Report   `json:"report"`
	Changes  []Change `json:"changes"`
	Warnings []string `json:"warnings,omitempty"`
}

func Plan(c Config, inv Inventory, baseline *Inventory) Preview {
	result := Preview{ReadOnly: true, Report: Validate(c, inv), Changes: []Change{}, Warnings: inv.Warnings}
	if baseline != nil {
		checkBaseline(&result.Report, c, *baseline, inv)
	}
	if len(result.Report.Errors) > 0 {
		return result
	}
	by := map[string]Interface{}
	for _, i := range inv.Interfaces {
		by[i.Name] = i
	}
	for _, h := range result.Report.Handoffs {
		if h.Decision == "confirm_migration" {
			result.Changes = append(result.Changes, Change{h.Interface, "propose_migration", h.Sources, nil, "inventory; requires explicit confirmation"})
		}
	}
	var wanAddresses []string
	if c.WAN.Mode == "static" {
		wanAddresses = []string{c.WAN.AddressCIDR}
	}
	// Current addresses are observable; the persisted mode, default route,
	// DNS and DHCP settings are not inferred from link state.
	result.Changes = append(result.Changes, Change{
		"wan." + c.WAN.Interface, "propose_wan_configuration",
		struct {
			Addresses []string `json:"observed_addresses"`
		}{by[c.WAN.Interface].Addresses},
		struct {
			Mode      string       `json:"mode"`
			Addresses []string     `json:"addresses,omitempty"`
			Gateway   string       `json:"gateway,omitempty"`
			DNS       []string     `json:"dns,omitempty"`
			PPPoE     *PPPoEConfig `json:"pppoe,omitempty"`
		}{c.WAN.Mode, wanAddresses, c.WAN.Gateway, c.WAN.DNS, c.WAN.PPPoE},
		"addresses only; existing mode, routing and DNS ownership not inferred",
	})
	device := c.LAN.Interfaces[0]
	if len(c.LAN.Interfaces) > 1 {
		device = Bridge
		var old []string
		for _, i := range inv.Interfaces {
			if i.Master == Bridge {
				old = append(old, i.Name)
			}
		}
		desired := slices.Clone(c.LAN.Interfaces)
		slices.Sort(old)
		slices.Sort(desired)
		if !slices.Equal(old, desired) || by[Bridge].Name == "" {
			result.Changes = append(result.Changes, Change{"lan." + Bridge, "propose_bridge_members", old, desired, "observed master relationships"})
		}
		for _, n := range c.LAN.Interfaces {
			if len(by[n].Addresses) != 0 {
				result.Changes = append(result.Changes, Change{"lan." + n, "propose_remove_member_addresses", by[n].Addresses, []string{}, "bridge members have no L3 address; review migration"})
			}
		}
	}
	if before := by[device].Addresses; !slices.Equal(before, []string{c.LAN.AddressCIDR}) {
		result.Changes = append(result.Changes, Change{"lan." + device, "propose_addresses", before, []string{c.LAN.AddressCIDR}, "observed interface addresses"})
	}
	result.Changes = append(result.Changes, Change{"lan." + device, "propose_dhcp_pool", nil, [2]string{c.LAN.DHCPStart, c.LAN.DHCPEnd}, "existing leases and configuration not inferred"})
	if len(c.LAN.Management) > 0 {
		result.Changes = append(result.Changes, Change{"lan." + device, "propose_management_allowlist", nil, c.LAN.Management, "existing policy not inferred"})
	}
	if len(c.Routes) > 0 {
		result.Changes = append(result.Changes, Change{"routes", "propose_static_routes", nil, c.Routes, "existing routes not inferred"})
	}
	return result
}
func checkBaseline(r *Report, c Config, old, current Inventory) {
	before, after := map[string]Interface{}, map[string]Interface{}
	for _, i := range old.Interfaces {
		if _, ok := before[i.Name]; ok {
			r.Errors = append(r.Errors, Issue{"baseline.interfaces", "duplicate", "duplicate baseline interface: " + i.Name})
		}
		before[i.Name] = i
	}
	for _, i := range current.Interfaces {
		after[i.Name] = i
	}
	names := append([]string{c.WAN.Interface}, c.LAN.Interfaces...)
	if len(c.LAN.Interfaces) > 1 {
		names = append(names, Bridge)
	}
	for _, n := range names {
		a, aok := before[n]
		b, bok := after[n]
		if n == Bridge && !aok && !bok {
			continue
		}
		if !aok || !bok || !equalMAC(a.MAC, b.MAC) || a.Master != b.Master || a.Kind != b.Kind || a.Ownership != b.Ownership || a.LosslessMigration != b.LosslessMigration || !sameList(a.Managers, b.Managers) || !sameList(a.Sources, b.Sources) || !sameList(a.Addresses, b.Addresses) {
			r.Errors = append(r.Errors, Issue{fmt.Sprintf("inventory.interfaces.%s", n), "baseline_changed", "interface identity or observed configuration differs from baseline; inspect again"})
		}
	}
	if len(r.Errors) > 0 {
		r.Status = "invalid"
	}
}
func sameList(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
