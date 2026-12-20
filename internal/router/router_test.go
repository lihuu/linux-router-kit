package router

import (
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func fixture[T any](t *testing.T, name string) T {
	t.Helper()
	f, err := os.Open("../../examples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v, err := Decode[T](f)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func TestValidation(t *testing.T) {
	cases := []struct {
		name, want, issue string
		change            func(*Config, *Inventory)
	}{
		{"static single", "valid", "", nil},
		{"managed", "valid", "", func(c *Config, i *Inventory) {
			i.Interfaces[1].Ownership = "managed"
			i.Interfaces[1].Addresses = []string{c.LAN.AddressCIDR}
		}},
		{"migration", "needs_verification", "migration_confirmation", func(c *Config, i *Inventory) {
			p := &i.Interfaces[0]
			p.Ownership = "migratable"
			p.LosslessMigration = true
			p.Sources = []string{"/etc/netplan/50-example.yaml"}
			p.Managers = []string{"networkd"}
		}},
		{"migration provenance", "invalid", "unsafe_handoff", func(c *Config, i *Inventory) {
			p := &i.Interfaces[0]
			p.Ownership = "migratable"
			p.LosslessMigration = true
			p.Sources = []string{"one", "two"}
		}},
		{"missing interface", "invalid", "missing", func(c *Config, i *Inventory) { c.LAN.Interfaces = []string{"unknown"} }},
		{"duplicate roles", "invalid", "duplicate", func(c *Config, i *Inventory) { c.LAN.Interfaces = []string{c.WAN.Interface} }},
		{"duplicate inventory", "invalid", "duplicate", func(c *Config, i *Inventory) { i.Interfaces = append(i.Interfaces, i.Interfaces[0]) }},
		{"occupied bridge", "invalid", "bridge_occupied", func(c *Config, i *Inventory) {
			c.LAN.Interfaces = append(c.LAN.Interfaces, "eth2")
			i.Interfaces = append(i.Interfaces, Interface{Name: Bridge, Kind: "bridge", Ownership: "unknown"})
		}},
		{"foreign master", "invalid", "ineligible", func(c *Config, i *Inventory) { i.Interfaces[1].Master = "other-bridge" }},
		{"WAN gateway equals host", "invalid", "gateway", func(c *Config, i *Inventory) { c.WAN.Gateway = "192.0.2.2" }},
		{"off-link gateway", "invalid", "gateway", func(c *Config, i *Inventory) { c.WAN.Gateway = "198.51.100.1" }},
		{"network gateway", "invalid", "gateway", func(c *Config, i *Inventory) { c.WAN.Gateway = "192.0.2.0" }},
		{"RFC3021 WAN", "valid", "", func(c *Config, i *Inventory) { c.WAN.AddressCIDR = "192.0.2.0/31"; c.WAN.Gateway = "192.0.2.1" }},
		{"static overlap", "invalid", "subnet_overlap", func(c *Config, i *Inventory) { c.WAN.AddressCIDR = "10.77.0.2/24"; c.WAN.Gateway = "10.77.0.3" }},
		{"DHCP overlap", "invalid", "subnet_overlap", func(c *Config, i *Inventory) {
			c.WAN = WAN{Interface: "eth0", Mode: "dhcp"}
			i.Interfaces[0].Ownership = "managed"
			i.Interfaces[0].Addresses = []string{"10.77.0.2/24"}
		}},
		{"spare NIC overlap", "invalid", "unmanaged_overlap", func(c *Config, i *Inventory) { i.Interfaces[2].Addresses = []string{"10.77.0.2/25"} }},
		{"no WAN lease", "needs_verification", "dhcp_unverified", func(c *Config, i *Inventory) { c.WAN = WAN{Interface: "eth0", Mode: "dhcp"} }},
		{"pool outside", "invalid", "pool_address", func(c *Config, i *Inventory) { c.LAN.DHCPEnd = "10.78.0.20" }},
		{"broadcast in pool", "invalid", "pool_address", func(c *Config, i *Inventory) { c.LAN.DHCPEnd = "10.77.0.255" }},
		{"network in pool", "invalid", "pool_address", func(c *Config, i *Inventory) { c.LAN.DHCPStart = "10.77.0.0" }},
		{"gateway in pool", "invalid", "pool_gateway", func(c *Config, i *Inventory) { c.LAN.DHCPStart = "10.77.0.1" }},
		{"pool reversed", "invalid", "pool_order", func(c *Config, i *Inventory) { c.LAN.DHCPStart = "10.77.0.220" }},
		{"IPv6", "invalid", "lan_cidr", func(c *Config, i *Inventory) { c.LAN.AddressCIDR = "fd00::1/64" }},
		{"wildcard DNS conflict", "invalid", "port_conflict", func(c *Config, i *Inventory) {
			i.Listeners = append(i.Listeners, Listener{Protocol: "tcp", Port: 53, Address: "0.0.0.0"})
		}},
		{"wildcard DHCP conflict", "invalid", "port_conflict", func(c *Config, i *Inventory) {
			i.Listeners = append(i.Listeners, Listener{Protocol: "udp", Port: 67, Address: "0.0.0.0"})
		}},
		{"LAN address DNS conflict", "invalid", "port_conflict", func(c *Config, i *Inventory) {
			i.Listeners = append(i.Listeners, Listener{Protocol: "udp", Port: 53, Address: "10.77.0.1"})
		}},
		{"already owned listener", "valid", "", func(c *Config, i *Inventory) {
			i.Listeners = append(i.Listeners, Listener{Protocol: "udp", Port: 53, Address: "10.77.0.1", ProjectOwned: true})
		}},
		{"unverified isolation", "needs_verification", "l2_unverified", func(c *Config, i *Inventory) { i.L2IsolationConfirmed = false }},
		{"unverified listeners", "needs_verification", "listeners_unverified", func(c *Config, i *Inventory) { i.ListenersVerified = false }},
		{"unknown provenance", "needs_verification", "ownership_unverified", func(c *Config, i *Inventory) { i.Interfaces[0].Ownership = "unknown" }},
		{"multiple writers", "invalid", "multiple_managers", func(c *Config, i *Inventory) { i.Interfaces[0].Managers = []string{"networkd", "NetworkManager"} }},
		{"changed MAC", "invalid", "identity_changed", func(c *Config, i *Inventory) { i.Interfaces[0].MAC = "02:00:00:00:FF:FE" }},
		{"no shell characters", "invalid", "interface_name", func(c *Config, i *Inventory) { c.WAN.Interface = "eth0;id" }},
		{"valid static lease", "valid", "", func(c *Config, i *Inventory) {
			c.LAN.StaticLeases = []StaticLease{{MAC: "02:00:00:00:00:03", IP: "10.77.0.3", Name: "mini"}}
		}},
		{"static lease pool overlap", "invalid", "static_lease_pool_overlap", func(c *Config, i *Inventory) {
			c.LAN.StaticLeases = []StaticLease{{MAC: "02:00:00:00:00:03", IP: "10.77.0.25", Name: "mini"}}
		}},
		{"static lease bad mac", "invalid", "static_lease_mac", func(c *Config, i *Inventory) {
			c.LAN.StaticLeases = []StaticLease{{MAC: "bad", IP: "10.77.0.3"}}
		}},
		{"static lease bad name", "invalid", "static_lease_name", func(c *Config, i *Inventory) {
			c.LAN.StaticLeases = []StaticLease{{MAC: "02:00:00:00:00:03", IP: "10.77.0.3", Name: "mini\nevil"}}
		}},
		{"valid lan static route", "valid", "", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "192.168.50.0/24", Via: "10.77.0.50", Name: "lab-sub"}}
		}},
		{"valid wan static route", "valid", "", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "172.20.0.0/16", Via: "192.0.2.3", Scope: "wan"}}
		}},
		{"static route default forbidden", "invalid", "route_to", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "0.0.0.0/0", Via: "10.77.0.50"}}
		}},
		{"static route non-canonical to", "invalid", "route_to", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "192.168.50.1/24", Via: "10.77.0.50"}}
		}},
		{"static route overlaps lan", "invalid", "route_lan_overlap", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "10.77.0.0/25", Via: "10.77.0.50"}}
		}},
		{"static route duplicate", "invalid", "route_duplicate", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "192.168.50.0/24", Via: "10.77.0.50"}, {To: "192.168.50.0/24", Via: "10.77.0.51"}}
		}},
		{"static route lan via gateway", "invalid", "route_via", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "192.168.50.0/24", Via: "10.77.0.1"}}
		}},
		{"static route wan off-link", "invalid", "route_via", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "172.20.0.0/16", Via: "198.51.100.2", Scope: "wan"}}
		}},
		{"static route bad scope", "invalid", "route_scope", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "192.168.50.0/24", Via: "10.77.0.50", Scope: "dmz"}}
		}},
		{"static route bad name", "invalid", "route_name", func(c *Config, i *Inventory) {
			c.Routes = []StaticRoute{{To: "192.168.50.0/24", Via: "10.77.0.50", Name: "bad\nline"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture[Config](t, "static-single.json")
			i := fixture[Inventory](t, "inventory.synthetic.json")
			if tc.change != nil {
				tc.change(&c, &i)
			}
			r := Validate(c, i)
			if r.Status != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, r)
			}
			if tc.issue != "" && !slices.ContainsFunc(append(r.Errors, r.Pending...), func(v Issue) bool { return v.Code == tc.issue }) {
				t.Fatalf("missing %s: %+v", tc.issue, r)
			}
		})
	}
}

func TestBridgePreviewAndChangedBaseline(t *testing.T) {
	c := fixture[Config](t, "dhcp-bridge.json")
	i := fixture[Inventory](t, "inventory.synthetic.json")
	p := Plan(c, i, &i)
	if !p.ReadOnly || p.Report.Status != "needs_verification" {
		t.Fatalf("%+v", p)
	}
	if !slices.ContainsFunc(p.Changes, func(v Change) bool { return v.Operation == "propose_bridge_members" && v.Target == "lan.br-lan" }) {
		t.Fatalf("missing bridge: %+v", p)
	}
	j := fixture[Inventory](t, "inventory.synthetic.json")
	j.Interfaces[1].Sources = []string{"/run/netplan/99-other.yaml"}
	p = Plan(c, j, &i)
	if p.Report.Status != "invalid" || len(p.Changes) != 0 || !slices.ContainsFunc(p.Report.Errors, func(v Issue) bool { return v.Code == "baseline_changed" }) {
		t.Fatalf("%+v", p)
	}
}
func TestExistingManagedBridge(t *testing.T) {
	c := fixture[Config](t, "static-single.json")
	c.LAN.Interfaces = []string{"eth2", "eth1"}
	i := fixture[Inventory](t, "inventory.synthetic.json")
	for n := 1; n < 3; n++ {
		i.Interfaces[n].Ownership = "managed"
		i.Interfaces[n].Master = Bridge
	}
	i.Interfaces = append(i.Interfaces, Interface{Name: Bridge, Kind: "bridge", Ownership: "managed", Addresses: []string{c.LAN.AddressCIDR}})
	p := Plan(c, i, nil)
	if p.Report.Status != "valid" || slices.ContainsFunc(p.Changes, func(v Change) bool { return v.Operation == "propose_bridge_members" }) {
		t.Fatalf("%+v", p)
	}
}
func TestStrictJSON(t *testing.T) {
	for _, s := range []string{`null`, `[]`, `{"wat":1}`, `{"wan":{"not_a_field":1}}`, `{"wan":{},"wan":{}}`, `{"lan":{"address_cidr":"a","ADDRESS_CIDR":"b"}}`, `{} {}`, `{"wan":[}`} {
		if _, e := Decode[Config](strings.NewReader(s)); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestLinuxDiscoveryParsers(t *testing.T) {
	links, e := parseLinks([]byte(`[{"ifname":"eth1","link_type":"ether","master":"br-lan","address":"02:00:00:00:00:02","flags":["UP"],"addr_info":[{"local":"10.77.0.1","prefixlen":24}]},{"ifname":"br-lan","link_type":"ether","linkinfo":{"info_kind":"bridge"}}]`))
	if e != nil || len(links) != 2 || links[0].Kind != "bridge" || !links[1].Up || links[1].Master != Bridge || links[1].Ownership != "unknown" || !slices.Equal(links[1].Addresses, []string{"10.77.0.1/24"}) {
		t.Fatalf("%+v %v", links, e)
	}
	h := fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{127, 0, 0, 53}))
	tcp := "header\n 0: " + h + ":0035 00000000:0000 0A\n 1: 00000000:0035 00000000:0000 01\n"
	s, e := parseSockets(tcp, "tcp")
	if e != nil || len(s) != 1 || s[0].Address != "127.0.0.53" || s[0].Port != 53 {
		t.Fatalf("%+v %v", s, e)
	}
	s, e = parseSockets("header\n 0: 00000000000000000000000000000000:0043 00000000:0000 07\n", "udp")
	if e != nil || len(s) != 1 || s[0].Address != "::" || s[0].Port != 67 {
		t.Fatalf("%+v %v", s, e)
	}
}
func TestPortForwardValidation(t *testing.T) {
	base := Config{
		WAN: WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: LAN{
			Interfaces:  []string{"eth1"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
	}
	inv := Inventory{
		Interfaces: []Interface{
			{Name: "eth0", Kind: "ether", MAC: "02:00:00:00:00:01", Ownership: "managed", Addresses: []string{"192.0.2.20/24"}},
			{Name: "eth1", Kind: "ether", MAC: "02:00:00:00:00:02", Ownership: "managed"},
		},
		ListenersVerified: true, L2IsolationConfirmed: true,
	}

	valid := base
	valid.PortForwards = []PortForward{
		{Name: "web", Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.50"},
		{Name: "game", Protocol: "both", ExternalPort: 9090, InternalIP: "192.168.2.50", InternalPort: 9000},
		{Protocol: "udp", ExternalPort: 51820, InternalIP: "192.168.2.51", Disabled: true},
	}
	if rep := Validate(valid, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected no validation errors, got %+v", rep)
	}
	if valid.PortForwards[0].EffectiveInternalPort() != 8080 || valid.PortForwards[1].EffectiveInternalPort() != 9000 {
		t.Fatalf("unexpected EffectiveInternalPort: %+v", valid.PortForwards)
	}

	cases := []struct {
		name string
		pf   []PortForward
	}{
		{"bad proto", []PortForward{{Protocol: "sctp", ExternalPort: 80, InternalIP: "192.168.2.50"}}},
		{"zero ext port", []PortForward{{Protocol: "tcp", ExternalPort: 0, InternalIP: "192.168.2.50"}}},
		{"dhcp client port", []PortForward{{Protocol: "udp", ExternalPort: 68, InternalIP: "192.168.2.50"}}},
		{"both includes dhcp68", []PortForward{{Protocol: "both", ExternalPort: 68, InternalIP: "192.168.2.50"}}},
		{"lan gateway ip", []PortForward{{Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.1"}}},
		{"outside lan subnet", []PortForward{{Protocol: "tcp", ExternalPort: 8080, InternalIP: "10.0.0.5"}}},
		{"broadcast ip", []PortForward{{Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.255"}}},
		{"duplicate tcp", []PortForward{
			{Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.50"},
			{Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.51"},
		}},
		{"both overlaps udp", []PortForward{
			{Protocol: "both", ExternalPort: 5000, InternalIP: "192.168.2.50"},
			{Protocol: "udp", ExternalPort: 5000, InternalIP: "192.168.2.51"},
		}},
		{"bad name control char", []PortForward{{Name: "a\nb", Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.50"}}},
	}
	for _, tc := range cases {
		cfg := base
		cfg.PortForwards = tc.pf
		rep := Validate(cfg, inv)
		if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return strings.HasPrefix(i.Field, "port_forwards") }) {
			t.Errorf("%s: expected port_forwards error, got %+v", tc.name, rep.Errors)
		}
	}
}
func TestTailscaleValidation(t *testing.T) {
	base := Config{
		WAN: WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: LAN{
			Interfaces:  []string{"eth1"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
	}
	inv := Inventory{
		Interfaces: []Interface{
			{Name: "eth0", Kind: "ether", MAC: "02:00:00:00:00:01", Ownership: "managed", Addresses: []string{"192.0.2.20/24"}},
			{Name: "eth1", Kind: "ether", MAC: "02:00:00:00:00:02", Ownership: "managed"},
		},
		ListenersVerified: true, L2IsolationConfirmed: true,
	}

	valid := base
	valid.LAN.TailscaleManagement = true
	valid.Tailscale = &TailscaleConfig{
		Enabled:         true,
		AllowWANDirect:  true,
		AdvertiseLAN:    true,
		AdvertiseRoutes: []string{"192.168.50.0/24"},
		ExitNode:        true,
	}
	if rep := Validate(valid, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected valid tailscale config, got %+v", rep.Errors)
	}
	if !valid.TailscaleEnabled() {
		t.Fatal("expected TailscaleEnabled() == true")
	}

	savedDisabled := base
	savedDisabled.Tailscale = &TailscaleConfig{
		Enabled:         false,
		AllowWANDirect:  true,
		AdvertiseRoutes: []string{"192.168.50.0/24"},
	}
	if rep := Validate(savedDisabled, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected disabled saved tailscale config valid, got %+v", rep.Errors)
	}
	if savedDisabled.TailscaleEnabled() {
		t.Fatal("expected TailscaleEnabled() == false")
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{"conflict mgmt while disabled", func() Config {
			c := base
			c.LAN.TailscaleManagement = true
			c.Tailscale = &TailscaleConfig{Enabled: false}
			return c
		}()},
		{"default route in advertise_routes", func() Config {
			c := base
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"0.0.0.0/0"}}
			return c
		}()},
		{"non-canonical cidr", func() Config {
			c := base
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"192.168.50.1/24"}}
			return c
		}()},
		{"cgnat overlap", func() Config {
			c := base
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"100.64.5.0/24"}}
			return c
		}()},
		{"duplicate route", func() Config {
			c := base
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"192.168.50.0/24", "192.168.50.0/24"}}
			return c
		}()},
	}
	for _, tc := range cases {
		rep := Validate(tc.cfg, inv)
		if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return strings.HasPrefix(i.Field, "tailscale.") }) {
			t.Errorf("%s: expected tailscale error, got %+v", tc.name, rep.Errors)
		}
	}
}

func TestPPPoEValidation(t *testing.T) {
	base := Config{
		WAN: WAN{
			Interface: "eth0",
			Mode:      "pppoe",
			PPPoE:     &PPPoEConfig{Username: "broadband@isp", MTU: 1492},
		},
		LAN: LAN{
			Interfaces:  []string{"eth1"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
	}
	inv := Inventory{
		Interfaces: []Interface{
			{Name: "eth0", Kind: "ether", MAC: "02:00:00:00:00:01", Ownership: "managed"},
			{Name: "eth1", Kind: "ether", MAC: "02:00:00:00:00:02", Ownership: "managed"},
			{Name: "ppp-wan", Kind: "ppp", Up: true, Ownership: "unknown", Addresses: []string{"100.64.10.2/32"}},
		},
		ListenersVerified: true, L2IsolationConfirmed: true,
	}

	if rep := Validate(base, inv); rep.Status != "valid" || len(rep.Errors) != 0 || len(rep.Pending) != 0 {
		t.Fatalf("expected valid pppoe config, got %+v", rep)
	}
	if base.WAN.EffectiveMTU() != 1492 {
		t.Fatalf("expected EffectiveMTU 1492, got %d", base.WAN.EffectiveMTU())
	}

	// Default MTU 0 -> EffectiveMTU() == 1492; UDP/68 port forward allowed in pppoe mode.
	withDefaultMTU := base
	withDefaultMTU.WAN.PPPoE = &PPPoEConfig{Username: "user1"}
	withDefaultMTU.PortForwards = []PortForward{{Protocol: "udp", ExternalPort: 68, InternalIP: "192.168.2.50"}}
	if withDefaultMTU.WAN.EffectiveMTU() != 1492 {
		t.Fatalf("expected default EffectiveMTU 1492, got %d", withDefaultMTU.WAN.EffectiveMTU())
	}
	if rep := Validate(withDefaultMTU, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected valid default MTU & udp/68 forward in pppoe mode, got %+v", rep.Errors)
	}

	// Non-pppoe mode must reject wan.pppoe.
	dhcpWithPPPoE := Config{
		WAN: WAN{Interface: "eth0", Mode: "dhcp", PPPoE: &PPPoEConfig{Username: "user1"}},
		LAN: base.LAN,
	}
	if rep := Validate(dhcpWithPPPoE, inv); len(rep.Errors) == 0 {
		t.Fatalf("expected mixed_modes error when wan.pppoe set in dhcp mode")
	}

	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"missing pppoe block", func(c *Config) { c.WAN.PPPoE = nil }},
		{"empty username", func(c *Config) { c.WAN.PPPoE = &PPPoEConfig{Username: "   "} }},
		{"quote in username", func(c *Config) { c.WAN.PPPoE = &PPPoEConfig{Username: `user"bad`} }},
		{"backslash in username", func(c *Config) { c.WAN.PPPoE = &PPPoEConfig{Username: `user\bad`} }},
		{"newline in username", func(c *Config) { c.WAN.PPPoE = &PPPoEConfig{Username: "user\nbad"} }},
		{"mtu too small", func(c *Config) { c.WAN.PPPoE = &PPPoEConfig{Username: "u", MTU: 500} }},
		{"mtu too large", func(c *Config) { c.WAN.PPPoE = &PPPoEConfig{Username: "u", MTU: 1500} }},
		{"static address in pppoe", func(c *Config) { c.WAN.AddressCIDR = "192.0.2.2/24" }},
		{"gateway in pppoe", func(c *Config) { c.WAN.Gateway = "192.0.2.1" }},
		{"dns in pppoe", func(c *Config) { c.WAN.DNS = []string{"223.5.5.5"} }},
		{"wan scoped route in pppoe", func(c *Config) {
			c.Routes = []StaticRoute{{To: "172.20.0.0/16", Via: "192.0.2.1", Scope: "wan"}}
		}},
	}
	for _, tc := range cases {
		cfg := base
		tc.edit(&cfg)
		if rep := Validate(cfg, inv); len(rep.Errors) == 0 {
			t.Errorf("%s: expected validation error, got valid (%+v)", tc.name, rep)
		}
	}
}
