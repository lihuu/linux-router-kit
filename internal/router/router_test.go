package router

import (
	"encoding/binary"
	"fmt"
	"net/netip"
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

	// IPv6 advertise_routes validation
	dualBase := base
	dualBase.IPv6 = &IPv6Config{
		Enabled: true,
		WAN:     IPv6WAN{Mode: "auto"},
		LAN:     IPv6LAN{Mode: "slaac"},
	}
	validV6 := dualBase
	validV6.LAN.TailscaleManagement = true
	validV6.Tailscale = &TailscaleConfig{
		Enabled:         true,
		AllowWANDirect:  true,
		AdvertiseLAN:    true,
		AdvertiseRoutes: []string{"192.168.50.0/24", "2001:db8:50::/48", "fd12:3456:789a:1::/64"},
		ExitNode:        true,
	}
	if rep := Validate(validV6, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected valid dual-stack tailscale config, got %+v", rep.Errors)
	}

	disabledV6Saved := base
	disabledV6Saved.Tailscale = &TailscaleConfig{
		Enabled:         false,
		AdvertiseRoutes: []string{"2001:db8:50::/48"},
	}
	if rep := Validate(disabledV6Saved, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected disabled tailscale with saved IPv6 route valid, got %+v", rep.Errors)
	}

	v6Cases := []struct {
		name string
		code string
		cfg  Config
	}{
		{"default ipv6 route", "tailscale_route", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"::/0"}}
			return c
		}()},
		{"non-canonical ipv6 cidr", "tailscale_route", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"2001:db8:50::1/48"}}
			return c
		}()},
		{"tailscale ula exact", "tailscale_ipv6_ula", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"fd7a:115c:a1e0::/48"}}
			return c
		}()},
		{"tailscale ula subnet", "tailscale_ipv6_ula", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"fd7a:115c:a1e0:1::/64"}}
			return c
		}()},
		{"link-local overlap", "tailscale_ipv6_reserved", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"fe80::/64"}}
			return c
		}()},
		{"loopback overlap", "tailscale_ipv6_reserved", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"::1/128"}}
			return c
		}()},
		{"multicast overlap", "tailscale_ipv6_reserved", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"ff00::/8"}}
			return c
		}()},
		{"unspecified overlap", "tailscale_ipv6_reserved", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"::/128"}}
			return c
		}()},
		{"duplicate ipv6 canonicalized", "tailscale_route_duplicate", func() Config {
			c := dualBase
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"2001:db8:50::/48", "2001:0db8:50::/48"}}
			return c
		}()},
		{"ipv6 disabled while enabled", "tailscale_ipv6_disabled", func() Config {
			c := base
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"2001:db8:50::/48"}}
			return c
		}()},
		{"lan ipv6 disabled while enabled", "tailscale_ipv6_disabled", func() Config {
			c := base
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "disabled"}}
			c.Tailscale = &TailscaleConfig{Enabled: true, AdvertiseRoutes: []string{"2001:db8:50::/48"}}
			return c
		}()},
	}
	for _, tc := range v6Cases {
		rep := Validate(tc.cfg, inv)
		if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return strings.HasPrefix(i.Field, "tailscale.") && i.Code == tc.code }) {
			t.Errorf("%s: expected tailscale error code %q, got %+v", tc.name, tc.code, rep.Errors)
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

func TestIPv6Helpers(t *testing.T) {
	var c Config
	if c.IPv6Enabled() || c.LANIPv6Active() {
		t.Fatal("nil IPv6 must report disabled")
	}
	c.IPv6 = &IPv6Config{Enabled: false}
	if c.IPv6Enabled() || c.LANIPv6Active() {
		t.Fatal("disabled IPv6 must report disabled")
	}
	c.IPv6 = &IPv6Config{Enabled: true}
	if !c.IPv6Enabled() || !c.LANIPv6Active() {
		t.Fatal("enabled IPv6 with default LAN mode must report LANIPv6Active")
	}
	if c.IPv6.WAN.EffectiveMode("dhcp") != "auto" {
		t.Fatalf("expected default WAN mode auto, got %q", c.IPv6.WAN.EffectiveMode("dhcp"))
	}
	if !c.IPv6.WAN.EffectiveRequestPD() {
		t.Fatal("expected default RequestPD true")
	}
	if c.IPv6.WAN.EffectivePDHintLength() != 60 {
		t.Fatalf("expected default PDHintLength 60, got %d", c.IPv6.WAN.EffectivePDHintLength())
	}
	if c.IPv6.LAN.EffectiveMode() != "slaac" {
		t.Fatalf("expected default LAN mode slaac, got %q", c.IPv6.LAN.EffectiveMode())
	}

	falseVal := false
	c.IPv6.WAN = IPv6WAN{Mode: "static", RequestPD: &falseVal, PDHintLength: 56}
	c.IPv6.LAN.Mode = "disabled"
	if c.LANIPv6Active() {
		t.Fatal("expected LANIPv6Active false when lan.mode == disabled")
	}
	if c.IPv6.WAN.EffectiveMode("static") != "static" || c.IPv6.WAN.EffectiveRequestPD() || c.IPv6.WAN.EffectivePDHintLength() != 56 {
		t.Fatalf("unexpected explicit IPv6WAN effective values: %+v", c.IPv6.WAN)
	}

	rule := IPv6FirewallRule{Protocol: "tcp", Target: "::10", Port: 443}
	if rule.EffectiveMatchMode() != "suffix" || rule.EffectivePortEnd() != 443 {
		t.Fatalf("unexpected rule defaults: %+v", rule)
	}
	rule.MatchMode = "address"
	rule.PortEnd = 8443
	if rule.EffectiveMatchMode() != "address" || rule.EffectivePortEnd() != 8443 {
		t.Fatalf("unexpected rule explicit values: %+v", rule)
	}

	if got := PrefixGatewayAddr(netip.MustParsePrefix("2001:db8:2::/64")).String(); got != "2001:db8:2::1/64" {
		t.Fatalf("unexpected PrefixGatewayAddr GUA: %s", got)
	}
	if got := PrefixGatewayAddr(netip.MustParsePrefix("fd12:3456:789a::/64")).String(); got != "fd12:3456:789a::1/64" {
		t.Fatalf("unexpected PrefixGatewayAddr ULA: %s", got)
	}
	if PrefixGatewayAddr(netip.MustParsePrefix("10.0.0.0/24")).IsValid() {
		t.Fatal("PrefixGatewayAddr must reject IPv4")
	}
	if PrefixGatewayAddr(netip.MustParsePrefix("2001:db8::1/128")).IsValid() {
		t.Fatal("PrefixGatewayAddr must reject /128")
	}

	// Verify strict JSON decoding accepts all documented §5.1 fields and rejects unknown ones.
	raw := `{
		"wan": {"interface": "eth0", "mode": "dhcp"},
		"lan": {"interfaces": ["eth1"], "address_cidr": "10.77.0.1/24", "dhcp_start": "10.77.0.20", "dhcp_end": "10.77.0.200"},
		"ipv6": {
			"enabled": true,
			"wan": {"mode": "auto", "request_pd": true, "pd_hint_length": 56},
			"lan": {"mode": "slaac", "static_prefix": "2001:db8:2::/64", "ula_enabled": true, "ula_prefix": "fd12:3456:789a::/64"}
		},
		"ipv6_rules": [
			{"name": "https", "protocol": "tcp", "match_mode": "suffix", "target": "::10", "port": 443, "port_end": 443, "disabled": false}
		]
	}`
	decoded, err := Decode[Config](strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Decode valid IPv6 config failed: %v", err)
	}
	if !decoded.IPv6Enabled() || decoded.IPv6.WAN.EffectivePDHintLength() != 56 || len(decoded.IPv6Rules) != 1 {
		t.Fatalf("unexpected decoded IPv6 config: %+v", decoded)
	}
	if _, err := Decode[Config](strings.NewReader(`{"ipv6":{"unknown":true}}`)); err == nil {
		t.Fatal("Decode must reject unknown field inside ipv6")
	}
}

func TestIPv6Validation(t *testing.T) {
	dhcpBase := Config{
		WAN: WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: LAN{
			Interfaces:  []string{"eth1"},
			AddressCIDR: "10.77.0.1/24",
			DHCPStart:   "10.77.0.20",
			DHCPEnd:     "10.77.0.200",
		},
	}
	staticBase := Config{
		WAN: WAN{
			Interface:   "eth0",
			Mode:        "static",
			AddressCIDR: "192.0.2.2/24",
			Gateway:     "192.0.2.1",
			DNS:         []string{"192.0.2.53"},
		},
		LAN: dhcpBase.LAN,
	}
	pppoeBase := Config{
		WAN: WAN{
			Interface: "eth0",
			Mode:      "pppoe",
			PPPoE:     &PPPoEConfig{Username: "user@isp", MTU: 1492},
		},
		LAN: dhcpBase.LAN,
	}
	inv := Inventory{
		Interfaces: []Interface{
			{Name: "eth0", Kind: "ether", MAC: "02:00:00:00:00:01", Ownership: "managed", Addresses: []string{"192.0.2.20/24"}},
			{Name: "eth1", Kind: "ether", MAC: "02:00:00:00:00:02", Ownership: "managed"},
			{Name: "ppp-wan", Kind: "ppp", Up: true, Ownership: "unknown"},
		},
		ListenersVerified: true, L2IsolationConfirmed: true,
	}

	falseVal := false
	validCases := []struct {
		name string
		cfg  Config
	}{
		{"dhcp + auto default", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true}
			return c
		}()},
		{"dhcp + auto explicit hint 56 no pd", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "auto", RequestPD: &falseVal, PDHintLength: 56},
				LAN:     IPv6LAN{Mode: "slaac"},
			}
			return c
		}()},
		{"dhcp + static ipv6 link-local gw", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN: IPv6WAN{
					Mode:        "static",
					AddressCIDR: "2001:db8:1::2/64",
					Gateway:     "fe80::1",
					DNS:         []string{"2606:4700:4700::1111", "fd00::53"},
				},
				LAN: IPv6LAN{Mode: "slaac", StaticPrefix: "2001:db8:2::/64"},
			}
			return c
		}()},
		{"dhcp + wan disabled + lan ula", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "disabled"},
				LAN:     IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
			}
			return c
		}()},
		{"dhcp + wan disabled + lan static_prefix", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "disabled"},
				LAN:     IPv6LAN{Mode: "slaac", StaticPrefix: "2001:db8:2::/64"},
			}
			return c
		}()},
		{"pppoe + auto default", func() Config {
			c := pppoeBase
			c.IPv6 = &IPv6Config{Enabled: true}
			return c
		}()},
		{"pppoe + auto explicit", func() Config {
			c := pppoeBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "auto", PDHintLength: 48},
				LAN:     IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fdab:cdef:1234::/64"},
			}
			return c
		}()},
		{"static wan + static ipv6 + lan static + ula", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN: IPv6WAN{
					Mode:        "static",
					AddressCIDR: "2001:db8:1::2/64",
					Gateway:     "2001:db8:1::1",
					DNS:         []string{"2001:4860:4860::8888"},
				},
				LAN: IPv6LAN{
					Mode:         "slaac",
					StaticPrefix: "2001:db8:2::/64",
					ULAEnabled:   true,
					ULAPrefix:    "fd12:3456:789a::/64",
				},
			}
			return c
		}()},
		{"static wan + ipv6 wan disabled + ula", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "disabled"},
				LAN:     IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
			}
			return c
		}()},
		{"router-only dhcp + disabled pinhole", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "auto"},
				LAN:     IPv6LAN{Mode: "disabled"},
			}
			c.IPv6Rules = []IPv6FirewallRule{
				{Name: "off", Protocol: "tcp", Target: "::10", Port: 443, Disabled: true},
			}
			return c
		}()},
		{"router-only pppoe", func() Config {
			c := pppoeBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "auto"},
				LAN:     IPv6LAN{Mode: "disabled"},
			}
			return c
		}()},
		{"disabled ipv6 preserves saved cross-mode config", func() Config {
			c := pppoeBase
			c.IPv6 = &IPv6Config{
				Enabled: false,
				WAN: IPv6WAN{
					Mode:        "static",
					AddressCIDR: "2001:db8:1::2/64",
					Gateway:     "2001:db8:1::1",
					DNS:         []string{"2001:4860:4860::8888"},
				},
				LAN: IPv6LAN{
					Mode:         "disabled",
					StaticPrefix: "2001:db8:2::/64",
					ULAEnabled:   true,
					ULAPrefix:    "fd12:3456:789a::/64",
				},
			}
			c.IPv6Rules = []IPv6FirewallRule{
				{Name: "web", Protocol: "tcp", Target: "::10", Port: 443},
			}
			return c
		}()},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if rep := Validate(tc.cfg, inv); len(rep.Errors) != 0 {
				t.Fatalf("expected no validation errors, got %+v", rep.Errors)
			}
		})
	}

	invalidCases := []struct {
		name string
		code string
		cfg  Config
	}{
		{"disabled dirty wan mode", "ipv6_wan_mode", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, WAN: IPv6WAN{Mode: "bogus"}}
			return c
		}()},
		{"disabled dirty pd hint too small", "ipv6_pd_hint_length", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, WAN: IPv6WAN{PDHintLength: 47}}
			return c
		}()},
		{"disabled dirty pd hint too large", "ipv6_pd_hint_length", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, WAN: IPv6WAN{PDHintLength: 65}}
			return c
		}()},
		{"disabled dirty wan cidr", "ipv6_wan_cidr", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, WAN: IPv6WAN{AddressCIDR: "fd00::2/64"}}
			return c
		}()},
		{"disabled dirty lan mode", "ipv6_lan_mode", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, LAN: IPv6LAN{Mode: "stateful"}}
			return c
		}()},
		{"disabled dirty static prefix", "ipv6_lan_static_prefix", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, LAN: IPv6LAN{StaticPrefix: "2001:db8:2::1/64"}}
			return c
		}()},
		{"disabled dirty ula prefix fc00", "ipv6_lan_ula_prefix", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: false, LAN: IPv6LAN{ULAPrefix: "fc00:1234::/64"}}
			return c
		}()},
		{"pppoe + static ipv6", "ipv6_wan_pppoe_mode", func() Config {
			c := pppoeBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "2001:db8:1::1", DNS: []string{"2606:4700:4700::1111"}},
			}
			return c
		}()},
		{"pppoe + disabled ipv6 wan", "ipv6_wan_pppoe_mode", func() Config {
			c := pppoeBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "disabled"},
				LAN:     IPv6LAN{ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
			}
			return c
		}()},
		{"static wan + empty ipv6 wan mode", "ipv6_wan_static_mode", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true}
			return c
		}()},
		{"static wan + auto ipv6 wan mode", "ipv6_wan_static_mode", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}}
			return c
		}()},
		{"static ipv6 missing address", "required", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", Gateway: "fe80::1", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 missing gateway", "required", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 missing dns", "required", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1"}}
			return c
		}()},
		{"static ipv6 network anycast cidr", "ipv6_wan_cidr", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::/64", Gateway: "fe80::1", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 /127 cidr", "ipv6_wan_cidr", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/127", Gateway: "fe80::1", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 link-local cidr", "ipv6_wan_cidr", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "fe80::2/64", Gateway: "fe80::1", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 gateway equals self", "ipv6_wan_gateway", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "2001:db8:1::2", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 gateway off-link", "ipv6_wan_gateway", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "2001:db8:99::1", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 gateway zoned", "ipv6_wan_gateway", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1%eth0", DNS: []string{"2606:4700:4700::1111"}}}
			return c
		}()},
		{"static ipv6 dns loopback", "ipv6_wan_dns", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1", DNS: []string{"::1"}}}
			return c
		}()},
		{"static ipv6 dns link-local", "ipv6_wan_dns", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1", DNS: []string{"fe80::53"}}}
			return c
		}()},
		{"static ipv6 dns multicast", "ipv6_wan_dns", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1", DNS: []string{"ff02::1"}}}
			return c
		}()},
		{"static ipv6 dns equals wan addr", "ipv6_wan_dns", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1", DNS: []string{"2001:db8:1::2"}}}
			return c
		}()},
		{"static ipv6 dns equals lan static gw", "ipv6_wan_dns", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1", DNS: []string{"2001:db8:2::1"}},
				LAN:     IPv6LAN{StaticPrefix: "2001:db8:2::/64"},
			}
			return c
		}()},
		{"static ipv6 dns equals lan ula gw", "ipv6_wan_dns", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/64", Gateway: "fe80::1", DNS: []string{"fd12:3456:789a::1"}},
				LAN:     IPv6LAN{ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
			}
			return c
		}()},
		{"auto wan with static fields", "mixed_modes", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto", AddressCIDR: "2001:db8:1::2/64"}}
			return c
		}()},
		{"disabled wan with static fields", "mixed_modes", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "disabled", DNS: []string{"2606:4700:4700::1111"}},
				LAN:     IPv6LAN{ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
			}
			return c
		}()},
		{"wan and lan both disabled", "ipv6_both_disabled", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "disabled"}, LAN: IPv6LAN{Mode: "disabled"}}
			return c
		}()},
		{"router-only with static_prefix", "ipv6_lan_disabled_conflict", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "disabled", StaticPrefix: "2001:db8:2::/64"}}
			return c
		}()},
		{"router-only with ula_enabled", "ipv6_lan_disabled_conflict", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "disabled", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"}}
			return c
		}()},
		{"router-only with active pinhole", "ipv6_lan_disabled_conflict", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "disabled"}}
			c.IPv6Rules = []IPv6FirewallRule{{Protocol: "tcp", Target: "::10", Port: 443}}
			return c
		}()},
		{"lan static_prefix overlaps static wan", "ipv6_subnet_overlap", func() Config {
			c := staticBase
			c.IPv6 = &IPv6Config{
				Enabled: true,
				WAN:     IPv6WAN{Mode: "static", AddressCIDR: "2001:db8:1::2/48", Gateway: "2001:db8:1::1", DNS: []string{"2606:4700:4700::1111"}},
				LAN:     IPv6LAN{StaticPrefix: "2001:db8:1:2::/64"},
			}
			return c
		}()},
		{"lan static_prefix non-64", "ipv6_lan_static_prefix", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, LAN: IPv6LAN{StaticPrefix: "2001:db8:2::/56"}}
			return c
		}()},
		{"lan static_prefix ula rejected", "ipv6_lan_static_prefix", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, LAN: IPv6LAN{StaticPrefix: "fd12:3456:789a::/64"}}
			return c
		}()},
		{"ula_enabled missing prefix", "required", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, LAN: IPv6LAN{ULAEnabled: true}}
			return c
		}()},
		{"ula prefix /48 rejected", "ipv6_lan_ula_prefix", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, LAN: IPv6LAN{ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/48"}}
			return c
		}()},
		{"wan disabled with no lan prefix source", "ipv6_no_prefix_source", func() Config {
			c := dhcpBase
			c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "disabled"}, LAN: IPv6LAN{Mode: "slaac"}}
			return c
		}()},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			rep := Validate(tc.cfg, inv)
			if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return i.Code == tc.code }) {
				t.Fatalf("expected error code %q, got %+v", tc.code, rep.Errors)
			}
		})
	}

	// Listener conflict on udp/547 when LAN IPv6 is active, ignored when inactive or project-owned.
	t.Run("listener udp/547 conflict", func(t *testing.T) {
		cfg := dhcpBase
		cfg.IPv6 = &IPv6Config{Enabled: true, LAN: IPv6LAN{Mode: "slaac", StaticPrefix: "2001:db8:2::/64"}}

		invConflict := inv
		invConflict.Listeners = []Listener{{Protocol: "udp", Port: 547, Address: "::"}}
		rep := Validate(cfg, invConflict)
		if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return i.Code == "port_conflict" }) {
			t.Fatalf("expected port_conflict for wildcard udp/547, got %+v", rep.Errors)
		}

		invIfConflict := inv
		invIfConflict.Listeners = []Listener{{Protocol: "udp", Port: 547, Address: "fe80::1", Interface: "eth1"}}
		rep = Validate(cfg, invIfConflict)
		if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return i.Code == "port_conflict" }) {
			t.Fatalf("expected port_conflict for iface-bound udp/547, got %+v", rep.Errors)
		}

		invDNSv6Conflict := inv
		invDNSv6Conflict.Listeners = []Listener{{Protocol: "tcp", Port: 53, Address: "2001:db8:2::1"}}
		rep = Validate(cfg, invDNSv6Conflict)
		if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return i.Code == "port_conflict" }) {
			t.Fatalf("expected port_conflict for LAN IPv6 GW tcp/53, got %+v", rep.Errors)
		}

		invOwned := inv
		invOwned.Listeners = []Listener{{Protocol: "udp", Port: 547, Address: "::", ProjectOwned: true}}
		if rep := Validate(cfg, invOwned); len(rep.Errors) != 0 {
			t.Fatalf("expected project-owned udp/547 valid, got %+v", rep.Errors)
		}

		// Router-only mode does not start DHCPv6 server on LAN -> no udp/547 conflict.
		cfgRouterOnly := dhcpBase
		cfgRouterOnly.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "disabled"}}
		if rep := Validate(cfgRouterOnly, invConflict); len(rep.Errors) != 0 {
			t.Fatalf("expected no udp/547 conflict in router-only mode, got %+v", rep.Errors)
		}

		// IPv6 disabled -> no udp/547 conflict.
		if rep := Validate(dhcpBase, invConflict); len(rep.Errors) != 0 {
			t.Fatalf("expected no udp/547 conflict when IPv6 disabled, got %+v", rep.Errors)
		}
	})
}

func TestIPv6RulesValidation(t *testing.T) {
	base := Config{
		WAN: WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: LAN{
			Interfaces:  []string{"eth1"},
			AddressCIDR: "10.77.0.1/24",
			DHCPStart:   "10.77.0.20",
			DHCPEnd:     "10.77.0.200",
		},
		IPv6: &IPv6Config{Enabled: true},
	}
	inv := Inventory{
		Interfaces: []Interface{
			{Name: "eth0", Kind: "ether", MAC: "02:00:00:00:00:01", Ownership: "managed", Addresses: []string{"192.0.2.20/24"}},
			{Name: "eth1", Kind: "ether", MAC: "02:00:00:00:00:02", Ownership: "managed"},
		},
		ListenersVerified: true, L2IsolationConfirmed: true,
	}

	valid := base
	valid.IPv6Rules = []IPv6FirewallRule{
		{Name: "https", Protocol: "tcp", Target: "::1234:5678:9abc:def0", Port: 443},
		{Name: "wg", Protocol: "udp", MatchMode: "suffix", Target: "::10", Port: 51820},
		{Name: "range1", Protocol: "tcp", MatchMode: "suffix", Target: "::10", Port: 8000, PortEnd: 8010},
		{Name: "range2-adjacent", Protocol: "tcp", MatchMode: "suffix", Target: "::10", Port: 8011, PortEnd: 8020},
		{Name: "same-port-udp", Protocol: "udp", MatchMode: "suffix", Target: "::10", Port: 8005},
		{Name: "full-gua", Protocol: "both", MatchMode: "address", Target: "2001:db8:2::50", Port: 9000, PortEnd: 9005},
		{Name: "disabled-overlap-ok", Protocol: "tcp", MatchMode: "suffix", Target: "::10", Port: 8005, Disabled: true},
	}
	if rep := Validate(valid, inv); len(rep.Errors) != 0 {
		t.Fatalf("expected valid IPv6 rules, got %+v", rep.Errors)
	}

	cases := []struct {
		name  string
		code  string
		rules []IPv6FirewallRule
	}{
		{"bad name control char", "ipv6_rule_name", []IPv6FirewallRule{{Name: "a\nb", Protocol: "tcp", Target: "::10", Port: 443}}},
		{"bad protocol", "ipv6_rule_protocol", []IPv6FirewallRule{{Protocol: "icmpv6", Target: "::10", Port: 443}}},
		{"port zero", "ipv6_rule_port", []IPv6FirewallRule{{Protocol: "tcp", Target: "::10", Port: 0}}},
		{"port_end less than port", "ipv6_rule_port_end", []IPv6FirewallRule{{Protocol: "tcp", Target: "::10", Port: 8080, PortEnd: 8000}}},
		{"bad match_mode", "ipv6_rule_match_mode", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "prefix", Target: "::10", Port: 443}}},
		{"suffix all-zeros", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "suffix", Target: "::", Port: 443}}},
		{"suffix high bits set", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "suffix", Target: "2001:db8::10", Port: 443}}},
		{"suffix bit 64 set", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "suffix", Target: "0:0:0:1::10", Port: 443}}},
		{"suffix v4-mapped", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "suffix", Target: "::ffff:192.0.2.1", Port: 443}}},
		{"suffix ipv4", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", Target: "10.77.0.10", Port: 443}}},
		{"address ula fd", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "fd12:3456:789a::10", Port: 443}}},
		{"address ula fc", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "fc00::10", Port: 443}}},
		{"address link-local", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "fe80::10", Port: 443}}},
		{"address multicast", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "ff02::1", Port: 443}}},
		{"address loopback", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "::1", Port: 443}}},
		{"address unspecified", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "::", Port: 443}}},
		{"address v4-mapped", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "::ffff:192.0.2.1", Port: 443}}},
		{"address bare suffix", "ipv6_rule_target", []IPv6FirewallRule{{Protocol: "tcp", MatchMode: "address", Target: "::1234", Port: 443}}},
		{"overlap exact normalized suffix", "ipv6_rule_overlap", []IPv6FirewallRule{
			{Protocol: "tcp", MatchMode: "", Target: "::0010", Port: 443},
			{Protocol: "tcp", MatchMode: "suffix", Target: "::10", Port: 443},
		}},
		{"overlap range boundary both vs udp", "ipv6_rule_overlap", []IPv6FirewallRule{
			{Protocol: "both", MatchMode: "suffix", Target: "::10", Port: 8000, PortEnd: 8010},
			{Protocol: "udp", MatchMode: "suffix", Target: "::10", Port: 8010, PortEnd: 8020},
		}},
		{"overlap normalized address", "ipv6_rule_overlap", []IPv6FirewallRule{
			{Protocol: "tcp", MatchMode: "address", Target: "2001:db8:0::50", Port: 1000, PortEnd: 2000},
			{Protocol: "tcp", MatchMode: "address", Target: "2001:db8::50", Port: 1500},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.IPv6Rules = tc.rules
			rep := Validate(cfg, inv)
			if !slices.ContainsFunc(rep.Errors, func(i Issue) bool { return i.Code == tc.code }) {
				t.Fatalf("expected error code %q, got %+v", tc.code, rep.Errors)
			}
			// Must also catch dirty rules when IPv6 is disabled.
			cfg.IPv6 = &IPv6Config{Enabled: false}
			repOff := Validate(cfg, inv)
			if !slices.ContainsFunc(repOff.Errors, func(i Issue) bool { return i.Code == tc.code }) {
				t.Fatalf("expected error code %q even when IPv6 disabled, got %+v", tc.code, repOff.Errors)
			}
		})
	}
}
