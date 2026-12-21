package router

import (
	"bytes"
	"strings"
	"testing"
)

func TestNetplanCandidate(t *testing.T) {
	c := fixture[Config](t, "static-single.json")
	inv := fixture[Inventory](t, "inventory.synthetic.json")
	for _, mode := range []string{"static", "dhcp"} {
		if mode == "dhcp" {
			c.WAN = WAN{Interface: "eth0", Mode: mode}
		}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		for _, key := range []string{"dhcp6: false", "link-local: []", "accept-ra: false", "renderer: networkd", "macaddress:"} {
			if strings.Count(s, key) != 2 {
				t.Fatal(s)
			}
		}
		for _, key := range []string{"192.0.2.2/24", "192.0.2.1", "192.0.2.53", "to: default"} {
			if strings.Contains(s, key) != (mode == "static") {
				t.Fatal(s)
			}
		}
		if strings.Contains(s, "dhcp4: true") != (mode == "dhcp") || !strings.Contains(s, "10.77.0.1/24") || strings.Contains(s, "eth2") {
			t.Fatal(s)
		}
		t.Logf("candidate-%s\n%sEND", mode, s)
	}
	for _, mac := range []string{"", inv.Interfaces[0].MAC, "ff:ff:ff:ff:ff:ff"} {
		inv.Interfaces[1].MAC = mac
		if _, err := NetplanCandidate(c, inv); err == nil {
			t.Fatal(mac)
		}
	}
	inv = fixture[Inventory](t, "inventory.synthetic.json")
	inv.Interfaces[1].Ownership = "unknown"
	if _, err := NetplanCandidate(c, inv); err == nil {
		t.Fatal("unknown owner")
	}
	inv.Interfaces[1].Ownership = "idle"
	c.LAN.Interfaces = append(c.LAN.Interfaces, "eth2")
	data, err := NetplanCandidate(c, inv)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Count(text, "10.77.0.1/24") != 1 || !strings.Contains(text, "br-lan:") || strings.Index(text, "10.77.0.1/24") < strings.Index(text, "br-lan:") || strings.Count(text, "link-local: []") != 4 {
		t.Fatal(text)
	}
	inv.Interfaces = append(inv.Interfaces, Interface{Name: Bridge, Kind: "bridge", Ownership: "unknown"})
	if _, err := NetplanCandidate(c, inv); err == nil {
		t.Fatal("unowned bridge accepted")
	}
}

func TestNetplanStaticRoutes(t *testing.T) {
	c := fixture[Config](t, "static-single.json")
	c.Routes = []StaticRoute{
		{To: "192.168.50.0/24", Via: "10.77.0.50", Scope: "lan"},
		{To: "172.20.0.0/16", Via: "192.0.2.3", Scope: "wan"},
	}
	inv := fixture[Inventory](t, "inventory.synthetic.json")
	data, err := NetplanCandidate(c, inv)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Count(text, "routes:") != 2 {
		t.Fatalf("expected 1 WAN routes block + 1 LAN routes block, got:\n%s", text)
	}
	if !strings.Contains(text, `to: "172.20.0.0/16"`) || !strings.Contains(text, `via: "192.0.2.3"`) || !strings.Contains(text, `to: "192.168.50.0/24"`) || !strings.Contains(text, `via: "10.77.0.50"`) {
		t.Fatal(text)
	}
	// Multi-LAN bridge places LAN routes under br-lan and supports DHCP WAN routes.
	c.WAN = WAN{Interface: "eth0", Mode: "dhcp"}
	c.LAN.Interfaces = append(c.LAN.Interfaces, "eth2")
	data, err = NetplanCandidate(c, inv)
	if err != nil {
		t.Fatal(err)
	}
	text = string(data)
	if strings.Index(text, `to: "192.168.50.0/24"`) < strings.Index(text, "br-lan:") {
		t.Fatalf("expected LAN route under br-lan:\n%s", text)
	}
	if strings.Index(text, `to: "172.20.0.0/16"`) > strings.Index(text, "br-lan:") {
		t.Fatalf("expected WAN route under eth0 before br-lan:\n%s", text)
	}
}

func TestNetplanPPPoECandidate(t *testing.T) {
	c := Config{
		WAN: WAN{
			Interface: "eth0",
			Mode:      "pppoe",
			PPPoE:     &PPPoEConfig{Username: "broadband@isp", MTU: 1492},
		},
		LAN: LAN{
			Interfaces:  []string{"eth1", "eth2"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
	}
	inv := fixture[Inventory](t, "inventory.synthetic.json")
	for i := range inv.Interfaces {
		inv.Interfaces[i].Ownership = "managed"
	}
	inv.Interfaces = append(inv.Interfaces, Interface{Name: Bridge, Kind: "bridge", Ownership: "managed"})

	data, err := NetplanCandidate(c, inv)
	if err != nil {
		t.Fatalf("NetplanCandidate pppoe failed: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "dhcp4: true") || strings.Contains(text, "gateway") || strings.Contains(text, "nameservers") || strings.Contains(text, "broadband@isp") {
		t.Fatalf("unexpected WAN L3/PPPoE credential fields in netplan:\n%s", text)
	}
	// Physical WAN eth0 must stay L2-only with dhcp4: false, dhcp6: false, accept-ra: false, link-local: []
	eth0Idx := strings.Index(text, `"eth0":`)
	eth1Idx := strings.Index(text, `"eth1":`)
	if eth0Idx < 0 || eth1Idx < 0 || eth0Idx > eth1Idx {
		t.Fatalf("unexpected eth0/eth1 layout:\n%s", text)
	}
	wanBlock := text[eth0Idx:eth1Idx]
	for _, want := range []string{"dhcp4: false", "optional: true", "dhcp6: false", "accept-ra: false", "link-local: []"} {
		if !strings.Contains(wanBlock, want) {
			t.Fatalf("missing %q in PPPoE physical WAN netplan block:\n%s", want, wanBlock)
		}
	}
	if strings.Contains(wanBlock, "addresses:") || strings.Contains(wanBlock, "routes:") {
		t.Fatalf("PPPoE physical WAN must not have L3 addresses/routes:\n%s", wanBlock)
	}

	p := Plan(c, inv, nil)
	if len(p.Report.Errors) != 0 || len(p.Changes) == 0 {
		t.Fatalf("unexpected preview result: %+v", p)
	}
}

func TestNetplanIPv6DisabledByteIdentical(t *testing.T) {
	inv := fixture[Inventory](t, "inventory.synthetic.json")

	// Exact baseline check for static single-port IPv4-only config.
	cStatic := fixture[Config](t, "static-single.json")
	wantStatic := strings.Join([]string{
		`network:`,
		`  version: 2`,
		`  ethernets:`,
		`    "eth0":`,
		`      renderer: networkd`,
		`      match:`,
		`        name: "eth0"`,
		`        macaddress: "02:00:00:00:00:01"`,
		`      dhcp6: false`,
		`      accept-ra: false`,
		`      link-local: []`,
		`      dhcp4: false`,
		`      addresses: ["192.0.2.2/24"]`,
		`      routes:`,
		`        - to: default`,
		`          via: "192.0.2.1"`,
		`      nameservers:`,
		`        addresses:`,
		`          - "192.0.2.53"`,
		`    "eth1":`,
		`      renderer: networkd`,
		`      match:`,
		`        name: "eth1"`,
		`        macaddress: "02:00:00:00:00:02"`,
		`      dhcp6: false`,
		`      accept-ra: false`,
		`      link-local: []`,
		`      dhcp4: false`,
		`      addresses: ["10.77.0.1/24"]`,
		``,
	}, "\n")

	gotNil, err := NetplanCandidate(cStatic, inv)
	if err != nil {
		t.Fatalf("NetplanCandidate nil ipv6: %v", err)
	}
	if string(gotNil) != wantStatic {
		t.Fatalf("static IPv4-only netplan drifted:\ngot:\n%s\nwant:\n%s", gotNil, wantStatic)
	}

	cDisabled := cStatic
	cDisabled.IPv6 = &IPv6Config{
		Enabled: false,
		WAN: IPv6WAN{
			Mode:        "static",
			AddressCIDR: "2001:db8:1::2/64",
			Gateway:     "2001:db8:1::1",
			DNS:         []string{"2606:4700:4700::1111"},
		},
		LAN: IPv6LAN{
			Mode:         "slaac",
			StaticPrefix: "2001:db8:2::/64",
			ULAEnabled:   true,
			ULAPrefix:    "fd12:3456:789a::/64",
		},
	}
	gotDisabled, err := NetplanCandidate(cDisabled, inv)
	if err != nil {
		t.Fatalf("NetplanCandidate disabled ipv6: %v", err)
	}
	if !bytes.Equal(gotNil, gotDisabled) {
		t.Fatalf("disabled IPv6 output must be byte-identical to nil IPv6:\nnil:\n%s\ndisabled:\n%s", gotNil, gotDisabled)
	}

	// Bridge + DHCP byte-identical check.
	cBridge := fixture[Config](t, "dhcp-bridge.json")
	bNil, err := NetplanCandidate(cBridge, inv)
	if err != nil {
		t.Fatalf("NetplanCandidate bridge nil ipv6: %v", err)
	}
	cBridgeDisabled := cBridge
	cBridgeDisabled.IPv6 = &IPv6Config{
		Enabled: false,
		WAN:     IPv6WAN{Mode: "auto"},
		LAN:     IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
	}
	bDisabled, err := NetplanCandidate(cBridgeDisabled, inv)
	if err != nil {
		t.Fatalf("NetplanCandidate bridge disabled ipv6: %v", err)
	}
	if !bytes.Equal(bNil, bDisabled) {
		t.Fatalf("bridge disabled IPv6 output must be byte-identical:\nnil:\n%s\ndisabled:\n%s", bNil, bDisabled)
	}
}

func TestNetplanIPv6Modes(t *testing.T) {
	inv := fixture[Inventory](t, "inventory.synthetic.json")
	blockBetween := func(t *testing.T, text, start, end string) string {
		t.Helper()
		i := strings.Index(text, start)
		if i < 0 {
			t.Fatalf("missing section %q in:\n%s", start, text)
		}
		if end == "" {
			return text[i:]
		}
		j := strings.Index(text[i:], end)
		if j < 0 {
			t.Fatalf("missing end section %q after %q in:\n%s", end, start, text)
		}
		return text[i : i+j]
	}

	t.Run("dhcp auto + single lan", func(t *testing.T) {
		c := fixture[Config](t, "static-single.json")
		c.WAN = WAN{Interface: "eth0", Mode: "dhcp"}
		c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "slaac"}}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		lan := blockBetween(t, text, `"eth1":`, "")
		for _, want := range []string{"dhcp4: true", "dhcp6: false", "accept-ra: false", "link-local: [ipv6]"} {
			if !strings.Contains(wan, want) {
				t.Fatalf("WAN missing %q:\n%s", want, wan)
			}
		}
		if strings.Contains(wan, "addresses:") || strings.Contains(wan, "routes:") || strings.Contains(wan, "nameservers:") {
			t.Fatalf("WAN auto must not have static L3 fields:\n%s", wan)
		}
		for _, want := range []string{"dhcp4: false", "dhcp6: false", "accept-ra: false", "link-local: [ipv6]", `addresses: ["10.77.0.1/24"]`} {
			if !strings.Contains(lan, want) {
				t.Fatalf("LAN missing %q:\n%s", want, lan)
			}
		}
	})

	t.Run("dhcp + static ipv6 + static lan prefix + ula", func(t *testing.T) {
		c := fixture[Config](t, "static-single.json")
		c.WAN = WAN{Interface: "eth0", Mode: "dhcp"}
		c.Routes = []StaticRoute{{To: "172.20.0.0/16", Via: "192.0.2.3", Scope: "wan"}}
		c.IPv6 = &IPv6Config{
			Enabled: true,
			WAN: IPv6WAN{
				Mode:        "static",
				AddressCIDR: "2001:db8:1::2/64",
				Gateway:     "fe80::1",
				DNS:         []string{"2606:4700:4700::1111"},
			},
			LAN: IPv6LAN{
				Mode:         "slaac",
				StaticPrefix: "2001:db8:2::/64",
				ULAEnabled:   true,
				ULAPrefix:    "fd12:3456:789a::/64",
			},
		}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		lan := blockBetween(t, text, `"eth1":`, "")
		for _, want := range []string{
			"dhcp4: true",
			"dhcp6: false",
			"accept-ra: false",
			"link-local: [ipv6]",
			`addresses: ["2001:db8:1::2/64"]`,
			`- to: "::/0"`,
			`via: "fe80::1"`,
			`- to: "172.20.0.0/16"`,
			`via: "192.0.2.3"`,
			`- "2606:4700:4700::1111"`,
		} {
			if !strings.Contains(wan, want) {
				t.Fatalf("WAN missing %q:\n%s", want, wan)
			}
		}
		if !strings.Contains(lan, `addresses: ["10.77.0.1/24", "2001:db8:2::1/64", "fd12:3456:789a::1/64"]`) {
			t.Fatalf("unexpected LAN addresses:\n%s", lan)
		}
	})

	t.Run("dhcp + wan ipv6 disabled + lan ula", func(t *testing.T) {
		c := fixture[Config](t, "static-single.json")
		c.WAN = WAN{Interface: "eth0", Mode: "dhcp"}
		c.IPv6 = &IPv6Config{
			Enabled: true,
			WAN:     IPv6WAN{Mode: "disabled"},
			LAN:     IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
		}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		lan := blockBetween(t, text, `"eth1":`, "")
		if !strings.Contains(wan, "link-local: []") || !strings.Contains(wan, "dhcp4: true") {
			t.Fatalf("WAN disabled v6 must keep link-local: []:\n%s", wan)
		}
		if !strings.Contains(lan, "link-local: [ipv6]") || !strings.Contains(lan, `addresses: ["10.77.0.1/24", "fd12:3456:789a::1/64"]`) {
			t.Fatalf("LAN ULA mismatch:\n%s", lan)
		}
	})

	t.Run("pppoe + auto + bridge lan", func(t *testing.T) {
		c := Config{
			WAN: WAN{Interface: "eth0", Mode: "pppoe", PPPoE: &PPPoEConfig{Username: "u@isp"}},
			LAN: LAN{
				Interfaces:  []string{"eth1", "eth2"},
				AddressCIDR: "10.77.0.1/24",
				DHCPStart:   "10.77.0.20",
				DHCPEnd:     "10.77.0.200",
			},
			IPv6: &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "slaac"}},
		}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		eth1 := blockBetween(t, text, `"eth1":`, `"eth2":`)
		eth2 := blockBetween(t, text, `"eth2":`, "  bridges:")
		br := blockBetween(t, text, "  bridges:", "")
		for _, want := range []string{"link-local: []", "dhcp4: false", "optional: true"} {
			if !strings.Contains(wan, want) {
				t.Fatalf("PPPoE WAN missing %q:\n%s", want, wan)
			}
		}
		for _, m := range []string{eth1, eth2} {
			if !strings.Contains(m, "link-local: []") || !strings.Contains(m, "dhcp4: false") || strings.Contains(m, "addresses:") {
				t.Fatalf("bridge member must stay L2-only:\n%s", m)
			}
		}
		for _, want := range []string{"br-lan:", "dhcp6: false", "accept-ra: false", "link-local: [ipv6]", `addresses: ["10.77.0.1/24"]`} {
			if !strings.Contains(br, want) {
				t.Fatalf("br-lan missing %q:\n%s", want, br)
			}
		}
	})

	t.Run("static wan + static ipv6 + bridge lan + routes", func(t *testing.T) {
		c := fixture[Config](t, "static-single.json")
		c.LAN.Interfaces = []string{"eth1", "eth2"}
		c.Routes = []StaticRoute{{To: "172.20.0.0/16", Via: "192.0.2.3", Scope: "wan"}}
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
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		eth1 := blockBetween(t, text, `"eth1":`, `"eth2":`)
		eth2 := blockBetween(t, text, `"eth2":`, "  bridges:")
		br := blockBetween(t, text, "  bridges:", "")
		for _, want := range []string{
			"link-local: [ipv6]",
			`addresses: ["192.0.2.2/24", "2001:db8:1::2/64"]`,
			"- to: default",
			`via: "192.0.2.1"`,
			`- to: "::/0"`,
			`via: "2001:db8:1::1"`,
			`- to: "172.20.0.0/16"`,
			`- "192.0.2.53"`,
			`- "2001:4860:4860::8888"`,
		} {
			if !strings.Contains(wan, want) {
				t.Fatalf("static dual-stack WAN missing %q:\n%s", want, wan)
			}
		}
		for _, m := range []string{eth1, eth2} {
			if !strings.Contains(m, "link-local: []") {
				t.Fatalf("bridge member must keep link-local: []:\n%s", m)
			}
		}
		if !strings.Contains(br, "link-local: [ipv6]") || !strings.Contains(br, `addresses: ["10.77.0.1/24", "2001:db8:2::1/64", "fd12:3456:789a::1/64"]`) {
			t.Fatalf("br-lan dual-stack mismatch:\n%s", br)
		}
	})

	t.Run("static wan + ipv6 wan disabled + ula", func(t *testing.T) {
		c := fixture[Config](t, "static-single.json")
		c.IPv6 = &IPv6Config{
			Enabled: true,
			WAN:     IPv6WAN{Mode: "disabled"},
			LAN:     IPv6LAN{Mode: "slaac", ULAEnabled: true, ULAPrefix: "fd12:3456:789a::/64"},
		}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		lan := blockBetween(t, text, `"eth1":`, "")
		if !strings.Contains(wan, "link-local: []") || strings.Contains(wan, `"::/0"`) {
			t.Fatalf("static WAN with v6 disabled must stay IPv4-only:\n%s", wan)
		}
		if !strings.Contains(lan, "link-local: [ipv6]") || !strings.Contains(lan, "fd12:3456:789a::1/64") {
			t.Fatalf("LAN ULA missing:\n%s", lan)
		}
	})

	t.Run("router-only disables lan ipv6", func(t *testing.T) {
		c := fixture[Config](t, "static-single.json")
		c.WAN = WAN{Interface: "eth0", Mode: "dhcp"}
		c.LAN.Interfaces = []string{"eth1", "eth2"}
		c.IPv6 = &IPv6Config{Enabled: true, WAN: IPv6WAN{Mode: "auto"}, LAN: IPv6LAN{Mode: "disabled"}}
		data, err := NetplanCandidate(c, inv)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		wan := blockBetween(t, text, `"eth0":`, `"eth1":`)
		br := blockBetween(t, text, "  bridges:", "")
		if !strings.Contains(wan, "link-local: [ipv6]") {
			t.Fatalf("router-only WAN must enable link-local ipv6:\n%s", wan)
		}
		if !strings.Contains(br, "link-local: []") || !strings.Contains(br, `addresses: ["10.77.0.1/24"]`) {
			t.Fatalf("router-only br-lan must keep link-local: [] and IPv4-only address:\n%s", br)
		}
	})
}
