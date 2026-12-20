package router

import (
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
