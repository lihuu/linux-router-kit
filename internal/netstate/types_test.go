package netstate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFormatIPv4RoutesFiltersFamilies(t *testing.T) {
	routes := []RouteState{
		{Family: 6, Dst: "::/0", Gateway: "fe80::1", Dev: "eth0", Protocol: "ra", Metric: 1024, IsDefault: true},
		{Family: 6, Dst: "2001:db8:2::/64", Dev: "br-lan", Protocol: "kernel", Metric: 256},
		{Family: 0, Dst: "192.168.2.0/24", Dev: "br-lan", Src: "192.168.2.1", Protocol: "kernel"},
		{Family: 4, Dst: "0.0.0.0/0", Gateway: "203.0.113.1", Dev: "eth0", Protocol: "dhcp", Scope: "global", Metric: 100, IsDefault: true},
		{Family: 4, Dst: "10.0.0.0/8", Gateway: "192.168.2.254", Dev: "br-lan", Protocol: "static", Metric: 50},
	}

	got := FormatIPv4Routes(routes)
	want := strings.Join([]string{
		"default via 203.0.113.1 dev eth0 proto dhcp metric 100",
		"10.0.0.0/8 via 192.168.2.254 dev br-lan proto static metric 50",
		"192.168.2.0/24 dev br-lan proto kernel src 192.168.2.1",
	}, "\n")
	if got != want {
		t.Fatalf("FormatIPv4Routes mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// Only IPv6 routes should produce empty IPv4 output.
	onlyV6 := FormatIPv4Routes([]RouteState{
		{Family: 6, Dst: "::/0", Gateway: "fe80::1", Dev: "eth0", IsDefault: true},
	})
	if onlyV6 != "" {
		t.Fatalf("expected empty IPv4 output for IPv6-only input, got %q", onlyV6)
	}
}

func TestFormatIPv6Routes(t *testing.T) {
	routes := []RouteState{
		{Family: 0, Dst: "192.168.2.0/24", Dev: "br-lan", Protocol: "kernel"},
		{Family: 4, Dst: "0.0.0.0/0", Gateway: "203.0.113.1", Dev: "eth0", IsDefault: true},
		{Family: 6, Dst: "fe80::/64", Dev: "eth0", Protocol: "kernel", Scope: "global", Metric: 256},
		{Family: 6, Dst: "2001:db8:2::/64", Dev: "br-lan", Protocol: "kernel", Scope: "global", Metric: 256},
		{Family: 6, Dst: "::/0", Gateway: "fe80::2", Dev: "eth1", Protocol: "ra", Metric: 2048, IsDefault: true},
		{Family: 6, Dst: "::/0", Gateway: "fe80::1", Dev: "eth0", Protocol: "ra", Scope: "global", Metric: 1024, IsDefault: true},
		{Family: 6, Dst: "fd12:3456:789a::/64", Dev: "br-lan", Protocol: "static", Scope: "link", Metric: 100},
	}

	got := FormatIPv6Routes(routes)
	want := strings.Join([]string{
		"default via fe80::1 dev eth0 proto ra metric 1024",
		"default via fe80::2 dev eth1 proto ra metric 2048",
		"2001:db8:2::/64 dev br-lan proto kernel metric 256",
		"fd12:3456:789a::/64 dev br-lan proto static scope link metric 100",
		"fe80::/64 dev eth0 proto kernel metric 256",
	}, "\n")
	if got != want {
		t.Fatalf("FormatIPv6Routes mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// Only IPv4 routes (Family 0 or 4) should produce empty IPv6 output.
	onlyV4 := FormatIPv6Routes([]RouteState{
		{Family: 0, Dst: "192.168.2.0/24", Dev: "br-lan"},
		{Family: 4, Dst: "0.0.0.0/0", Gateway: "203.0.113.1", Dev: "eth0", IsDefault: true},
	})
	if onlyV4 != "" {
		t.Fatalf("expected empty IPv6 output for IPv4-only input, got %q", onlyV4)
	}
	if FormatIPv6Routes(nil) != "" {
		t.Fatalf("expected empty output for nil routes")
	}
}

func TestDualStackTypesJSONCompatibility(t *testing.T) {
	// Zero-value Family/Scope/CountV6 should omit fields for backward compatibility.
	legacyRoute := RouteState{Dst: "192.168.2.0/24", Dev: "br-lan"}
	raw, err := json.Marshal(legacyRoute)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "family") || strings.Contains(string(raw), "scope") {
		t.Fatalf("expected omitempty for zero family/scope, got %s", raw)
	}

	v6Route := RouteState{
		Family:    6,
		Dst:       "::/0",
		Gateway:   "fe80::1",
		Dev:       "eth0",
		Protocol:  "ra",
		Scope:     "global",
		Metric:    1024,
		IsDefault: true,
	}
	rawV6, err := json.Marshal(v6Route)
	if err != nil {
		t.Fatal(err)
	}
	var decodedRoute RouteState
	if err := json.Unmarshal(rawV6, &decodedRoute); err != nil {
		t.Fatal(err)
	}
	if decodedRoute != v6Route {
		t.Fatalf("round-trip RouteState mismatch: got %+v, want %+v", decodedRoute, v6Route)
	}

	v6Neigh := NeighborState{
		Family: 6,
		IP:     "2001:db8:2::1234",
		MAC:    "aa:bb:cc:dd:ee:ff",
		Dev:    "br-lan",
		State:  "REACHABLE",
	}
	rawNeigh, err := json.Marshal(v6Neigh)
	if err != nil {
		t.Fatal(err)
	}
	var decodedNeigh NeighborState
	if err := json.Unmarshal(rawNeigh, &decodedNeigh); err != nil {
		t.Fatal(err)
	}
	if decodedNeigh != v6Neigh {
		t.Fatalf("round-trip NeighborState mismatch: got %+v, want %+v", decodedNeigh, v6Neigh)
	}

	ct := ConntrackSummary{Available: true, Count: 120, CountV6: 35, Max: 65536}
	rawCT, err := json.Marshal(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCT), `"count_v6":35`) {
		t.Fatalf("expected count_v6 in JSON, got %s", rawCT)
	}

	// Snapshot IPv6 counter maps should omit when empty and round-trip when set.
	emptySnap := Snapshot{ClientUp: map[string]CounterPair{"192.168.2.10": {Packets: 1, Bytes: 64}}}
	rawEmptySnap, err := json.Marshal(emptySnap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawEmptySnap), "client_up6") || strings.Contains(string(rawEmptySnap), "client_down6") {
		t.Fatalf("expected omitempty for empty IPv6 counters, got %s", rawEmptySnap)
	}
	v6Snap := Snapshot{
		ClientUp:    map[string]CounterPair{"192.168.2.10": {Packets: 2, Bytes: 128}},
		ClientDown:  map[string]CounterPair{"192.168.2.10": {Packets: 4, Bytes: 512}},
		ClientUp6:   map[string]CounterPair{"2001:db8:2::10": {Packets: 3, Bytes: 300}},
		ClientDown6: map[string]CounterPair{"2001:db8:2::10": {Packets: 5, Bytes: 1500}},
	}
	rawV6Snap, err := json.Marshal(v6Snap)
	if err != nil {
		t.Fatal(err)
	}
	var decodedSnap Snapshot
	if err := json.Unmarshal(rawV6Snap, &decodedSnap); err != nil {
		t.Fatal(err)
	}
	if decodedSnap.ClientUp6["2001:db8:2::10"] != (CounterPair{Packets: 3, Bytes: 300}) ||
		decodedSnap.ClientDown6["2001:db8:2::10"] != (CounterPair{Packets: 5, Bytes: 1500}) ||
		decodedSnap.ClientDown["192.168.2.10"] != (CounterPair{Packets: 4, Bytes: 512}) {
		t.Fatalf("round-trip Snapshot mismatch: %+v", decodedSnap)
	}
}
