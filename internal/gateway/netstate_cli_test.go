package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/netstate"
	"linux-router-kit/internal/router"
)

type stubNetstateReader struct {
	snap netstate.Snapshot
	err  error
}

func (s stubNetstateReader) Read(_ context.Context, _ netstate.ReadOptions) (netstate.Snapshot, error) {
	return s.snap, s.err
}

func TestBuildTrafficPayloadFromTelemetry(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "pppoe"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1", "eth2"},
				AddressCIDR: "192.168.2.1/24",
				StaticLeases: []router.StaticLease{
					{Name: "mac-mini", IP: "192.168.2.10", MAC: "aa:bb:cc:dd:ee:01"},
				},
			},
		},
	}
	now := time.Date(2026, 12, 16, 16, 10, 0, 0, time.UTC)
	tel := netstate.Telemetry{
		Timestamp: now,
		Ready:     true,
		LiveRate: netstate.LiveRate{
			WanIf:    "ppp-wan",
			LanIf:    "br-lan",
			WanRxBps: 12500000,
			WanTxBps: 2500000,
		},
		Snapshot: netstate.Snapshot{
			Timestamp: now,
			Links: []netstate.LinkState{
				{Name: "lo", RxBytes: 999},
				{Name: "ppp-wan", OperState: "UP", Up: true, RxBytes: 500000, TxBytes: 100000, RxBps: 12500000, TxBps: 2500000},
				{Name: "br-lan", OperState: "UP", Up: true, RxBytes: 100000, TxBytes: 500000, RxBps: 2500000, TxBps: 12500000},
			},
			Neighbors: []netstate.NeighborState{
				{Family: 4, IP: "192.168.2.10", MAC: "aa:bb:cc:dd:ee:01", Dev: "br-lan", State: "REACHABLE"},
				{IP: "192.168.2.55", MAC: "aa:bb:cc:dd:ee:55", Dev: "br-lan", State: "STALE"},
				{Family: 6, IP: "2001:db8:2::10", MAC: "aa:bb:cc:dd:ee:01", Dev: "br-lan", State: "REACHABLE"}, // IPv6 NDP must not pollute IPv4 clients
				{Family: 4, IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:99", Dev: "eth0", State: "REACHABLE"},       // non-LAN ignored
			},
			ClientDown: map[string]netstate.CounterPair{"192.168.2.10": {Packets: 100, Bytes: 200000}},
			ClientUp:   map[string]netstate.CounterPair{"192.168.2.10": {Packets: 50, Bytes: 40000}},
			Conntrack: netstate.ConntrackSummary{
				Available: true,
				Count:     128,
				Max:       65536,
				ByIP: map[string]netstate.ClientConnCount{
					"192.168.2.10": {Total: 45, TCP: 40, UDP: 5},
				},
			},
		},
		ClientRates: map[string]netstate.ClientRate{
			"192.168.2.10": {RxBps: 8000000, TxBps: 1000000},
		},
		History2s: []netstate.RatePoint{{TsMs: now.UnixMilli(), WanRxBps: 12500000, WanTxBps: 2500000, Conntrack: 128}},
		History1m: []netstate.MinuteRatePoint{{TsMs: now.Truncate(time.Minute).UnixMilli(), WanRxBps: 10000000, WanRxPeakBps: 12500000, ConntrackMax: 128}},
	}

	payload := buildTrafficPayloadFromTelemetry(p, tel, nil, daeStatsReport{})
	if payload["wan_iface"] != "ppp-wan" || payload["lan_iface"] != "br-lan" {
		t.Fatalf("unexpected wan/lan iface: %v / %v", payload["wan_iface"], payload["lan_iface"])
	}
	ifaces := payload["interfaces"].([]ifaceTraffic)
	if len(ifaces) != 2 { // lo excluded
		t.Fatalf("expected 2 non-lo interfaces, got %d", len(ifaces))
	}
	clients := payload["clients"].([]clientTraffic)
	if len(clients) != 2 { // .10 and .55, eth0 neighbor excluded
		t.Fatalf("expected 2 LAN clients, got %+v", clients)
	}
	if clients[0].IP != "192.168.2.10" || clients[0].Conns != 45 || clients[0].TCPConns != 40 || clients[0].UDPConns != 5 || clients[0].RxBps != 8000000 {
		t.Fatalf("unexpected enriched client[0]: %+v", clients[0])
	}
	ct := payload["conntrack"].(map[string]any)
	if ct["available"] != true || ct["count"] != 128 || ct["max"] != 65536 {
		t.Fatalf("unexpected conntrack summary: %+v", ct)
	}
}

func TestPortInfosFromLinks(t *testing.T) {
	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0"},
			LAN: router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}},
		},
	}
	ports := portInfosFromLinks(p, []netstate.LinkState{
		{Name: "enp1s0", Up: true, OperState: "UP", SpeedMbps: 1000, Duplex: "full", Addresses: []string{"192.168.1.2/24"}, MAC: "00:11:22:33:44:01"},
		{Name: "enp2s0", Up: false, OperState: "DOWN", MAC: "00:11:22:33:44:02"},
	})
	if len(ports) != 3 {
		t.Fatalf("expected 3 ports, got %d", len(ports))
	}
	if ports[0].Role != "wan" || !ports[0].Up || ports[0].SpeedMbps != 1000 {
		t.Fatalf("unexpected wan port: %+v", ports[0])
	}
	if ports[1].Role != "lan" || ports[1].Up || ports[1].OperState != "DOWN" {
		t.Fatalf("unexpected lan port[1]: %+v", ports[1])
	}
}

func TestFormatNetstateHumanAndCLI(t *testing.T) {
	snap := netstate.Snapshot{
		Timestamp: time.Date(2026, 12, 16, 16, 15, 0, 0, time.UTC),
		Links: []netstate.LinkState{
			{Name: "eth0", OperState: "UP", Up: true, SpeedMbps: 1000, RxBytes: 1234, TxBytes: 5678, Addresses: []string{"192.168.1.2/24"}},
		},
		Routes: []netstate.RouteState{
			{Dst: "0.0.0.0/0", Gateway: "192.168.1.1", Dev: "eth0", IsDefault: true},
		},
		ClientDown: map[string]netstate.CounterPair{"192.168.2.10": {Bytes: 4096}},
		Conntrack: netstate.ConntrackSummary{
			Available: true,
			Count:     12,
			Max:       65536,
			ByIP:      map[string]netstate.ClientConnCount{"192.168.2.10": {Total: 5, TCP: 4, UDP: 1}},
		},
	}

	orig := newNetstateReader
	t.Cleanup(func() { newNetstateReader = orig })
	newNetstateReader = func() netstate.Reader { return stubNetstateReader{snap: snap} }

	var human bytes.Buffer
	if err := netstateCommand([]string{"netstate"}, &human); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(human.String(), "Conntrack: 12 / 65536") || !strings.Contains(human.String(), "192.168.2.10") {
		t.Fatalf("unexpected human output:\n%s", human.String())
	}

	var js bytes.Buffer
	if err := netstateCommand([]string{"netstate", "--json"}, &js); err != nil {
		t.Fatal(err)
	}
	var decoded netstate.Snapshot
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, js.String())
	}
	if decoded.Conntrack.Count != 12 || len(decoded.Links) != 1 {
		t.Fatalf("unexpected decoded snapshot: %+v", decoded)
	}
}

func TestNeighborsFromNetstateAndIPv6Neighbors(t *testing.T) {
	snap := &netstate.Snapshot{
		Timestamp: time.Now(),
		Neighbors: []netstate.NeighborState{
			{Family: 4, IP: "192.168.2.10", MAC: "aa:bb:cc:dd:ee:01", Dev: "br-lan", State: "REACHABLE"},
			{Family: 0, IP: "192.168.2.11", MAC: "aa:bb:cc:dd:ee:02", Dev: "br-lan", State: "STALE"},
			{Family: 0, IP: "2001:db8:2::99", MAC: "aa:bb:cc:dd:ee:99", Dev: "br-lan", State: "REACHABLE"},
			{Family: 6, IP: "2001:db8:2:0:a1b2:c3d4:e5f6:7890", MAC: "AA:BB:CC:DD:EE:10", Dev: "br-lan", State: "REACHABLE"},
			{Family: 6, IP: "2001:db8:2::", MAC: "aa:bb:cc:dd:ee:11", Dev: "br-lan", State: "STALE"}, // zero lower 64 bits -> empty suffix
			{Family: 6, IP: "fd12:3456:789a::42", MAC: "aa:bb:cc:dd:ee:12", Dev: "br-lan", State: "STALE"},
			{Family: 6, IP: "fe80::1234:5678", MAC: "aa:bb:cc:dd:ee:13", Dev: "br-lan", State: "DELAY"},
			{Family: 6, IP: "ff02::16", MAC: "33:33:00:00:00:16", Dev: "br-lan", State: "NOARP"},
			{Family: 6, IP: "::1", MAC: "00:00:00:00:00:00", Dev: "br-lan", State: "REACHABLE"},
			{Family: 6, IP: "::", Dev: "br-lan", State: "STALE"},
			{Family: 6, IP: "2001:db8:2::dead", MAC: "", Dev: "br-lan", State: "FAILED"},
			{Family: 6, IP: "2001:db8:9::5", MAC: "aa:bb:cc:dd:ee:99", Dev: "eth0", State: "REACHABLE"}, // other dev filtered out
		},
	}

	v4 := neighborsFromNetstate(snap.Neighbors, "br-lan")
	if len(v4) != 2 || v4[0].IP != "192.168.2.10" || v4[1].IP != "192.168.2.11" {
		t.Fatalf("expected only 2 IPv4 neighbors, got %+v", v4)
	}

	v6 := ipv6NeighborsFromNetstate(snap, "br-lan")
	if len(v6) != 5 {
		t.Fatalf("expected 5 IPv6 neighbors (3 GUA + 1 ULA + 1 link-local), got %d: %+v", len(v6), v6)
	}
	// Sorted: GUA first (by IP), then ULA, then link-local.
	if v6[0].IP != "2001:db8:2::" || !v6[0].IsGlobal || v6[0].IsULA || v6[0].Suffix != "" {
		t.Fatalf("unexpected v6[0]: %+v", v6[0])
	}
	if v6[1].IP != "2001:db8:2::99" || !v6[1].IsGlobal || v6[1].Suffix != "::99" {
		t.Fatalf("unexpected v6[1]: %+v", v6[1])
	}
	if v6[2].IP != "2001:db8:2:0:a1b2:c3d4:e5f6:7890" || v6[2].MAC != "aa:bb:cc:dd:ee:10" || !v6[2].IsGlobal || v6[2].IsULA || v6[2].Suffix != "::a1b2:c3d4:e5f6:7890" {
		t.Fatalf("unexpected v6[2]: %+v", v6[2])
	}
	if v6[3].IP != "fd12:3456:789a::42" || v6[3].IsGlobal || !v6[3].IsULA || v6[3].Suffix != "::42" {
		t.Fatalf("unexpected ULA entry v6[3]: %+v", v6[3])
	}
	if v6[4].IP != "fe80::1234:5678" || v6[4].IsGlobal || v6[4].IsULA || v6[4].Suffix != "::1234:5678" {
		t.Fatalf("unexpected link-local entry v6[4]: %+v", v6[4])
	}

	if empty := ipv6NeighborsFromNetstate(nil, "br-lan"); empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice for nil snapshot, got %#v", empty)
	}
}

func TestReadIPv6NeighborsFallbackAndReadRoutes6Live(t *testing.T) {
	origNeighCmd := runIPv6NeighCmd
	origRoutesCmd := runIPv6RoutesCmd
	origNow := netstateNow
	t.Cleanup(func() {
		runIPv6NeighCmd = origNeighCmd
		runIPv6RoutesCmd = origRoutesCmd
		netstateNow = origNow
	})

	runIPv6NeighCmd = func(dev string) (string, error) {
		if dev != "br-lan" {
			t.Fatalf("unexpected dev %q", dev)
		}
		return `[
			{"dst":"2408:8207:1::abcd:1234","lladdr":"02:11:22:33:44:55","state":["REACHABLE"]},
			{"dst":"fd00:1234::7","lladdr":"02:11:22:33:44:66","state":["STALE"]},
			{"dst":"ff02::1","lladdr":"33:33:00:00:00:01","state":["NOARP"]},
			{"dst":"2408:8207:1::9999","state":["FAILED"]}
		]`, nil
	}
	gotNeigh := readIPv6Neighbors("br-lan")
	if len(gotNeigh) != 2 {
		t.Fatalf("expected 2 fallback IPv6 neighbors, got %+v", gotNeigh)
	}
	if gotNeigh[0].IP != "2408:8207:1::abcd:1234" || gotNeigh[0].Dev != "br-lan" || gotNeigh[0].Suffix != "::abcd:1234" || !gotNeigh[0].IsGlobal {
		t.Fatalf("unexpected fallback GUA neighbor: %+v", gotNeigh[0])
	}
	if gotNeigh[1].IP != "fd00:1234::7" || gotNeigh[1].IsGlobal || !gotNeigh[1].IsULA || gotNeigh[1].Suffix != "::7" {
		t.Fatalf("unexpected fallback ULA neighbor: %+v", gotNeigh[1])
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	netstateNow = func() time.Time { return now }
	fallbackCalled := 0
	runIPv6RoutesCmd = func() (string, error) {
		fallbackCalled++
		return "default via fe80::1 dev eth0 proto ra metric 100", nil
	}

	freshSnap := &netstate.Snapshot{
		Timestamp: now.Add(-2 * time.Second),
		Routes: []netstate.RouteState{
			{Family: 4, Dst: "0.0.0.0/0", Gateway: "192.168.1.1", Dev: "eth0", IsDefault: true},
			{Family: 6, Dst: "::/0", Gateway: "fe80::1", Dev: "ppp-wan", Protocol: "ra", IsDefault: true},
			{Family: 6, Dst: "2001:db8:2::/64", Dev: "br-lan", Protocol: "kernel"},
		},
	}
	gotRoutes := readRoutes6Live(freshSnap)
	if fallbackCalled != 0 {
		t.Fatalf("fresh snapshot should not invoke fallback command")
	}
	if !strings.Contains(gotRoutes, "default via fe80::1 dev ppp-wan") || !strings.Contains(gotRoutes, "2001:db8:2::/64 dev br-lan") || strings.Contains(gotRoutes, "192.168.1.1") {
		t.Fatalf("unexpected fresh IPv6 routes:\n%s", gotRoutes)
	}

	staleSnap := &netstate.Snapshot{
		Timestamp: now.Add(-2 * time.Minute),
		Routes:    freshSnap.Routes,
	}
	gotFallback := readRoutes6Live(staleSnap)
	if fallbackCalled != 1 || gotFallback != "default via fe80::1 dev eth0 proto ra metric 100" {
		t.Fatalf("stale snapshot should fall back: calls=%d got=%q", fallbackCalled, gotFallback)
	}
	gotNil := readRoutes6Live(nil)
	if fallbackCalled != 2 || gotNil != "default via fe80::1 dev eth0 proto ra metric 100" {
		t.Fatalf("nil snapshot should fall back: calls=%d got=%q", fallbackCalled, gotNil)
	}
}
