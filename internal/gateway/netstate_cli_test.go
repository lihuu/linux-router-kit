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
				{IP: "192.168.2.10", MAC: "aa:bb:cc:dd:ee:01", Dev: "br-lan", State: "REACHABLE"},
				{IP: "192.168.2.55", MAC: "aa:bb:cc:dd:ee:55", Dev: "br-lan", State: "STALE"},
				{IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:99", Dev: "eth0", State: "REACHABLE"}, // non-LAN ignored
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
