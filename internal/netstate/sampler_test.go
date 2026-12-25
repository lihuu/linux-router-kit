package netstate

import (
	"context"
	"math"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeReader struct {
	mu    sync.Mutex
	snaps []Snapshot
	idx   int
	err   error
}

func (f *fakeReader) Read(_ context.Context, _ ReadOptions) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Snapshot{}, f.err
	}
	if len(f.snaps) == 0 {
		return Snapshot{}, nil
	}
	i := f.idx
	if i >= len(f.snaps) {
		i = len(f.snaps) - 1
	} else {
		f.idx++
	}
	return f.snaps[i], nil
}

func TestSamplerRatesAndCounterReset(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)
	fr := &fakeReader{
		snaps: []Snapshot{
			{
				Timestamp: t0,
				Links: []LinkState{
					{Name: "eth0", RxBytes: 1000, TxBytes: 500},
					{Name: "br-lan", RxBytes: 400, TxBytes: 900},
				},
				ClientDown: map[string]CounterPair{"192.168.2.10": {Bytes: 2000}},
				ClientUp:   map[string]CounterPair{"192.168.2.10": {Bytes: 1000}},
				Conntrack:  ConntrackSummary{Available: true, Count: 50, Max: 65536},
			},
			{
				Timestamp: t0.Add(2 * time.Second),
				Links: []LinkState{
					{Name: "eth0", RxBytes: 5000, TxBytes: 1500}, // +4000 / 2s = 2000 B/s, +1000 / 2s = 500 B/s
					{Name: "br-lan", RxBytes: 1400, TxBytes: 4900},
				},
				ClientDown: map[string]CounterPair{"192.168.2.10": {Bytes: 6000}}, // +4000/2s = 2000
				ClientUp:   map[string]CounterPair{"192.168.2.10": {Bytes: 1400}}, // +400/2s = 200
				Conntrack:  ConntrackSummary{Available: true, Count: 80, Max: 65536},
			},
			// Simulate nftables/interface counter reset: lower values must yield 0 rate (no wrap spike).
			{
				Timestamp: t0.Add(4 * time.Second),
				Links: []LinkState{
					{Name: "eth0", RxBytes: 100, TxBytes: 50},
					{Name: "br-lan", RxBytes: 100, TxBytes: 200},
				},
				ClientDown: map[string]CounterPair{"192.168.2.10": {Bytes: 100}},
				ClientUp:   map[string]CounterPair{"192.168.2.10": {Bytes: 50}},
				Conntrack:  ConntrackSummary{Available: true, Count: 20, Max: 65536},
			},
		},
	}

	s := NewSampler(fr, func() Target {
		return Target{WanIf: "eth0", LanIf: "br-lan", LanCIDR: "192.168.2.1/24"}
	}, 2*time.Second)

	if err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	tel := s.Telemetry()
	if !tel.Ready || tel.LiveRate.WanRxBps != 0 || tel.LiveRate.WanTxBps != 0 {
		t.Fatalf("first sample should establish baseline with zero rate: %+v", tel.LiveRate)
	}

	if err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	tel = s.Telemetry()
	if math.Abs(tel.LiveRate.WanRxBps-2000) > 1e-6 || math.Abs(tel.LiveRate.WanTxBps-500) > 1e-6 {
		t.Fatalf("unexpected WAN rates: %+v", tel.LiveRate)
	}
	cr := tel.ClientRates["192.168.2.10"]
	if math.Abs(cr.RxBps-2000) > 1e-6 || math.Abs(cr.TxBps-200) > 1e-6 {
		t.Fatalf("unexpected client rates: %+v", cr)
	}

	if err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	tel = s.Telemetry()
	if tel.LiveRate.WanRxBps != 0 || tel.LiveRate.WanTxBps != 0 || tel.ClientRates["192.168.2.10"].RxBps != 0 {
		t.Fatalf("counter reset must clamp to 0, got rate=%+v client=%+v", tel.LiveRate, tel.ClientRates["192.168.2.10"])
	}
	if len(tel.History2s) != 3 {
		t.Fatalf("expected 3 history_2s points, got %d", len(tel.History2s))
	}
	if len(tel.History1m) != 1 {
		t.Fatalf("expected 1 minute bucket, got %d", len(tel.History1m))
	}
	if tel.History1m[0].WanRxPeakBps != 2000 || tel.History1m[0].ConntrackMax != 80 {
		t.Fatalf("unexpected minute peak aggregation: %+v", tel.History1m[0])
	}
}

func TestSamplerRingBufferBoundsAndConcurrency(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	s := NewSampler(&fakeReader{}, func() Target {
		return Target{WanIf: "ppp-wan", LanIf: "br-lan"}
	}, 2*time.Second)

	// Push 320 samples (spanning > 10m) to verify MaxHistory2sPoints cap.
	var bytes uint64
	for i := 0; i < 320; i++ {
		bytes += 2000
		s.record(Snapshot{
			Timestamp: t0.Add(time.Duration(i*2) * time.Second),
			Links: []LinkState{
				{Name: "ppp-wan", RxBytes: bytes, TxBytes: bytes / 2},
			},
			Conntrack: ConntrackSummary{Available: true, Count: i},
		}, Target{WanIf: "ppp-wan", LanIf: "br-lan"}, t0.Add(time.Duration(i*2)*time.Second))
	}
	tel := s.Telemetry()
	if len(tel.History2s) != MaxHistory2sPoints {
		t.Fatalf("expected history_2s capped at %d, got %d", MaxHistory2sPoints, len(tel.History2s))
	}
	if tel.History2s[len(tel.History2s)-1].Conntrack != 319 {
		t.Fatalf("expected latest history_2s conntrack 319, got %d", tel.History2s[len(tel.History2s)-1].Conntrack)
	}

	// Verify 1m cap (> 1440 distinct minutes).
	s2 := NewSampler(&fakeReader{}, nil, 2*time.Second)
	for m := 0; m < MaxHistory1mPoints+10; m++ {
		ts := t0.Add(time.Duration(m) * time.Minute)
		s2.record(Snapshot{Timestamp: ts}, Target{}, ts)
	}
	if got := len(s2.Telemetry().History1m); got != MaxHistory1mPoints {
		t.Fatalf("expected history_1m capped at %d, got %d", MaxHistory1mPoints, got)
	}

	// Race check: concurrent reads and writes.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			ts := t0.Add(time.Duration(700+i*2) * time.Second)
			s.record(Snapshot{Timestamp: ts, Links: []LinkState{{Name: "ppp-wan", RxBytes: uint64(i * 100)}}}, Target{WanIf: "ppp-wan"}, ts)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			out := s.Telemetry()
			if len(out.History2s) > 0 {
				out.History2s[0].WanRxBps = -1 // mutating returned copy must not race
			}
		}
	}()
	wg.Wait()
}

func TestAggregateConntrackAndFormatters(t *testing.T) {
	pfx := netip.MustParsePrefix("192.168.2.0/24")
	flows := []ConntrackFlowEntry{
		{SrcIP: netip.MustParseAddr("192.168.2.10"), DstIP: netip.MustParseAddr("1.1.1.1"), Protocol: 6},
		{SrcIP: netip.MustParseAddr("192.168.2.10"), DstIP: netip.MustParseAddr("8.8.8.8"), Protocol: 17},
		{SrcIP: netip.MustParseAddr("203.0.113.5"), DstIP: netip.MustParseAddr("192.168.2.20"), Protocol: 6}, // inbound DNAT
		{SrcIP: netip.MustParseAddr("127.0.0.1"), DstIP: netip.MustParseAddr("127.0.0.1"), Protocol: 6},      // loopback ignored
		{SrcIP: netip.MustParseAddr("100.64.0.1"), DstIP: netip.MustParseAddr("1.1.1.1"), Protocol: 6},       // outside LAN ignored
	}
	byIP := AggregateConntrack(flows, pfx)
	if byIP["192.168.2.10"] != (ClientConnCount{Total: 2, TCP: 1, UDP: 1}) {
		t.Fatalf("unexpected .10 counts: %+v", byIP["192.168.2.10"])
	}
	if byIP["192.168.2.20"] != (ClientConnCount{Total: 1, TCP: 1, UDP: 0}) {
		t.Fatalf("unexpected .20 counts: %+v", byIP["192.168.2.20"])
	}
	if len(byIP) != 2 {
		t.Fatalf("expected 2 IPs, got %+v", byIP)
	}

	brief := FormatBriefLinks([]LinkState{
		{Name: "eth0", OperState: "UP", Up: true, Addresses: []string{"203.0.113.2/24"}},
		{Name: "br-lan", OperState: "UP", Up: true, Addresses: []string{"192.168.2.1/24"}},
	})
	if !strings.Contains(brief, "eth0") || !strings.Contains(brief, "192.168.2.1/24") {
		t.Fatalf("unexpected brief links: %q", brief)
	}

	routes := FormatIPv4Routes([]RouteState{
		{Dst: "192.168.2.0/24", Dev: "br-lan", Src: "192.168.2.1", Protocol: "kernel"},
		{Dst: "0.0.0.0/0", Gateway: "203.0.113.1", Dev: "eth0", IsDefault: true, Metric: 100},
	})
	lines := strings.Split(routes, "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "default via 203.0.113.1 dev eth0") {
		t.Fatalf("unexpected formatted routes:\n%s", routes)
	}
}

func TestSamplerDualStackRatesAndClone(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	fr := &fakeReader{
		snaps: []Snapshot{
			{
				Timestamp:   t0,
				ClientDown:  map[string]CounterPair{"192.168.2.10": {Packets: 10, Bytes: 1000}},
				ClientUp:    map[string]CounterPair{"192.168.2.10": {Packets: 5, Bytes: 500}},
				ClientDown6: map[string]CounterPair{"2001:db8:2::10": {Packets: 20, Bytes: 4000}},
				ClientUp6:   map[string]CounterPair{"2001:db8:2::10": {Packets: 8, Bytes: 800}},
			},
			{
				Timestamp:   t0.Add(2 * time.Second),
				ClientDown:  map[string]CounterPair{"192.168.2.10": {Packets: 14, Bytes: 3000}},   // +2000/2s = 1000
				ClientUp:    map[string]CounterPair{"192.168.2.10": {Packets: 7, Bytes: 900}},     // +400/2s = 200
				ClientDown6: map[string]CounterPair{"2001:db8:2::10": {Packets: 30, Bytes: 10000}}, // +6000/2s = 3000
				ClientUp6:   map[string]CounterPair{"2001:db8:2::10": {Packets: 12, Bytes: 1800}},  // +1000/2s = 500
			},
			{
				Timestamp:   t0.Add(4 * time.Second),
				ClientDown:  map[string]CounterPair{"192.168.2.10": {Packets: 16, Bytes: 5000}},
				ClientUp:    map[string]CounterPair{"192.168.2.10": {Packets: 8, Bytes: 1100}},
				ClientDown6: map[string]CounterPair{"2001:db8:2::10": {Packets: 1, Bytes: 200}}, // reset -> 0
				ClientUp6:   map[string]CounterPair{"2001:db8:2::10": {Packets: 1, Bytes: 100}}, // reset -> 0
			},
		},
	}

	s := NewSampler(fr, func() Target { return Target{LanIf: "br-lan"} }, 2*time.Second)
	if err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	tel := s.Telemetry()
	if got := tel.ClientRates["192.168.2.10"]; math.Abs(got.RxBps-1000) > 1e-6 || math.Abs(got.TxBps-200) > 1e-6 {
		t.Fatalf("unexpected IPv4 client rate: %+v", got)
	}
	if got := tel.ClientRates["2001:db8:2::10"]; math.Abs(got.RxBps-3000) > 1e-6 || math.Abs(got.TxBps-500) > 1e-6 {
		t.Fatalf("unexpected IPv6 client rate: %+v", got)
	}
	// Mutating cloned Snapshot maps must not affect Sampler state.
	tel.Snapshot.ClientDown6["2001:db8:2::10"] = CounterPair{Bytes: 999999}
	if s.Telemetry().Snapshot.ClientDown6["2001:db8:2::10"].Bytes != 10000 {
		t.Fatalf("expected cloned ClientDown6 map")
	}

	if err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	tel = s.Telemetry()
	if got := tel.ClientRates["2001:db8:2::10"]; got.RxBps != 0 || got.TxBps != 0 {
		t.Fatalf("IPv6 counter reset must clamp to 0, got %+v", got)
	}
	if got := tel.ClientRates["192.168.2.10"]; math.Abs(got.RxBps-1000) > 1e-6 {
		t.Fatalf("IPv4 rate must remain smooth during IPv6 reset, got %+v", got)
	}
}
