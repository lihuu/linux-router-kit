package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"linux-router-kit/internal/netstate"
)

var (
	newNetstateReader = netstate.NewReader

	webSamplerMu sync.RWMutex
	webSampler   *netstate.Sampler
)

func setWebSampler(s *netstate.Sampler) {
	webSamplerMu.Lock()
	webSampler = s
	webSamplerMu.Unlock()
}

func currentWebSampler() *netstate.Sampler {
	webSamplerMu.RLock()
	s := webSampler
	webSamplerMu.RUnlock()
	return s
}

func startWebSampler(ctx context.Context) *netstate.Sampler {
	s := netstate.NewSampler(newNetstateReader(), func() netstate.Target {
		p, _, err := webPlan()
		if err != nil {
			return netstate.Target{}
		}
		return netstate.Target{
			WanIf:   p.wanL3(),
			LanIf:   p.lan(),
			LanCIDR: p.Config.LAN.AddressCIDR,
		}
	}, netstate.DefaultSampleInterval)
	s.Start(ctx)
	setWebSampler(s)
	return s
}

func readLiveTelemetry(p Plan) (netstate.Telemetry, bool) {
	if s := currentWebSampler(); s != nil {
		tel := s.Telemetry()
		if tel.Ready {
			return tel, true
		}
	}
	// On-demand single read if sampler is not running (e.g. unit test or first tick before warmup).
	var opts netstate.ReadOptions
	opts.LanIf = p.lan()
	if pfx, err := netip.ParsePrefix(p.Config.LAN.AddressCIDR); err == nil {
		opts.LanPrefix = pfx.Masked()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	snap, err := newNetstateReader().Read(ctx, opts)
	if err != nil {
		return netstate.Telemetry{}, false
	}
	return netstate.Telemetry{
		Timestamp: snap.Timestamp,
		Ready:     true,
		Snapshot:  snap,
		Target: netstate.Target{
			WanIf:   p.wanL3(),
			LanIf:   p.lan(),
			LanCIDR: p.Config.LAN.AddressCIDR,
		},
		LiveRate: netstate.LiveRate{
			WanIf: p.wanL3(),
			LanIf: p.lan(),
		},
	}, true
}

func portInfosFromLinks(p Plan, links []netstate.LinkState) []portInfo {
	byName := make(map[string]netstate.LinkState, len(links))
	for _, l := range links {
		byName[l.Name] = l
	}
	var order []struct{ name, role string }
	order = append(order, struct{ name, role string }{p.Config.WAN.Interface, "wan"})
	for _, n := range p.Config.LAN.Interfaces {
		order = append(order, struct{ name, role string }{n, "lan"})
	}
	out := make([]portInfo, 0, len(order))
	for _, item := range order {
		it := byName[item.name]
		st := it.OperState
		if st == "" {
			if it.Up {
				st = "UP"
			} else {
				st = "DOWN"
			}
		}
		out = append(out, portInfo{
			Name:      item.name,
			Role:      item.role,
			Up:        it.Up && strings.EqualFold(st, "UP"),
			OperState: strings.ToUpper(st),
			SpeedMbps: it.SpeedMbps,
			Duplex:    it.Duplex,
			Addresses: it.Addresses,
			MAC:       it.MAC,
		})
	}
	return out
}

func ifaceTrafficFromLinks(links []netstate.LinkState) []ifaceTraffic {
	out := make([]ifaceTraffic, 0, len(links))
	for _, l := range links {
		if l.Name == "" || l.Name == "lo" {
			continue
		}
		out = append(out, ifaceTraffic{
			Name:      l.Name,
			RxBytes:   l.RxBytes,
			TxBytes:   l.TxBytes,
			RxPackets: l.RxPackets,
			TxPackets: l.TxPackets,
			RxBps:     l.RxBps,
			TxBps:     l.TxBps,
		})
	}
	return out
}

func neighborsFromNetstate(neighs []netstate.NeighborState, lanIf string) []neighEntry {
	out := make([]neighEntry, 0, len(neighs))
	for _, n := range neighs {
		if lanIf != "" && n.Dev != "" && n.Dev != lanIf {
			continue
		}
		out = append(out, neighEntry{
			IP:    n.IP,
			MAC:   n.MAC,
			State: n.State,
		})
	}
	return out
}

func counterMapFromNetstate(in map[string]netstate.CounterPair) map[string][2]uint64 {
	out := make(map[string][2]uint64, len(in))
	for ip, c := range in {
		out[ip] = [2]uint64{c.Packets, c.Bytes}
	}
	return out
}

func enrichClientsTelemetry(clients []clientTraffic, rates map[string]netstate.ClientRate, ct netstate.ConntrackSummary) []clientTraffic {
	for i := range clients {
		ip := clients[i].IP
		if r, ok := rates[ip]; ok {
			clients[i].RxBps = r.RxBps
			clients[i].TxBps = r.TxBps
		}
		if c, ok := ct.ByIP[ip]; ok {
			clients[i].Conns = c.Total
			clients[i].TCPConns = c.TCP
			clients[i].UDPConns = c.UDP
		}
	}
	return clients
}

func buildTrafficPayloadFromTelemetry(p Plan, tel netstate.Telemetry, leases []leaseEntry, daily daeStatsReport) map[string]any {
	snap := tel.Snapshot
	ifaces := ifaceTrafficFromLinks(snap.Links)
	neigh := neighborsFromNetstate(snap.Neighbors, p.lan())
	upMap := counterMapFromNetstate(snap.ClientUp)
	downMap := counterMapFromNetstate(snap.ClientDown)
	clients := mergeClients(p.Config.LAN.StaticLeases, leases, neigh, upMap, downMap)
	clients = enrichClientsTelemetry(clients, tel.ClientRates, snap.Conntrack)
	ts := tel.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	h2 := tel.History2s
	if h2 == nil {
		h2 = []netstate.RatePoint{}
	}
	h1 := tel.History1m
	if h1 == nil {
		h1 = []netstate.MinuteRatePoint{}
	}
	return map[string]any{
		"ts_ms":      ts.UnixMilli(),
		"wan_iface":  p.wanL3(),
		"lan_iface":  p.lan(),
		"live_rate":  tel.LiveRate,
		"interfaces": ifaces,
		"clients":    clients,
		"conntrack": map[string]any{
			"available": snap.Conntrack.Available,
			"count":     snap.Conntrack.Count,
			"max":       snap.Conntrack.Max,
		},
		"history_2s": h2,
		"history_1m": h1,
		"dae_daily":  daily,
	}
}

func netstateCommand(args []string, out io.Writer) error {
	asJSON := false
	for _, a := range args[1:] {
		switch a {
		case "--json", "-json":
			asJSON = true
		default:
			return errors.New("usage: router-kit netstate [--json]")
		}
	}
	var opts netstate.ReadOptions
	if p, owned, err := live(); err == nil && owned && !p.LinkOnly {
		opts.LanIf = p.lan()
		if pfx, err := netip.ParsePrefix(p.Config.LAN.AddressCIDR); err == nil {
			opts.LanPrefix = pfx.Masked()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := newNetstateReader().Read(ctx, opts)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}
	return formatNetstateHuman(snap, out)
}

func formatNetstateHuman(snap netstate.Snapshot, out io.Writer) error {
	fmt.Fprintf(out, "Timestamp: %s\n", snap.Timestamp.Format(time.RFC3339))
	if snap.Conntrack.Available {
		fmt.Fprintf(out, "Conntrack: %d / %d active (tracked LAN IPs: %d)\n", snap.Conntrack.Count, snap.Conntrack.Max, len(snap.Conntrack.ByIP))
	} else {
		fmt.Fprintf(out, "Conntrack: unavailable\n")
	}
	fmt.Fprintf(out, "Links (%d):\n", len(snap.Links))
	for _, l := range snap.Links {
		if l.Name == "lo" {
			continue
		}
		spd := ""
		if l.SpeedMbps > 0 {
			spd = fmt.Sprintf(" %dMbps", l.SpeedMbps)
		}
		addrs := strings.Join(l.Addresses, ",")
		if addrs == "" {
			addrs = "-"
		}
		fmt.Fprintf(out, "  %-14s %-8s%s  rx=%dB tx=%dB  addrs=%s\n", l.Name, l.OperState, spd, l.RxBytes, l.TxBytes, addrs)
	}
	fmt.Fprintf(out, "Routes (%d), ARP Neighbors (%d), PortForward Counters (%d)\n", len(snap.Routes), len(snap.Neighbors), len(snap.PortForwardCounters))
	for _, rt := range snap.Routes {
		if rt.IsDefault {
			fmt.Fprintf(out, "  default via %s dev %s\n", rt.Gateway, rt.Dev)
		}
	}
	if len(snap.ClientDown) > 0 || len(snap.ClientUp) > 0 || len(snap.Conntrack.ByIP) > 0 {
		type row struct {
			ip    string
			rx    uint64
			tx    uint64
			conns netstate.ClientConnCount
		}
		seen := map[string]*row{}
		get := func(ip string) *row {
			if r, ok := seen[ip]; ok {
				return r
			}
			r := &row{ip: ip}
			seen[ip] = r
			return r
		}
		for ip, c := range snap.ClientDown {
			get(ip).rx = c.Bytes
		}
		for ip, c := range snap.ClientUp {
			get(ip).tx = c.Bytes
		}
		for ip, c := range snap.Conntrack.ByIP {
			get(ip).conns = c
		}
		list := make([]row, 0, len(seen))
		for _, r := range seen {
			list = append(list, *r)
		}
		sort.Slice(list, func(i, j int) bool {
			ti, tj := list[i].rx+list[i].tx, list[j].rx+list[j].tx
			if ti != tj {
				return ti > tj
			}
			return list[i].conns.Total > list[j].conns.Total
		})
		limit := len(list)
		if limit > 10 {
			limit = 10
		}
		fmt.Fprintf(out, "Top Active Clients (%d/%d):\n", limit, len(list))
		for _, r := range list[:limit] {
			fmt.Fprintf(out, "  %-15s rx=%dB tx=%dB conns=%d (tcp=%d udp=%d)\n", r.ip, r.rx, r.tx, r.conns.Total, r.conns.TCP, r.conns.UDP)
		}
	}
	return nil
}
