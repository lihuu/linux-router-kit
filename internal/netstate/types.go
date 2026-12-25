package netstate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// CounterPair holds packet and byte counters from nftables.
type CounterPair struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// LinkState represents a Linux network interface observed via Netlink.
type LinkState struct {
	Index     int      `json:"index"`
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	Master    string   `json:"master,omitempty"`
	Kind      string   `json:"kind,omitempty"`
	OperState string   `json:"oper_state"`
	Up        bool     `json:"up"`
	SpeedMbps int      `json:"speed_mbps,omitempty"`
	Duplex    string   `json:"duplex,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
	RxPackets uint64   `json:"rx_packets"`
	TxPackets uint64   `json:"tx_packets"`
	RxErrors  uint64   `json:"rx_errors,omitempty"`
	TxErrors  uint64   `json:"tx_errors,omitempty"`
	RxBps     float64  `json:"rx_bps,omitempty"`
	TxBps     float64  `json:"tx_bps,omitempty"`
}

// RouteState represents a kernel routing table entry (IPv4 or IPv6).
type RouteState struct {
	Family    int    `json:"family,omitempty"`
	Dst       string `json:"dst"`
	Gateway   string `json:"gateway,omitempty"`
	Dev       string `json:"dev,omitempty"`
	Src       string `json:"src,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Scope     string `json:"scope,omitempty"`
	Metric    int    `json:"metric,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
}

// NeighborState represents a kernel neighbor entry (IPv4 ARP or IPv6 NDP).
type NeighborState struct {
	Family int    `json:"family,omitempty"`
	IP     string `json:"ip"`
	MAC    string `json:"mac,omitempty"`
	Dev    string `json:"dev,omitempty"`
	State  string `json:"state,omitempty"`
}

// ClientConnCount holds active NAT/conntrack session counts for one LAN IPv4 client.
type ClientConnCount struct {
	Total int `json:"total"`
	TCP   int `json:"tcp"`
	UDP   int `json:"udp"`
}

// ConntrackSummary summarizes kernel conntrack utilization and per-client IPv4 counts.
type ConntrackSummary struct {
	Available bool                       `json:"available"`
	Count     int                        `json:"count"`
	CountV6   int                        `json:"count_v6,omitempty"`
	Max       int                        `json:"max"`
	ByIP      map[string]ClientConnCount `json:"by_ip,omitempty"`
}

// ConntrackFlowEntry is the minimal normalized view of a kernel conntrack flow.
type ConntrackFlowEntry struct {
	SrcIP    netip.Addr
	DstIP    netip.Addr
	Protocol uint8
}

// Snapshot is a point-in-time read-only observation of kernel network state.
type Snapshot struct {
	Timestamp           time.Time              `json:"timestamp"`
	Links               []LinkState            `json:"links"`
	Routes              []RouteState           `json:"routes"`
	Neighbors           []NeighborState        `json:"neighbors"`
	ClientUp            map[string]CounterPair `json:"client_up,omitempty"`
	ClientDown          map[string]CounterPair `json:"client_down,omitempty"`
	ClientUp6           map[string]CounterPair `json:"client_up6,omitempty"`
	ClientDown6         map[string]CounterPair `json:"client_down6,omitempty"`
	PortForwardCounters map[string][2]uint64   `json:"port_forward_counters,omitempty"`
	Conntrack           ConntrackSummary       `json:"conntrack"`
}

// ClientRate holds instantaneous upload/download byte rates (bytes/sec) for one client IP.
type ClientRate struct {
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
}

// RatePoint is a 2-second granularity telemetry point for real-time trend charts.
type RatePoint struct {
	TsMs      int64   `json:"ts_ms"`
	WanRxBps  float64 `json:"wan_rx_bps"`
	WanTxBps  float64 `json:"wan_tx_bps"`
	LanRxBps  float64 `json:"lan_rx_bps"`
	LanTxBps  float64 `json:"lan_tx_bps"`
	Conntrack int     `json:"conntrack"`
}

// MinuteRatePoint is a 1-minute aggregated telemetry point for 24-hour trend charts.
type MinuteRatePoint struct {
	TsMs         int64   `json:"ts_ms"`
	WanRxBps     float64 `json:"wan_rx_bps"`
	WanTxBps     float64 `json:"wan_tx_bps"`
	WanRxPeakBps float64 `json:"wan_rx_peak_bps"`
	WanTxPeakBps float64 `json:"wan_tx_peak_bps"`
	LanRxBps     float64 `json:"lan_rx_bps"`
	LanTxBps     float64 `json:"lan_tx_bps"`
	ConntrackMax int     `json:"conntrack_max"`
}

// Target identifies which interfaces and LAN subnet the sampler tracks.
type Target struct {
	WanIf   string
	LanIf   string
	LanCIDR string
}

// LiveRate summarizes the current WAN and LAN instantaneous throughput.
type LiveRate struct {
	WanIf    string  `json:"wan_iface,omitempty"`
	LanIf    string  `json:"lan_iface,omitempty"`
	WanRxBps float64 `json:"wan_rx_bps"`
	WanTxBps float64 `json:"wan_tx_bps"`
	LanRxBps float64 `json:"lan_rx_bps"`
	LanTxBps float64 `json:"lan_tx_bps"`
}

// Telemetry is a consistent read-only copy returned by Sampler for API/UI consumers.
type Telemetry struct {
	Timestamp   time.Time             `json:"timestamp"`
	Ready       bool                  `json:"ready"`
	Snapshot    Snapshot              `json:"snapshot"`
	Target      Target                `json:"target"`
	LiveRate    LiveRate              `json:"live_rate"`
	ClientRates map[string]ClientRate `json:"client_rates,omitempty"`
	History2s   []RatePoint           `json:"history_2s"`
	History1m   []MinuteRatePoint     `json:"history_1m"`
}

// AggregateConntrack counts active flows per IPv4 client inside lanPrefix.
// If lanPrefix is invalid, all non-loopback IPv4 source addresses are counted.
func AggregateConntrack(flows []ConntrackFlowEntry, lanPrefix netip.Prefix) map[string]ClientConnCount {
	byIP := map[string]ClientConnCount{}
	add := func(ip netip.Addr, proto uint8) {
		key := ip.String()
		c := byIP[key]
		c.Total++
		switch proto {
		case 6:
			c.TCP++
		case 17:
			c.UDP++
		}
		byIP[key] = c
	}
	for _, f := range flows {
		srcValid := f.SrcIP.Is4() && !f.SrcIP.IsLoopback() && !f.SrcIP.IsUnspecified()
		dstValid := f.DstIP.Is4() && !f.DstIP.IsLoopback() && !f.DstIP.IsUnspecified()
		if lanPrefix.IsValid() {
			srcIn := srcValid && lanPrefix.Contains(f.SrcIP)
			dstIn := dstValid && lanPrefix.Contains(f.DstIP)
			switch {
			case srcIn:
				add(f.SrcIP, f.Protocol)
			case dstIn:
				add(f.DstIP, f.Protocol)
			}
		} else if srcValid {
			add(f.SrcIP, f.Protocol)
		}
	}
	return byIP
}

// FormatBriefLinks renders links in a compact text format compatible with `ip -br address`.
func FormatBriefLinks(links []LinkState) string {
	if len(links) == 0 {
		return ""
	}
	var lines []string
	for _, l := range links {
		state := l.OperState
		if state == "" {
			if l.Up {
				state = "UP"
			} else {
				state = "DOWN"
			}
		}
		addrs := strings.Join(l.Addresses, " ")
		if addrs != "" {
			lines = append(lines, fmt.Sprintf("%-16s %-14s %s", l.Name, state, addrs))
		} else {
			lines = append(lines, fmt.Sprintf("%-16s %s", l.Name, state))
		}
	}
	return strings.Join(lines, "\n")
}

// FormatIPv4Routes renders IPv4 routes (Family == 0 or 4) in a compact text format compatible with `ip -4 route show`.
func FormatIPv4Routes(routes []RouteState) string {
	return formatRoutes(routes, func(r RouteState) bool {
		return r.Family == 0 || r.Family == 4
	})
}

// FormatIPv6Routes renders IPv6 routes (Family == 6) in a compact text format compatible with `ip -6 route show`.
func FormatIPv6Routes(routes []RouteState) string {
	return formatRoutes(routes, func(r RouteState) bool {
		return r.Family == 6
	})
}

func formatRoutes(routes []RouteState, match func(RouteState) bool) string {
	if len(routes) == 0 {
		return ""
	}
	filtered := make([]RouteState, 0, len(routes))
	for _, r := range routes {
		if match(r) {
			filtered = append(filtered, r)
		}
	}
	if len(filtered) == 0 {
		return ""
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].IsDefault != filtered[j].IsDefault {
			return filtered[i].IsDefault
		}
		if filtered[i].Dst != filtered[j].Dst {
			return filtered[i].Dst < filtered[j].Dst
		}
		return filtered[i].Metric < filtered[j].Metric
	})
	var lines []string
	for _, r := range filtered {
		var parts []string
		if r.IsDefault {
			parts = append(parts, "default")
		} else {
			parts = append(parts, r.Dst)
		}
		if r.Gateway != "" {
			parts = append(parts, "via", r.Gateway)
		}
		if r.Dev != "" {
			parts = append(parts, "dev", r.Dev)
		}
		if r.Protocol != "" {
			parts = append(parts, "proto", r.Protocol)
		}
		if r.Scope != "" && r.Scope != "global" {
			parts = append(parts, "scope", r.Scope)
		}
		if r.Src != "" {
			parts = append(parts, "src", r.Src)
		}
		if r.Metric > 0 {
			parts = append(parts, fmt.Sprintf("metric %d", r.Metric))
		}
		lines = append(lines, strings.Join(parts, " "))
	}
	return strings.Join(lines, "\n")
}
