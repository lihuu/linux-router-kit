//go:build linux

package netstate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
)

type linuxReader struct{}

// NewReader returns the native Linux Netlink kernel state reader.
func NewReader() Reader {
	return &linuxReader{}
}

func (r *linuxReader) Read(ctx context.Context, opts ReadOptions) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{
		Timestamp: time.Now(),
	}

	rawLinks, err := netlink.LinkList()
	if err != nil {
		return Snapshot{}, err
	}

	indexToName := make(map[int]string, len(rawLinks))
	for _, l := range rawLinks {
		if a := l.Attrs(); a != nil {
			indexToName[a.Index] = a.Name
		}
	}

	lanIdx := 0
	links := make([]LinkState, 0, len(rawLinks))
	for _, l := range rawLinks {
		a := l.Attrs()
		if a == nil {
			continue
		}
		if opts.LanIf != "" && a.Name == opts.LanIf {
			lanIdx = a.Index
		}
		ls := LinkState{
			Index:     a.Index,
			Name:      a.Name,
			MAC:       strings.ToLower(a.HardwareAddr.String()),
			Master:    indexToName[a.MasterIndex],
			Kind:      l.Type(),
			OperState: strings.ToUpper(a.OperState.String()),
			Up:        a.Flags&net.FlagUp != 0,
		}
		ls.SpeedMbps, ls.Duplex = readSysfsLinkAttrs(a.Name)
		if a.Statistics != nil {
			ls.RxBytes = a.Statistics.RxBytes
			ls.TxBytes = a.Statistics.TxBytes
			ls.RxPackets = a.Statistics.RxPackets
			ls.TxPackets = a.Statistics.TxPackets
			ls.RxErrors = a.Statistics.RxErrors
			ls.TxErrors = a.Statistics.TxErrors
		}
		if addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL); err == nil {
			for _, addr := range addrs {
				if addr.IPNet != nil {
					if p, err := netip.ParsePrefix(addr.IPNet.String()); err == nil {
						ls.Addresses = append(ls.Addresses, p.String())
					} else {
						ls.Addresses = append(ls.Addresses, addr.IPNet.String())
					}
				}
			}
			sort.Strings(ls.Addresses)
		}
		links = append(links, ls)
	}
	sort.Slice(links, func(i, j int) bool { return links[i].Name < links[j].Name })
	snap.Links = links

	// IPv4 and IPv6 main table routes.
	routes := make([]RouteState, 0)
	hasRoutes := false
	if rawRoutes, err := netlink.RouteList(nil, netlink.FAMILY_V4); err == nil {
		hasRoutes = true
		for _, rt := range rawRoutes {
			if rt.Table != 0 && rt.Table != syscall.RT_TABLE_MAIN {
				continue
			}
			rs := RouteState{
				Family:   4,
				Dev:      indexToName[rt.LinkIndex],
				Protocol: routeProtocolName(rt.Protocol),
				Scope:    routeScopeName(rt.Scope),
				Metric:   rt.Priority,
			}
			if rt.Dst == nil {
				rs.Dst = "0.0.0.0/0"
				rs.IsDefault = true
			} else {
				ones, _ := rt.Dst.Mask.Size()
				if rt.Dst.IP.IsUnspecified() && ones == 0 {
					rs.Dst = "0.0.0.0/0"
					rs.IsDefault = true
				} else {
					rs.Dst = rt.Dst.String()
				}
			}
			if rt.Gw != nil && !rt.Gw.IsUnspecified() {
				rs.Gateway = rt.Gw.String()
			}
			if rt.Src != nil && !rt.Src.IsUnspecified() {
				rs.Src = rt.Src.String()
			}
			routes = append(routes, rs)
		}
	}
	if rawRoutes6, err := netlink.RouteList(nil, netlink.FAMILY_V6); err == nil {
		hasRoutes = true
		for _, rt := range rawRoutes6 {
			if rt.Table != 0 && rt.Table != syscall.RT_TABLE_MAIN {
				continue
			}
			rs := RouteState{
				Family:   6,
				Dev:      indexToName[rt.LinkIndex],
				Protocol: routeProtocolName(rt.Protocol),
				Scope:    routeScopeName(rt.Scope),
				Metric:   rt.Priority,
			}
			if rt.Dst == nil {
				rs.Dst = "::/0"
				rs.IsDefault = true
			} else {
				if rt.Dst.IP.IsMulticast() {
					continue
				}
				ones, _ := rt.Dst.Mask.Size()
				if rt.Dst.IP.IsUnspecified() && ones == 0 {
					rs.Dst = "::/0"
					rs.IsDefault = true
				} else {
					rs.Dst = rt.Dst.String()
				}
			}
			if rt.Gw != nil && !rt.Gw.IsUnspecified() {
				rs.Gateway = rt.Gw.String()
			}
			if rt.Src != nil && !rt.Src.IsUnspecified() {
				rs.Src = rt.Src.String()
			}
			routes = append(routes, rs)
		}
	}
	if hasRoutes {
		snap.Routes = routes
	}

	// IPv4 ARP and IPv6 NDP neighbors (scoped to LAN interface when known).
	// Skip multicast/loopback/NOARP entries that `ip neigh` omits from host neighbor lists.
	neighs := make([]NeighborState, 0)
	hasNeighs := false
	if rawNeighs, err := netlink.NeighList(lanIdx, netlink.FAMILY_V4); err == nil {
		hasNeighs = true
		for _, n := range rawNeighs {
			if n.IP == nil || n.State&netlink.NUD_NOARP != 0 {
				continue
			}
			ip4 := n.IP.To4()
			if ip4 == nil || ip4.IsUnspecified() || ip4.IsMulticast() || ip4.IsLoopback() {
				continue
			}
			mac := ""
			if len(n.HardwareAddr) > 0 {
				mac = strings.ToLower(n.HardwareAddr.String())
			}
			neighs = append(neighs, NeighborState{
				Family: 4,
				IP:     ip4.String(),
				MAC:    mac,
				Dev:    indexToName[n.LinkIndex],
				State:  nudStateString(n.State),
			})
		}
	}
	if rawNeighs6, err := netlink.NeighList(lanIdx, netlink.FAMILY_V6); err == nil {
		hasNeighs = true
		const usefulNUD6 = netlink.NUD_REACHABLE | netlink.NUD_STALE | netlink.NUD_DELAY | netlink.NUD_PROBE | netlink.NUD_PERMANENT
		for _, n := range rawNeighs6 {
			if n.IP == nil || n.State&netlink.NUD_NOARP != 0 {
				continue
			}
			if n.IP.To4() != nil {
				continue
			}
			ip16 := n.IP.To16()
			if ip16 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip16)
			if !ok || !addr.Is6() || addr.Is4In6() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
				continue
			}
			mac := validMACString(n.HardwareAddr)
			if mac == "" || n.State&usefulNUD6 == 0 {
				continue
			}
			neighs = append(neighs, NeighborState{
				Family: 6,
				IP:     addr.String(),
				MAC:    mac,
				Dev:    indexToName[n.LinkIndex],
				State:  nudStateString(n.State),
			})
		}
	}
	if hasNeighs {
		sort.Slice(neighs, func(i, j int) bool {
			if neighs[i].Family != neighs[j].Family {
				return neighs[i].Family < neighs[j].Family
			}
			return neighs[i].IP < neighs[j].IP
		})
		snap.Neighbors = neighs
	}

	// nftables counters (gracefully empty if table/sets/chain are absent).
	snap.ClientUp, snap.ClientDown, snap.ClientUp6, snap.ClientDown6, snap.PortForwardCounters = readNFTCounters()

	// Conntrack summary + per-client aggregation.
	snap.Conntrack = readConntrackSummary(opts.LanPrefix)

	return snap, nil
}

func readSysfsLinkAttrs(name string) (int, string) {
	var speed int
	if raw, err := os.ReadFile("/sys/class/net/" + name + "/speed"); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && v > 0 {
			speed = v
		}
	}
	var duplex string
	if raw, err := os.ReadFile("/sys/class/net/" + name + "/duplex"); err == nil {
		duplex = strings.TrimSpace(string(raw))
	}
	return speed, duplex
}

func routeProtocolName(p netlink.RouteProtocol) string {
	switch int(p) {
	case 2:
		return "kernel"
	case 3:
		return "boot"
	case 4:
		return "static"
	case 16:
		return "dhcp"
	case 18:
		return "ra"
	default:
		return ""
	}
}

func routeScopeName(s netlink.Scope) string {
	switch s {
	case netlink.SCOPE_UNIVERSE:
		return "global"
	case netlink.SCOPE_SITE:
		return "site"
	case netlink.SCOPE_LINK:
		return "link"
	case netlink.SCOPE_HOST:
		return "host"
	case netlink.SCOPE_NOWHERE:
		return "nowhere"
	default:
		return ""
	}
}

func validMACString(hw net.HardwareAddr) string {
	if len(hw) == 0 {
		return ""
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ""
	}
	return strings.ToLower(hw.String())
}

func nudStateString(state int) string {
	var parts []string
	flags := []struct {
		bit  int
		name string
	}{
		{netlink.NUD_REACHABLE, "REACHABLE"},
		{netlink.NUD_STALE, "STALE"},
		{netlink.NUD_DELAY, "DELAY"},
		{netlink.NUD_PROBE, "PROBE"},
		{netlink.NUD_PERMANENT, "PERMANENT"},
		{netlink.NUD_INCOMPLETE, "INCOMPLETE"},
		{netlink.NUD_FAILED, "FAILED"},
		{netlink.NUD_NOARP, "NOARP"},
	}
	for _, f := range flags {
		if state&f.bit != 0 {
			parts = append(parts, f.name)
		}
	}
	return strings.Join(parts, ",")
}

func readNFTCounters() (up, down, up6, down6 map[string]CounterPair, pf map[string][2]uint64) {
	conn, err := nftables.New()
	if err != nil {
		return nil, nil, nil, nil, nil
	}
	tbl := &nftables.Table{
		Name:   "lrk",
		Family: nftables.TableFamilyINet,
	}
	if set, err := conn.GetSetByName(tbl, "client_up"); err == nil && set != nil {
		if elems, err := conn.GetSetElements(set); err == nil {
			up = ParseNFTSetCounters(elems)
		}
	}
	if set, err := conn.GetSetByName(tbl, "client_down"); err == nil && set != nil {
		if elems, err := conn.GetSetElements(set); err == nil {
			down = ParseNFTSetCounters(elems)
		}
	}
	if set, err := conn.GetSetByName(tbl, "client_up6"); err == nil && set != nil {
		if elems, err := conn.GetSetElements(set); err == nil {
			up6 = ParseNFTSetCounters6(elems)
		}
	}
	if set, err := conn.GetSetByName(tbl, "client_down6"); err == nil && set != nil {
		if elems, err := conn.GetSetElements(set); err == nil {
			down6 = ParseNFTSetCounters6(elems)
		}
	}
	if rules, err := conn.GetRules(tbl, &nftables.Chain{Name: "prerouting_nat", Table: tbl}); err == nil {
		pf = ParsePreroutingRuleCounters(rules)
	}
	return up, down, up6, down6, pf
}

func readIntFile(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func readConntrackSummary(lanPrefix netip.Prefix) ConntrackSummary {
	var sum ConntrackSummary
	count, hasCount := readIntFile("/proc/sys/net/netfilter/nf_conntrack_count")
	maxVal, hasMax := readIntFile("/proc/sys/net/netfilter/nf_conntrack_max")
	if hasCount {
		sum.Available = true
		sum.Count = count
	}
	if hasMax {
		sum.Max = maxVal
	}

	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
	if err == nil || errors.Is(err, netlink.ErrDumpInterrupted) {
		sum.Available = true
		if !hasCount {
			sum.Count = len(flows)
		}
		entries := make([]ConntrackFlowEntry, 0, len(flows))
		for _, f := range flows {
			if f == nil {
				continue
			}
			var src, dst netip.Addr
			if ip4 := f.Forward.SrcIP.To4(); ip4 != nil {
				src, _ = netip.AddrFromSlice(ip4)
			}
			if ip4 := f.Forward.DstIP.To4(); ip4 != nil {
				dst, _ = netip.AddrFromSlice(ip4)
			}
			entries = append(entries, ConntrackFlowEntry{
				SrcIP:    src,
				DstIP:    dst,
				Protocol: f.Forward.Protocol,
			})
		}
		sum.ByIP = AggregateConntrack(entries, lanPrefix)
	}

	if !hasCount {
		if flows6, err6 := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V6); err6 == nil || errors.Is(err6, netlink.ErrDumpInterrupted) {
			sum.Available = true
			sum.CountV6 = len(flows6)
			sum.Count += len(flows6)
		}
	}
	return sum
}
