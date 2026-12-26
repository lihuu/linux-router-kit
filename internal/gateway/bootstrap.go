package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

var (
	bootstrapLive     = live
	bootstrapDiscover = router.Discover
	bootstrapRun      = run
	bootstrapDo       = do
	bootstrapActive   = active
	bootstrapPrepare  = Prepare
	bootstrapCheck    = func(r runtime, after nettxn.Snapshot) error { return r.Check(after) }
	bootstrapWriteState = writeManagedState
	bootstrapSyncMarker = syncManagedMarkerAfterTxn
	bootstrapBegin      = func(before, after nettxn.Snapshot, source string, deadline time.Time, r runtime) (string, error) {
		return store.Begin(before, after, source, deadline, r)
	}
	bootstrapConfirm       = func(id string, r runtime) error { return store.Confirm(id, r) }
	bootstrapWebInit       = webInit
	bootstrapEnableCore    = enableCoreUnits
	bootstrapRestartDaemon = func() error { return bootstrapDo("systemctl", "restart", daemonService) }
	bootstrapDialTCP       = net.DialTimeout
	bootstrapProbeTimeout  = 8 * time.Second
	bootstrapProbeInterval = 150 * time.Millisecond
)

const (
	defaultBootstrapLANBase = "192.168.%d.1/24"
	bootstrapStartOctet     = 2
	bootstrapMaxOctet       = 254
)

type bootstrapOpts struct {
	WAN                  string
	LAN                  string
	WANMode              string
	WANIP                string
	WANGW                string
	WANDNS               string
	PPPoEUser            string
	PPPoEMTU             int
	PPPoEPasswordStdin   bool
	LANCIDR              string
	DHCPStart            string
	DHCPEnd              string
	NoWeb                bool
	Tailscale            bool
	TailscaleSet         bool
	DAE                  bool
	Yes                  bool
	ConfirmWANDisconnect bool
	DryRun               bool
}

type physPort struct {
	Iface           router.Interface
	HasDefaultRoute bool
	DefaultGateways []string
	IPv4Prefixes    []netip.Prefix
}

type bootstrapPlan struct {
	Ports      []physPort
	WAN        physPort
	WANAuto    bool
	WANReason  string
	Ambiguous  []string
	LAN        []physPort
	LANCIDR    string
	LANShifted bool
	DHCPStart  string
	DHCPEnd    string
	Config     router.Config
	UseDAE     bool
	SSHWANRisk string
	DefaultLAN bool
}

type defaultRoute struct {
	Dev     string `json:"dev"`
	Gateway string `json:"gateway"`
}

func isVirtualOrNonWiredName(name string) bool {
	for _, prefix := range []string{"lo", "br-", "dae", "tailscale", "wg", "tun", "tap", "veth", "docker", "virbr", "wl"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func parseDefaultRoutes(data string) (map[string][]string, error) {
	out := map[string][]string{}
	trimmed := strings.TrimSpace(data)
	if trimmed == "" || trimmed == "[]" {
		return out, nil
	}
	var routes []defaultRoute
	if err := json.Unmarshal([]byte(trimmed), &routes); err != nil {
		return nil, err
	}
	for _, rt := range routes {
		if rt.Dev == "" {
			continue
		}
		if rt.Gateway != "" && !contains(out[rt.Dev], rt.Gateway) {
			out[rt.Dev] = append(out[rt.Dev], rt.Gateway)
		} else if _, ok := out[rt.Dev]; !ok {
			out[rt.Dev] = nil
		}
	}
	return out, nil
}

func collectPhysicalPorts(inv router.Inventory, defaultRoutes map[string][]string) []physPort {
	var ports []physPort
	for _, iface := range inv.Interfaces {
		if iface.Kind != "ether" || iface.Master != "" || isVirtualOrNonWiredName(iface.Name) {
			continue
		}
		p := physPort{Iface: iface}
		if gws, ok := defaultRoutes[iface.Name]; ok {
			p.HasDefaultRoute = true
			p.DefaultGateways = append([]string(nil), gws...)
		}
		for _, raw := range iface.Addresses {
			pfx, err := netip.ParsePrefix(raw)
			if err == nil && pfx.Addr().Is4() && !pfx.Addr().IsLinkLocalUnicast() {
				p.IPv4Prefixes = append(p.IPv4Prefixes, pfx)
			}
		}
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Iface.Name < ports[j].Iface.Name })
	return ports
}

func parseCSVNames(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		name := strings.TrimSpace(part)
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func chooseWANPort(ports []physPort, explicitWAN string) (wan physPort, autoDetected bool, reason string, ambiguous []string, err error) {
	if len(ports) < 2 {
		return wan, false, "", nil, fmt.Errorf("need at least 2 physical ethernet interfaces (found %d)", len(ports))
	}
	if explicitWAN != "" {
		for _, p := range ports {
			if p.Iface.Name == explicitWAN {
				return p, false, "explicit --wan", nil, nil
			}
		}
		return wan, false, "", nil, fmt.Errorf("WAN interface %q is not an available physical ethernet port", explicitWAN)
	}
	var routed []physPort
	for _, p := range ports {
		if p.HasDefaultRoute {
			routed = append(routed, p)
		}
	}
	if len(routed) == 1 {
		gw := ""
		if len(routed[0].DefaultGateways) > 0 {
			gw = " via " + routed[0].DefaultGateways[0]
		}
		return routed[0], true, "unique IPv4 default route" + gw, nil, nil
	}
	if len(routed) > 1 {
		names := make([]string, len(routed))
		for i, p := range routed {
			names[i] = p.Iface.Name
		}
		return routed[0], false, "multiple interfaces have IPv4 default routes", names, nil
	}
	return ports[0], false, "no interface has an IPv4 default route; suggested first port", nil, nil
}

func chooseLANPorts(ports []physPort, wanName, explicitLAN string) ([]physPort, error) {
	byName := map[string]physPort{}
	for _, p := range ports {
		byName[p.Iface.Name] = p
	}
	if strings.TrimSpace(explicitLAN) != "" {
		names := parseCSVNames(explicitLAN)
		if len(names) == 0 {
			return nil, errors.New("at least one LAN interface is required")
		}
		out := make([]physPort, 0, len(names))
		for _, name := range names {
			if name == wanName {
				return nil, fmt.Errorf("interface %q cannot be both WAN and LAN", name)
			}
			p, ok := byName[name]
			if !ok {
				return nil, fmt.Errorf("LAN interface %q is not an available physical ethernet port", name)
			}
			out = append(out, p)
		}
		return out, nil
	}
	var out []physPort
	for _, p := range ports {
		if p.Iface.Name != wanName {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("need at least one LAN interface besides WAN")
	}
	return out, nil
}

func collectWANConflictPrefixes(wan physPort, opts bootstrapOpts) ([]netip.Prefix, error) {
	var list []netip.Prefix
	list = append(list, wan.IPv4Prefixes...)
	for _, gw := range wan.DefaultGateways {
		if addr, err := netip.ParseAddr(gw); err == nil && addr.Is4() {
			list = append(list, netip.PrefixFrom(addr, 32))
		}
	}
	if opts.WANMode == "static" && opts.WANIP != "" {
		pfx, err := netip.ParsePrefix(opts.WANIP)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("invalid --wan-ip %q", opts.WANIP)
		}
		list = append(list, pfx)
	}
	return list, nil
}

func overlapsAny(candidate netip.Prefix, used []netip.Prefix) bool {
	for _, p := range used {
		if candidate.Overlaps(p) {
			return true
		}
	}
	return false
}

func resolveLANCIDR(requested string, wanConflicts []netip.Prefix) (cidr string, shifted bool, err error) {
	if strings.TrimSpace(requested) != "" {
		pfx, e := netip.ParsePrefix(strings.TrimSpace(requested))
		if e != nil || !pfx.Addr().Is4() {
			return "", false, fmt.Errorf("invalid --lan-cidr %q", requested)
		}
		if overlapsAny(pfx, wanConflicts) {
			return "", false, fmt.Errorf("specified --lan-cidr %s overlaps WAN network", pfx)
		}
		return pfx.String(), false, nil
	}
	for octet := bootstrapStartOctet; octet <= bootstrapMaxOctet; octet++ {
		cand := fmt.Sprintf(defaultBootstrapLANBase, octet)
		pfx := netip.MustParsePrefix(cand)
		if !overlapsAny(pfx, wanConflicts) {
			return cand, octet != bootstrapStartOctet, nil
		}
	}
	return "", false, errors.New("no non-overlapping 192.168.x.1/24 LAN subnet available")
}

func defaultDHCPRange(lanCIDR string) (string, string, error) {
	pfx, err := netip.ParsePrefix(lanCIDR)
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() > 29 {
		return "", "", fmt.Errorf("LAN CIDR %q must be an IPv4 /29 or larger subnet", lanCIDR)
	}
	gw := pfx.Addr()
	if pfx.Bits() == 24 {
		b := gw.As4()
		if b[3] < 100 || b[3] > 199 {
			return fmt.Sprintf("%d.%d.%d.100", b[0], b[1], b[2]), fmt.Sprintf("%d.%d.%d.199", b[0], b[1], b[2]), nil
		}
	}
	netAddr := pfx.Masked().Addr()
	total := uint32(1) << (32 - pfx.Bits())
	startOff := uint32(2)
	endOff := total - 2
	if total >= 32 {
		startOff = total / 2
		if startOff < 2 {
			startOff = 2
		}
	}
	addOff := func(base netip.Addr, off uint32) netip.Addr {
		b := base.As4()
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) + off
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	s := addOff(netAddr, startOff)
	e := addOff(netAddr, endOff)
	if s == gw {
		s = s.Next()
	}
	if e == gw {
		e = e.Prev()
	}
	if s.Compare(e) >= 0 {
		return "", "", fmt.Errorf("cannot derive safe DHCP range for %s", lanCIDR)
	}
	return s.String(), e.String(), nil
}

func detectSSHWANRisk(wan physPort, sshEnv, ssEstablished string) string {
	wanAddrs := map[netip.Addr]bool{}
	for _, p := range wan.IPv4Prefixes {
		wanAddrs[p.Addr()] = true
	}
	if len(wanAddrs) == 0 {
		return ""
	}
	if fields := strings.Fields(sshEnv); len(fields) >= 3 {
		if srv, err := netip.ParseAddr(fields[2]); err == nil && wanAddrs[srv] {
			return fmt.Sprintf("current SSH session (%s -> %s) arrives on WAN interface %s", fields[0], srv, wan.Iface.Name)
		}
		return ""
	}
	// sudo strips SSH_CONNECTION by default; fall back to active established SSH sockets on WAN IPs.
	for _, line := range strings.Split(ssEstablished, "\n") {
		fields := strings.Fields(line)
		localIdx := 3
		if len(fields) >= 4 {
			if _, err := strconv.Atoi(fields[0]); err == nil {
				localIdx = 2
			}
		}
		if len(fields) <= localIdx {
			continue
		}
		ap, err := netip.ParseAddrPort(fields[localIdx])
		if err != nil {
			continue
		}
		addr := ap.Addr().Unmap()
		if addr.Is4() && wanAddrs[addr] {
			return fmt.Sprintf("active SSH session detected on WAN interface %s (%s); sudo may have hidden SSH_CONNECTION", wan.Iface.Name, addr)
		}
	}
	return ""
}

func buildBootstrapPlan(inv router.Inventory, defaultRoutes map[string][]string, opts bootstrapOpts, tailscaleActive, customDAEValid bool, sshEnv, ssEstablished string) (bootstrapPlan, error) {
	var bp bootstrapPlan
	ports := collectPhysicalPorts(inv, defaultRoutes)
	bp.Ports = ports

	wan, auto, reason, ambiguous, err := chooseWANPort(ports, opts.WAN)
	if err != nil {
		return bp, err
	}
	bp.WAN = wan
	bp.WANAuto = auto
	bp.WANReason = reason
	bp.Ambiguous = ambiguous

	lanPorts, err := chooseLANPorts(ports, wan.Iface.Name, opts.LAN)
	if err != nil {
		return bp, err
	}
	bp.LAN = lanPorts

	if opts.WANMode == "" {
		opts.WANMode = "dhcp"
	}
	switch opts.WANMode {
	case "dhcp":
	case "static":
		if opts.WANIP == "" || opts.WANGW == "" || opts.WANDNS == "" {
			return bp, errors.New("--wan-mode static requires --wan-ip, --wan-gw, and --wan-dns")
		}
	case "pppoe":
		if strings.TrimSpace(opts.PPPoEUser) == "" {
			return bp, errors.New("--wan-mode pppoe requires --pppoe-user")
		}
		if opts.PPPoEMTU != 0 && (opts.PPPoEMTU < 576 || opts.PPPoEMTU > int(router.DefaultPPPoEMTU)) {
			return bp, fmt.Errorf("--pppoe-mtu must be between 576 and %d", router.DefaultPPPoEMTU)
		}
	default:
		return bp, fmt.Errorf("unsupported --wan-mode %q (expected dhcp, static, or pppoe)", opts.WANMode)
	}

	conflicts, err := collectWANConflictPrefixes(wan, opts)
	if err != nil {
		return bp, err
	}
	bp.DefaultLAN = strings.TrimSpace(opts.LANCIDR) == ""
	lanCIDR, shifted, err := resolveLANCIDR(opts.LANCIDR, conflicts)
	if err != nil {
		return bp, err
	}
	bp.LANCIDR = lanCIDR
	bp.LANShifted = shifted

	dhcpStart, dhcpEnd := strings.TrimSpace(opts.DHCPStart), strings.TrimSpace(opts.DHCPEnd)
	if dhcpStart == "" && dhcpEnd == "" {
		dhcpStart, dhcpEnd, err = defaultDHCPRange(lanCIDR)
		if err != nil {
			return bp, err
		}
	} else if dhcpStart == "" || dhcpEnd == "" {
		return bp, errors.New("--dhcp-start and --dhcp-end must be specified together")
	}
	bp.DHCPStart = dhcpStart
	bp.DHCPEnd = dhcpEnd

	useTS := tailscaleActive
	if opts.TailscaleSet {
		useTS = opts.Tailscale
	}
	useDAE := opts.DAE && customDAEValid
	bp.UseDAE = useDAE
	bp.SSHWANRisk = detectSSHWANRisk(wan, sshEnv, ssEstablished)

	bp.Config = assembleBootstrapConfig(wan, lanPorts, opts, lanCIDR, dhcpStart, dhcpEnd, useTS)
	return bp, nil
}

func assembleBootstrapConfig(wan physPort, lanPorts []physPort, opts bootstrapOpts, lanCIDR, dhcpStart, dhcpEnd string, useTS bool) router.Config {
	lanNames := make([]string, len(lanPorts))
	macs := map[string]string{}
	if wan.Iface.MAC != "" {
		macs[wan.Iface.Name] = wan.Iface.MAC
	}
	for i, p := range lanPorts {
		lanNames[i] = p.Iface.Name
		if p.Iface.MAC != "" {
			macs[p.Iface.Name] = p.Iface.MAC
		}
	}
	cfg := router.Config{
		WAN: router.WAN{
			Interface:   wan.Iface.Name,
			Mode:        opts.WANMode,
			AddressCIDR: opts.WANIP,
			Gateway:     opts.WANGW,
			DNS:         parseCSVNames(opts.WANDNS),
		},
		LAN: router.LAN{
			Interfaces:          lanNames,
			AddressCIDR:         lanCIDR,
			DHCPStart:           dhcpStart,
			DHCPEnd:             dhcpEnd,
			Management:          []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 80}, {Protocol: "tcp", Port: 443}, {Protocol: "tcp", Port: 8443}},
			TailscaleManagement: useTS,
		},
		ExpectedMAC: macs,
	}
	if opts.WANMode == "pppoe" {
		cfg.WAN.PPPoE = &router.PPPoEConfig{
			Username: strings.TrimSpace(opts.PPPoEUser),
			MTU:      uint16(opts.PPPoEMTU),
		}
	}
	if useTS {
		cfg.Tailscale = &router.TailscaleConfig{
			Enabled:        true,
			AllowWANDirect: true,
		}
	}
	return cfg
}

func formatBootstrapSummary(w io.Writer, bp bootstrapPlan) {
	fmt.Fprintln(w, "Detected physical interfaces:")
	for i, p := range bp.Ports {
		role := "LAN"
		if p.Iface.Name == bp.WAN.Iface.Name {
			role = "WAN"
		}
		state := p.Iface.OperState
		if state == "" {
			state = "UNKNOWN"
		}
		addrs := "-"
		if len(p.Iface.Addresses) > 0 {
			addrs = strings.Join(p.Iface.Addresses, ",")
		}
		gw := ""
		if p.HasDefaultRoute {
			gw = " [default route]"
		}
		fmt.Fprintf(w, "  [%d] %-10s %-17s %-7s %-24s%s -> %s\n", i+1, p.Iface.Name, p.Iface.MAC, state, addrs, gw, role)
	}
	fmt.Fprintf(w, "WAN selection: %s (%s)\n", bp.WAN.Iface.Name, bp.WANReason)
	lanNames := make([]string, len(bp.LAN))
	for i, p := range bp.LAN {
		lanNames[i] = p.Iface.Name
	}
	fmt.Fprintf(w, "LAN bridge %s: [%s], CIDR %s, DHCP %s-%s\n", router.Bridge, strings.Join(lanNames, ", "), bp.LANCIDR, bp.DHCPStart, bp.DHCPEnd)
	if bp.LANShifted {
		fmt.Fprintf(w, "Note: shifted default LAN CIDR from 192.168.2.1/24 to %s to avoid WAN subnet overlap\n", bp.LANCIDR)
	}
	if bp.Config.LAN.TailscaleManagement {
		fmt.Fprintln(w, "Tailscale management: enabled (tailscale0 / 100.64.0.0/10)")
	}
	if bp.UseDAE {
		fmt.Fprintf(w, "DAE mode: enabled (%s)\n", customDAEFile)
	}
	if bp.SSHWANRisk != "" {
		fmt.Fprintf(w, "WARNING: %s. Enabling WAN default-drop firewall may drop this SSH session; manage via LAN or Tailscale.\n", bp.SSHWANRisk)
	}
}

func promptLine(r *bufio.Reader, w io.Writer, label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(w, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(w, "%s: ", label)
	}
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	val := strings.TrimSpace(line)
	if val == "" {
		if errors.Is(err, io.EOF) && def == "" {
			return "", io.EOF
		}
		return def, nil
	}
	return val, nil
}

func promptSecretLine(r *bufio.Reader, in io.Reader, w io.Writer, label string) (string, error) {
	if f, ok := in.(*os.File); ok {
		if st, err := f.Stat(); err == nil && (st.Mode()&os.ModeCharDevice) != 0 {
			fmt.Fprintf(w, "%s: ", label)
			off := exec.Command("stty", "-echo")
			off.Stdin = f
			if off.Run() == nil {
				defer func() {
					on := exec.Command("stty", "echo")
					on.Stdin = f
					_ = on.Run()
					fmt.Fprintln(w)
				}()
			}
			line, err := r.ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			return strings.TrimRight(line, "\r\n"), nil
		}
	}
	fmt.Fprintf(w, "%s: ", label)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func promptBootstrapInteractive(in io.Reader, out io.Writer, bp bootstrapPlan, opts bootstrapOpts, tailscaleActive, customDAEValid bool, inv router.Inventory, defaultRoutes map[string][]string, sshEnv, ssEstablished string) (bootstrapPlan, error) {
	res, _, err := promptBootstrapInteractiveWithSecret(in, out, bp, opts, tailscaleActive, customDAEValid, inv, defaultRoutes, sshEnv, ssEstablished, true)
	return res, err
}

func promptBootstrapInteractiveWithSecret(in io.Reader, out io.Writer, bp bootstrapPlan, opts bootstrapOpts, tailscaleActive, customDAEValid bool, inv router.Inventory, defaultRoutes map[string][]string, sshEnv, ssEstablished string, hasSecret bool) (bootstrapPlan, string, error) {
	rd := bufio.NewReader(in)
	formatBootstrapSummary(out, bp)

	wanNames := make([]string, len(bp.Ports))
	for i, p := range bp.Ports {
		wanNames[i] = p.Iface.Name
	}
	wanDefault := bp.WAN.Iface.Name
	if len(bp.Ambiguous) > 0 {
		wanDefault = ""
	}
	chosenWAN, err := promptLine(rd, out, "WAN interface ("+strings.Join(wanNames, "/")+")", wanDefault)
	if err != nil {
		return bp, "", err
	}
	if idx, e := strconv.Atoi(chosenWAN); e == nil && idx >= 1 && idx <= len(bp.Ports) {
		chosenWAN = bp.Ports[idx-1].Iface.Name
	}
	opts.WAN = chosenWAN

	// Recompute LAN default after WAN selection before prompting LAN/CIDR.
	recomputeOpts := opts
	if recomputeOpts.WANMode == "pppoe" && strings.TrimSpace(recomputeOpts.PPPoEUser) == "" {
		recomputeOpts.PPPoEUser = "pending-user"
	}
	recomputed, err := buildBootstrapPlan(inv, defaultRoutes, recomputeOpts, tailscaleActive, customDAEValid, sshEnv, ssEstablished)
	if err != nil {
		return bp, "", err
	}
	lanDefaultList := make([]string, len(recomputed.LAN))
	for i, p := range recomputed.LAN {
		lanDefaultList[i] = p.Iface.Name
	}
	chosenLAN, err := promptLine(rd, out, "LAN interfaces (comma-separated)", strings.Join(lanDefaultList, ","))
	if err != nil {
		return bp, "", err
	}
	opts.LAN = chosenLAN

	chosenCIDR, err := promptLine(rd, out, "LAN IPv4 CIDR", recomputed.LANCIDR)
	if err != nil {
		return bp, "", err
	}
	if chosenCIDR != recomputed.LANCIDR || strings.TrimSpace(opts.LANCIDR) != "" {
		opts.LANCIDR = chosenCIDR
	}

	var pppoeSecret string
	if opts.WANMode == "pppoe" {
		if strings.TrimSpace(opts.PPPoEUser) == "" {
			u, err := promptLine(rd, out, "PPPoE username", "")
			if err != nil {
				return bp, "", err
			}
			opts.PPPoEUser = u
		}
		if opts.PPPoEMTU == 0 {
			mtuStr, err := promptLine(rd, out, "PPPoE MTU", strconv.Itoa(int(router.DefaultPPPoEMTU)))
			if err != nil {
				return bp, "", err
			}
			if v, e := strconv.Atoi(mtuStr); e != nil {
				return bp, "", fmt.Errorf("invalid PPPoE MTU %q", mtuStr)
			} else {
				opts.PPPoEMTU = v
			}
		}
		if !hasSecret && !opts.PPPoEPasswordStdin {
			pw, err := promptSecretLine(rd, in, out, "PPPoE password (hidden)")
			if err != nil {
				return bp, "", err
			}
			if err := validatePPPoEPassword(pw); err != nil {
				return bp, "", err
			}
			pppoeSecret = pw
		}
	}

	if customDAEValid && !opts.DAE {
		ans, err := promptLine(rd, out, "Enable existing "+customDAEFile+"? (y/N)", "n")
		if err != nil {
			return bp, "", err
		}
		if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
			opts.DAE = true
		}
	}

	finalPlan, err := buildBootstrapPlan(inv, defaultRoutes, opts, tailscaleActive, customDAEValid, sshEnv, ssEstablished)
	if err != nil {
		return bp, "", err
	}

	if finalPlan.SSHWANRisk != "" {
		fmt.Fprintf(out, "\nWARNING: %s.\nEnabling WAN firewall will drop new WAN SSH connections (and existing WAN SSH if the lease changes).\n", finalPlan.SSHWANRisk)
		ans, err := promptLine(rd, out, "Continue anyway? (yes/no)", "no")
		if err != nil {
			return bp, "", err
		}
		if !strings.EqualFold(ans, "yes") && !strings.EqualFold(ans, "y") {
			return bp, "", errors.New("aborted by user to avoid WAN SSH lockout")
		}
	} else {
		ans, err := promptLine(rd, out, "Apply configuration, firewall, DHCP, and Web UI now? (Y/n)", "y")
		if err != nil {
			return bp, "", err
		}
		if strings.EqualFold(ans, "n") || strings.EqualFold(ans, "no") {
			return bp, "", errors.New("aborted by user")
		}
	}
	return finalPlan, pppoeSecret, nil
}

func validateBootstrapNonInteractive(bp bootstrapPlan, opts bootstrapOpts) error {
	if !bp.WANAuto && opts.WAN == "" {
		if len(bp.Ambiguous) > 0 {
			return fmt.Errorf("ambiguous WAN: multiple interfaces have default routes (%s); pass --wan <iface>", strings.Join(bp.Ambiguous, ", "))
		}
		return errors.New("cannot auto-detect WAN: no interface has an IPv4 default route; plug in WAN cable or pass --wan <iface>")
	}
	if bp.SSHWANRisk != "" && !opts.ConfirmWANDisconnect {
		return fmt.Errorf("refusing unattended bootstrap: %s; connect via LAN/Tailscale or pass --confirm-wan-disconnect", bp.SSHWANRisk)
	}
	return nil
}

func parseBootstrapFlags(args []string) (bootstrapOpts, bool, error) {
	var opts bootstrapOpts
	f := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&opts.WAN, "wan", "", "WAN interface name (auto-detected when omitted)")
	f.StringVar(&opts.LAN, "lan", "", "comma-separated LAN interfaces (defaults to remaining physical ports)")
	f.StringVar(&opts.WANMode, "wan-mode", "dhcp", "WAN mode: dhcp, static, or pppoe")
	f.StringVar(&opts.WANIP, "wan-ip", "", "static WAN address/prefix")
	f.StringVar(&opts.WANGW, "wan-gw", "", "static WAN gateway")
	f.StringVar(&opts.WANDNS, "wan-dns", "", "comma-separated static WAN DNS servers")
	f.StringVar(&opts.PPPoEUser, "pppoe-user", "", "PPPoE broadband username")
	f.IntVar(&opts.PPPoEMTU, "pppoe-mtu", 0, "PPPoE MTU (default 1492)")
	f.BoolVar(&opts.PPPoEPasswordStdin, "pppoe-password-stdin", false, "read PPPoE password from stdin")
	f.StringVar(&opts.LANCIDR, "lan-cidr", "", "LAN gateway CIDR (default 192.168.2.1/24, auto-shifted on WAN overlap)")
	f.StringVar(&opts.DHCPStart, "dhcp-start", "", "DHCP pool start IP")
	f.StringVar(&opts.DHCPEnd, "dhcp-end", "", "DHCP pool end IP")
	f.BoolVar(&opts.NoWeb, "no-web", false, "skip Web UI certificate setup and service startup")
	var tsFlag bool
	f.BoolVar(&tsFlag, "tailscale", false, "allow Tailscale management (defaults to true when tailscaled is active)")
	f.BoolVar(&opts.DAE, "dae", false, "activate /etc/dae/config.dae if present and valid")
	f.BoolVar(&opts.Yes, "yes", false, "non-interactive mode for scripts and automation")
	f.BoolVar(&opts.ConfirmWANDisconnect, "confirm-wan-disconnect", false, "confirm WAN firewall activation even when current SSH is on WAN")
	f.BoolVar(&opts.DryRun, "dry-run", false, "detect topology and print planned config without applying changes")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, true, nil
		}
		return opts, false, err
	}
	if f.NArg() != 0 {
		return opts, false, fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "tailscale" {
			opts.Tailscale = tsFlag
			opts.TailscaleSet = true
		}
	})
	return opts, false, nil
}

func runBootstrap(args []string, out io.Writer) error {
	opts, help, err := parseBootstrapFlags(args)
	if err != nil {
		return err
	}
	if help {
		fmt.Fprintln(out, "Usage: router-kit bootstrap [--wan IFACE] [--lan IF1,IF2] [--lan-cidr 192.168.2.1/24] [--wan-mode dhcp|static|pppoe] [--pppoe-user USER] [--pppoe-mtu 1492] [--pppoe-password-stdin] [--dae] [--tailscale] [--yes [--confirm-wan-disconnect]] [--dry-run] [--no-web]")
		return nil
	}

	if _, owned, e := bootstrapLive(); e != nil {
		return e
	} else if owned && !opts.DryRun {
		return errors.New("router-kit is already active; manage via Web UI (:8443), `configure`, or `uninstall --restore-original` first")
	}

	inv, err := bootstrapDiscover(context.Background())
	if err != nil {
		return err
	}
	routeRaw, _ := bootstrapRun("", "ip", "-4", "-j", "route", "show", "default")
	defaultRoutes, err := parseDefaultRoutes(routeRaw)
	if err != nil {
		return fmt.Errorf("decode default routes: %w", err)
	}
	ssRaw, _ := bootstrapRun("", "ss", "-H", "-tn", "state", "established", "(", "sport", "=", ":22", ")")
	tsActive := bootstrapActive("tailscaled.service")
	daeValid := false
	daeExec := resolveDAEExecutable()
	if _, e := os.Stat(customDAEFile); e == nil {
		if daeExec != "" {
			daeValid = bootstrapDo(daeExec, "validate", "-c", customDAEFile) == nil
		}
		if opts.DAE {
			if daeExec == "" {
				return errors.New("--dae requested but optional component 'dae' is not installed")
			}
			if !daeValid {
				return fmt.Errorf("custom DAE configuration %s failed validation", customDAEFile)
			}
		}
	} else if opts.DAE {
		if daeExec == "" {
			return errors.New("--dae requested but optional component 'dae' is not installed")
		}
		return fmt.Errorf("--dae requested but %s does not exist", customDAEFile)
	}

	planOpts := opts
	if !opts.Yes && opts.WANMode == "pppoe" && strings.TrimSpace(opts.PPPoEUser) == "" {
		planOpts.PPPoEUser = "pending-user"
	}
	var stdinPPPoESecret string
	if opts.WANMode == "pppoe" && opts.PPPoEPasswordStdin {
		if !opts.Yes {
			return errors.New("--pppoe-password-stdin requires --yes (interactive mode prompts for password)")
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 256))
		if err != nil {
			return err
		}
		stdinPPPoESecret = strings.TrimRight(string(b), "\r\n")
		if err := validatePPPoEPassword(stdinPPPoESecret); err != nil {
			return err
		}
	}

	bp, err := buildBootstrapPlan(inv, defaultRoutes, planOpts, tsActive, daeValid, os.Getenv("SSH_CONNECTION"), ssRaw)
	if err != nil {
		return err
	}

	if opts.DryRun {
		formatBootstrapSummary(out, bp)
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(bp.Config)
	}

	if opts.Yes {
		formatBootstrapSummary(out, bp)
		if err := validateBootstrapNonInteractive(bp, opts); err != nil {
			return err
		}
		if bp.Config.WAN.Mode == "pppoe" {
			if opts.PPPoEPasswordStdin {
				if err := savePPPoESecret(stdinPPPoESecret); err != nil {
					return err
				}
			} else if !hasPPPoESecret() {
				return errors.New("PPPoE password required: pass --pppoe-password-stdin or run `router-kit pppoe set-secret --stdin` first")
			}
		}
	} else {
		var interSecret string
		bp, interSecret, err = promptBootstrapInteractiveWithSecret(os.Stdin, out, bp, opts, tsActive, daeValid, inv, defaultRoutes, os.Getenv("SSH_CONNECTION"), ssRaw, hasPPPoESecret())
		if err != nil {
			return err
		}
		if bp.Config.WAN.Mode == "pppoe" {
			if interSecret != "" {
				if err := savePPPoESecret(interSecret); err != nil {
					return err
				}
			} else if !hasPPPoESecret() {
				return errors.New("PPPoE password required")
			}
		}
	}

	if err := bootstrapEnableCore(); err != nil {
		return err
	}
	plan := Plan{Config: bp.Config}
	if bp.UseDAE {
		plan.CustomDAE = customDAEFile
	}
	v, err := bootstrapPrepare(plan)
	if err != nil {
		return err
	}
	r := runtime{preview: &v}
	if err := bootstrapCheck(r, v.After); err != nil {
		return err
	}
	if err := bootstrapWriteState(bp.Config.WAN.Interface, bp.Config.WAN.Mode); err != nil {
		return err
	}
	id, err := bootstrapBegin(v.Before, v.After, v.Source, time.Now().Add(120*time.Second), r)
	if err != nil {
		bootstrapSyncMarker()
		return err
	}
	lanIP := netip.MustParsePrefix(bp.Config.LAN.AddressCIDR).Addr().String()
	rollbackErr := func(step string, cause error) error {
		rollbackHint := "120-second automatic rollback remains armed"
		if id != "" {
			rollbackHint = fmt.Sprintf("120-second automatic rollback remains armed (token %s)", id)
		}
		if cause != nil {
			return fmt.Errorf("bootstrap management verification failed at %s: %w; %s", step, cause, rollbackHint)
		}
		return fmt.Errorf("bootstrap management verification failed at %s; %s", step, rollbackHint)
	}
	if !opts.NoWeb {
		if err := bootstrapWebInit(out); err != nil {
			return rollbackErr("web init", err)
		}
		if err := bootstrapEnableCore(); err != nil {
			return rollbackErr("enable core units", err)
		}
		if err := bootstrapRestartDaemon(); err != nil {
			return rollbackErr("restart daemon", err)
		}
		addr := net.JoinHostPort(lanIP, fmt.Sprint(webPort))
		deadline := time.Now().Add(bootstrapProbeTimeout)
		reachable := false
		for {
			if conn, err := bootstrapDialTCP("tcp", addr, 250*time.Millisecond); err == nil {
				_ = conn.Close()
				reachable = true
				break
			}
			if !time.Now().Before(deadline) {
				break
			}
			time.Sleep(bootstrapProbeInterval)
		}
		if !reachable {
			return rollbackErr(fmt.Sprintf("management port %s reachability probe", addr), nil)
		}
	} else {
		if err := bootstrapEnableCore(); err != nil {
			return rollbackErr("enable core units", err)
		}
		if err := bootstrapRestartDaemon(); err != nil {
			return rollbackErr("restart daemon", err)
		}
	}
	if id != "" {
		if err := bootstrapConfirm(id, r); err != nil {
			bootstrapSyncMarker()
			return err
		}
	}
	bootstrapSyncMarker()
	if !opts.NoWeb {
		fmt.Fprintf(out, "Bootstrap complete. Connect a LAN cable and open https://%s/ (or https://%s:%d/) (default admin / admin on first setup).\n", lanIP, lanIP, webPort)
	} else {
		fmt.Fprintf(out, "Bootstrap complete. LAN gateway %s active.\n", lanIP)
	}
	return nil
}
