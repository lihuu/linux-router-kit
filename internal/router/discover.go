package router

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ipLink struct {
	Name      string   `json:"ifname"`
	MAC       string   `json:"address"`
	Master    string   `json:"master"`
	Type      string   `json:"link_type"`
	Flags     []string `json:"flags"`
	OperState string   `json:"operstate"`
	LinkInfo  struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
	AddrInfo []struct {
		Local  string `json:"local"`
		Prefix int    `json:"prefixlen"`
	} `json:"addr_info"`
}

func parseLinks(data []byte) ([]Interface, error) {
	var links []ipLink
	if err := json.Unmarshal(data, &links); err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return nil, fmt.Errorf("ip returned no links")
	}
	out := make([]Interface, 0, len(links))
	for _, l := range links {
		if l.Name == "" {
			return nil, fmt.Errorf("ip returned a link without a name")
		}
		i := Interface{Name: l.Name, MAC: l.MAC, Master: l.Master, Kind: l.LinkInfo.Kind, Ownership: "unknown", OperState: l.OperState}
		if i.Kind == "" {
			i.Kind = l.Type
		}
		for _, f := range l.Flags {
			if f == "UP" {
				i.Up = true
			}
		}
		for _, a := range l.AddrInfo {
			p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", a.Local, a.Prefix))
			if err == nil {
				i.Addresses = append(i.Addresses, p.String())
			}
		}
		sort.Strings(i.Addresses)
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Discover uses kernel observation, not speculative classification of
// configuration ownership. A name or absent address is not ownership evidence.
func Discover(ctx context.Context) (Inventory, error) {
	if runtime.GOOS != "linux" {
		return Inventory{}, fmt.Errorf("live discovery requires Linux; use -inventory for offline replay")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "ip", "-j", "-d", "address", "show").Output()
	if err != nil {
		return Inventory{}, fmt.Errorf("read interfaces with ip: %w", err)
	}
	links, err := parseLinks(data)
	if err != nil {
		return Inventory{}, fmt.Errorf("decode interface inventory: %w", err)
	}
	inv := Inventory{Interfaces: links, Warnings: []string{
		"live discovery does not attribute configuration writers or prove lossless migration",
		"kernel listeners are observed without service ownership or device binding proof",
		"layer-2 isolation and WAN DHCP lease provenance are not inferred",
	}}
	for _, d := range []string{"/lib/netplan", "/etc/netplan", "/run/netplan", "/etc/systemd/network", "/run/systemd/network", "/etc/NetworkManager/system-connections"} {
		entries, err := os.ReadDir(d)
		if err != nil && !os.IsNotExist(err) {
			inv.Warnings = append(inv.Warnings, "unable to list "+d)
			continue
		}
		for _, e := range entries {
			ext := filepath.Ext(e.Name())
			if !e.IsDir() && (ext == ".yaml" || ext == ".network" || ext == ".nmconnection") {
				inv.ObservedSources = append(inv.ObservedSources, filepath.Join(d, e.Name()))
			}
		}
	}
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile("/proc/net/" + f)
		if err != nil {
			if !os.IsNotExist(err) {
				inv.Warnings = append(inv.Warnings, "unable to read /proc/net/"+f)
			}
			continue
		}
		found, err := parseSockets(string(data), strings.TrimSuffix(f, "6"))
		if err != nil {
			inv.Warnings = append(inv.Warnings, "unable to fully decode /proc/net/"+f)
		}
		inv.Listeners = append(inv.Listeners, found...)
	}
	sort.Slice(inv.Listeners, func(i, j int) bool {
		a, b := inv.Listeners[i], inv.Listeners[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		return a.Address < b.Address
	})
	return inv, nil
}

func parseSockets(data, proto string) ([]Listener, error) {
	var out []Listener
	var parseErr error
	lines := strings.Split(data, "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 4 {
			parseErr = fmt.Errorf("short socket entry")
			continue
		}
		if proto == "tcp" && f[3] != "0A" {
			continue
		}
		ipText, portText, ok := strings.Cut(f[1], ":")
		port, err := strconv.ParseUint(portText, 16, 16)
		if !ok || err != nil {
			parseErr = fmt.Errorf("invalid port")
			continue
		}
		if port != 53 && port != 67 {
			continue
		}
		raw, err := hex.DecodeString(ipText)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			parseErr = fmt.Errorf("invalid address")
			continue
		}
		for n := 0; n < len(raw); n += 4 {
			v := binary.NativeEndian.Uint32(raw[n : n+4])
			binary.BigEndian.PutUint32(raw[n:n+4], v)
		}
		addr, _ := netip.AddrFromSlice(raw)
		out = append(out, Listener{Protocol: proto, Port: uint16(port), Address: addr.String()})
	}
	return out, parseErr
}
