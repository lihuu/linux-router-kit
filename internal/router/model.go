package router

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const Bridge = "br-lan"
const PPPoEInterface = "ppp-wan"
const DefaultPPPoEMTU uint16 = 1492

type Config struct {
	WAN          WAN               `json:"wan"`
	LAN          LAN               `json:"lan"`
	Routes       []StaticRoute     `json:"routes,omitempty"`
	PortForwards []PortForward     `json:"port_forwards,omitempty"`
	Tailscale    *TailscaleConfig  `json:"tailscale,omitempty"`
	ExpectedMAC  map[string]string `json:"expected_mac,omitempty"`
}

// TailscaleConfig controls Tailscale firewall integration and routing roles.
type TailscaleConfig struct {
	Enabled         bool     `json:"enabled"`
	AllowWANDirect  bool     `json:"allow_wan_direct,omitempty"`
	AdvertiseLAN    bool     `json:"advertise_lan,omitempty"`
	AdvertiseRoutes []string `json:"advertise_routes,omitempty"`
	ExitNode        bool     `json:"exit_node,omitempty"`
}

// TailscaleEnabled reports whether router rules expect tailscaled to be active.
func (c Config) TailscaleEnabled() bool {
	return c.LAN.TailscaleManagement || (c.Tailscale != nil && c.Tailscale.Enabled)
}

type PortForward struct {
	Name         string `json:"name,omitempty"`
	Protocol     string `json:"protocol"`
	ExternalPort uint16 `json:"external_port"`
	InternalIP   string `json:"internal_ip"`
	InternalPort uint16 `json:"internal_port,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
}

// EffectiveInternalPort returns InternalPort when set, otherwise ExternalPort.
func (p PortForward) EffectiveInternalPort() uint16 {
	if p.InternalPort != 0 {
		return p.InternalPort
	}
	return p.ExternalPort
}

type StaticRoute struct {
	To    string `json:"to"`
	Via   string `json:"via"`
	Scope string `json:"scope,omitempty"`
	Name  string `json:"name,omitempty"`
}

// EffectiveScope returns "wan" when explicitly requested and defaults to "lan".
func (r StaticRoute) EffectiveScope() string {
	if r.Scope == "wan" {
		return "wan"
	}
	return "lan"
}

type WAN struct {
	Interface   string       `json:"interface"`
	Mode        string       `json:"mode"`
	AddressCIDR string       `json:"address_cidr,omitempty"`
	Gateway     string       `json:"gateway,omitempty"`
	DNS         []string     `json:"dns,omitempty"`
	PPPoE       *PPPoEConfig `json:"pppoe,omitempty"`
}

// PPPoEConfig holds non-secret PPPoE dial-up parameters.
type PPPoEConfig struct {
	Username string `json:"username"`
	MTU      uint16 `json:"mtu,omitempty"`
}

// EffectiveMTU returns the configured PPPoE MTU or the default 1492.
func (w WAN) EffectiveMTU() uint16 {
	if w.PPPoE != nil && w.PPPoE.MTU != 0 {
		return w.PPPoE.MTU
	}
	return DefaultPPPoEMTU
}

type LAN struct {
	Interfaces          []string      `json:"interfaces"`
	AddressCIDR         string        `json:"address_cidr"`
	DHCPStart           string        `json:"dhcp_start"`
	DHCPEnd             string        `json:"dhcp_end"`
	Management          []Service     `json:"management,omitempty"`
	TailscaleManagement bool          `json:"tailscale_management,omitempty"`
	StaticLeases        []StaticLease `json:"static_leases,omitempty"`
}
type StaticLease struct {
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
}
type Service struct {
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
}
type Inventory struct {
	Interfaces           []Interface `json:"interfaces"`
	Listeners            []Listener  `json:"listeners,omitempty"`
	ListenersVerified    bool        `json:"listeners_verified"`
	L2IsolationConfirmed bool        `json:"l2_isolation_confirmed"`
	ObservedSources      []string    `json:"observed_sources,omitempty"`
	Warnings             []string    `json:"warnings,omitempty"`
}
type Interface struct {
	Name              string   `json:"name"`
	Kind              string   `json:"kind,omitempty"`
	MAC               string   `json:"mac,omitempty"`
	Up                bool     `json:"up"`
	OperState         string   `json:"operstate,omitempty"`
	Addresses         []string `json:"addresses,omitempty"`
	Master            string   `json:"master,omitempty"`
	Ownership         string   `json:"ownership"`
	Sources           []string `json:"sources,omitempty"`
	Managers          []string `json:"managers,omitempty"`
	LosslessMigration bool     `json:"lossless_migration,omitempty"`
}
type Listener struct {
	Protocol     string `json:"protocol"`
	Port         uint16 `json:"port"`
	Address      string `json:"address"`
	Interface    string `json:"interface,omitempty"`
	ProjectOwned bool   `json:"project_owned,omitempty"`
}

type Issue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Handoff struct {
	Interface string   `json:"interface"`
	Decision  string   `json:"decision"`
	Sources   []string `json:"sources,omitempty"`
}
type Report struct {
	Status   string    `json:"status"`
	Errors   []Issue   `json:"errors"`
	Pending  []Issue   `json:"pending"`
	Handoffs []Handoff `json:"handoffs"`
}

func Decode[T any](r io.Reader) (T, error) {
	var result T
	// Reject duplicates too: encoding/json otherwise silently uses the last field.
	data, err := io.ReadAll(io.LimitReader(r, 4<<20+1))
	if err != nil {
		return result, err
	}
	if len(data) > 4<<20 {
		return result, fmt.Errorf("JSON exceeds 4 MiB")
	}
	input := strings.TrimSpace(string(data))
	if !strings.HasPrefix(input, "{") {
		return result, fmt.Errorf("expected a JSON object")
	}
	if err = checkValue(json.NewDecoder(strings.NewReader(input)), 0); err != nil {
		return result, err
	}
	d := json.NewDecoder(strings.NewReader(input))
	d.DisallowUnknownFields()
	if err = d.Decode(&result); err != nil {
		return result, err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return result, fmt.Errorf("expected exactly one JSON value")
	}
	return result, nil
}

func checkValue(d *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("JSON nesting exceeds 64")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			k, ok := key.(string)
			if !ok {
				return fmt.Errorf("invalid JSON key")
			}
			// Match encoding/json's case-insensitive matching for this ASCII schema.
			k = strings.ToLower(k)
			if seen[k] {
				return fmt.Errorf("duplicate JSON field %q", key)
			}
			seen[k] = true
			if err := checkValue(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := checkValue(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func v4Prefix(s string) netip.Prefix {
	p, e := netip.ParsePrefix(s)
	if e != nil || !p.Addr().Is4() {
		return netip.Prefix{}
	}
	return p
}
func v4(s string) netip.Addr {
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is4() {
		return netip.Addr{}
	}
	return a
}
func unicast(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 240
}
func host(p netip.Prefix, a netip.Addr) bool {
	if !p.IsValid() || !unicast(a) || !p.Contains(a) {
		return false
	}
	if p.Bits() >= 31 {
		return true
	}
	n := a.As4()
	b := p.Masked().Addr().As4()
	mask := ^uint32(0) >> p.Bits()
	asUint := func(x [4]byte) uint32 { return uint32(x[0])<<24 | uint32(x[1])<<16 | uint32(x[2])<<8 | uint32(x[3]) }
	return n != b && asUint(n) != asUint(b)|mask
}
func equalMAC(a, b string) bool {
	x, e := net.ParseMAC(a)
	y, f := net.ParseMAC(b)
	return e == nil && f == nil && slices.Equal(x, y)
}
