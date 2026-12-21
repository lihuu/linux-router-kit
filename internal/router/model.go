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
const DefaultPDHintLength uint8 = 60

type Config struct {
	WAN          WAN                `json:"wan"`
	LAN          LAN                `json:"lan"`
	IPv6         *IPv6Config        `json:"ipv6,omitempty"`
	Routes       []StaticRoute      `json:"routes,omitempty"`
	PortForwards []PortForward      `json:"port_forwards,omitempty"`
	IPv6Rules    []IPv6FirewallRule `json:"ipv6_rules,omitempty"`
	Tailscale    *TailscaleConfig   `json:"tailscale,omitempty"`
	ExpectedMAC  map[string]string  `json:"expected_mac,omitempty"`
}

// IPv6Config controls dual-stack WAN and LAN IPv6 orchestration.
type IPv6Config struct {
	Enabled bool    `json:"enabled"`
	WAN     IPv6WAN `json:"wan"`
	LAN     IPv6LAN `json:"lan"`
}

// IPv6WAN controls WAN IPv6 acquisition (auto RA+DHCPv6-PD, static, or disabled).
type IPv6WAN struct {
	Mode         string   `json:"mode,omitempty"`           // "auto" | "static" | "disabled", default "auto"
	RequestPD    *bool    `json:"request_pd,omitempty"`     // default true (auto mode)
	PDHintLength uint8    `json:"pd_hint_length,omitempty"` // 0 -> default 60, allowed 48..64
	AddressCIDR  string   `json:"address_cidr,omitempty"`   // static mode required, e.g. "2001:db8:1::2/64"
	Gateway      string   `json:"gateway,omitempty"`        // static mode required, GUA or fe80:: link-local
	DNS          []string `json:"dns,omitempty"`            // static mode required, valid unicast IPv6
}

// IPv6LAN controls LAN IPv6 prefix distribution (SLAAC + stateless DHCPv6 or disabled).
type IPv6LAN struct {
	Mode         string `json:"mode,omitempty"`          // "slaac" (default) | "disabled"
	StaticPrefix string `json:"static_prefix,omitempty"` // canonical /64 GUA prefix
	ULAEnabled   bool   `json:"ula_enabled,omitempty"`   // default false
	ULAPrefix    string `json:"ula_prefix,omitempty"`    // canonical /64 prefix inside fd00::/8
}

// IPv6FirewallRule defines an inbound WAN->LAN IPv6 pinhole rule.
type IPv6FirewallRule struct {
	Name      string `json:"name,omitempty"`
	Protocol  string `json:"protocol"`             // "tcp" | "udp" | "both"
	MatchMode string `json:"match_mode,omitempty"` // "suffix" (default) | "address"
	Target    string `json:"target"`               // suffix "::xxxx:xxxx:xxxx:xxxx" or full GUA
	Port      uint16 `json:"port"`                 // 1..65535
	PortEnd   uint16 `json:"port_end,omitempty"`   // optional range end (0 = single port; non-zero >= Port)
	Disabled  bool   `json:"disabled,omitempty"`
}

// IPv6Enabled reports whether IPv6 dual-stack mode is enabled.
func (c Config) IPv6Enabled() bool {
	return c.IPv6 != nil && c.IPv6.Enabled
}

// LANIPv6Active reports whether LAN IPv6 distribution and forwarding are active.
func (c Config) LANIPv6Active() bool {
	return c.IPv6Enabled() && c.IPv6.LAN.EffectiveMode() != "disabled"
}

// EffectiveMode returns the configured IPv6 WAN mode, defaulting to "auto" when empty.
func (w IPv6WAN) EffectiveMode(wanMode string) string {
	_ = wanMode
	if w.Mode == "" {
		return "auto"
	}
	return w.Mode
}

// EffectiveRequestPD returns whether DHCPv6 Prefix Delegation should be requested (default true).
func (w IPv6WAN) EffectiveRequestPD() bool {
	if w.RequestPD == nil {
		return true
	}
	return *w.RequestPD
}

// EffectivePDHintLength returns the requested PD prefix length hint (default 60).
func (w IPv6WAN) EffectivePDHintLength() uint8 {
	if w.PDHintLength == 0 {
		return DefaultPDHintLength
	}
	return w.PDHintLength
}

// EffectiveMode returns the configured IPv6 LAN mode, defaulting to "slaac" when empty.
func (l IPv6LAN) EffectiveMode() string {
	if l.Mode == "" {
		return "slaac"
	}
	return l.Mode
}

// EffectiveMatchMode returns the rule match mode, defaulting to "suffix" when empty.
func (r IPv6FirewallRule) EffectiveMatchMode() string {
	if r.MatchMode == "" {
		return "suffix"
	}
	return r.MatchMode
}

// EffectivePortEnd returns PortEnd when non-zero, otherwise Port.
func (r IPv6FirewallRule) EffectivePortEnd() uint16 {
	if r.PortEnd != 0 {
		return r.PortEnd
	}
	return r.Port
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

func v6Prefix(s string) netip.Prefix {
	p, e := netip.ParsePrefix(s)
	if e != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return netip.Prefix{}
	}
	return p
}

func v6(s string) netip.Addr {
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}
	}
	return a
}

// v6GlobalUnicast reports whether a is a non-ULA, non-v4-mapped IPv6 Global
// Unicast Address in 2000::/3 (including documentation prefixes such as 2001:db8::/32).
func v6GlobalUnicast(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && a.IsGlobalUnicast() && !a.IsPrivate() && a.As16()[0]&0xe0 == 0x20
}

// v6ULA reports whether a is a locally-assigned IPv6 ULA address in fd00::/8.
func v6ULA(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && a.As16()[0] == 0xfd
}

// v6Unicast reports whether a is a routable unicast IPv6 address (GUA or ULA fc00::/7).
func v6Unicast(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && (v6GlobalUnicast(a) || a.IsPrivate())
}

// v6Host reports whether a is a usable global unicast host address within
// prefix p (/1..126), excluding the all-zeros subnet-router anycast address.
func v6Host(p netip.Prefix, a netip.Addr) bool {
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() < 1 || p.Bits() > 126 {
		return false
	}
	if !v6GlobalUnicast(a) || !p.Contains(a) {
		return false
	}
	return a != p.Masked().Addr()
}

// v6SuffixAddr parses a 64-bit IPv6 interface identifier suffix (high 64 bits all zero,
// low 64 bits non-zero).
func v6SuffixAddr(s string) (netip.Addr, bool) {
	a := v6(s)
	if !a.IsValid() {
		return netip.Addr{}, false
	}
	b := a.As16()
	var hi, lo byte
	for i := 0; i < 8; i++ {
		hi |= b[i]
		lo |= b[i+8]
	}
	if hi != 0 || lo == 0 {
		return netip.Addr{}, false
	}
	return a, true
}

// PrefixGatewayAddr returns the canonical <prefix>::1/<bits> gateway address
// for a valid IPv6 prefix (typically /64).
func PrefixGatewayAddr(prefix netip.Prefix) netip.Prefix {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() < 1 || prefix.Bits() > 126 {
		return netip.Prefix{}
	}
	b := prefix.Masked().Addr().As16()
	b[15] |= 1
	return netip.PrefixFrom(netip.AddrFrom16(b), prefix.Bits())
}
