package gateway

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxLANIPv6WebAddrs = 8

var (
	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		return ifi.Addrs()
	}
	listenTCP6 = func(addr string) (net.Listener, error) {
		return net.Listen("tcp6", addr)
	}
)

type lanIPv6Candidate struct {
	tier int
	str  string
}

func ipv6AddrTier(addr netip.Addr) int {
	switch {
	case addr.IsLinkLocalUnicast():
		return 2
	case addr.IsPrivate():
		return 1
	default:
		return 0
	}
}

func isUsableLANIPv6(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is6() || addr.Is4() || addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsLinkLocalMulticast() {
		return false
	}
	return addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func isSafeLANIPv6BindAddr(raw string) bool {
	host, zone, hasZone := strings.Cut(raw, "%")
	addr, err := netip.ParseAddr(host)
	if err != nil || !isUsableLANIPv6(addr) {
		return false
	}
	if addr.IsLinkLocalUnicast() && (!hasZone || zone == "") {
		return false
	}
	return true
}

// collectLANIPv6Addrs returns up to maxLANIPv6WebAddrs sorted unicast IPv6
// addresses assigned to lanIface only. Global unicast and ULA addresses are
// returned bare; link-local addresses are scoped with "%<lanIface>".
// IPv4, IPv4-mapped IPv6, loopback, unspecified, and multicast addresses are skipped.
func collectLANIPv6Addrs(lanIface string) []string {
	if lanIface == "" {
		return nil
	}
	addrs, err := interfaceAddrsByName(lanIface)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool, len(addrs))
	candidates := make([]lanIPv6Candidate, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		if len(ip) == 0 || ip.To4() != nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || !isUsableLANIPv6(addr) {
			continue
		}
		addr = addr.Unmap()
		var formatted string
		if addr.IsLinkLocalUnicast() {
			formatted = addr.WithZone(lanIface).String()
		} else {
			formatted = addr.WithZone("").String()
		}
		if seen[formatted] {
			continue
		}
		seen[formatted] = true
		candidates = append(candidates, lanIPv6Candidate{
			tier: ipv6AddrTier(addr),
			str:  formatted,
		})
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].tier != candidates[j].tier {
			return candidates[i].tier < candidates[j].tier
		}
		return candidates[i].str < candidates[j].str
	})
	limit := len(candidates)
	if limit > maxLANIPv6WebAddrs {
		limit = maxLANIPv6WebAddrs
	}
	out := make([]string, limit)
	for i := 0; i < limit; i++ {
		out[i] = candidates[i].str
	}
	return out
}

// webAllowedHostsWithIPv6 extends webAllowedHosts(ipv4) with valid HTTP Host
// header values for the given LAN IPv6 addresses. For zoned link-local
// addresses, zone-stripped, literal-zone, and RFC 6874 "%25"-encoded forms are
// included so browser and CLI clients pass Host/Origin validation cleanly.
func webAllowedHostsWithIPv6(ipv4 string, ipv6Addrs []string) []string {
	base := webAllowedHosts(ipv4)
	out := make([]string, 0, len(base)+len(ipv6Addrs)*6)
	seen := make(map[string]bool, len(base)+len(ipv6Addrs)*6)
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, h := range base {
		add(h)
	}
	port8443 := strconv.Itoa(webPort)
	port443 := strconv.Itoa(webHTTPSPort)
	for _, raw := range ipv6Addrs {
		host, zone, hasZone := strings.Cut(raw, "%")
		addr, err := netip.ParseAddr(host)
		if err != nil || !isUsableLANIPv6(addr) {
			continue
		}
		bare := addr.WithZone("").String()
		add(net.JoinHostPort(bare, port8443))
		add(net.JoinHostPort(bare, port443))
		add("[" + bare + "]")
		if hasZone && zone != "" {
			zoned := bare + "%" + zone
			add(net.JoinHostPort(zoned, port8443))
			add(net.JoinHostPort(zoned, port443))
			add("[" + zoned + "]")

			zonedRFC := bare + "%25" + zone
			add(net.JoinHostPort(zonedRFC, port8443))
			add(net.JoinHostPort(zonedRFC, port443))
			add("[" + zonedRFC + "]")
		}
	}
	return out
}

// startLANIPv6WebListeners binds per-address HTTPS listeners on webPort (:8443)
// for the LAN interface's IPv6 addresses only. It never binds the "[::]" wildcard
// and isolates per-address bind errors (such as tentative DAD addresses) so the
// primary IPv4 console listener remains unaffected.
func startLANIPv6WebListeners(lanIface string, lanIPv6Active bool, tlsCfg *tls.Config, h http.Handler) ([]*http.Server, []string) {
	if !lanIPv6Active || lanIface == "" {
		return nil, nil
	}
	addrs := collectLANIPv6Addrs(lanIface)
	return startIPv6WebListenersForAddrs(addrs, tlsCfg, h)
}

func startIPv6WebListenersForAddrs(addrs []string, tlsCfg *tls.Config, h http.Handler) ([]*http.Server, []string) {
	if len(addrs) == 0 || tlsCfg == nil || h == nil {
		return nil, nil
	}
	portStr := strconv.Itoa(webPort)
	var (
		srvs  []*http.Server
		bound []string
	)
	for _, raw := range addrs {
		if !isSafeLANIPv6BindAddr(raw) {
			fmt.Fprintf(os.Stderr, "daemon web ipv6 listen skipped unsafe address %q\n", raw)
			continue
		}
		bindAddr := net.JoinHostPort(raw, portStr)
		ln, err := listenTCP6(bindAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "daemon web ipv6 listen %s skipped: %v\n", bindAddr, err)
			continue
		}
		srv := &http.Server{
			Addr:           bindAddr,
			Handler:        h,
			ReadTimeout:    8 * time.Second,
			WriteTimeout:   100 * time.Second,
			IdleTimeout:    20 * time.Second,
			MaxHeaderBytes: 8192,
			TLSConfig:      tlsCfg,
		}
		srvs = append(srvs, srv)
		bound = append(bound, raw)
		fmt.Fprintf(os.Stderr, "daemon web console listening on https://%s/\n", bindAddr)
		go func(s *http.Server, l net.Listener, a string) {
			serveErr := s.Serve(tls.NewListener(l, tlsCfg))
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				fmt.Fprintf(os.Stderr, "daemon web ipv6 listener %s stopped: %v\n", a, serveErr)
			}
		}(srv, ln, bindAddr)
	}
	return srvs, bound
}
