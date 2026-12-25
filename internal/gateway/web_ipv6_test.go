package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWebIPv6CollectLANAddrs(t *testing.T) {
	orig := interfaceAddrsByName
	t.Cleanup(func() { interfaceAddrsByName = orig })

	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		if name != "br-lan" {
			return nil, errors.New("unexpected iface: " + name)
		}
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.2.1"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("::ffff:192.168.2.1"), Mask: net.CIDRMask(128, 128)},
			&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
			&net.IPNet{IP: net.ParseIP("::"), Mask: net.CIDRMask(128, 128)},
			&net.IPNet{IP: net.ParseIP("ff02::1"), Mask: net.CIDRMask(128, 128)},
			&net.IPNet{IP: net.ParseIP("fe80::200:ff:fe00:2"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fe80::200:ff:fe00:1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fd00:1234::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fd00:1234::1"), Mask: net.CIDRMask(64, 128)}, // duplicate
			&net.IPNet{IP: net.ParseIP("2408:8207:100::2"), Mask: net.CIDRMask(64, 128)},
			&net.IPAddr{IP: net.ParseIP("2408:8207:100::1")},
		}, nil
	}

	got := collectLANIPv6Addrs("br-lan")
	want := []string{
		"2408:8207:100::1",
		"2408:8207:100::2",
		"fd00:1234::1",
		"fe80::200:ff:fe00:1%br-lan",
		"fe80::200:ff:fe00:2%br-lan",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("collectLANIPv6Addrs mismatch:\n got: %v\nwant: %v", got, want)
	}

	// Verify deterministic ordering and cap at maxLANIPv6WebAddrs with GUA/ULA prioritized over link-local.
	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("fe80::1")},
			&net.IPNet{IP: net.ParseIP("fe80::2")},
			&net.IPNet{IP: net.ParseIP("fd00::3")},
			&net.IPNet{IP: net.ParseIP("fd00::2")},
			&net.IPNet{IP: net.ParseIP("fd00::1")},
			&net.IPNet{IP: net.ParseIP("2001:db8::5")},
			&net.IPNet{IP: net.ParseIP("2001:db8::4")},
			&net.IPNet{IP: net.ParseIP("2001:db8::3")},
			&net.IPNet{IP: net.ParseIP("2001:db8::2")},
			&net.IPNet{IP: net.ParseIP("2001:db8::1")},
		}, nil
	}
	capped := collectLANIPv6Addrs("br-lan")
	wantCapped := []string{
		"2001:db8::1",
		"2001:db8::2",
		"2001:db8::3",
		"2001:db8::4",
		"2001:db8::5",
		"fd00::1",
		"fd00::2",
		"fd00::3",
	}
	if !slices.Equal(capped, wantCapped) {
		t.Fatalf("collectLANIPv6Addrs cap mismatch:\n got: %v\nwant: %v", capped, wantCapped)
	}

	// Missing interface and lookup error return nil.
	if got := collectLANIPv6Addrs(""); got != nil {
		t.Fatalf("expected nil for empty iface, got %v", got)
	}
	interfaceAddrsByName = func(string) ([]net.Addr, error) { return nil, errors.New("no such iface") }
	if got := collectLANIPv6Addrs("br-lan"); got != nil {
		t.Fatalf("expected nil on error, got %v", got)
	}
}

func TestWebIPv6AllowedHosts(t *testing.T) {
	got := webAllowedHostsWithIPv6("192.168.2.1", []string{
		"fd00::1",
		"fe80::1%br-lan",
		"192.168.2.2",      // skipped (IPv4)
		"::",               // skipped (wildcard)
		"::1",              // skipped (loopback)
		"::ffff:192.0.2.1", // skipped (IPv4-mapped)
	})
	for _, want := range []string{
		"192.168.2.1:8443",
		"192.168.2.1",
		"192.168.2.1:443",
		"[fd00::1]:8443",
		"[fd00::1]:443",
		"[fd00::1]",
		"[fe80::1]:8443",
		"[fe80::1]:443",
		"[fe80::1]",
		"[fe80::1%br-lan]:8443",
		"[fe80::1%br-lan]:443",
		"[fe80::1%br-lan]",
		"[fe80::1%25br-lan]:8443",
		"[fe80::1%25br-lan]:443",
		"[fe80::1%25br-lan]",
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("missing allowed host %q in %v", want, got)
		}
	}
	for _, forbidden := range []string{
		"192.168.2.2",
		"[192.168.2.2]:8443",
		"[::]:8443",
		"[::]",
		"[::1]:8443",
		"[::ffff:192.0.2.1]:8443",
	} {
		if slices.Contains(got, forbidden) {
			t.Fatalf("unexpected forbidden host %q in %v", forbidden, got)
		}
	}
}

func testSelfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-lan"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("::1"), net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func TestWebIPv6StartListenersGuardsAndSkipErrors(t *testing.T) {
	origIf := interfaceAddrsByName
	origListen := listenTCP6
	t.Cleanup(func() {
		interfaceAddrsByName = origIf
		listenTCP6 = origListen
	})

	var listened []string
	listenTCP6 = func(addr string) (net.Listener, error) {
		listened = append(listened, addr)
		if strings.HasPrefix(addr, "[2408:bad::1]:") {
			return nil, errors.New("cannot assign requested address")
		}
		return net.Listen("tcp", "127.0.0.1:0")
	}

	tlsCfg := testSelfSignedTLSConfig(t)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Disabled LAN IPv6 must never bind any socket.
	if srvs, bound := startLANIPv6WebListeners("br-lan", false, tlsCfg, h); len(srvs) != 0 || len(bound) != 0 || len(listened) != 0 {
		t.Fatalf("expected no listeners when lanIPv6Active=false, got srvs=%d bound=%v listened=%v", len(srvs), bound, listened)
	}

	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("::")},
			&net.IPNet{IP: net.ParseIP("::1")},
			&net.IPNet{IP: net.ParseIP("2408:bad::1")},
			&net.IPNet{IP: net.ParseIP("fd00::1")},
			&net.IPNet{IP: net.ParseIP("fe80::1")},
		}, nil
	}
	srvs, bound := startLANIPv6WebListeners("br-lan", true, tlsCfg, h)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		for _, s := range srvs {
			_ = s.Shutdown(ctx)
		}
	})

	wantListened := []string{
		"[2408:bad::1]:8443",
		"[fd00::1]:8443",
		"[fe80::1%br-lan]:8443",
	}
	if !slices.Equal(listened, wantListened) {
		t.Fatalf("unexpected listen targets:\n got: %v\nwant: %v", listened, wantListened)
	}
	wantBound := []string{"fd00::1", "fe80::1%br-lan"}
	if !slices.Equal(bound, wantBound) {
		t.Fatalf("unexpected bound list:\n got: %v\nwant: %v", bound, wantBound)
	}
	if len(srvs) != 2 {
		t.Fatalf("expected 2 live servers, got %d", len(srvs))
	}

	// Direct call safety guard: never bind wildcard or unscoped link-local.
	listened = nil
	badSrvs, badBound := startIPv6WebListenersForAddrs([]string{"::", "::1", "fe80::1", "192.168.2.1"}, tlsCfg, h)
	if len(badSrvs) != 0 || len(badBound) != 0 || len(listened) != 0 {
		t.Fatalf("unsafe addresses must never be bound: srvs=%d bound=%v listened=%v", len(badSrvs), badBound, listened)
	}
}

func TestWebIPv6RealLoopbackTLSAndHostCheck(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	tlsCfg := testSelfSignedTLSConfig(t)
	tmp := t.TempDir()
	auth := &webAuth{
		credFile: filepath.Join(tmp, "auth"),
		tokFile:  filepath.Join(tmp, "token"),
	}
	h := handlerWithAuth(auth, webAllowedHostsWithIPv6("192.168.2.1", []string{"fd00::1"})...)
	srv := &http.Server{Handler: h, TLSConfig: tlsCfg}
	go func() { _ = srv.Serve(tls.NewListener(ln, tlsCfg)) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 2 * time.Second,
	}
	endpoint := "https://" + ln.Addr().String() + "/api"

	// Allowed IPv6 Host + matching Origin passes host/origin gate.
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"action":"auth_mode"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "[fd00::1]:8443"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://[fd00::1]:8443")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for allowed IPv6 Host/Origin, got %d", resp.StatusCode)
	}

	// Wildcard/unlisted IPv6 Host must be rejected with 403.
	badReq, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"action":"auth_mode"}`))
	if err != nil {
		t.Fatal(err)
	}
	badReq.Host = "[::]:8443"
	badReq.Header.Set("Content-Type", "application/json")
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wildcard IPv6 Host, got %d", badResp.StatusCode)
	}
}
