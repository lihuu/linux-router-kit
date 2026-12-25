package gateway

import (
	"slices"
	"testing"
	"time"

	"linux-router-kit/internal/router"
)

func TestParseTailscaleStatusJSON(t *testing.T) {
	statusRaw := []byte(`{
		"BackendState": "NeedsLogin",
		"AuthURL": "https://login.tailscale.com/a/abc123",
		"TailscaleIPs": ["100.64.0.42", "fd7a:115c:a1e0::1234"],
		"Self": {
			"HostName": "router-node",
			"DNSName": "router-node.example.ts.net.",
			"Relay": "example",
			"Online": true
		}
	}`)
	prefsRaw := []byte(`{
		"AdvertiseRoutes": ["192.168.2.0/24", "192.168.50.0/24", "2001:0db8:2::/64", "fd12:3456:789a::/64", "0.0.0.0/0", "::/0"]
	}`)
	var st tailscaleStatus
	parseTailscaleStatusJSON(statusRaw, prefsRaw, &st)
	if st.BackendState != "NeedsLogin" || st.AuthURL != "https://login.tailscale.com/a/abc123" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.DNSName != "router-node.example.ts.net" || st.Relay != "example" || !st.Online {
		t.Fatalf("unexpected self info: %+v", st)
	}
	if !st.ExitNode || !slices.Equal(st.AdvertiseRoutes, []string{"192.168.2.0/24", "192.168.50.0/24", "2001:db8:2::/64", "fd12:3456:789a::/64"}) {
		t.Fatalf("unexpected routes/exit node: %+v", st)
	}

	var badURL tailscaleStatus
	parseTailscaleStatusJSON([]byte(`{"AuthURL":"javascript:alert(1)"}`), nil, &badURL)
	if badURL.AuthURL != "" {
		t.Fatalf("expected non-https AuthURL rejected, got %q", badURL.AuthURL)
	}
}

func TestDesiredTailscalePrefsAndCodename(t *testing.T) {
	cfg := router.Config{
		WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "192.168.2.1/24"},
		Tailscale: &router.TailscaleConfig{
			Enabled:         true,
			AdvertiseLAN:    true,
			AdvertiseRoutes: []string{"192.168.2.0/24", "10.20.0.0/16"},
			ExitNode:        true,
		},
	}
	routes, exit := desiredTailscalePrefs(cfg)
	if !exit || !slices.Equal(routes, []string{"192.168.2.0/24", "10.20.0.0/16"}) {
		t.Fatalf("unexpected desired prefs: routes=%v exit=%v", routes, exit)
	}
	cfg.Tailscale.Enabled = false
	routes, exit = desiredTailscalePrefs(cfg)
	if exit || len(routes) != 0 {
		t.Fatalf("disabled config should clear desired prefs: routes=%v exit=%v", routes, exit)
	}

	if c, err := parseOSCodename("NAME=\"Ubuntu\"\nVERSION_CODENAME=resolute\n"); err != nil || c != "resolute" {
		t.Fatalf("unexpected codename: %q %v", c, err)
	}
	if _, err := parseOSCodename("VERSION_CODENAME=\"bad;cmd\"\n"); err == nil {
		t.Fatal("expected invalid codename error")
	}
}

func TestParseTailscaleStatusJSONDualStackPeers(t *testing.T) {
	statusRaw := []byte(`{
		"BackendState": "Running",
		"TailscaleIPs": ["100.64.0.42", "fd7a:115c:a1e0::1234"],
		"Self": {
			"HostName": "router-node",
			"DNSName": "router-node.example.ts.net.",
			"Relay": "hkg",
			"Online": true
		},
		"Peer": {
			"peer-v6": {
				"CurAddr": "[2001:db8:2::10]:41641",
				"Relay": "hkg",
				"Online": true,
				"Active": true
			},
			"peer-v4": {
				"CurAddr": "198.51.100.20:41641",
				"Relay": "hkg",
				"Online": true,
				"Active": true
			},
			"peer-relayed": {
				"CurAddr": "",
				"Relay": "hkg",
				"Online": true,
				"Active": true
			}
		}
	}`)
	var st tailscaleStatus
	parseTailscaleStatusJSON(statusRaw, nil, &st)
	if st.DirectPeerCount != 2 || st.IPv6PeerCount != 1 {
		t.Fatalf("expected direct=2 ipv6=1, got %+v", st)
	}
}

func TestReadTailscaleStatusDualStackDirect(t *testing.T) {
	origInstalled := tsInstalled
	origEnabled := tsUnitEnabled
	origActive := tsUnitActive
	origRun := tsRunTimeout
	t.Cleanup(func() {
		tsInstalled = origInstalled
		tsUnitEnabled = origEnabled
		tsUnitActive = origActive
		tsRunTimeout = origRun
	})

	tsInstalled = func() bool { return true }
	tsUnitEnabled = func(string) bool { return true }
	tsUnitActive = func(string) bool { return true }
	tsRunTimeout = func(_ time.Duration, _ string, name string, args ...string) (string, error) {
		if name == "tailscale" && len(args) >= 2 && args[0] == "status" {
			return `{"BackendState":"Running","TailscaleIPs":["100.64.0.1","fd7a:115c:a1e0::1"],"Self":{"Online":true},"Peer":{"p1":{"CurAddr":"[2001:db8::5]:41641"},"p2":{"CurAddr":"203.0.113.5:41641"}}}`, nil
		}
		return `{"AdvertiseRoutes":["192.168.2.0/24","2001:db8:2::/64","fd12:3456:789a::/64"]}`, nil
	}

	pDual := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "192.168.2.1/24"},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:        true,
				AllowWANDirect: true,
			},
		},
	}
	st := readTailscaleStatus(pDual)
	if !st.UDP41641Open || !st.DualStackDirect {
		t.Fatalf("expected UDP41641Open=true DualStackDirect=true, got %+v", st)
	}
	if st.DirectPeerCount != 2 || st.IPv6PeerCount != 1 {
		t.Fatalf("expected direct=2 ipv6=1, got %+v", st)
	}
	if !slices.Equal(st.AdvertiseRoutes, []string{"192.168.2.0/24", "2001:db8:2::/64", "fd12:3456:789a::/64"}) {
		t.Fatalf("expected IPv6 advertised routes retained, got %+v", st.AdvertiseRoutes)
	}

	// IPv6 disabled -> UDP41641Open true, DualStackDirect false
	pV4Only := clonePlan(pDual)
	pV4Only.Config.IPv6.Enabled = false
	stV4 := readTailscaleStatus(pV4Only)
	if !stV4.UDP41641Open || stV4.DualStackDirect {
		t.Fatalf("expected UDP41641Open=true DualStackDirect=false when IPv6 disabled, got %+v", stV4)
	}

	// AllowWANDirect disabled -> both false
	pNoDirect := clonePlan(pDual)
	pNoDirect.Config.Tailscale.AllowWANDirect = false
	stNoDirect := readTailscaleStatus(pNoDirect)
	if stNoDirect.UDP41641Open || stNoDirect.DualStackDirect {
		t.Fatalf("expected UDP41641Open=false DualStackDirect=false when AllowWANDirect=false, got %+v", stNoDirect)
	}

	// LinkOnly -> both false
	pLinkOnly := clonePlan(pDual)
	pLinkOnly.LinkOnly = true
	stLinkOnly := readTailscaleStatus(pLinkOnly)
	if stLinkOnly.UDP41641Open || stLinkOnly.DualStackDirect {
		t.Fatalf("expected UDP41641Open=false DualStackDirect=false in LinkOnly mode, got %+v", stLinkOnly)
	}
}

func TestDesiredTailscalePrefsDualStack(t *testing.T) {
	cfg := router.Config{
		WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "192.168.2.1/24"},
		IPv6: &router.IPv6Config{
			Enabled: true,
			WAN:     router.IPv6WAN{Mode: "auto"},
			LAN: router.IPv6LAN{
				Mode:         "slaac",
				StaticPrefix: "2001:db8:2::/64",
				ULAEnabled:   true,
				ULAPrefix:    "fd12:3456:789a::/64",
			},
		},
		Tailscale: &router.TailscaleConfig{
			Enabled:         true,
			AdvertiseLAN:    true,
			AdvertiseRoutes: []string{"10.20.0.0/16", "2001:0db8:2::/64", "2001:db8:50::/48"},
			ExitNode:        true,
		},
	}

	routes, exit := desiredTailscalePrefs(cfg)
	want := []string{"192.168.2.0/24", "2001:db8:2::/64", "fd12:3456:789a::/64", "10.20.0.0/16", "2001:db8:50::/48"}
	if !exit || !slices.Equal(routes, want) {
		t.Fatalf("want routes=%v exit=true, got routes=%v exit=%v", want, routes, exit)
	}

	// ULA disabled -> ULA prefix omitted even when string is preserved.
	cfg.IPv6.LAN.ULAEnabled = false
	routes, _ = desiredTailscalePrefs(cfg)
	wantNoULA := []string{"192.168.2.0/24", "2001:db8:2::/64", "10.20.0.0/16", "2001:db8:50::/48"}
	if !slices.Equal(routes, wantNoULA) {
		t.Fatalf("want routes without ULA=%v, got %v", wantNoULA, routes)
	}

	// LAN IPv6 disabled (router-only) -> static LAN IPv6 prefix omitted.
	cfg.IPv6.LAN.Mode = "disabled"
	cfg.IPv6.LAN.ULAEnabled = true
	routes, _ = desiredTailscalePrefs(cfg)
	wantRouterOnly := []string{"192.168.2.0/24", "10.20.0.0/16", "2001:db8:2::/64", "2001:db8:50::/48"}
	if !slices.Equal(routes, wantRouterOnly) {
		t.Fatalf("want router-only routes=%v, got %v", wantRouterOnly, routes)
	}

	// AdvertiseLAN disabled -> only explicit AdvertiseRoutes included.
	cfg.IPv6.LAN.Mode = "slaac"
	cfg.Tailscale.AdvertiseLAN = false
	routes, _ = desiredTailscalePrefs(cfg)
	wantExplicitOnly := []string{"10.20.0.0/16", "2001:db8:2::/64", "2001:db8:50::/48"}
	if !slices.Equal(routes, wantExplicitOnly) {
		t.Fatalf("want explicit-only routes=%v, got %v", wantExplicitOnly, routes)
	}
}
