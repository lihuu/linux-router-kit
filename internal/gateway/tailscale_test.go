package gateway

import (
	"slices"
	"testing"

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
		"AdvertiseRoutes": ["192.168.2.0/24", "192.168.50.0/24", "0.0.0.0/0", "::/0"]
	}`)
	var st tailscaleStatus
	parseTailscaleStatusJSON(statusRaw, prefsRaw, &st)
	if st.BackendState != "NeedsLogin" || st.AuthURL != "https://login.tailscale.com/a/abc123" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.DNSName != "router-node.example.ts.net" || st.Relay != "example" || !st.Online {
		t.Fatalf("unexpected self info: %+v", st)
	}
	if !st.ExitNode || !slices.Equal(st.AdvertiseRoutes, []string{"192.168.2.0/24", "192.168.50.0/24"}) {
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
