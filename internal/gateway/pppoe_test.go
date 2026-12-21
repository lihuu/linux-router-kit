package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/router"
)

func TestPPPoEPeerRender(t *testing.T) {
	c := router.Config{
		WAN: router.WAN{
			Interface: "enp1s0",
			Mode:      "pppoe",
			PPPoE:     &router.PPPoEConfig{Username: "broadband@isp", MTU: 1480},
		},
		LAN: router.LAN{
			Interfaces:  []string{"enp2s0"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
	}
	peer := renderPPPoEPeer(c)
	for _, want := range []string{
		"plugin rp-pppoe.so",
		"nic-enp1s0",
		"unit 0",
		"ifname ppp-wan",
		`user "broadband@isp"`,
		"remotename lrk-wan",
		"ipparam linux-router-kit",
		"mtu 1480",
		"mru 1480",
		"usepeerdns",
		"noipv6",
		"defaultroute",
		"replacedefaultroute",
		"nodetach",
		"persist",
	} {
		if !strings.Contains(peer, want) {
			t.Fatalf("missing %q in peer config:\n%s", want, peer)
		}
	}
	if strings.Contains(peer, "+ipv6") || strings.Contains(peer, "ipv6cp-accept-local") {
		t.Fatalf("unexpected IPv6CP lines in IPv4-only peer config:\n%s", peer)
	}
}

func TestPPPoEPeerRenderDualStackIPv6(t *testing.T) {
	base := router.Config{
		WAN: router.WAN{
			Interface: "enp1s0",
			Mode:      "pppoe",
			PPPoE:     &router.PPPoEConfig{Username: "broadband@isp", MTU: 1492},
		},
		LAN: router.LAN{
			Interfaces:  []string{"enp2s0"},
			AddressCIDR: "192.168.2.1/24",
			DHCPStart:   "192.168.2.100",
			DHCPEnd:     "192.168.2.199",
		},
	}

	t.Run("ipv6 enabled auto", func(t *testing.T) {
		c := base
		c.IPv6 = &router.IPv6Config{
			Enabled: true,
			WAN:     router.IPv6WAN{Mode: "auto"},
			LAN:     router.IPv6LAN{Mode: "slaac"},
		}
		peer := renderPPPoEPeer(c)
		for _, want := range []string{
			"+ipv6",
			"ipv6cp-accept-local",
			"ipv6cp-accept-remote",
		} {
			if !strings.Contains(peer, want) {
				t.Fatalf("missing %q in dual-stack peer config:\n%s", want, peer)
			}
		}
		if strings.Contains(peer, "noipv6") {
			t.Fatalf("did not expect noipv6 in dual-stack peer config:\n%s", peer)
		}
	})

	t.Run("ipv6 disabled keeps noipv6", func(t *testing.T) {
		c := base
		c.IPv6 = &router.IPv6Config{
			Enabled: false,
			WAN:     router.IPv6WAN{Mode: "auto"},
			LAN:     router.IPv6LAN{Mode: "slaac"},
		}
		peer := renderPPPoEPeer(c)
		if !strings.Contains(peer, "noipv6") || strings.Contains(peer, "+ipv6") {
			t.Fatalf("expected noipv6 when ipv6.enabled=false:\n%s", peer)
		}
	})

	t.Run("ipv6 wan disabled keeps noipv6", func(t *testing.T) {
		c := base
		c.IPv6 = &router.IPv6Config{
			Enabled: true,
			WAN:     router.IPv6WAN{Mode: "disabled"},
			LAN:     router.IPv6LAN{Mode: "slaac"},
		}
		peer := renderPPPoEPeer(c)
		if !strings.Contains(peer, "noipv6") || strings.Contains(peer, "+ipv6") {
			t.Fatalf("expected noipv6 when ipv6.wan.mode=disabled:\n%s", peer)
		}
	})
}

func TestPPPoESecretStorageAndEscaping(t *testing.T) {
	origSecret := pppoeSecretFile
	origPeer := pppoePeerFile
	origPAP := pppoePAPSecretsFile
	origCHAP := pppoeCHAPSecretsFile
	origWaitOnline := pppoeWaitOnlineDropIn
	t.Cleanup(func() {
		pppoeSecretFile = origSecret
		pppoePeerFile = origPeer
		pppoePAPSecretsFile = origPAP
		pppoeCHAPSecretsFile = origCHAP
		pppoeWaitOnlineDropIn = origWaitOnline
	})

	tmp := t.TempDir()
	pppoeSecretFile = filepath.Join(tmp, "etc", "linux-router-kit", "pppoe.secret")
	pppoePeerFile = filepath.Join(tmp, "etc", "ppp", "peers", "linux-router-kit")
	pppoePAPSecretsFile = filepath.Join(tmp, "etc", "ppp", "pap-secrets")
	pppoeCHAPSecretsFile = filepath.Join(tmp, "etc", "ppp", "chap-secrets")
	pppoeWaitOnlineDropIn = filepath.Join(tmp, "etc", "systemd", "system", "systemd-networkd-wait-online.service.d", "90-linux-router-kit.conf")

	for _, bad := range []string{"", "pw\nline2", "pw\x00null", strings.Repeat("a", 129)} {
		if err := savePPPoESecret(bad); err == nil {
			t.Fatalf("expected invalid password %q to be rejected", bad)
		}
	}

	pw := `p@ss"w\ord 123#`
	if err := savePPPoESecret(pw); err != nil {
		t.Fatalf("savePPPoESecret failed: %v", err)
	}
	info, err := os.Stat(pppoeSecretFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 perms, got %o", info.Mode().Perm())
	}
	got, err := readPPPoESecret()
	if err != nil || got != pw {
		t.Fatalf("readPPPoESecret got (%q, %v), want %q", got, err, pw)
	}

	if err := os.MkdirAll(filepath.Dir(pppoePAPSecretsFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pppoePAPSecretsFile, []byte("# existing\nother * \"keep\" *\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := router.Config{
		WAN: router.WAN{
			Interface: "eth0",
			Mode:      "pppoe",
			PPPoE:     &router.PPPoEConfig{Username: "user@isp"},
		},
		LAN: router.LAN{
			Interfaces: []string{"eth1", "eth2"},
		},
	}
	if err := syncPPPoEFiles(cfg); err != nil {
		t.Fatalf("syncPPPoEFiles failed: %v", err)
	}
	dropIn, err := os.ReadFile(pppoeWaitOnlineDropIn)
	if err != nil || !strings.Contains(string(dropIn), "-i br-lan:routable") {
		t.Fatalf("expected wait-online drop-in for br-lan, got (%q, %v)", string(dropIn), err)
	}

	papBytes, err := os.ReadFile(pppoePAPSecretsFile)
	if err != nil {
		t.Fatal(err)
	}
	pap := string(papBytes)
	if !strings.Contains(pap, `other * "keep" *`) {
		t.Fatalf("unrelated pap-secrets line lost:\n%s", pap)
	}
	if !strings.Contains(pap, `"user@isp" lrk-wan "p@ss\"w\\ord 123#" *`) {
		t.Fatalf("missing escaped secret line:\n%s", pap)
	}

	// Idempotent re-sync must not duplicate block.
	if err := syncPPPoEFiles(cfg); err != nil {
		t.Fatal(err)
	}
	papBytes2, _ := os.ReadFile(pppoePAPSecretsFile)
	if strings.Count(string(papBytes2), pppoeSecretBegin) != 1 {
		t.Fatalf("expected single managed block after re-sync:\n%s", string(papBytes2))
	}

	if err := cleanupPPPoEFiles(); err != nil {
		t.Fatalf("cleanupPPPoEFiles failed: %v", err)
	}
	papAfter, _ := os.ReadFile(pppoePAPSecretsFile)
	if strings.Contains(string(papAfter), "lrk-wan") || !strings.Contains(string(papAfter), `other * "keep" *`) {
		t.Fatalf("cleanup did not preserve unrelated line or remove lrk-wan:\n%s", string(papAfter))
	}
	if _, err := os.Stat(pppoePeerFile); !os.IsNotExist(err) {
		t.Fatalf("expected peer file removed on cleanup, got err=%v", err)
	}
	if _, err := os.Stat(pppoeWaitOnlineDropIn); !os.IsNotExist(err) {
		t.Fatalf("expected wait-online drop-in removed on cleanup, got err=%v", err)
	}
}

func TestDiagnosePPPoE(t *testing.T) {
	cases := []struct {
		name     string
		st       pppoeStatus
		wantCode string
	}{
		{"disabled", pppoeStatus{Enabled: false}, "disabled"},
		{"no secret", pppoeStatus{Enabled: true, SecretConfigured: false}, "no_secret"},
		{"connected", pppoeStatus{Enabled: true, SecretConfigured: true, UnitActive: true, LocalIP: "203.0.113.10"}, "connected"},
		{"auth failed", pppoeStatus{Enabled: true, SecretConfigured: true, UnitActive: true, Logs: "pppd[1]: CHAP authentication failed"}, "auth_failed"},
		{"no pado", pppoeStatus{Enabled: true, SecretConfigured: true, UnitActive: true, Logs: "pppd[1]: Timeout waiting for PADO packets"}, "no_pado"},
		{"reconnecting", pppoeStatus{Enabled: true, SecretConfigured: true, UnitActive: true, Logs: "pppd[1]: Connection terminated.\npppd[1]: Modem hangup"}, "reconnecting"},
		{"dialing", pppoeStatus{Enabled: true, SecretConfigured: true, UnitActive: true, Logs: "pppd[1]: Plugin rp-pppoe.so loaded."}, "dialing"},
		{"stopped", pppoeStatus{Enabled: true, SecretConfigured: true, UnitActive: false}, "stopped"},
	}
	for _, tc := range cases {
		code, text := diagnosePPPoE(tc.st)
		if code != tc.wantCode || text == "" {
			t.Errorf("%s: got (%q, %q), want code %q", tc.name, code, text, tc.wantCode)
		}
	}
}

func TestPPPoEDraftSaveAndRead(t *testing.T) {
	origDraft := pppoeDraftFile
	t.Cleanup(func() { pppoeDraftFile = origDraft })
	pppoeDraftFile = filepath.Join(t.TempDir(), "pppoe.draft.json")

	if err := savePPPoEDraft("", 1492); err == nil {
		t.Fatal("expected error for empty username")
	}
	if err := savePPPoEDraft("bad user", 1492); err == nil {
		t.Fatal("expected error for whitespace username")
	}
	if err := savePPPoEDraft("user@isp", 500); err == nil {
		t.Fatal("expected error for MTU below 576")
	}
	if err := savePPPoEDraft("user@isp", 1480); err != nil {
		t.Fatalf("savePPPoEDraft failed: %v", err)
	}
	got := readPPPoEDraft()
	if got.Username != "user@isp" || got.MTU != 1480 {
		t.Fatalf("unexpected draft: %+v", got)
	}
}
