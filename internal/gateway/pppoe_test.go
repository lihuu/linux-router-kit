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

func TestRemovePPPSecretsBlockCheckedAndSafeCleanup(t *testing.T) {
	t.Run("untouched file without markers is byte-identical", func(t *testing.T) {
		orig := "# custom\r\nalice * \"pw1\" *\r\n\r\n"
		cleaned, changed, err := removePPPSecretsBlockChecked(orig)
		if err != nil || changed || cleaned != orig {
			t.Fatalf("got (%q, %v, %v), want (%q, false, nil)", cleaned, changed, err, orig)
		}
		noTrail := "bob * \"pw2\" *"
		cleaned2, changed2, err2 := removePPPSecretsBlockChecked(noTrail)
		if err2 != nil || changed2 || cleaned2 != noTrail {
			t.Fatalf("got (%q, %v, %v), want (%q, false, nil)", cleaned2, changed2, err2, noTrail)
		}
	})

	t.Run("removes valid block and preserves surrounding third-party lines", func(t *testing.T) {
		orig := "top * \"t\" *\r\n" +
			pppoeSecretBegin + "\n" +
			"\"u\" lrk-wan \"p\" *\n" +
			pppoeSecretEnd + "\n" +
			"bottom * \"b\" *\r\n"
		want := "top * \"t\" *\r\nbottom * \"b\" *\r\n"
		cleaned, changed, err := removePPPSecretsBlockChecked(orig)
		if err != nil || !changed || cleaned != want {
			t.Fatalf("got (%q, %v, %v), want (%q, true, nil)", cleaned, changed, err, want)
		}
		// Repeated cleanup is a no-op.
		cleaned2, changed2, err2 := removePPPSecretsBlockChecked(cleaned)
		if err2 != nil || changed2 || cleaned2 != want {
			t.Fatalf("repeat got (%q, %v, %v), want (%q, false, nil)", cleaned2, changed2, err2, want)
		}
	})

	t.Run("malformed markers return errors without stripping entries", func(t *testing.T) {
		cases := map[string]string{
			"orphan end": "keep * \"pw\" *\n" + pppoeSecretEnd + "\n",
			"unclosed begin": pppoeSecretBegin + "\nkeep * \"pw\" *\n",
			"nested begin": pppoeSecretBegin + "\n" + pppoeSecretBegin + "\nkeep * \"pw\" *\n" + pppoeSecretEnd + "\n",
		}
		for name, content := range cases {
			cleaned, changed, err := removePPPSecretsBlockChecked(content)
			if err == nil || changed || cleaned != content {
				t.Errorf("%s: got (%q, %v, %v), want unchanged content with error", name, cleaned, changed, err)
			}
			if _, merr := mergePPPSecretsBlockChecked(content, "u", "p"); merr == nil {
				t.Errorf("%s: mergePPPSecretsBlockChecked expected error", name)
			}
		}
	})

	t.Run("cleanupPPPoEFiles skips rewrite when unchanged and leaves malformed file untouched", func(t *testing.T) {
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
		pppoeSecretFile = filepath.Join(tmp, "pppoe.secret")
		pppoePeerFile = filepath.Join(tmp, "peer")
		pppoePAPSecretsFile = filepath.Join(tmp, "pap-secrets")
		pppoeCHAPSecretsFile = filepath.Join(tmp, "chap-secrets")
		pppoeWaitOnlineDropIn = filepath.Join(tmp, "wait.conf")

		untouched := "thirdparty * \"keep\" *\r\n"
		malformed := pppoeSecretBegin + "\nthirdparty * \"keep\" *\n"
		if err := os.WriteFile(pppoePAPSecretsFile, []byte(untouched), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pppoeCHAPSecretsFile, []byte(malformed), 0600); err != nil {
			t.Fatal(err)
		}
		if err := cleanupPPPoEFiles(); err == nil {
			t.Fatal("expected cleanupPPPoEFiles to return error on malformed chap-secrets")
		}
		gotPAP, _ := os.ReadFile(pppoePAPSecretsFile)
		if string(gotPAP) != untouched {
			t.Fatalf("untouched pap-secrets modified: got %q, want %q", string(gotPAP), untouched)
		}
		gotCHAP, _ := os.ReadFile(pppoeCHAPSecretsFile)
		if string(gotCHAP) != malformed {
			t.Fatalf("malformed chap-secrets modified: got %q, want %q", string(gotCHAP), malformed)
		}
	})
}
