package gateway

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

// TestP0Counterexample_SaveRulesProfileDropsMITMRoutingWhileSyncStaysTrue locks
// the first legacy overwrite defect documented in docs/specs/2026-12-28-sqlite-config.md:
// saving the simple rules profile replaces the entire top-level routing { ... } block,
// silently wiping # BEGIN LRK-MITM ROUTING while leaving # BEGIN LRK-MITM DNS intact,
// which tricks legacy inspectDAESyncStatus into still reporting Synced=true.
func TestP0Counterexample_SaveRulesProfileDropsMITMRoutingWhileSyncStaysTrue(t *testing.T) {
	origCfg := daeSourcesConfigPath
	origJSON := daeRulesJSONPath
	origLegacy := daeSourcesLegacyRulesCheck
	origSubLegacy := daeSourcesLegacyCheck
	origBin := daeSourcesResolveBin
	origVal := daeSourcesValidate
	origActive := daeSourcesIsActive
	origReload := daeSourcesReload
	origChown := daeSourcesChown
	origFetch := daeRuleSetFetcherFn
	t.Cleanup(func() {
		daeSourcesConfigPath = origCfg
		daeRulesJSONPath = origJSON
		daeSourcesLegacyRulesCheck = origLegacy
		daeSourcesLegacyCheck = origSubLegacy
		daeSourcesResolveBin = origBin
		daeSourcesValidate = origVal
		daeSourcesIsActive = origActive
		daeSourcesReload = origReload
		daeSourcesChown = origChown
		daeRuleSetFetcherFn = origFetch
	})

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.dae")
	jsonPath := filepath.Join(tmp, "dae-rules.json")
	daeSourcesConfigPath = func() string { return cfgPath }
	daeRulesJSONPath = jsonPath
	daeSourcesLegacyRulesCheck = func() bool { return false }
	daeSourcesLegacyCheck = func() bool { return false }
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesValidate = func(_, _ string) (string, error) { return "", nil }
	daeSourcesIsActive = func() bool { return false }
	daeSourcesReload = func() (string, error) { return "", nil }
	daeSourcesChown = func(string) {}
	daeRuleSetFetcherFn = func(string) (string, error) { return "", nil }

	baseDAE := `global {
  lan_interface: br-lan
}
node {
  main: 'vless://11111111-2222-3333-4444-555555555555@node.example.test:443#n'
}
dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    cn: 'udp://223.5.5.5:53'
  }
  routing {
    request {
      fallback: cn
    }
  }
}
group {
  proxy {
    filter: name(main)
    policy: min_moving_avg
  }
}
routing {
  dip(127.0.0.1) -> direct
  fallback: direct
}
`
	exp := &daeExportJSON{
		NodeName:        "mitm_local",
		NodeURL:         "socks5://127.0.0.1:8888",
		AllowedClients:  []string{"192.168.2.10/32"},
		DNSRoutingLines: []string{"qname(full: ads.example.test) -> reject"},
		RoutingLines:    []string{"sip(192.168.2.10/32) && domain(full: api.example.test) -> mitm_local"},
		HasLANClients:   true,
	}
	syncedDAE, err := patchCustomDAEConfig(baseDAE, exp)
	if err != nil {
		t.Fatalf("patchCustomDAEConfig: %v", err)
	}
	if !strings.Contains(syncedDAE, mitmBlockRoutingStart) || !strings.Contains(syncedDAE, mitmBlockDNSStart) {
		t.Fatalf("expected both MITM routing and DNS markers before save_rules_profile:\n%s", syncedDAE)
	}
	if err := os.WriteFile(cfgPath, []byte(syncedDAE), 0640); err != nil {
		t.Fatal(err)
	}

	_, err = handleDAESourceOp(request{
		DAESourceOp: "save_rules_profile",
		DAERulesProfile: &DAERulesProfile{
			Rules:    []string{"DOMAIN-SUFFIX,example.test,proxy"},
			RuleSets: []string{},
			Fallback: "direct",
		},
	})
	if err != nil {
		t.Fatalf("save_rules_profile: %v", err)
	}

	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	// Counterexample proof: routing MITM block was wiped while DNS MITM block survived.
	if strings.Contains(after, mitmBlockRoutingStart) {
		t.Fatalf("legacy baseline expected MITM routing block to be overwritten by replaceDAERoutingBlock, got:\n%s", after)
	}
	if !strings.Contains(after, mitmBlockDNSStart) {
		t.Fatalf("expected MITM DNS block to remain intact:\n%s", after)
	}
	// Legacy inspectDAESyncStatus checks (routingStart || dnsStart), so it falsely claims synced=true.
	legacyReportedSynced := strings.Contains(after, mitmBlockRoutingStart) || strings.Contains(after, mitmBlockDNSStart)
	if !legacyReportedSynced {
		t.Fatal("expected legacy sync heuristic to still report synced=true despite missing HTTPS MITM routing")
	}
}

// TestP0Counterexample_SaveAdvancedRoutingLeavesStaleJSONProfile locks the second
// legacy split-brain defect: saving advanced routing B updates config.dae without
// updating dae-rules.json (profile A), so buildDAESourcesResponse still returns stale A.
func TestP0Counterexample_SaveAdvancedRoutingLeavesStaleJSONProfile(t *testing.T) {
	origCfg := daeSourcesConfigPath
	origJSON := daeRulesJSONPath
	origLegacy := daeSourcesLegacyRulesCheck
	origSubLegacy := daeSourcesLegacyCheck
	origBin := daeSourcesResolveBin
	origVal := daeSourcesValidate
	origActive := daeSourcesIsActive
	origReload := daeSourcesReload
	origChown := daeSourcesChown
	origFetch := daeRuleSetFetcherFn
	t.Cleanup(func() {
		daeSourcesConfigPath = origCfg
		daeRulesJSONPath = origJSON
		daeSourcesLegacyRulesCheck = origLegacy
		daeSourcesLegacyCheck = origSubLegacy
		daeSourcesResolveBin = origBin
		daeSourcesValidate = origVal
		daeSourcesIsActive = origActive
		daeSourcesReload = origReload
		daeSourcesChown = origChown
		daeRuleSetFetcherFn = origFetch
	})

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.dae")
	jsonPath := filepath.Join(tmp, "dae-rules.json")
	daeSourcesConfigPath = func() string { return cfgPath }
	daeRulesJSONPath = jsonPath
	daeSourcesLegacyRulesCheck = func() bool { return false }
	daeSourcesLegacyCheck = func() bool { return false }
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesValidate = func(_, _ string) (string, error) { return "", nil }
	daeSourcesIsActive = func() bool { return false }
	daeSourcesReload = func() (string, error) { return "", nil }
	daeSourcesChown = func(string) {}
	daeRuleSetFetcherFn = func(string) (string, error) { return "", nil }

	initial := "global {\n  lan_interface: br-lan\n}\nrouting {\n  dip(127.0.0.1) -> direct\n  fallback: direct\n}\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}

	// Step 1: Save simple profile A.
	if _, err := handleDAESourceOp(request{
		DAESourceOp: "save_rules_profile",
		DAERulesProfile: &DAERulesProfile{
			Rules:    []string{"DOMAIN-SUFFIX,profile-a.example.test,proxy"},
			RuleSets: []string{},
			Fallback: "direct",
		},
	}); err != nil {
		t.Fatalf("save_rules_profile A: %v", err)
	}

	// Step 2: Save advanced routing B.
	rawRes, err := handleDAESourceOp(request{
		DAESourceOp:    "save_routing",
		DAERoutingBody: "domain(suffix: profile-b.example.test) -> proxy\nfallback: proxy",
	})
	if err != nil {
		t.Fatalf("save_routing B: %v", err)
	}
	resp := rawRes.(*daeSourcesResponse)
	if !strings.Contains(resp.RoutingBody, "profile-b.example.test") {
		t.Fatalf("expected advanced routing body B, got:\n%s", resp.RoutingBody)
	}
	// Counterexample proof: RulesProfile still reads stale JSON A instead of B.
	if resp.RulesProfile == nil || len(resp.RulesProfile.Rules) != 1 || resp.RulesProfile.Rules[0] != "DOMAIN-SUFFIX,profile-a.example.test,proxy" {
		t.Fatalf("expected legacy stale profile A to remain in RulesProfile, got %+v", resp.RulesProfile)
	}
}

// TestP0StartupBaseline_LegacyDecodeTamperAndReadOnlyPending verifies the
// baseline startup/nettxn invariants before introducing SQLite.
func TestP0StartupBaseline_LegacyDecodeTamperAndReadOnlyPending(t *testing.T) {
	origStore := store
	origMatches := sysMatches
	t.Cleanup(func() {
		store = origStore
		sysMatches = origMatches
	})

	sysMatches = func(router.Config) error { return nil }

	tmp := t.TempDir()
	netplanDir := filepath.Join(tmp, "netplan")
	stateDir := filepath.Join(tmp, "state-missing")
	if err := os.MkdirAll(netplanDir, 0755); err != nil {
		t.Fatal(err)
	}
	store = nettxn.Store{Netplan: netplanDir, State: stateDir}

	// Read-only PendingInfo must NOT create missing state dir.
	pend, err := store.PendingInfo()
	if err != nil {
		t.Fatalf("PendingInfo on missing state dir: %v", err)
	}
	if pend.Active {
		t.Fatalf("expected inactive pending status, got %+v", pend)
	}
	if _, statErr := os.Stat(stateDir); !os.IsNotExist(statErr) {
		t.Fatalf("PendingInfo must not create state dir, stat err=%v", statErr)
	}

	// Baseline encode/decode round-trip and external edit rejection.
	plan := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.50",
				DHCPEnd:     "192.168.2.200",
				Management:  []router.Service{{Protocol: "tcp", Port: 22}},
			},
			ExpectedMAC: map[string]string{
				"eth0": "02:00:00:00:00:01",
				"eth1": "02:00:00:00:00:02",
			},
		},
	}
	inv := router.Inventory{
		Interfaces: []router.Interface{
			{Name: "eth0", MAC: "02:00:00:00:00:01", Ownership: "managed"},
			{Name: "eth1", MAC: "02:00:00:00:00:02", Ownership: "managed"},
		},
	}
	encoded, err := encode(plan, inv)
	if err != nil {
		t.Fatalf("encode baseline plan: %v", err)
	}
	decoded, err := decode(encoded)
	if err != nil {
		t.Fatalf("decode baseline plan: %v", err)
	}
	if decoded.Config.LAN.AddressCIDR != plan.Config.LAN.AddressCIDR {
		t.Fatalf("decoded LAN CIDR = %q, want %q", decoded.Config.LAN.AddressCIDR, plan.Config.LAN.AddressCIDR)
	}
	tampered := nettxn.File{Mode: encoded.Mode, Data: append(bytes.Clone(encoded.Data), []byte("# external edit\n")...)}
	if _, err := decode(tampered); err != nettxn.ErrConflict {
		t.Fatalf("expected ErrConflict for tampered netplan, got %v", err)
	}
}
