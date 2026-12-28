package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/nettxn"
)

// TestP5Closure_ManagedModeEliminatesBothP0Counterexamples verifies that once
// switched to sqlite_managed mode:
// 1. Saving rules repeatedly, disabling MITM, re-enabling MITM, and rebuilding
//    never drops or duplicates MITM routing/DNS rules.
// 2. Raw routing full-text overwrite is rejected with an explicit conflict,
//    eliminating config.dae vs dae-rules.json split-brain.
// 3. Managed mode never writes legacy dae-rules.json or reverse-parses /etc/dae/config.dae.
func TestP5Closure_ManagedModeEliminatesBothP0Counterexamples(t *testing.T) {
	origDB := configDBPath
	origRT := runtimeArtifactsDir
	origStore := store
	origCfg := daeSourcesConfigPath
	origJSON := daeRulesJSONPath
	origBin := daeSourcesResolveBin
	origActive := daeSourcesIsActive
	origChown := daeSourcesChown
	origHome := sysHomeDNSOK
	t.Cleanup(func() {
		configDBPath = origDB
		runtimeArtifactsDir = origRT
		store = origStore
		daeSourcesConfigPath = origCfg
		daeRulesJSONPath = origJSON
		daeSourcesResolveBin = origBin
		daeSourcesIsActive = origActive
		daeSourcesChown = origChown
		sysHomeDNSOK = origHome
	})

	st, dbPath, rtDir, rev := setupManagedSQLiteFixture(t)
	tmp := t.TempDir()
	legacyDAE := filepath.Join(tmp, "legacy-config.dae")
	legacyJSON := filepath.Join(tmp, "legacy-dae-rules.json")
	if err := os.WriteFile(legacyDAE, []byte("# legacy file must remain untouched\n"), 0640); err != nil {
		t.Fatal(err)
	}

	configDBPath = dbPath
	runtimeArtifactsDir = rtDir
	store = nettxn.Store{Netplan: filepath.Join(tmp, "netplan"), State: filepath.Join(tmp, "state")}
	daeSourcesConfigPath = func() string { return legacyDAE }
	daeRulesJSONPath = legacyJSON
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesIsActive = func() bool { return true }
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	// Add a MITM module with DNS reject + exact MITM hostname.
	ctx := context.Background()
	_, _, err := st.UpsertMITMModule(ctx, rev, "test", configdb.MITMModule{
		Filename: "adblock.sgmodule",
		Position: 10,
		Enabled:  true,
		Content:  "[Rule]\nDOMAIN,ads.example.test,REJECT\n[MITM]\nhostname = %APPEND% api.example.test\n",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Save rules profile twice — MITM routing and DNS rules must survive with ZERO loss and ZERO duplication!
	for i := 0; i < 2; i++ {
		_, err := handleDAESourceOp(request{
			DAESourceOp: "save_rules_profile",
			DAERulesProfile: &DAERulesProfile{
				Rules:    []string{"DOMAIN-SUFFIX,openai.com,proxy", "DOMAIN,ads.example.test,reject"},
				RuleSets: []string{},
				Fallback: "direct",
			},
		})
		if err != nil {
			t.Fatalf("save_rules_profile iter %d: %v", i, err)
		}
	}

	genDAE, err := os.ReadFile(filepath.Join(rtDir, "config.dae"))
	if err != nil {
		t.Fatalf("expected runtime config.dae generated: %v", err)
	}
	daeText := string(genDAE)
	if strings.Count(daeText, "-> mitm_local") != 1 {
		t.Fatalf("expected exactly 1 MITM routing rule (no drop, no duplicate), got:\n%s", daeText)
	}
	if strings.Count(daeText, "qname(full: ads.example.test) -> reject") != 1 {
		t.Fatalf("expected exactly 1 MITM DNS rule, got:\n%s", daeText)
	}
	if !strings.Contains(daeText, "domain(suffix: openai.com) -> proxy") {
		t.Fatalf("saved manual rule missing:\n%s", daeText)
	}

	// Legacy files must NOT have been written or mutated in managed mode!
	if _, err := os.Stat(legacyJSON); !os.IsNotExist(err) {
		t.Fatalf("managed mode must not write legacy dae-rules.json, stat err=%v", err)
	}
	legacyRaw, _ := os.ReadFile(legacyDAE)
	if string(legacyRaw) != "# legacy file must remain untouched\n" {
		t.Fatalf("managed mode mutated legacy config.dae:\n%s", legacyRaw)
	}

	// Raw full-text routing overwrite must be rejected!
	if _, err := handleDAESourceOp(request{
		DAESourceOp:    "save_routing",
		DAERoutingBody: "fallback: direct",
	}); err == nil {
		t.Fatal("expected save_routing rejected in sqlite_managed mode")
	}

	// Disabling MITM removes MITM rules cleanly; re-enabling + rebuilding restores them exactly once!
	if _, err := syncDAEMITMWithPaths(defaultMITMPaths(), legacyDAE, false); err != nil {
		t.Fatalf("sync disable: %v", err)
	}
	disabledDAE, _ := os.ReadFile(filepath.Join(rtDir, "config.dae"))
	if strings.Contains(string(disabledDAE), "mitm_local") || strings.Contains(string(disabledDAE), "qname(full: ads.example.test) -> reject") {
		t.Fatalf("expected MITM rules removed when disabled:\n%s", disabledDAE)
	}
	stSync := inspectDAESyncStatus(defaultMITMPaths(), defaultMITMConfig(defaultMITMPaths()))
	if stSync.Synced {
		t.Fatalf("expected Synced=false when MITM disabled, got %+v", stSync)
	}

	if _, err := syncDAEMITMWithPaths(defaultMITMPaths(), legacyDAE, true); err != nil {
		t.Fatalf("sync re-enable: %v", err)
	}
	if err := rebuildRuntimeArtifacts(ctx); err != nil {
		t.Fatalf("rebuild after restart: %v", err)
	}
	rebuiltDAE, _ := os.ReadFile(filepath.Join(rtDir, "config.dae"))
	if strings.Count(string(rebuiltDAE), "-> mitm_local") != 1 {
		t.Fatalf("expected exactly 1 MITM routing rule after re-enable+rebuild:\n%s", rebuiltDAE)
	}
	stSyncOn := inspectDAESyncStatus(defaultMITMPaths(), defaultMITMConfig(defaultMITMPaths()))
	if !stSyncOn.Synced || stSyncOn.Mode != "sqlite_managed" {
		t.Fatalf("expected Synced=true in sqlite_managed mode, got %+v", stSyncOn)
	}

	// External DAE mode must be strictly read-only!
	if err := st.SetActiveMode(ctx, "external_dae"); err != nil {
		t.Fatal(err)
	}
	extResp, err := buildDAESourcesResponse("")
	if err != nil {
		t.Fatal(err)
	}
	if extResp.Editable || extResp.RoutingEditable {
		t.Fatalf("external_dae mode must be read-only: %+v", extResp)
	}
	if _, err := handleDAESourceOp(request{DAESourceOp: "add", DAESourceKind: "node", DAESourceName: "n1", DAESourceURL: "socks5://1.2.3.4:1080"}); err == nil {
		t.Fatal("expected external_dae write to be rejected")
	}
}
