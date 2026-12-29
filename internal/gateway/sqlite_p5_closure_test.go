package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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
	origVal := daeSourcesValidate
	origReload := daeSourcesReload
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
		daeSourcesValidate = origVal
		daeSourcesReload = origReload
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
	daeSourcesValidate = func(_, _ string) (string, error) { return "", nil }
	daeSourcesReload = func() (string, error) { return "", nil }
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
				Rules:    []string{"DOMAIN-SUFFIX,openai.com,proxy", "DOMAIN,ads.example.test,block"},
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

func TestReviewFixes_RuntimeDirPermsUnderStrictUmaskAndStaleCleanup(t *testing.T) {
	origChown := daeSourcesChown
	origHome := sysHomeDNSOK
	t.Cleanup(func() {
		daeSourcesChown = origChown
		sysHomeDNSOK = origHome
	})
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	st, dbPath, rtDir, rev := setupManagedSQLiteFixture(t)
	ctx := context.Background()
	sid, rev, err := st.UpsertMITMScript(ctx, rev, "test", configdb.MITMScript{
		Filename: "scripts/shared.js", Content: "$done({});\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rev, err = st.UpsertMITMModule(ctx, rev, "test", configdb.MITMModule{
		Filename: "demo.sgmodule", Position: 10, Enabled: true,
		Content: "[Script]\ns = type=http-response,pattern=^https://a$,script-path=scripts/shared.js\n",
	}, []int64{sid})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate router-kit startup UMask(0027): runtime dirs must STILL be 0755 so User=lrk-mitm can traverse!
	oldMask := syscall.Umask(0027)
	t.Cleanup(func() { syscall.Umask(oldMask) })

	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{RuntimeDir: rtDir, DBPath: dbPath}); err != nil {
		t.Fatalf("rebuild under umask 0027: %v", err)
	}
	for _, rel := range []string{"", "mitm", "mitm/modules", "mitm/modules/scripts"} {
		p := filepath.Join(rtDir, rel)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Mode().Perm() != 0755 {
			t.Fatalf("dir %s mode = %04o, want 0755", p, info.Mode().Perm())
		}
	}
	if _, err := os.Stat(filepath.Join(rtDir, ".sqlite-managed")); err != nil {
		t.Fatalf("expected .sqlite-managed marker: %v", err)
	}
	// Finding B: unit writer must produce 0644 even under UMask(0027).
	unitPath := filepath.Join(t.TempDir(), "test.service")
	if err := writeWorldReadableUnit(unitPath, "[Unit]\nDescription=test\n"); err != nil {
		t.Fatalf("writeWorldReadableUnit: %v", err)
	}
	if stUnit, err := os.Stat(unitPath); err != nil || stUnit.Mode().Perm() != 0644 {
		t.Fatalf("unit mode = %04o (err=%v), want 0644", stUnit.Mode().Perm(), err)
	}

	// Finding #2: switching DAE to external and disabling MITM must remove stale runtime files!
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.DAE.Mode = "external"
	snap.DAE.CustomPath = "/etc/dae/config.dae"
	rev, err = st.SaveDAEConfig(ctx, rev, "test", snap.DAE)
	if err != nil {
		t.Fatal(err)
	}
	snap.MITM.ServiceEnabled = false
	if _, err := st.SaveMITMConfig(ctx, rev, "test", snap.MITM); err != nil {
		t.Fatal(err)
	}
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{RuntimeDir: rtDir, DBPath: dbPath}); err != nil {
		t.Fatalf("rebuild after external/disable: %v", err)
	}
	for _, stale := range []string{"config.dae", "dae.env", "mitm.toml", "mitm"} {
		if _, err := os.Stat(filepath.Join(rtDir, stale)); !os.IsNotExist(err) {
			t.Fatalf("expected stale artifact %s removed, stat err=%v", stale, err)
		}
	}
}

func TestReviewFixes_PendingGuardExternalDAEBlockAndAutoScriptLink(t *testing.T) {
	origDB := configDBPath
	origRT := runtimeArtifactsDir
	origStore := store
	origBin := daeSourcesResolveBin
	origVal := daeSourcesValidate
	origReload := daeSourcesReload
	origActive := daeSourcesIsActive
	origChown := daeSourcesChown
	origHome := sysHomeDNSOK
	t.Cleanup(func() {
		configDBPath = origDB
		runtimeArtifactsDir = origRT
		store = origStore
		daeSourcesResolveBin = origBin
		daeSourcesValidate = origVal
		daeSourcesReload = origReload
		daeSourcesIsActive = origActive
		daeSourcesChown = origChown
		sysHomeDNSOK = origHome
	})

	st, dbPath, rtDir, rev := setupManagedSQLiteFixture(t)
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	netplanDir := filepath.Join(tmp, "netplan")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(netplanDir, 0755); err != nil {
		t.Fatal(err)
	}

	configDBPath = dbPath
	runtimeArtifactsDir = rtDir
	store = nettxn.Store{Netplan: netplanDir, State: stateDir}
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesValidate = func(_, _ string) (string, error) { return "", nil }
	reloads := 0
	daeSourcesReload = func() (string, error) { reloads++; return "", nil }
	daeSourcesIsActive = func() bool { return true }
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	// Finding #5: upsert_module auto-links script-path=scripts/shared.js and rejects missing script!
	if _, err := handleConfigMITMMutate(request{
		ConfigMITMMutate: &configMITMMutateReq{
			Op:             "upsert_module",
			BaseRevision:   rev,
			ModuleFilename: "auto.sgmodule",
			ModuleContent:  "[Script]\ns = type=http-response,pattern=^https://a$,script-path=scripts/missing.js\n",
		},
	}); err == nil {
		t.Fatal("expected upsert_module to reject missing script reference")
	}
	resScr, err := handleConfigMITMMutate(request{
		ConfigMITMMutate: &configMITMMutateReq{
			Op:             "upsert_script",
			BaseRevision:   rev,
			ScriptFilename: "scripts/shared.js",
			ScriptContent:  "$done({});\n",
		},
	})
	if err != nil {
		t.Fatalf("upsert_script: %v", err)
	}
	rev = resScr.(map[string]any)["revision"].(int64)
	resMod, err := handleConfigMITMMutate(request{
		ConfigMITMMutate: &configMITMMutateReq{
			Op:             "upsert_module",
			BaseRevision:   rev,
			ModuleFilename: "auto.sgmodule",
			ModuleContent:  "[Script]\ns = type=http-response,pattern=^https://a$,script-path=scripts/shared.js\n",
		},
	})
	if err != nil {
		t.Fatalf("upsert_module with existing script: %v", err)
	}
	rev = resMod.(map[string]any)["revision"].(int64)
	// Deleting shared.js must now fail due to auto-linked FK RESTRICT!
	if _, err := handleConfigMITMMutate(request{
		ConfigMITMMutate: &configMITMMutateReq{
			Op:             "delete_script",
			BaseRevision:   rev,
			ScriptFilename: "scripts/shared.js",
		},
	}); err == nil {
		t.Fatal("expected delete_script to fail while auto-linked module references it")
	}

	// Finding #4: syncDAEMITMSQLite reloads active DAE!
	if _, err := syncDAEMITMWithPaths(defaultMITMPaths(), "", true); err != nil {
		t.Fatalf("syncDAEMITMWithPaths: %v", err)
	}
	if reloads == 0 {
		t.Fatal("expected syncDAEMITMSQLite to reload active DAE")
	}

	// Finding #3a: syncDAEMITMSQLite must reject mutations during a pending nettxn!
	curSnap := nettxn.Snapshot{nettxn.Managed: {Data: []byte("network:\n  version: 2\n"), Mode: 0600}}
	if err := os.WriteFile(filepath.Join(netplanDir, nettxn.Managed), curSnap[nettxn.Managed].Data, 0600); err != nil {
		t.Fatal(err)
	}
	jBytes, _ := json.Marshal(map[string]any{
		"Original": curSnap,
		"Current":  curSnap,
		"Pending": map[string]any{
			"ID":       "pending-txn-01",
			"Deadline": time.Now().Add(time.Minute),
			"Before":   curSnap,
			"After":    curSnap,
		},
	})
	if err := os.WriteFile(filepath.Join(stateDir, "journal.json"), jBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := syncDAEMITMWithPaths(defaultMITMPaths(), "", false); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("expected syncDAEMITMSQLite blocked by pending txn, got %v", err)
	}
	_ = os.Remove(filepath.Join(stateDir, "journal.json"))

	// Finding #3b: handleConfigDAEMutate must block writes in external_dae mode!
	if err := st.SetActiveMode(context.Background(), "external_dae"); err != nil {
		t.Fatal(err)
	}
	if _, err := handleConfigDAEMutate(request{
		ConfigDAEMutate: &configDAEMutateReq{
			Op:           "set_fallback",
			BaseRevision: rev,
			Fallback:     "proxy",
		},
	}); err == nil {
		t.Fatal("expected handleConfigDAEMutate rejected in external_dae mode")
	}
}

func TestExternalDAEReadOnlyViewIncludesMultiFileNodesAndRules(t *testing.T) {
	origDB := configDBPath
	origBin := daeSourcesResolveBin
	origActive := daeSourcesIsActive
	origLegSub := daeSourcesLegacyCheck
	origLegRules := daeSourcesLegacyRulesCheck
	t.Cleanup(func() {
		configDBPath = origDB
		daeSourcesResolveBin = origBin
		daeSourcesIsActive = origActive
		daeSourcesLegacyCheck = origLegSub
		daeSourcesLegacyRulesCheck = origLegRules
	})

	dir := t.TempDir()
	daeDir := filepath.Join(dir, "dae")
	if err := os.MkdirAll(filepath.Join(daeDir, "nodes.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(daeDir, "rules.d"), 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(daeDir, "config.dae")
	if err := os.WriteFile(cfgPath, []byte(`
include {
    nodes.d/sub.dae
    nodes.d/groups.dae
    rules.d/10-custom.dae
    rules.d/40-reject.dae
    rules.d/99-fallback.dae
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "nodes.d/sub.dae"), []byte(`
subscription {
    my_sub: 'https://sub.example.test/api?token=SYNTHETIC_SECRET_XYZ'
}
node {
    my_node: 'vless://SYNTHETIC_UUID@node.example.test:443'
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "nodes.d/groups.dae"), []byte(`
group {
    proxy {
        filter: subtag(my_sub)
    }
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/10-custom.dae"), []byte(`
routing {
    domain(suffix: custom.example.test) -> direct
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	// Large >8KB reject file to verify bounded preview.
	var big strings.Builder
	big.WriteString("routing {\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&big, "    domain(suffix: ad%04d.example.test) -> block\n", i)
	}
	big.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/40-reject.dae"), []byte(big.String()), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/99-fallback.dae"), []byte(`
routing {
    fallback: proxy
}
`), 0640); err != nil {
		t.Fatal(err)
	}

	st, dbPath, _, rev := setupManagedSQLiteFixture(t)
	ctx := context.Background()
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.DAE.Mode = "external"
	snap.DAE.CustomPath = cfgPath
	snap.DAE.ExternalReason = "custom scripts"
	if _, err := st.SaveDAEConfig(ctx, rev, "test", snap.DAE); err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveMode(ctx, "external_dae"); err != nil {
		t.Fatal(err)
	}

	configDBPath = dbPath
	daeSourcesResolveBin = func() string { return "/usr/local/bin/dae" }
	daeSourcesIsActive = func() bool { return true }
	daeSourcesLegacyCheck = func() bool { return true }
	daeSourcesLegacyRulesCheck = func() bool { return true }

	resp, err := buildDAESourcesResponse("")
	if err != nil {
		t.Fatalf("buildDAESourcesResponse: %v", err)
	}
	if resp.Editable || resp.RoutingEditable {
		t.Fatalf("external_dae must stay read-only: %+v", resp)
	}
	if len(resp.Entries) != 2 {
		t.Fatalf("expected 2 masked entries from included nodes.d, got %+v", resp.Entries)
	}
	for _, e := range resp.Entries {
		if strings.Contains(e.MaskedURL, "SYNTHETIC_SECRET_XYZ") || strings.Contains(e.MaskedURL, "SYNTHETIC_UUID") {
			t.Fatalf("secret leaked in external_dae entry: %+v", e)
		}
		if e.Name == "my_sub" && !e.InProxyGroup {
			t.Fatalf("expected my_sub marked InProxyGroup from nodes.d/groups.dae")
		}
	}
	if !strings.Contains(resp.RoutingBody, "domain(suffix: custom.example.test) -> direct") {
		t.Fatalf("expected rules.d/10-custom.dae in RoutingBody:\n%s", resp.RoutingBody)
	}
	if !strings.Contains(resp.RoutingBody, "大文件仅预览前 25 行") || !strings.Contains(resp.RoutingBody, "fallback: proxy") {
		t.Fatalf("expected truncated 40-reject.dae and 99-fallback.dae in RoutingBody:\n%s", resp.RoutingBody)
	}
	if resp.RulesProfile == nil || resp.RulesProfile.Fallback != "proxy" || len(resp.RulesProfile.Rules) == 0 {
		t.Fatalf("expected RulesProfile derived for read-only simple view: %+v", resp.RulesProfile)
	}
}

func TestRebuildRuntimeArtifacts_StagesRelativeFileSubscriptions(t *testing.T) {
	origChown := daeSourcesChown
	origHome := sysHomeDNSOK
	origPersist := daePersistBaseDir
	t.Cleanup(func() {
		daeSourcesChown = origChown
		sysHomeDNSOK = origHome
		daePersistBaseDir = origPersist
	})
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	persistDir := t.TempDir()
	daePersistBaseDir = persistDir
	if err := os.MkdirAll(filepath.Join(persistDir, "persist.d"), 0755); err != nil {
		t.Fatal(err)
	}
	srcSub := filepath.Join(persistDir, "persist.d", "jms_sub.sub")
	if err := os.WriteFile(srcSub, []byte("SYNTHETIC_SUB_PAYLOAD\n"), 0640); err != nil {
		t.Fatal(err)
	}

	st, dbPath, _, rev := setupManagedSQLiteFixture(t)
	ctx := context.Background()
	if _, _, err := st.UpsertDAESubscription(ctx, rev, "test", configdb.DAESubscription{
		Name:     "jms_sub",
		URL:      "file://persist.d/jms_sub.sub",
		Enabled:  true,
		Position: 20,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate fresh boot with completely empty /run/linux-router-kit tmpfs directory.
	emptyRT := filepath.Join(t.TempDir(), "run-lrk")
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		Component:  "dae",
		RuntimeDir: emptyRT,
		DBPath:     dbPath,
	}); err != nil {
		t.Fatalf("rebuild from empty tmpfs failed: %v", err)
	}

	staged := filepath.Join(emptyRT, "persist.d", "jms_sub.sub")
	b, err := os.ReadFile(staged)
	if err != nil {
		t.Fatalf("expected staged relative subscription at %s: %v", staged, err)
	}
	if string(b) != "SYNTHETIC_SUB_PAYLOAD\n" {
		t.Fatalf("unexpected staged subscription content: %q", string(b))
	}

	// Idempotent re-run must also succeed.
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		Component:  "dae",
		RuntimeDir: emptyRT,
		DBPath:     dbPath,
	}); err != nil {
		t.Fatalf("second idempotent rebuild failed: %v", err)
	}

	// Existing directory-level symlink (persist.d -> /etc/dae/persist.d) must also succeed cleanly.
	symlinkRT := filepath.Join(t.TempDir(), "run-lrk-sym")
	if err := os.MkdirAll(symlinkRT, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(persistDir, "persist.d"), filepath.Join(symlinkRT, "persist.d")); err != nil {
		t.Fatal(err)
	}
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		Component:  "dae",
		RuntimeDir: symlinkRT,
		DBPath:     dbPath,
	}); err != nil {
		t.Fatalf("rebuild with existing persist.d dir symlink failed: %v", err)
	}

	// Counterexample: missing source file must return an explicit error instead of letting dae crash silently.
	if err := os.Remove(srcSub); err != nil {
		t.Fatal(err)
	}
	missingRT := filepath.Join(t.TempDir(), "run-lrk-missing")
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		Component:  "dae",
		RuntimeDir: missingRT,
		DBPath:     dbPath,
	}); err == nil {
		t.Fatal("expected error when relative file:// subscription source is missing")
	}
}
