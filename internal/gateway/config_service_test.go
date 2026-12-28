package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestConfigAPI_ReadOnlyZeroSideEffectsAndOptimisticConflict409(t *testing.T) {
	origDB := configDBPath
	origRT := runtimeArtifactsDir
	origStore := store
	origBin := daeSourcesResolveBin
	origActive := daeSourcesIsActive
	origChown := daeSourcesChown
	origHome := sysHomeDNSOK
	t.Cleanup(func() {
		configDBPath = origDB
		runtimeArtifactsDir = origRT
		store = origStore
		daeSourcesResolveBin = origBin
		daeSourcesIsActive = origActive
		daeSourcesChown = origChown
		sysHomeDNSOK = origHome
	})

	tmp := t.TempDir()
	missingDB := filepath.Join(tmp, "nonexistent", "router.db")
	configDBPath = missingDB
	runtimeArtifactsDir = filepath.Join(tmp, "run")
	store = nettxn.Store{Netplan: filepath.Join(tmp, "netplan"), State: filepath.Join(tmp, "state")}
	daeSourcesResolveBin = func() string { return "" }
	daeSourcesIsActive = func() bool { return false }
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	// Read-only config_meta & config_rules_page on missing DB must NOT create directories or files.
	metaRes, err := api(request{Action: "config_meta"})
	if err != nil {
		t.Fatalf("config_meta on missing db: %v", err)
	}
	metaMap := metaRes.(map[string]any)
	if metaMap["db_present"] != false {
		t.Fatalf("expected db_present=false, got %+v", metaMap)
	}
	if _, err := os.Stat(filepath.Dir(missingDB)); !os.IsNotExist(err) {
		t.Fatalf("read-only config_meta must not create DB directory, stat err=%v", err)
	}

	// Now initialize a SQLite config DB in sqlite_managed mode.
	dbPath := filepath.Join(tmp, "db", "router.db")
	configDBPath = dbPath
	st, err := configdb.Open(dbPath, configdb.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.SetActiveMode(ctx, "sqlite_managed"); err != nil {
		t.Fatal(err)
	}
	rev, err := st.SaveNetworkConfig(ctx, 1, "test", "init", configdb.NetworkConfig{
		Configured: true,
		Router: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.50",
				DHCPEnd:     "192.168.2.200",
				Management:  []router.Service{{Protocol: "tcp", Port: 22}},
			},
			ExpectedMAC: map[string]string{"eth0": "02:00:00:00:00:01", "eth1": "02:00:00:00:00:02"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = st.SaveDAEConfig(ctx, rev, "test", configdb.DAEConfig{
		Mode: "managed_custom", LANInterface: "br-lan", FallbackOutbound: "direct",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rev, err = st.UpsertDAESubscription(ctx, rev, "test", configdb.DAESubscription{
		Name: "main_sub", URL: "https://sub.example.test/api?token=SYNTHETIC_API_SECRET", Enabled: true, Position: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Preview must succeed side-effect-free and redact secrets.
	prevRes, err := api(request{Action: "config_preview"})
	if err != nil {
		t.Fatalf("config_preview: %v", err)
	}
	prevJSON, _ := json.Marshal(prevRes)
	if strings.Contains(string(prevJSON), "SYNTHETIC_API_SECRET") {
		t.Fatalf("config_preview leaked subscription secret:\n%s", prevJSON)
	}

	// Bulk import rules via HTTP handler and verify stale base_revision returns structured 409 JSON.
	h := handler(strings.Repeat("t", 48), "192.168.2.1:8443")
	callHTTP := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "https://192.168.2.1:8443/api", bytes.NewReader(body))
		req.Host = "192.168.2.1:8443"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 48))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	okRec := callHTTP(map[string]any{
		"action": "config_dae_mutate",
		"config_dae_mutate": map[string]any{
			"op":            "import_rules_text",
			"base_revision": rev,
			"replace_all":   true,
			"rules_text":    "DOMAIN-SUFFIX,example.test,proxy\nDOMAIN,ads.example.test,block\n",
			"fallback":      "direct",
		},
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("import_rules_text status=%d body=%s", okRec.Code, okRec.Body.String())
	}

	// Stale base_revision must return 409 with current_revision!
	staleRec := callHTTP(map[string]any{
		"action": "config_dae_mutate",
		"config_dae_mutate": map[string]any{
			"op":            "set_fallback",
			"base_revision": rev, // stale!
			"fallback":      "proxy",
		},
	})
	if staleRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale revision, got %d: %s", staleRec.Code, staleRec.Body.String())
	}
	var conflictBody map[string]any
	if err := json.Unmarshal(staleRec.Body.Bytes(), &conflictBody); err != nil {
		t.Fatalf("expected JSON conflict body, got %q", staleRec.Body.String())
	}
	if conflictBody["conflict"] != true {
		t.Fatalf("expected conflict=true in 409 response: %+v", conflictBody)
	}

	// Raw routing overwrite must be rejected in sqlite_managed mode.
	rawRec := callHTTP(map[string]any{
		"action": "config_dae_mutate",
		"config_dae_mutate": map[string]any{
			"op":               "raw_routing_overwrite",
			"base_revision":    rev + 2,
			"raw_routing_body": "fallback: direct",
		},
	})
	if rawRec.Code != http.StatusConflict {
		t.Fatalf("expected raw_routing_overwrite rejected in sqlite_managed mode, got %d", rawRec.Code)
	}
}

func TestConfigDAEOverviewAndStructuredTabMutationsWithRollback(t *testing.T) {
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
	configDBPath = dbPath
	runtimeArtifactsDir = rtDir
	tmp := t.TempDir()
	store = nettxn.Store{Netplan: filepath.Join(tmp, "netplan"), State: filepath.Join(tmp, "state")}
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesValidate = func(_, cfgPath string) (string, error) {
		if !strings.HasSuffix(cfgPath, ".dae") {
			return "must has suffix .dae", errors.New("exit 1")
		}
		return "", nil
	}
	reloads := 0
	daeSourcesReload = func() (string, error) { reloads++; return "", nil }
	daeSourcesIsActive = func() bool { return true }
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	// 1. Add group, ruleset (with proto=tcp), single rule, and save_global_dns
	resGrp, err := handleConfigDAEMutate(request{
		ConfigDAEMutate: &configDAEMutateReq{
			Op:           "upsert_group",
			BaseRevision: rev,
			Group:        &configdb.DAEGroup{Name: "proxy_isp", Policy: "fixed(0)", ExtraFilters: []string{"name(keyword: 'ISP')"}},
		},
	})
	if err != nil {
		t.Fatalf("upsert_group: %v", err)
	}
	rev = resGrp.(map[string]any)["revision"].(int64)

	resRS, err := handleConfigDAEMutate(request{
		ConfigDAEMutate: &configDAEMutateReq{
			Op:              "upsert_ruleset",
			BaseRevision:    rev,
			Ruleset:         &configdb.DAERuleset{Name: "strict-isp", Position: 400, DefaultOutbound: "proxy_isp", Proto: "tcp", Enabled: true},
			RulesetURLPatch: &configdb.SecretFieldPatch{Mode: configdb.SecretReplace, Value: "https://rules.example.test/isp.list?token=SYNTHETIC_SECRET"},
		},
	})
	if err != nil {
		t.Fatalf("upsert_ruleset: %v", err)
	}
	rev = resRS.(map[string]any)["revision"].(int64)

	resRule, err := handleConfigDAEMutate(request{
		ConfigDAEMutate: &configDAEMutateReq{
			Op:           "upsert_rule",
			BaseRevision: rev,
			Rule:         &configdb.DAERule{Position: 200, Enabled: true, Kind: "domain_suffix", Value: "isp.example.test", Outbound: "proxy_isp", Comment: "manual"},
		},
	})
	if err != nil {
		t.Fatalf("upsert_rule: %v", err)
	}
	rev = resRule.(map[string]any)["revision"].(int64)

	// 2. Verify overview masks secrets and exposes all structured tables
	ovRaw, err := handleConfigDAEOverview()
	if err != nil {
		t.Fatalf("handleConfigDAEOverview: %v", err)
	}
	ov := ovRaw.(map[string]any)
	rsList := ov["rulesets"].([]configdb.DAERuleset)
	if len(rsList) != 1 || rsList[0].SourceURL != "" || strings.Contains(rsList[0].MaskedSourceURL, "SYNTHETIC_SECRET") || rsList[0].Proto != "tcp" {
		t.Fatalf("unexpected overview rulesets: %+v", rsList)
	}
	if reloads < 3 {
		t.Fatalf("expected active DAE reloaded after structured mutations, got %d", reloads)
	}

	// 3. Failing dae validate must rollback router.db cleanly!
	daeSourcesValidate = func(_, _ string) (string, error) { return "bad syntax", errors.New("exit 1") }
	if _, err := handleConfigDAEMutate(request{
		ConfigDAEMutate: &configDAEMutateReq{
			Op:           "upsert_rule",
			BaseRevision: rev,
			Rule:         &configdb.DAERule{Position: 210, Enabled: true, Kind: "raw", Value: "broken_expr", RawExpr: "broken_expr", Outbound: "proxy"},
		},
	}); err == nil {
		t.Fatal("expected validate failure to reject mutation")
	}
	snapAfterFail, err := st.ReadSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snapAfterFail.DAERules {
		if r.RawExpr == "broken_expr" {
			t.Fatalf("failed mutation was not rolled back from router.db: %+v", snapAfterFail.DAERules)
		}
	}
}
