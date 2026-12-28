package gateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func setupManagedSQLiteFixture(t *testing.T) (*configdb.Store, string, string, int64) {
	t.Helper()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "var", "router.db")
	rtDir := filepath.Join(tmp, "run")

	st, err := configdb.Open(dbPath, configdb.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	if err := st.SetActiveMode(ctx, "sqlite_managed"); err != nil {
		t.Fatal(err)
	}
	rev, err := st.SaveNetworkConfig(ctx, 1, "test", "init network", configdb.NetworkConfig{
		Configured: true,
		Router: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.50",
				DHCPEnd:     "192.168.2.200",
				Management:  []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
			},
			ExpectedMAC: map[string]string{
				"eth0": "02:00:00:00:00:01",
				"eth1": "02:00:00:00:00:02",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = st.SaveDAEConfig(ctx, rev, "test", configdb.DAEConfig{
		Mode:                      "managed_custom",
		LANInterface:              "eth1",
		DialMode:                  "domain",
		LogLevel:                  "warn",
		AutoConfigKernelParameter: true,
		DisableWaitingNetwork:     true,
		FallbackOutbound:          "direct",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rev, err = st.UpsertDAEGroup(ctx, rev, "test", configdb.DAEGroup{
		Name: "proxy", Policy: "min_moving_avg", Position: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = st.ReplaceDAERules(ctx, rev, "test", []configdb.DAERule{
		{Position: 10, Enabled: true, Kind: configdb.RuleKindDomainSuffix, Value: "example.test", Outbound: "proxy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = st.SaveMITMConfig(ctx, rev, "test", configdb.MITMConfig{
		ServiceEnabled:    true,
		DAEHTTPSRedirect:  true,
		DAEDNSIntercept:   true,
		Listen:            "127.0.0.1:8888",
		InspectListen:     "127.0.0.1:8889",
		CADir:             "/var/lib/lrk-mitm/ca",
		StorePath:         "/var/lib/lrk-mitm/persistent_store.json",
		AllowedClients:    []string{"127.0.0.1/32", "192.168.2.10/32"},
		AllowedDomains:    []string{"api.example.test"},
		ExcludedDomains:   []string{"pay.example.test"},
		MaxBodyBytes:      2 << 20,
		JSTimeoutMS:       100,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRevisionSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	return st, dbPath, rtDir, rev
}

func TestP4_HeaderlessNetplanVerificationAndTamperDetection(t *testing.T) {
	origDB := configDBPath
	origRT := runtimeArtifactsDir
	origMatches := sysMatches
	t.Cleanup(func() {
		configDBPath = origDB
		runtimeArtifactsDir = origRT
		sysMatches = origMatches
	})
	sysMatches = func(router.Config) error { return nil }

	st, dbPath, rtDir, _ := setupManagedSQLiteFixture(t)
	configDBPath = dbPath
	runtimeArtifactsDir = rtDir

	snap, err := st.ReadSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	inv := emptyInventoryForMACs(snap.Network.Router.ExpectedMAC)
	f, err := encodeForSQLiteManaged(snap, inv)
	if err != nil {
		t.Fatalf("encodeForSQLiteManaged: %v", err)
	}
	if strings.Contains(string(f.Data), "# lrk ") {
		t.Fatalf("expected headerless Netplan YAML, got:\n%s", f.Data)
	}

	// decode() must verify headerless Netplan against SQLite snapshot!
	gotPlan, err := decode(f)
	if err != nil {
		t.Fatalf("decode(headerless): %v", err)
	}
	if gotPlan.Config.LAN.AddressCIDR != "192.168.2.1/24" || gotPlan.CustomDAE != filepath.Join(rtDir, "config.dae") {
		t.Fatalf("unexpected decoded plan: %+v", gotPlan)
	}

	// Tampered headerless Netplan must fail closed with ErrConflict!
	tampered := nettxn.File{Mode: f.Mode, Data: append([]byte(nil), append(f.Data, []byte("\n# external edit\n")...)...)}
	if _, err := decode(tampered); !errors.Is(err, nettxn.ErrConflict) {
		t.Fatalf("expected ErrConflict on tampered headerless Netplan, got %v", err)
	}
}

func TestP4_EmptyRunOfflineRebuildAndCorruptDBFailClosed(t *testing.T) {
	origChown := daeSourcesChown
	origHome := sysHomeDNSOK
	t.Cleanup(func() {
		daeSourcesChown = origChown
		sysHomeDNSOK = origHome
	})
	daeSourcesChown = func(string) {}
	sysHomeDNSOK = func() bool { return false }

	_, dbPath, rtDir, _ := setupManagedSQLiteFixture(t)
	ctx := context.Background()

	// Empty /run rebuild with zero network must recreate config.dae, dae.env, mitm.toml, dnsmasq.conf.
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		RuntimeDir: rtDir,
		DBPath:     dbPath,
	}); err != nil {
		t.Fatalf("rebuildRuntimeArtifactsWithOptions: %v", err)
	}
	for _, rel := range []string{"config.dae", "dae.env", "mitm.toml", "dnsmasq.conf"} {
		if _, err := os.Stat(filepath.Join(rtDir, rel)); err != nil {
			t.Fatalf("expected rebuilt artifact %s: %v", rel, err)
		}
	}

	// Corrupt DB must fail closed instead of creating an empty DB.
	corruptDB := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corruptDB, []byte("not-a-sqlite-file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		RuntimeDir: filepath.Join(t.TempDir(), "run2"),
		DBPath:     corruptDB,
	}); err == nil {
		t.Fatal("expected corrupt DB rebuild to fail closed")
	}
}

func TestP4_OrderedApplyPortChangeRollbackAndNettxnRevisionRestore(t *testing.T) {
	origChown := daeSourcesChown
	t.Cleanup(func() { daeSourcesChown = origChown })
	daeSourcesChown = func(string) {}

	st, _, rtDir, rev1 := setupManagedSQLiteFixture(t)
	ctx := context.Background()

	// 1. Enable MITM + DAE -> verify MITM starts & is checked BEFORE DAE reloads!
	var order []string
	err := ApplyManagedSnapshot(ctx, st, rtDir, 0, ServiceApplyHooks{
		ValidateMITM: func(string) error { order = append(order, "validate-mitm"); return nil },
		ValidateDAE:  func(string) error { order = append(order, "validate-dae"); return nil },
		RestartMITM:  func() error { order = append(order, "restart-mitm"); return nil },
		CheckMITM:    func(addr string) error { order = append(order, "check-mitm:"+addr); return nil },
		ReloadDAE:    func() error { order = append(order, "reload-dae"); return nil },
	})
	if err != nil {
		t.Fatalf("initial ApplyManagedSnapshot: %v", err)
	}
	wantOrder := []string{"validate-mitm", "validate-dae", "restart-mitm", "check-mitm:127.0.0.1:8888", "reload-dae"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("enable order = %v, want %v", order, wantOrder)
	}

	// 2. Port change (8888 -> 8899) where DAE reload fails mid-flight -> must roll back BOTH to 8888!
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.MITM.Listen = "127.0.0.1:8899"
	rev2, err := st.SaveMITMConfig(ctx, rev1, "operator", snap.MITM)
	if err != nil {
		t.Fatal(err)
	}
	reloadCalls := 0
	err = ApplyManagedSnapshot(ctx, st, rtDir, rev1, ServiceApplyHooks{
		RestartMITM: func() error { return nil },
		CheckMITM:   func(string) error { return nil },
		ReloadDAE: func() error {
			reloadCalls++
			if reloadCalls == 1 {
				return errors.New("simulated DAE reload failure on new port")
			}
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected mid-flight DAE reload failure")
	}
	// Verify runtime mitm.toml and config.dae were rolled back to old port 8888!
	mitmTOML, err := os.ReadFile(filepath.Join(rtDir, "mitm.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mitmTOML), `listen = "127.0.0.1:8888"`) {
		t.Fatalf("expected mitm.toml rolled back to 8888, got:\n%s", mitmTOML)
	}
	daeCfg, err := os.ReadFile(filepath.Join(rtDir, "config.dae"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(daeCfg), `socks5://127.0.0.1:8888`) {
		t.Fatalf("expected config.dae rolled back to 8888, got:\n%s", daeCfg)
	}
	snapAfterFail, _ := st.ReadSnapshot(ctx)
	if snapAfterFail.ApplyStates["dae"].Status != "failed" || snapAfterFail.ApplyStates["dae"].AppliedRevision != rev1 {
		t.Fatalf("expected apply_state failed at rev %d, got %+v", rev1, snapAfterFail.ApplyStates["dae"])
	}

	// 3. Disable MITM -> verify DAE reloads (removing redirect) BEFORE MITM stops!
	snapDisable := snapAfterFail
	snapDisable.MITM.ServiceEnabled = false
	rev3, err := st.SaveMITMConfig(ctx, rev2, "operator", snapDisable.MITM)
	if err != nil {
		t.Fatal(err)
	}
	order = nil
	if err := ApplyManagedSnapshot(ctx, st, rtDir, rev1, ServiceApplyHooks{
		ReloadDAE: func() error { order = append(order, "reload-dae"); return nil },
		StopMITM:  func() error { order = append(order, "stop-mitm"); return nil },
	}); err != nil {
		t.Fatalf("disable ApplyManagedSnapshot: %v", err)
	}
	if !slices.Equal(order, []string{"reload-dae", "stop-mitm"}) {
		t.Fatalf("disable order = %v, want [reload-dae stop-mitm]", order)
	}

	// 4. Nettxn rollback restores rev1 snapshot and bumps revision so stale rev3 task is rejected!
	rolledRev, err := RollbackSQLiteRevision(ctx, st, rev1, "confirm timeout")
	if err != nil {
		t.Fatalf("RollbackSQLiteRevision: %v", err)
	}
	if rolledRev <= rev3 {
		t.Fatalf("expected rolledRev > rev3 (%d), got %d", rev3, rolledRev)
	}
	// Stale background task carrying rev3 must fail with RevisionConflictError!
	_, staleErr := st.SaveDAEConfig(ctx, rev3, "stale-timer", snapDisable.DAE)
	var conflict *configdb.RevisionConflictError
	if !errors.As(staleErr, &conflict) {
		t.Fatalf("expected RevisionConflictError for stale background task after rollback, got %v", staleErr)
	}
}
