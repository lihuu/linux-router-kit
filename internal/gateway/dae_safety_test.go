package gateway

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/nettxn"
)

func TestManagedDAESafety(t *testing.T) {
	for _, scenario := range []string{"pending-rebuild", "pending-fetch", "stale-fetch", "reload", "double-failure", "web", "bridge", "sync", "component-sync", "invalid-backup", "empty-backup", "mismatched-backup"} {
		t.Run(scenario, func(t *testing.T) {
			oldStore, oldDB, oldRT, oldPath := store, configDBPath, runtimeArtifactsDir, managedDAEConfigPath
			oldFetch, oldBin, oldVal, oldChown, oldActive, oldReload := daeRuleSetFetcherFn, daeSourcesResolveBin, daeSourcesValidate, daeSourcesChown, daeSourcesIsActive, daeSourcesReload
			t.Cleanup(func() {
				store, configDBPath, runtimeArtifactsDir, managedDAEConfigPath = oldStore, oldDB, oldRT, oldPath
				daeRuleSetFetcherFn, daeSourcesResolveBin, daeSourcesValidate, daeSourcesChown, daeSourcesIsActive, daeSourcesReload = oldFetch, oldBin, oldVal, oldChown, oldActive, oldReload
			})
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			st, db, rt, rev := setupManagedSQLiteFixture(t)
			path := filepath.Join(t.TempDir(), "config.dae")
			configDBPath, runtimeArtifactsDir, managedDAEConfigPath = db, rt, path
			store = nettxn.Store{Netplan: t.TempDir(), State: t.TempDir()}
			must(os.Chmod(store.State, 0700))
			daeSourcesResolveBin = func() string { return "dae" }
			daeSourcesValidate = func(string, string) (string, error) { return "", nil }
			daeSourcesChown = func(string) {}
			daeSourcesIsActive = func() bool { return true }
			reloads := 0
			daeSourcesReload = func() (string, error) { reloads++; return "", nil }
			rebuild := func() error { return rebuildCommand([]string{"rebuild", "--component", "dae"}, io.Discard) }
			read := func() string { b, e := os.ReadFile(path); must(e); return string(b) }
			begin := func() {
				_, e := store.Begin(nettxn.Snapshot{}, nettxn.Snapshot{nettxn.Managed: {Mode: 0600, Data: []byte("network:\n  version: 2\n")}}, "", time.Now().Add(time.Minute), lockedTestRuntime{})
				must(e)
			}
			if strings.HasSuffix(scenario, "backup") || scenario == "pending-rebuild" {
				const original = "# original config\n"
				must(os.WriteFile(path, []byte(original), 0640))
				bak := path + ".pre-sqlite.bak"
				switch scenario {
				case "pending-rebuild":
					begin()
				case "invalid-backup":
					must(os.Mkdir(bak, 0700))
				case "empty-backup":
					must(os.WriteFile(bak, nil, 0600))
				case "mismatched-backup":
					must(os.WriteFile(bak, []byte("unrelated"), 0600))
				}
				err := rebuild()
				if err == nil || read() != original || reloads != 0 {
					t.Fatalf("unsafe rebuild: err=%v original=%t reloads=%d", err, read() == original, reloads)
				}
				if scenario == "pending-rebuild" && (!strings.Contains(err.Error(), "pending") || filesExist(bak)) {
					t.Fatal("pending rebuild created backup or returned wrong error")
				}
				return
			}
			_, _, err := st.UpsertDAERuleset(ctx, rev, "test", configdb.DAERuleset{Position: 10, Name: "protected", SourceURL: "https://rules.invalid", DefaultOutbound: "proxy", Enabled: true})
			must(err)
			daeRuleSetFetcherFn = func(string) (string, error) { return "DOMAIN-SUFFIX,old.invalid,AI\n", nil }
			_, err = refreshDAERulesets(ctx, db, rt)
			must(err)
			old := read()
			snap, err := st.ReadSnapshot(ctx)
			must(err)
			if !strings.Contains(old, "old.invalid) -> proxy") || reloads != 1 {
				t.Fatal("bad baseline")
			}
			daeRuleSetFetcherFn = func(string) (string, error) {
				switch scenario {
				case "pending-fetch":
					begin()
				case "stale-fetch":
					_, e := st.SaveDAEConfig(ctx, snap.Meta.CurrentRevision, "other", snap.DAE)
					must(e)
				}
				return "DOMAIN-SUFFIX,new.invalid,AI\n", nil
			}
			reloads = 0
			daeSourcesReload = func() (string, error) {
				reloads++
				if e := store.WithoutPending(func() error { return nil }); e == nil {
					t.Error("network transaction lock not held during reload")
				}
				if reloads == 1 {
					return "", errors.New("reload rejected")
				}
				if read() != old {
					t.Fatal("restorative reload used wrong file")
				}
				if scenario == "double-failure" {
					return "", errors.New("restore failed")
				}
				return "", nil
			}
			switch scenario {
			case "web":
				_, err = handleConfigDAEMutate(request{ConfigDAEMutate: &configDAEMutateReq{Op: "set_fallback", Fallback: "proxy", BaseRevision: snap.Meta.CurrentRevision}})
			case "bridge":
				_, _, err = handleDAESourceOpSQLite(request{DAESourceOp: "save_rules_profile", DAERulesProfile: &DAERulesProfile{Fallback: "proxy"}})
			case "component-sync":
				err = store.WithoutPending(func() error {
					_, e := syncDAEMITMUnderGuard(false)
					return e
				})
			case "sync":
				_, _, err = syncDAEMITMSQLite(false)
			default:
				var report rulesetRefreshReport
				report, err = refreshDAERulesets(ctx, db, rt)
				if report.Reloaded || len(report.Items) > 0 && report.Items[0].Status == "updated" {
					t.Errorf("false success: %+v", report)
				}
			}
			if err == nil {
				t.Fatal("expected failure")
			}
			if scenario == "double-failure" && !strings.Contains(err.Error(), "runtime unconfirmed") {
				t.Fatalf("missing recovery error: %v", err)
			}
			current, e := st.ReadSnapshot(ctx)
			must(e)
			want := snap.Meta.CurrentRevision
			if scenario == "stale-fetch" {
				want++
			}
			expectedReloads := 2
			if strings.HasSuffix(scenario, "fetch") {
				expectedReloads = 0
			}
			if current.Meta.CurrentRevision != want || current.DAERulesets[0].ActiveGeneration != 1 || read() != old || reloads != expectedReloads || current.MITM.ServiceEnabled != snap.MITM.ServiceEnabled {
				t.Fatalf("error=%v rev=%d want=%d gen=%d same file=%t reloads=%d want=%d", err, current.Meta.CurrentRevision, want, current.DAERulesets[0].ActiveGeneration, read() == old, reloads, expectedReloads)
			}
			if scenario != "pending-fetch" {
				must(rebuild())
				if read() != old {
					t.Fatal("failed candidate returned after rebuild")
				}
			}
		})
	}
}
