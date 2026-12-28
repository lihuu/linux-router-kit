package gateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/nettxn"
)

func TestRefreshDAERulesets_ActivatesValidAndPreservesPreviousOnEmptyOrFailure(t *testing.T) {
	origFetch := daeRuleSetFetcherFn
	origBin := daeSourcesResolveBin
	origVal := daeSourcesValidate
	origReload := daeSourcesReload
	origActive := daeSourcesIsActive
	origChown := daeSourcesChown
	origStore := store
	t.Cleanup(func() {
		daeRuleSetFetcherFn = origFetch
		daeSourcesResolveBin = origBin
		daeSourcesValidate = origVal
		daeSourcesReload = origReload
		daeSourcesIsActive = origActive
		daeSourcesChown = origChown
		store = origStore
	})

	st, dbPath, rtDir, rev := setupManagedSQLiteFixture(t)
	tmp := t.TempDir()
	store = nettxn.Store{Netplan: filepath.Join(tmp, "netplan"), State: filepath.Join(tmp, "state")}
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesValidate = func(_, cfgPath string) (string, error) {
		if !strings.HasSuffix(cfgPath, ".dae") {
			return "invalid config filename " + cfgPath + ": must has suffix .dae", errors.New("exit 1")
		}
		return "", nil
	}
	reloads := 0
	daeSourcesReload = func() (string, error) { reloads++; return "", nil }
	daeSourcesIsActive = func() bool { return true }
	daeSourcesChown = func(string) {}

	ctx := context.Background()
	rsID, _, err := st.UpsertDAERuleset(ctx, rev, "test", configdb.DAERuleset{
		Position:        10,
		Name:            "ai_list",
		SourceURL:       "https://rules.example.test/ai.list?token=SYNTHETIC_RS_TOK",
		DefaultOutbound: "proxy",
		Enabled:         true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid fetch -> activates gen 1, rebuilds config.dae, reloads active DAE!
	daeRuleSetFetcherFn = func(string) (string, error) {
		return "DOMAIN-SUFFIX,openai.com,AI\nDOMAIN-SUFFIX,anthropic.com,AI\n", nil
	}
	rep1, err := refreshDAERulesets(ctx, dbPath, rtDir)
	if err != nil {
		t.Fatalf("refresh 1 failed: %v", err)
	}
	if !rep1.Reloaded || reloads != 1 || len(rep1.Items) != 1 || rep1.Items[0].ActiveGeneration != 1 || rep1.Items[0].EntryCount != 2 {
		t.Fatalf("unexpected refresh 1 report: %+v reloads=%d", rep1, reloads)
	}
	if strings.Contains(rep1.Items[0].MaskedURL, "SYNTHETIC_RS_TOK") {
		t.Fatalf("secret leaked in masked_url: %s", rep1.Items[0].MaskedURL)
	}
	cfg1, err := os.ReadFile(filepath.Join(rtDir, "config.dae"))
	if err != nil || !strings.Contains(string(cfg1), "domain(suffix: openai.com) -> proxy") {
		t.Fatalf("expected ruleset entry in config.dae: err=%v\n%s", err, cfg1)
	}

	// 2. Empty response -> must fail and preserve active generation 1!
	daeRuleSetFetcherFn = func(string) (string, error) { return "# empty comment only\n", nil }
	rep2, err := refreshDAERulesets(ctx, dbPath, rtDir)
	if err == nil || rep2.Reloaded || reloads != 1 {
		t.Fatalf("expected empty ruleset refresh rejected without reload: err=%v rep=%+v reloads=%d", err, rep2, reloads)
	}
	snap2, _ := st.ReadSnapshot(ctx)
	if snap2.DAERulesets[0].ActiveGeneration != 1 || len(snap2.DAERulesetEntries[rsID]) != 2 {
		t.Fatalf("previous active gen 1 was not preserved: %+v", snap2.DAERulesets[0])
	}

	// 3. dae validate failure -> must NOT activate gen 2 and must preserve gen 1!
	daeRuleSetFetcherFn = func(string) (string, error) { return "DOMAIN-SUFFIX,broken.example.test,AI\n", nil }
	daeSourcesValidate = func(_, _ string) (string, error) { return "syntax error", errors.New("exit 1") }
	rep3, err := refreshDAERulesets(ctx, dbPath, rtDir)
	if err == nil || rep3.Reloaded || reloads != 1 {
		t.Fatalf("expected validate failure to preserve gen 1 without reload: err=%v rep=%+v", err, rep3)
	}
	snap3, _ := st.ReadSnapshot(ctx)
	if snap3.DAERulesets[0].ActiveGeneration != 1 {
		t.Fatalf("expected gen 1 preserved after validate failure, got gen %d", snap3.DAERulesets[0].ActiveGeneration)
	}
}
