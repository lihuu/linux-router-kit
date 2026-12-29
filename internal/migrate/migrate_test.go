package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configfixture"
)

type recordingTimers struct {
	paused   bool
	restored bool
}

func (r *recordingTimers) PauseLegacyTimers() (map[string]string, error) {
	r.paused = true
	return map[string]string{"linux-router-kit-dae-rules.timer": "enabled"}, nil
}

func (r *recordingTimers) RestoreLegacyTimers(prev map[string]string) error {
	r.restored = true
	return nil
}

func TestInspectAllTwelveSyntheticScenariosAndRedaction(t *testing.T) {
	base := t.TempDir()
	ctx := context.Background()

	for _, sc := range configfixture.AllScenarios() {
		t.Run(string(sc), func(t *testing.T) {
			bf, err := configfixture.Materialize(base, sc)
			if err != nil {
				t.Fatalf("Materialize: %v", err)
			}
			rep, err := Inspect(ctx, InspectOptions{Root: bf.Root, Offline: true})
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if rep.DetectedMode != bf.Expect.ExpectedMode {
				t.Fatalf("DetectedMode = %q, want %q (issues=%+v)", rep.DetectedMode, bf.Expect.ExpectedMode, rep.Issues)
			}
			hasBlocking := len(rep.BlockingIssues()) > 0
			if hasBlocking != bf.Expect.ExpectBlocking {
				t.Fatalf("hasBlocking = %v, want %v (issues=%+v)", hasBlocking, bf.Expect.ExpectBlocking, rep.Issues)
			}
			// Read-only invariant: inspect must NOT create router.db or candidate DB!
			if _, err := os.Stat(liveDBPath(bf.Root)); !os.IsNotExist(err) {
				t.Fatalf("Inspect created live DB: %v", err)
			}
			if _, err := os.Stat(candidateDBPath(bf.Root)); !os.IsNotExist(err) {
				t.Fatalf("Inspect created candidate DB: %v", err)
			}
			// Redaction invariant: NO synthetic secret literal may ever appear in serialized report!
			rawRep, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			repStr := string(rawRep)
			for _, secret := range bf.Expect.ForbiddenLiterals {
				if strings.Contains(repStr, secret) {
					t.Fatalf("secret %q leaked in inspect report:\n%s", secret, repStr)
				}
			}
			// Conservation accounting invariant!
			for _, acc := range rep.Accounting {
				if !acc.Balanced() {
					t.Fatalf("unbalanced accounting: %+v", acc)
				}
			}
		})
	}
}

func TestMigrateEndToEndPrepareImportVerifyIdempotentActivateAndRecover(t *testing.T) {
	base := t.TempDir()
	ctx := context.Background()

	bf, err := configfixture.Materialize(base, configfixture.ScenarioCustomDAESingle)
	if err != nil {
		t.Fatal(err)
	}
	opts := InspectOptions{Root: bf.Root, Offline: true}
	timers := &recordingTimers{}

	// 1. Prepare
	prep, err := Prepare(ctx, opts, timers)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if !timers.paused || len(prep.Manifest.Files) == 0 {
		t.Fatalf("expected timers paused and files backed up: %+v", prep)
	}

	// 2. Import (first run)
	imp1, err := Import(ctx, opts)
	if err != nil {
		t.Fatalf("Import 1: %v", err)
	}
	if imp1.IdempotentHit {
		t.Fatal("first import should not be idempotent hit")
	}

	// 3. Import (repeat run -> idempotent hit, zero duplicate rows!)
	imp2, err := Import(ctx, opts)
	if err != nil {
		t.Fatalf("Import 2: %v", err)
	}
	if !imp2.IdempotentHit || imp2.Revision != imp1.Revision {
		t.Fatalf("expected idempotent rerun hit, got %+v vs %+v", imp2, imp1)
	}

	// 4. Verify with mock binary validators
	daeValidated := false
	mitmValidated := false
	ver, err := Verify(ctx, opts, ValidatorHooks{
		ValidateDAE:  func(string) error { daeValidated = true; return nil },
		ValidateMITM: func(string) error { mitmValidated = true; return nil },
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !ver.Passed || !daeValidated || !mitmValidated {
		t.Fatalf("unexpected verify result: %+v (dae=%v mitm=%v)", ver, daeValidated, mitmValidated)
	}

	// 5. Activate
	act, err := Activate(ctx, bf.Root, prep.BackupDir, prep.Manifest.TimerStates)
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if act.ActiveMode != "sqlite_managed" {
		t.Fatalf("ActiveMode = %q, want sqlite_managed", act.ActiveMode)
	}

	// 6. Re-importing legacy files into an already-live DB MUST be refused!
	if _, err := Import(ctx, opts); !errors.Is(err, configdb.ErrAlreadyLive) {
		t.Fatalf("expected ErrAlreadyLive on re-import after activate, got %v", err)
	}

	// 7. Write a new revision after activation, then verify Recover refuses silent rollback!
	st, err := configdb.Open(liveDBPath(bf.Root), configdb.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.DAE.FallbackOutbound = "proxy"
	if _, err := st.SaveDAEConfig(ctx, snap.Meta.CurrentRevision, "operator", snap.DAE); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	recBlocked, err := Recover(ctx, bf.Root, false, timers)
	if err == nil || recBlocked.Action != "blocked_new_revisions" {
		t.Fatalf("expected Recover without confirmation to block on new revisions, got %+v err=%v", recBlocked, err)
	}
	if recBlocked.PreservedNewDB == "" || len(recBlocked.NewRevisions) != 1 {
		t.Fatalf("expected preserved backup and 1 new revision listed, got %+v", recBlocked)
	}
	if _, statErr := os.Stat(recBlocked.PreservedNewDB); statErr != nil {
		t.Fatalf("preserved new DB missing at %s: %v", recBlocked.PreservedNewDB, statErr)
	}

	// 8. Explicit confirmation proceeds with restore from backup and keeps legacy intact!
	recDone, err := Recover(ctx, bf.Root, true, timers)
	if err != nil {
		t.Fatalf("Recover confirmed: %v", err)
	}
	if recDone.Action != "restored_from_backup" || recDone.RestoredFiles == 0 || !timers.restored {
		t.Fatalf("unexpected confirmed recover: %+v restored=%v", recDone, timers.restored)
	}
	if _, err := os.Stat(filepath.Join(bf.Root, "etc/dae/config.dae")); err != nil {
		t.Fatalf("legacy config.dae missing after recover: %v", err)
	}
}

func TestRuleConflictExplicitChoices(t *testing.T) {
	base := t.TempDir()
	ctx := context.Background()

	bf, err := configfixture.Materialize(base, configfixture.ScenarioRulesConflictDrift)
	if err != nil {
		t.Fatal(err)
	}

	// Default inspect blocks on conflict.
	repBlocked, err := Inspect(ctx, InspectOptions{Root: bf.Root, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(repBlocked.BlockingIssues()) == 0 {
		t.Fatal("expected conflict to block by default")
	}

	// Explicit keep-external resolves to external_dae.
	repExt, err := Inspect(ctx, InspectOptions{Root: bf.Root, Offline: true, RuleChoice: RuleChoiceKeepExternal})
	if err != nil {
		t.Fatal(err)
	}
	if repExt.DetectedMode != "external_dae" || len(repExt.BlockingIssues()) != 0 {
		t.Fatalf("expected external_dae with keep-external, got mode=%s issues=%+v", repExt.DetectedMode, repExt.Issues)
	}

	// Explicit adopt-dae resolves cleanly using config.dae rules B.
	repDAE, err := Inspect(ctx, InspectOptions{Root: bf.Root, Offline: true, RuleChoice: RuleChoiceAdoptDAE})
	if err != nil {
		t.Fatal(err)
	}
	if repDAE.DetectedMode != "managed_custom_dae" || len(repDAE.Candidate.DAERules) != 1 || repDAE.Candidate.DAERules[0].Value != "b-only.example.test" {
		t.Fatalf("expected adopt-dae rule b-only.example.test, got %+v", repDAE.Candidate.DAERules)
	}
}

func TestPreActivationRecoverQuarantinesCandidateWithoutTouchingLegacy(t *testing.T) {
	base := t.TempDir()
	ctx := context.Background()
	bf, err := configfixture.Materialize(base, configfixture.ScenarioStandaloneMITM)
	if err != nil {
		t.Fatal(err)
	}
	opts := InspectOptions{Root: bf.Root, Offline: true}
	if _, err := Import(ctx, opts); err != nil {
		t.Fatalf("Import: %v", err)
	}
	rec, err := Recover(ctx, bf.Root, false, NoopTimerController{})
	if err != nil {
		t.Fatalf("pre-activation Recover: %v", err)
	}
	if rec.Action != "candidate_quarantined" {
		t.Fatalf("expected candidate_quarantined, got %+v", rec)
	}
	if _, err := os.Stat(candidateDBPath(bf.Root)); !os.IsNotExist(err) {
		t.Fatalf("expected candidate moved to quarantine, stat err=%v", err)
	}
}

func TestReviewFixes_RecoverPreVerifiesBackupBeforeTouchingLiveDB(t *testing.T) {
	base := t.TempDir()
	ctx := context.Background()
	bf, err := configfixture.Materialize(base, configfixture.ScenarioCustomDAESingle)
	if err != nil {
		t.Fatal(err)
	}
	opts := InspectOptions{Root: bf.Root, Offline: true}
	prep, err := Prepare(ctx, opts, NoopTimerController{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(ctx, bf.Root, prep.BackupDir, prep.Manifest.TimerStates); err != nil {
		t.Fatal(err)
	}

	// Corrupt one backed-up file in manifest.
	corruptTarget := filepath.Join(prep.BackupDir, filepath.FromSlash(prep.Manifest.Files[0].BackupRel))
	if err := os.WriteFile(corruptTarget, []byte("corrupted-backup"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Recover(ctx, bf.Root, true, NoopTimerController{}); err == nil {
		t.Fatal("expected Recover to fail on corrupt backup file")
	}
	// Live DB MUST remain intact and still in sqlite_managed mode!
	st, err := configdb.Open(liveDBPath(bf.Root), configdb.OpenOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("live router.db should not have been archived when backup failed pre-verification: %v", err)
	}
	defer st.Close()
	meta, err := st.Meta(ctx)
	if err != nil || meta.ActiveMode != "sqlite_managed" {
		t.Fatalf("expected live DB still sqlite_managed, got %+v err=%v", meta, err)
	}
}

func TestRecoverRequiresLinkedBackup(t *testing.T) {
	ctx := context.Background()
	bf, e := configfixture.Materialize(t.TempDir(), configfixture.ScenarioCustomDAESingle)
	if e != nil {
		t.Fatal(e)
	}
	opts := InspectOptions{Root: bf.Root, Offline: true}
	if _, e = Import(ctx, opts); e != nil {
		t.Fatal(e)
	}
	if _, e = Activate(ctx, bf.Root, "", nil); e != nil {
		t.Fatal(e)
	}
	rec, e := Recover(ctx, bf.Root, false, NoopTimerController{})
	if e == nil || rec.Action == "restored_from_backup" {
		t.Fatalf("false recovery: %+v", rec)
	}
	if _, e = os.Stat(liveDBPath(bf.Root)); e != nil {
		t.Fatal("lost live DB", e)
	}
}
