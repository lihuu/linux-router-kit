package migrate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
	"linux-router-kit/internal/router"
)

// TimerController abstracts pausing/restoring legacy systemd timers during migration.
type TimerController interface {
	PauseLegacyTimers() (prevStates map[string]string, err error)
	RestoreLegacyTimers(prevStates map[string]string) error
}

// NoopTimerController is used in offline/synthetic runs where no host systemd exists.
type NoopTimerController struct{}

func (NoopTimerController) PauseLegacyTimers() (map[string]string, error) {
	return map[string]string{}, nil
}
func (NoopTimerController) RestoreLegacyTimers(map[string]string) error { return nil }

// ValidatorHooks lets verify call real binaries in Linux environments or mocks in tests.
type ValidatorHooks struct {
	ValidateDAE  func(configPath string) error
	ValidateMITM func(tomlPath string) error
}

// BackupManifest records every backed-up file, its original mode, and SHA-256 digest.
type BackupManifest struct {
	MigrationID string            `json:"migration_id"`
	CreatedAt   string            `json:"created_at"`
	InputDigest string            `json:"input_digest"`
	TimerStates map[string]string `json:"timer_states"`
	Files       []BackupFileEntry `json:"files"`
}

// BackupFileEntry describes one file captured in prepare.
type BackupFileEntry struct {
	LogicalPath string `json:"logical_path"`
	BackupRel   string `json:"backup_rel"`
	Mode        uint32 `json:"mode"`
	SHA256      string `json:"sha256"`
}

// PrepareResult reports the backup directory and migration ID created by prepare.
type PrepareResult struct {
	MigrationID string         `json:"migration_id"`
	BackupDir   string         `json:"backup_dir"`
	InputDigest string         `json:"input_digest"`
	Manifest    BackupManifest `json:"manifest"`
}

// ImportResult reports candidate DB creation and accounting verification.
type ImportResult struct {
	MigrationID   string            `json:"migration_id"`
	CandidatePath string            `json:"candidate_path"`
	InputDigest   string            `json:"input_digest"`
	Revision      int64             `json:"revision"`
	Accounting    []AccountingEntry `json:"accounting"`
	IdempotentHit bool              `json:"idempotent_hit"`
}

// VerifyResult summarizes field-by-field comparison and candidate artifact checks.
type VerifyResult struct {
	Passed          bool              `json:"passed"`
	CandidatePath   string            `json:"candidate_path"`
	Revision        int64             `json:"revision"`
	Diffs           []string          `json:"diffs"`
	UnverifiedItems []string          `json:"unverified_items"`
	ArtifactDigests map[string]string `json:"artifact_digests"`
}

// ActivateResult summarizes atomic cutover from candidate DB to live router.db.
type ActivateResult struct {
	DBPath         string `json:"db_path"`
	ActiveMode     string `json:"active_mode"`
	TargetRevision int64  `json:"target_revision"`
	Stage          string `json:"stage"`
	PreviousBackup string `json:"previous_backup,omitempty"`
}

// RecoverResult summarizes rollback/recovery actions.
type RecoverResult struct {
	Action           string                    `json:"action"` // candidate_quarantined | restored_from_backup | blocked_new_revisions
	RestoredFiles    int                       `json:"restored_files"`
	PreservedNewDB   string                    `json:"preserved_new_db,omitempty"`
	NewRevisions     []configdb.ConfigRevision `json:"new_revisions,omitempty"`
	LegacyKeptIntact bool                      `json:"legacy_kept_intact"`
}

func newMigrationID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "mig-" + time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

func withMigrationLock(root string, fn func() error) error {
	stateDir := rootJoin(root, "/var/lib/linux-router-kit")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	lockFile := filepath.Join(stateDir, ".migrate.lock")
	f, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("migration lock busy: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

func candidateDBPath(root string) string {
	return rootJoin(root, configdb.DefaultDBPath+".candidate")
}

func liveDBPath(root string) string {
	return rootJoin(root, configdb.DefaultDBPath)
}

func backupsRoot(root string) string {
	return rootJoin(root, "/var/lib/linux-router-kit/migration-backups")
}

// Prepare acquires the migration lock, pauses legacy timers, re-checks inspect,
// and writes a checksum-verified backup bundle under migration-backups/<id>.
// Any error releases the lock and restores paused timers.
func Prepare(ctx context.Context, opts InspectOptions, timers TimerController) (PrepareResult, error) {
	if timers == nil {
		timers = NoopTimerController{}
	}
	var out PrepareResult
	err := withMigrationLock(opts.Root, func() error {
		rep, err := Inspect(ctx, opts)
		if err != nil {
			return err
		}
		if len(rep.BlockingIssues()) > 0 {
			return fmt.Errorf("prepare blocked by %d inspect issue(s): %s", len(rep.BlockingIssues()), rep.BlockingIssues()[0].Message)
		}
		timerStates, err := timers.PauseLegacyTimers()
		if err != nil {
			return fmt.Errorf("pause legacy timers: %w", err)
		}
		restoreOnErr := true
		defer func() {
			if restoreOnErr {
				_ = timers.RestoreLegacyTimers(timerStates)
			}
		}()

		migID := newMigrationID()
		bDir := filepath.Join(backupsRoot(opts.Root), migID)
		if err := os.MkdirAll(bDir, 0700); err != nil {
			return err
		}
		manifest := BackupManifest{
			MigrationID: migID,
			CreatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
			InputDigest: rep.InputDigest,
			TimerStates: timerStates,
		}
		for _, src := range rep.Sources {
			if src.Status != "present" && src.Status != "empty" {
				continue
			}
			origFull := rootJoin(opts.Root, src.Path)
			info, err := os.Lstat(origFull)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(origFull)
			if err != nil {
				return err
			}
			rel := filepath.Join("files", filepath.FromSlash(strings.TrimPrefix(src.Path, "/")))
			dst := filepath.Join(bDir, rel)
			if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
				return err
			}
			if err := os.WriteFile(dst, data, 0600); err != nil {
				return err
			}
			// Verify digest immediately after write.
			written, err := os.ReadFile(dst)
			if err != nil {
				return err
			}
			sum := sha256Bytes(written)
			if sum != src.SHA256 {
				return fmt.Errorf("backup digest mismatch for %s", src.Path)
			}
			manifest.Files = append(manifest.Files, BackupFileEntry{
				LogicalPath: src.Path,
				BackupRel:   filepath.ToSlash(rel),
				Mode:        uint32(info.Mode().Perm()),
				SHA256:      sum,
			})
		}
		mBytes, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(bDir, "manifest.json"), append(mBytes, '\n'), 0600); err != nil {
			return err
		}
		restoreOnErr = false
		out = PrepareResult{
			MigrationID: migID,
			BackupDir:   bDir,
			InputDigest: rep.InputDigest,
			Manifest:    manifest,
		}
		return nil
	})
	return out, err
}

// Import imports legacy files into a same-filesystem candidate database
// (router.db.candidate), enforces accounting conservation, integrity_check,
// foreign_key_check, and idempotency. Refuses to import into an already live DB.
func Import(ctx context.Context, opts InspectOptions) (ImportResult, error) {
	var out ImportResult
	err := withMigrationLock(opts.Root, func() error {
		rep, err := Inspect(ctx, opts)
		if err != nil {
			return err
		}
		if rep.ExistingDBState == "sqlite_managed" {
			return configdb.ErrAlreadyLive
		}
		if len(rep.BlockingIssues()) > 0 {
			return fmt.Errorf("import blocked by %d issue(s): %s", len(rep.BlockingIssues()), rep.BlockingIssues()[0].Message)
		}
		for _, acc := range rep.Accounting {
			if !acc.Balanced() {
				return fmt.Errorf("accounting conservation violated for %s: %+v", acc.Category, acc)
			}
		}

		candPath := candidateDBPath(opts.Root)
		// Check if candidate already imported the exact same input_digest (idempotent rerun!).
		if _, statErr := os.Stat(candPath); statErr == nil {
			existing, oerr := configdb.Open(candPath, configdb.OpenOptions{ReadOnly: true})
			if oerr == nil {
				snap, serr := existing.ReadSnapshot(ctx)
				_ = existing.Close()
				if serr == nil && snap.Meta.CurrentRevision > 1 {
					// Check digest match via migration_runs by reopening RW only if needed.
					if matchID, ok := checkCandidateDigestMatch(ctx, candPath, rep.InputDigest); ok {
						out = ImportResult{
							MigrationID:   matchID,
							CandidatePath: candPath,
							InputDigest:   rep.InputDigest,
							Revision:      snap.Meta.CurrentRevision,
							Accounting:    rep.Accounting,
							IdempotentHit: true,
						}
						return nil
					}
				}
			}
		}

		// Build fresh candidate in temp file on the same filesystem, then atomically rename.
		tmpCand := candPath + ".tmp." + fmt.Sprint(time.Now().UnixNano())
		_ = os.Remove(tmpCand)
		_ = os.Remove(tmpCand + "-wal")
		_ = os.Remove(tmpCand + "-shm")

		st, err := configdb.Open(tmpCand, configdb.OpenOptions{})
		if err != nil {
			_ = os.Remove(tmpCand)
			_ = os.Remove(tmpCand + "-wal")
			_ = os.Remove(tmpCand + "-shm")
			return err
		}
		cleanupTmp := func() {
			_ = st.Close()
			_ = os.Remove(tmpCand)
			_ = os.Remove(tmpCand + "-wal")
			_ = os.Remove(tmpCand + "-shm")
		}

		rev, err := st.ApplyFullSnapshot(ctx, 1, "migrate-import", "import legacy configuration", *rep.Candidate)
		if err != nil {
			cleanupTmp()
			return err
		}
		if err := st.IntegrityCheck(ctx); err != nil {
			cleanupTmp()
			return err
		}
		if err := st.ForeignKeyCheck(ctx); err != nil {
			cleanupTmp()
			return err
		}
		migID := newMigrationID()
		repJSON, _ := json.Marshal(rep)
		if err := st.SaveMigrationRun(ctx, configdb.MigrationRun{
			MigrationID:   migID,
			SourceVersion: "legacy-v0",
			InputDigest:   rep.InputDigest,
			Status:        "imported",
			ReportJSON:    string(repJSON),
			IDMapJSON:     "{}",
		}); err != nil {
			cleanupTmp()
			return err
		}
		if err := st.CheckpointAndClose(ctx); err != nil {
			_ = os.Remove(tmpCand)
			return err
		}
		_ = os.Remove(tmpCand + "-wal")
		_ = os.Remove(tmpCand + "-shm")
		if err := os.Chmod(tmpCand, 0600); err != nil {
			_ = os.Remove(tmpCand)
			return err
		}
		_ = os.Remove(candPath + "-wal")
		_ = os.Remove(candPath + "-shm")
		if err := os.Rename(tmpCand, candPath); err != nil {
			_ = os.Remove(tmpCand)
			return err
		}
		saveCandidateDigestMarker(candPath, rep.InputDigest, migID)

		out = ImportResult{
			MigrationID:   migID,
			CandidatePath: candPath,
			InputDigest:   rep.InputDigest,
			Revision:      rev,
			Accounting:    rep.Accounting,
		}
		return nil
	})
	return out, err
}

func checkCandidateDigestMatch(ctx context.Context, candPath, inputDigest string) (string, bool) {
	st, err := configdb.Open(candPath, configdb.OpenOptions{ReadOnly: true})
	if err != nil {
		return "", false
	}
	defer st.Close()
	// Use ExportRedacted? No, check snapshot directly — we need migration_runs;
	// easiest clean check is comparing candidate input digest stored in backup/meta or reading snapshot.
	// Let's inspect the revision summary or add a helper; for now query via SQL-free meta?
	// Actually we can open and check the candidate Snapshot matches! Let's read Snapshot.
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return "", false
	}
	_ = snap
	// Compare inputDigest via a sidecar marker next to candidate DB.
	markerBytes, err := os.ReadFile(candPath + ".digest")
	if err != nil {
		return "", false
	}
	parts := strings.SplitN(strings.TrimSpace(string(markerBytes)), " ", 2)
	if len(parts) == 2 && parts[0] == inputDigest {
		return parts[1], true
	}
	return "", false
}

// SaveCandidateDigestMarker records the candidate input digest for idempotent reruns.
func saveCandidateDigestMarker(candPath, inputDigest, migID string) {
	_ = os.WriteFile(candPath+".digest", []byte(inputDigest+" "+migID+"\n"), 0600)
}

// Verify reloads the candidate DB read-only, compares normalized fields against
// the legacy inspect result, generates temporary candidate artifacts, and runs
// supplied validator hooks without touching real interfaces.
func Verify(ctx context.Context, opts InspectOptions, hooks ValidatorHooks) (VerifyResult, error) {
	rep, err := Inspect(ctx, opts)
	if err != nil {
		return VerifyResult{}, err
	}
	candPath := candidateDBPath(opts.Root)
	st, err := configdb.Open(candPath, configdb.OpenOptions{ReadOnly: true})
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open candidate db: %w", err)
	}
	defer st.Close()

	if err := st.IntegrityCheck(ctx); err != nil {
		return VerifyResult{}, err
	}
	if err := st.ForeignKeyCheck(ctx); err != nil {
		return VerifyResult{}, err
	}

	got, err := st.ReadSnapshot(ctx)
	if err != nil {
		return VerifyResult{}, err
	}
	want := *rep.Candidate

	var diffs []string
	var unverified []string
	digests := map[string]string{}

	// Field-by-field normalized comparison
	if got.Network.Configured != want.Network.Configured || got.Network.LinkOnly != want.Network.LinkOnly {
		diffs = append(diffs, "network configured/link_only mismatch")
	}
	if got.Network.Router.WAN.Interface != want.Network.Router.WAN.Interface || got.Network.Router.WAN.Mode != want.Network.Router.WAN.Mode {
		diffs = append(diffs, "network WAN interface/mode mismatch")
	}
	if !slices.Equal(got.Network.Router.LAN.Interfaces, want.Network.Router.LAN.Interfaces) {
		diffs = append(diffs, fmt.Sprintf("LAN interface order mismatch: got=%v want=%v", got.Network.Router.LAN.Interfaces, want.Network.Router.LAN.Interfaces))
	}
	if got.DAE.Mode != want.DAE.Mode || got.DAE.FallbackOutbound != want.DAE.FallbackOutbound {
		diffs = append(diffs, fmt.Sprintf("DAE mode/fallback mismatch: got=(%s,%s) want=(%s,%s)", got.DAE.Mode, got.DAE.FallbackOutbound, want.DAE.Mode, want.DAE.FallbackOutbound))
	}
	if !rulesEquivalent(got.DAERules, want.DAERules) {
		diffs = append(diffs, fmt.Sprintf("DAE rules mismatch: got=%d want=%d", len(got.DAERules), len(want.DAERules)))
	}
	if len(got.MITMModules) != len(want.MITMModules) {
		diffs = append(diffs, fmt.Sprintf("MITM modules count mismatch: got=%d want=%d", len(got.MITMModules), len(want.MITMModules)))
	} else {
		for i := range want.MITMModules {
			if got.MITMModules[i].Filename != want.MITMModules[i].Filename || got.MITMModules[i].SHA256 != want.MITMModules[i].SHA256 {
				diffs = append(diffs, fmt.Sprintf("MITM module %q digest/order mismatch", want.MITMModules[i].Filename))
			}
		}
	}
	if len(got.ComponentOwnership) != len(want.ComponentOwnership) {
		diffs = append(diffs, "component ownership count mismatch")
	}
	if len(got.ComponentConsumers) != len(want.ComponentConsumers) {
		diffs = append(diffs, "component consumers count mismatch")
	}

	// Temporary artifact generation + optional binary validation.
	tmpGen, err := os.MkdirTemp("", "lrk-verify-*")
	if err != nil {
		return VerifyResult{}, err
	}
	defer os.RemoveAll(tmpGen)

	if got.Network.Configured {
		core, cerr := configgen.GenerateCore(got, router.Inventory{}, got.DNS.HomeDNSEnabled, true)
		if cerr != nil {
			diffs = append(diffs, "core generation failed: "+cerr.Error())
		} else {
			for k, v := range core.Digests {
				digests["core_"+k] = v
			}
		}
	}
	mitmArt, merr := configgen.GenerateMITM(got, tmpGen)
	if merr != nil {
		diffs = append(diffs, "mitm generation failed: "+merr.Error())
	} else {
		for _, f := range mitmArt.Files {
			if err := os.MkdirAll(filepath.Dir(f.Path), 0755); err != nil {
				return VerifyResult{}, err
			}
			if err := os.WriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
				return VerifyResult{}, err
			}
		}
		digests["mitm_toml"] = mitmArt.Files[0].SHA256
		if hooks.ValidateMITM != nil {
			if err := hooks.ValidateMITM(mitmArt.Files[0].Path); err != nil {
				diffs = append(diffs, "lrk-mitm validate failed: "+err.Error())
			}
		} else {
			unverified = append(unverified, "lrk-mitm binary validator not provided in this environment")
		}
	}

	builtinNode := ""
	if got.DAE.Mode == "builtin" {
		if raw, rerr := os.ReadFile(rootJoin(opts.Root, "/etc/linux-router-kit/node.url")); rerr == nil {
			builtinNode = strings.TrimSpace(string(raw))
		}
	}
	daeArt, derr := configgen.GenerateDAE(got, nil, builtinNode, tmpGen)
	if derr != nil {
		diffs = append(diffs, "dae generation failed: "+derr.Error())
	} else if daeArt.ConfigText != "" {
		digests["dae_config"] = daeArt.SHA256
		daeOut := filepath.Join(tmpGen, "config.dae")
		if err := os.WriteFile(daeOut, []byte(daeArt.ConfigText), 0640); err != nil {
			return VerifyResult{}, err
		}
		if hooks.ValidateDAE != nil {
			if err := hooks.ValidateDAE(daeOut); err != nil {
				diffs = append(diffs, "dae validate failed: "+err.Error())
			}
		} else {
			unverified = append(unverified, "dae binary validator not provided in this environment")
		}
	}

	if opts.Offline {
		unverified = append(unverified, "live network interface MAC match and real traffic verification deferred to target Linux host")
	}

	res := VerifyResult{
		Passed:          len(diffs) == 0,
		CandidatePath:   candPath,
		Revision:        got.Meta.CurrentRevision,
		Diffs:           diffs,
		UnverifiedItems: unverified,
		ArtifactDigests: digests,
	}
	if !res.Passed {
		return res, fmt.Errorf("verify failed with %d diff(s): %s", len(diffs), strings.Join(diffs, "; "))
	}
	return res, nil
}

// Activate performs crash-safe promotion of router.db.candidate to router.db,
// persisting activation_state and an initial rollback snapshot, flushing WAL,
// and cleaning up companion files so no live WAL is ever partially copied.
func Activate(ctx context.Context, root, backupDir string, timerStates map[string]string) (ActivateResult, error) {
	var out ActivateResult
	err := withMigrationLock(root, func() error {
		candPath := candidateDBPath(root)
		livePath := liveDBPath(root)
		if _, err := os.Stat(candPath); err != nil {
			return fmt.Errorf("candidate database missing at %s: %w", candPath, err)
		}

		// Record switching stage, checkpoint WAL, and close cleanly before atomic rename.
		st, err := configdb.Open(candPath, configdb.OpenOptions{})
		if err != nil {
			return err
		}
		snap, err := st.ReadSnapshot(ctx)
		if err != nil {
			_ = st.Close()
			return err
		}
		targetMode := "sqlite_managed"
		if snap.DAE.Mode == "external" {
			targetMode = "external_dae"
		}
		if err := st.SaveActivationState(ctx, configdb.ActivationState{
			Stage:          "switching",
			PrevMode:       "legacy",
			PrevRevision:   0,
			TargetRevision: snap.Meta.CurrentRevision,
			BackupDir:      backupDir,
			TimerStates:    timerStates,
		}); err != nil {
			_ = st.Close()
			return err
		}
		if err := st.SaveRevisionSnapshot(ctx, snap); err != nil {
			_ = st.Close()
			return err
		}
		if err := st.SetActiveMode(ctx, targetMode); err != nil {
			_ = st.Close()
			return err
		}
		if err := st.SaveActivationState(ctx, configdb.ActivationState{
			Stage:          "activated",
			PrevMode:       "legacy",
			PrevRevision:   0,
			TargetRevision: snap.Meta.CurrentRevision,
			BackupDir:      backupDir,
			TimerStates:    timerStates,
		}); err != nil {
			_ = st.Close()
			return err
		}
		if err := st.CheckpointAndClose(ctx); err != nil {
			return err
		}
		_ = os.Remove(candPath + "-wal")
		_ = os.Remove(candPath + "-shm")
		_ = os.Remove(livePath + "-wal")
		_ = os.Remove(livePath + "-shm")
		if err := os.Chmod(candPath, 0600); err != nil {
			return err
		}
		if err := os.Rename(candPath, livePath); err != nil {
			return err
		}
		_ = os.Remove(candPath + ".digest")

		out = ActivateResult{
			DBPath:         livePath,
			ActiveMode:     targetMode,
			TargetRevision: snap.Meta.CurrentRevision,
			Stage:          "activated",
			PreviousBackup: backupDir,
		}
		return nil
	})
	return out, err
}

// Recover rolls back either a pre-activation candidate or an activated/interrupted
// cutover. If the new SQLite DB already accepted new writes after activation,
// silent rollback is REFUSED: Recover backs up the new DB, lists new revisions,
// and requires confirmDiscardNew=true.
func Recover(ctx context.Context, root string, confirmDiscardNew bool, timers TimerController) (RecoverResult, error) {
	if timers == nil {
		timers = NoopTimerController{}
	}
	var out RecoverResult
	err := withMigrationLock(root, func() error {
		candPath := candidateDBPath(root)
		livePath := liveDBPath(root)

		// Case 1: Pre-activation failure (candidate exists, live DB does not).
		if _, liveErr := os.Stat(livePath); os.IsNotExist(liveErr) {
			if _, candErr := os.Stat(candPath); candErr == nil {
				quarantine := candPath + ".quarantine." + fmt.Sprint(time.Now().Unix())
				if err := os.Rename(candPath, quarantine); err != nil {
					return err
				}
				_ = os.Remove(candPath + "-wal")
				_ = os.Remove(candPath + "-shm")
				_ = os.Remove(candPath + ".digest")
			}
			out = RecoverResult{
				Action:           "candidate_quarantined",
				LegacyKeptIntact: true,
			}
			return nil
		}

		// Case 2: Live DB exists — inspect activation_state and check for post-cutover writes.
		st, err := configdb.Open(livePath, configdb.OpenOptions{})
		if err != nil {
			return err
		}
		snap, err := st.ReadSnapshot(ctx)
		if err != nil {
			_ = st.Close()
			return err
		}
		if snap.Meta.CurrentRevision > snap.Activation.TargetRevision && snap.Activation.TargetRevision > 0 {
			// New writes were accepted after cutover! Preserve the new DB FIRST!
			preserved := livePath + ".pre-recover." + time.Now().UTC().Format("20060102T150405Z")
			if err := st.Backup(ctx, preserved); err != nil {
				_ = st.Close()
				return fmt.Errorf("backup new db before recovery: %w", err)
			}
			revs, _ := st.ListRevisions(ctx, 50)
			var newer []configdb.ConfigRevision
			for _, r := range revs {
				if r.Revision > snap.Activation.TargetRevision {
					newer = append(newer, r)
				}
			}
			if !confirmDiscardNew {
				_ = st.Close()
				out = RecoverResult{
					Action:           "blocked_new_revisions",
					PreservedNewDB:   preserved,
					NewRevisions:     newer,
					LegacyKeptIntact: true,
				}
				return fmt.Errorf("refusing silent rollback: %d new revision(s) written after activation; preserved full backup at %s", len(newer), preserved)
			}
			out.PreservedNewDB = preserved
			out.NewRevisions = newer
		}

		backupDir := snap.Activation.BackupDir
		timerStates := snap.Activation.TimerStates

		// Pre-verify ALL backup manifest entries and SHA-256 digests BEFORE
		// modifying router.db or overwriting any legacy file!
		type verifiedFile struct {
			dst  string
			data []byte
			mode os.FileMode
		}
		var toRestore []verifiedFile
		if backupDir != "" {
			mBytes, merr := os.ReadFile(filepath.Join(backupDir, "manifest.json"))
			if merr != nil {
				_ = st.Close()
				return fmt.Errorf("read backup manifest before recovery: %w", merr)
			}
			var manifest BackupManifest
			if err := json.Unmarshal(mBytes, &manifest); err != nil {
				_ = st.Close()
				return fmt.Errorf("parse backup manifest before recovery: %w", err)
			}
			for _, f := range manifest.Files {
				src := filepath.Join(backupDir, filepath.FromSlash(f.BackupRel))
				data, rerr := os.ReadFile(src)
				if rerr != nil {
					_ = st.Close()
					return fmt.Errorf("backup file missing for %s: %w", f.LogicalPath, rerr)
				}
				if sha256Bytes(data) != f.SHA256 {
					_ = st.Close()
					return fmt.Errorf("backup integrity failure for %s", f.LogicalPath)
				}
				toRestore = append(toRestore, verifiedFile{
					dst:  rootJoin(root, f.LogicalPath),
					data: data,
					mode: os.FileMode(f.Mode),
				})
			}
			if len(manifest.TimerStates) > 0 {
				timerStates = manifest.TimerStates
			}
		}

		if len(toRestore) == 0 {
			_ = st.Close()
			return fmt.Errorf("cannot recover without a linked, non-empty backup manifest; live database retained")
		}
		// Backup verified — now atomically restore legacy files, then deactivate/archive DB.
		for _, rf := range toRestore {
			if err := os.MkdirAll(filepath.Dir(rf.dst), 0755); err != nil {
				_ = st.Close()
				return err
			}
			if err := atomicWriteFile(rf.dst, rf.data, rf.mode); err != nil {
				_ = st.Close()
				return err
			}
		}

		_ = st.SetActiveMode(ctx, "legacy")
		_ = st.SaveActivationState(ctx, configdb.ActivationState{
			Stage:          "idle",
			PrevMode:       "legacy",
			TargetRevision: 0,
			BackupDir:      backupDir,
			TimerStates:    timerStates,
		})
		_ = st.CheckpointAndClose(ctx)

		// Preserve DB by renaming aside (never delete user data!).
		archivedLive := livePath + ".recovered-aside." + time.Now().UTC().Format("20060102T150405Z")
		if err := os.Rename(livePath, archivedLive); err != nil {
			return err
		}
		_ = os.Remove(livePath + "-wal")
		_ = os.Remove(livePath + "-shm")

		if err := timers.RestoreLegacyTimers(timerStates); err != nil {
			return err
		}

		out.Action = "restored_from_backup"
		out.RestoredFiles = len(toRestore)
		out.LegacyKeptIntact = true
		return nil
	})
	return out, err
}

func atomicWriteFile(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".lrk-restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dst)
}
