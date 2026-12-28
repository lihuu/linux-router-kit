package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"linux-router-kit/internal/migrate"
)

type systemdMigrateTimers struct{}

var legacyMigrateTimerUnits = []string{
	"linux-router-kit-dae-sub.timer",
	"linux-router-kit-dae-rules.timer",
	"linux-router-kit-dae-geo.timer",
}

func (systemdMigrateTimers) PauseLegacyTimers() (map[string]string, error) {
	prev := map[string]string{}
	for _, u := range legacyMigrateTimerUnits {
		state, _ := runWithOutput("", "systemctl", "is-enabled", u)
		state = strings.TrimSpace(state)
		if state == "" {
			state = "not-found"
		}
		prev[u] = state
		if active(u) {
			_ = do("systemctl", "stop", u)
		}
	}
	return prev, nil
}

func (systemdMigrateTimers) RestoreLegacyTimers(prev map[string]string) error {
	for u, st := range prev {
		if st == "enabled" {
			_ = do("systemctl", "start", u)
		}
	}
	return nil
}

func migrateCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("Usage: router-kit migrate inspect|prepare|import|verify|activate|recover|import-dae [--root DIR] [--rule-choice keep-external|adopt-dae|adopt-json] [--backup-dir DIR] [--confirm-discard-new] [--from FILE] [--remote-sources FILE] [--apply] [--skip-refresh]")
	}
	sub := args[1]
	fs := flag.NewFlagSet("migrate "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	rootDir := fs.String("root", "/", "target root directory (use non-/ for offline synthetic inspection/import)")
	ruleChoice := fs.String("rule-choice", "", "explicit conflict resolution: keep-external | adopt-dae | adopt-json")
	backupDir := fs.String("backup-dir", "", "backup directory created by prepare (for activate)")
	confirmDiscard := fs.Bool("confirm-discard-new", false, "confirm rollback even if new revisions were written after activation")
	fromDAE := fs.String("from", "/etc/dae/config.dae", "source DAE config path for import-dae")
	remoteSources := fs.String("remote-sources", "", "optional remote-rule-sources.conf path for import-dae")
	applyImport := fs.Bool("apply", false, "apply import-dae into router.db and switch active_mode to sqlite_managed (default is dry-run)")
	skipRefresh := fs.Bool("skip-refresh", false, "skip fetching remote rulesets immediately after import-dae --apply")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}

	offline := *rootDir != "/" && *rootDir != ""
	opts := migrate.InspectOptions{
		Root:       *rootDir,
		RuleChoice: migrate.RuleChoice(strings.TrimSpace(*ruleChoice)),
		Offline:    offline,
	}

	var timers migrate.TimerController = migrate.NoopTimerController{}
	if !offline {
		timers = systemdMigrateTimers{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	emit := func(v any) error {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}

	switch sub {
	case "inspect":
		rep, err := migrate.Inspect(ctx, opts)
		if err != nil {
			return err
		}
		if err := emit(rep); err != nil {
			return err
		}
		if len(rep.BlockingIssues()) > 0 {
			return fmt.Errorf("inspect found %d blocking issue(s)", len(rep.BlockingIssues()))
		}
		return nil

	case "prepare":
		res, err := migrate.Prepare(ctx, opts, timers)
		if err != nil {
			return err
		}
		return emit(res)

	case "import":
		res, err := migrate.Import(ctx, opts)
		if err != nil {
			return err
		}
		return emit(res)

	case "verify":
		hooks := migrate.ValidatorHooks{}
		if !offline {
			if bin := resolveDAEExecutable(); bin != "" {
				hooks.ValidateDAE = func(cfgPath string) error {
					_, err := runTimeout(25*time.Second, "", bin, "validate", "-c", cfgPath)
					return err
				}
			}
			if bin := resolveMITMExecutable(); bin != "" {
				hooks.ValidateMITM = func(tomlPath string) error {
					_, err := runTimeout(15*time.Second, "", bin, "validate", "--config", tomlPath)
					return err
				}
			}
		}
		res, err := migrate.Verify(ctx, opts, hooks)
		_ = emit(res)
		return err

	case "activate":
		timerStates := readLatestBackupTimerStates(*rootDir, *backupDir)
		res, err := migrate.Activate(ctx, *rootDir, *backupDir, timerStates)
		if err != nil {
			return err
		}
		if !offline {
			// Rebuild runtime artifacts immediately on live host takeover.
			if rebuildErr := rebuildRuntimeArtifacts(ctx); rebuildErr != nil {
				return fmt.Errorf("activated DB at %s, but runtime rebuild failed: %w", res.DBPath, rebuildErr)
			}
			// Restore any timers paused during `migrate prepare`.
			if len(timerStates) > 0 {
				_ = timers.RestoreLegacyTimers(timerStates)
			}
		}
		return emit(res)

	case "recover":
		res, err := migrate.Recover(ctx, *rootDir, *confirmDiscard, timers)
		_ = emit(res)
		return err

	case "import-dae":
		hooks := migrate.ValidatorHooks{}
		if !offline {
			if bin := resolveDAEExecutable(); bin != "" {
				hooks.ValidateDAE = func(cfgPath string) error {
					outTxt, err := runTimeout(25*time.Second, "", bin, "validate", "-c", cfgPath)
					if err != nil {
						return fmt.Errorf("%s %w", strings.TrimSpace(outTxt), err)
					}
					return nil
				}
			}
		}
		rep, err := migrate.ImportExternalDAE(ctx, migrate.ImportDAEOptions{
			Root:              *rootDir,
			ConfigPath:        *fromDAE,
			RemoteSourcesPath: *remoteSources,
			Apply:             *applyImport,
		}, hooks)
		if err != nil {
			_ = emit(rep)
			return err
		}
		if *applyImport && !offline {
			if !*skipRefresh && rep.Rulesets > 0 {
				if _, rerr := refreshDAERulesets(ctx, configDBPath, runtimeArtifactsDir); rerr != nil {
					rep.Warnings = append(rep.Warnings, "rulesets refresh warning: "+rerr.Error())
				}
			}
			if rerr := rebuildRuntimeArtifacts(ctx); rerr != nil {
				return fmt.Errorf("import-dae applied to DB, but runtime rebuild failed: %w", rerr)
			}
			if daeSourcesIsActive() {
				if outTxt, rerr := daeSourcesReload(); rerr != nil {
					return fmt.Errorf("import-dae applied, but DAE reload failed: %s", strings.TrimSpace(outTxt+" "+rerr.Error()))
				}
			}
		}
		return emit(rep)

	default:
		return fmt.Errorf("unknown migrate subcommand %q (expected inspect|prepare|import|verify|activate|recover|import-dae)", sub)
	}
}

func readLatestBackupTimerStates(root, explicitDir string) map[string]string {
	dir := strings.TrimSpace(explicitDir)
	if dir == "" {
		base := filepath.Join(root, "var/lib/linux-router-kit/migration-backups")
		entries, err := os.ReadDir(base)
		if err != nil {
			return nil
		}
		var newest string
		for _, e := range entries {
			if e.IsDir() && e.Name() > newest {
				newest = e.Name()
			}
		}
		if newest == "" {
			return nil
		}
		dir = filepath.Join(base, newest)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil
	}
	var m struct {
		TimerStates map[string]string `json:"timer_states"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m.TimerStates
}
