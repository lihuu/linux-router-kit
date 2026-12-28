package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
		return errors.New("Usage: router-kit migrate inspect|prepare|import|verify|activate|recover [--root DIR] [--rule-choice keep-external|adopt-dae|adopt-json] [--backup-dir DIR] [--confirm-discard-new]")
	}
	sub := args[1]
	fs := flag.NewFlagSet("migrate "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	rootDir := fs.String("root", "/", "target root directory (use non-/ for offline synthetic inspection/import)")
	ruleChoice := fs.String("rule-choice", "", "explicit conflict resolution: keep-external | adopt-dae | adopt-json")
	backupDir := fs.String("backup-dir", "", "backup directory created by prepare (for activate)")
	confirmDiscard := fs.Bool("confirm-discard-new", false, "confirm rollback even if new revisions were written after activation")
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
		res, err := migrate.Activate(ctx, *rootDir, *backupDir, nil)
		if err != nil {
			return err
		}
		if !offline {
			// Rebuild runtime artifacts immediately on live host takeover.
			if rebuildErr := rebuildRuntimeArtifacts(ctx); rebuildErr != nil {
				return fmt.Errorf("activated DB at %s, but runtime rebuild failed: %w", res.DBPath, rebuildErr)
			}
		}
		return emit(res)

	case "recover":
		res, err := migrate.Recover(ctx, *rootDir, *confirmDiscard, timers)
		_ = emit(res)
		return err

	default:
		return fmt.Errorf("unknown migrate subcommand %q (expected inspect|prepare|import|verify|activate|recover)", sub)
	}
}
