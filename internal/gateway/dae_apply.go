package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"linux-router-kit/internal/configdb"
)

// applyDAEEdit keeps the candidate private until the running service accepts
// it. The previous inode stays available even if the filesystem fills up.
// The caller serializes the operation with the network transaction guard.
func applyDAEEdit(ctx context.Context, st *configdb.Store, before configdb.Snapshot, rt string, syncMITM bool, edit func(*configdb.Store) error) (bool, error) {
	path := resolveManagedDAEConfigPath(rt)
	var previous string
	var published, reloadAttempted, mitmWritten bool
	defer func() {
		if previous != "" {
			_ = os.Remove(previous)
			_ = os.Remove(filepath.Dir(previous))
		}
	}()
	publish := func(data []byte) error {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		// Validate beside config.dae so relative file:// resources resolve as on startup.
		if bin := daeSourcesResolveBin(); bin != "" {
			f, err := os.CreateTemp(dir, ".lrk-check-*.dae")
			if err != nil {
				return err
			}
			defer os.Remove(f.Name())
			_, werr := f.Write(data)
			if err := errors.Join(werr, f.Close()); err != nil {
				return err
			}
			if out, err := daeSourcesValidate(bin, f.Name()); err != nil {
				return fmt.Errorf("candidate dae validate failed: %s: %w", strings.TrimSpace(out), err)
			}
		}
		if err := backupExternalDAEOnce(path); err != nil {
			return err
		}
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("refusing to replace non-regular DAE configuration: %s", path)
			}
			tmp, err := os.MkdirTemp(dir, ".lrk-rollback-")
			if err != nil {
				return err
			}
			previous = filepath.Join(tmp, "config.dae")
			if err := os.Link(path, previous); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := writeAtomicWithMode(path, data, 0640); err != nil {
			return err
		}
		published = true
		daeSourcesChown(path)
		if daeSourcesIsActive() {
			reloadAttempted = true
			return reloadDAE()
		}
		return nil
	}
	err := st.WithCandidate(ctx, func(tx *configdb.Store) error {
		if err := edit(tx); err != nil {
			return err
		}
		next, err := tx.ReadSnapshot(ctx)
		if err != nil {
			return err
		}
		if next.Meta.ActiveMode != "sqlite_managed" || next.DAE.Mode == "external" {
			return errors.New("DAE no longer managed")
		}
		if syncMITM {
			mitmWritten = true
			if err := materializeSnapshot(next, rebuildOptions{RuntimeDir: rt, Component: "mitm"}); err != nil {
				return err
			}
		}
		return materializeSnapshot(next, rebuildOptions{RuntimeDir: rt, Component: "dae", publishDAE: publish})
	})
	if err == nil {
		return reloadAttempted, nil
	}
	if mitmWritten {
		if restoreErr := materializeSnapshot(before, rebuildOptions{RuntimeDir: rt, Component: "mitm"}); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore MITM: %w", restoreErr))
		}
	}
	if published {
		if previous == "" {
			return false, errors.Join(err, os.Remove(path))
		}
		if restoreErr := os.Rename(previous, path); restoreErr != nil {
			retained := previous
			previous = ""
			return false, errors.Join(err, fmt.Errorf("restore DAE failed, previous file retained at %s: %w", retained, restoreErr))
		}
		if reloadAttempted {
			if restoreErr := reloadDAE(); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("DAE file restored but runtime unconfirmed: %w", restoreErr))
			}
		}
	}
	return false, err
}

func reloadDAE() error {
	if out, err := daeSourcesReload(); err != nil {
		return fmt.Errorf("DAE reload failed: %s: %w", strings.TrimSpace(out), err)
	}
	return nil
}
