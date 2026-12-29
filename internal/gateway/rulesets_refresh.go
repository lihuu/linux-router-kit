package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"linux-router-kit/internal/configdb"
)

type rulesetRefreshItemResult struct {
	Name             string `json:"name"`
	MaskedURL        string `json:"masked_url"`
	Status           string `json:"status"` // updated | unchanged | preserved_on_error
	ActiveGeneration int64  `json:"active_generation"`
	EntryCount       int    `json:"entry_count"`
	SkippedCount     int    `json:"skipped_count"`
	Error            string `json:"error,omitempty"`
}

type rulesetRefreshReport struct {
	Mode     string                     `json:"mode"`
	Revision int64                      `json:"revision"`
	Reloaded bool                       `json:"reloaded"`
	Items    []rulesetRefreshItemResult `json:"items"`
}

func rulesetsCommand(args []string, out io.Writer) error {
	if len(args) < 2 || args[1] != "refresh" {
		return errors.New("Usage: router-kit rulesets refresh [--db PATH] [--runtime-dir DIR]")
	}
	fs := flag.NewFlagSet("rulesets refresh", flag.ContinueOnError)
	fs.SetOutput(out)
	dbPath := fs.String("db", configDBPath, "SQLite configuration database path")
	rtDir := fs.String("runtime-dir", runtimeArtifactsDir, "runtime output directory")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	rep, err := refreshDAERulesets(ctx, *dbPath, *rtDir)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return err
}

// refreshDAERulesets downloads each enabled ruleset outside the SQLite write
// transaction, stages a candidate generation, validates candidate DAE config
// before activating, preserves previous valid generations on fetch/empty/parse/
// validation failure, then rebuilds and reloads active DAE.
func refreshDAERulesets(ctx context.Context, dbPath, rtDir string) (rulesetRefreshReport, error) {
	if err := rejectIfPendingTxn(); err != nil {
		return rulesetRefreshReport{}, err
	}
	if dbPath == "" {
		dbPath = configDBPath
	}
	if rtDir == "" {
		rtDir = runtimeArtifactsDir
	}
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return rulesetRefreshReport{Mode: "legacy"}, nil
	}
	st, err := configdb.Open(dbPath, configdb.OpenOptions{})
	if err != nil {
		return rulesetRefreshReport{}, err
	}
	defer st.Close()

	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return rulesetRefreshReport{}, err
	}
	rep := rulesetRefreshReport{
		Mode:     snap.Meta.ActiveMode,
		Revision: snap.Meta.CurrentRevision,
		Items:    []rulesetRefreshItemResult{},
	}
	if snap.Meta.ActiveMode != "sqlite_managed" || snap.DAE.Mode != "managed_custom" {
		return rep, nil
	}

	type download struct {
		index      int
		id         int64
		digest     string
		entries    []configdb.DAERulesetEntry
		generation int64
	}
	var downloads []download
	var firstErr error
	for _, rs := range snap.DAERulesets {
		if !rs.Enabled {
			continue
		}
		item := rulesetRefreshItemResult{
			Name:             rs.Name,
			MaskedURL:        configdb.MaskURL(rs.SourceURL),
			ActiveGeneration: rs.ActiveGeneration,
		}
		// Fetch outside DB write transaction!
		body, ferr := daeRuleSetFetcherFn(rs.SourceURL)
		if ferr != nil {
			item.Status = "preserved_on_error"
			item.Error = redactDAESourceSecrets(ferr.Error(), rs.SourceURL)
			rep.Items = append(rep.Items, item)
			if firstErr == nil {
				firstErr = fmt.Errorf("ruleset %q fetch failed: %s", rs.Name, item.Error)
			}
			continue
		}
		entries, skipped, _ := configdb.ParseRulesetBody(body)
		if len(entries) == 0 {
			item.Status = "preserved_on_error"
			item.SkippedCount = skipped
			item.Error = "fetched ruleset produced zero valid entries; keeping previous generation"
			rep.Items = append(rep.Items, item)
			if firstErr == nil {
				firstErr = fmt.Errorf("ruleset %q empty after parse", rs.Name)
			}
			continue
		}
		sum := sha256.Sum256([]byte(body))
		digest := hex.EncodeToString(sum[:])

		item.EntryCount = len(entries)
		item.SkippedCount = skipped
		downloads = append(downloads, download{index: len(rep.Items), id: rs.ID, digest: digest, entries: entries})
		rep.Items = append(rep.Items, item)
	}
	if len(downloads) == 0 {
		return rep, firstErr
	}

	// No lock during network I/O. Publish one validated snapshot and a single
	// reload under the same guard as Begin, using the pre-download revision.
	rev := snap.Meta.CurrentRevision
	err = withDAEGuard(func() error {
		reloaded, err := applyDAEEdit(ctx, st, snap, rtDir, false, func(tx *configdb.Store) error {
			for i := range downloads {
				d := &downloads[i]
				gen, e := tx.StageRulesetGeneration(ctx, d.id, d.digest, d.entries, rep.Items[d.index].SkippedCount)
				if e != nil {
					return e
				}
				next, e := tx.ActivateRulesetGeneration(ctx, rev, "ruleset-refresh", d.id, gen)
				if e != nil {
					return e
				}
				rev = next
				d.generation = gen
			}
			return nil
		})
		if err == nil {
			rep.Reloaded = reloaded
			rep.Revision = rev
		}
		return err
	})
	for _, d := range downloads {
		item := &rep.Items[d.index]
		if err != nil {
			item.Status = "preserved_on_error"
			item.Error = err.Error()
			continue
		}
		item.Status = "updated"
		item.ActiveGeneration = d.generation
	}
	return rep, errors.Join(firstErr, err)
}
