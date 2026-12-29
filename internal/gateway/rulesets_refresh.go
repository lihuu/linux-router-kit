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
	"path/filepath"
	"strings"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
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

	anyUpdated := false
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

		// Stage candidate generation.
		candGen, serr := st.StageRulesetGeneration(ctx, rs.ID, digest, entries, skipped)
		if serr != nil {
			item.Status = "preserved_on_error"
			item.Error = serr.Error()
			rep.Items = append(rep.Items, item)
			if firstErr == nil {
				firstErr = serr
			}
			continue
		}

		// Candidate trial-generation + dae validate BEFORE activating generation!
		curSnap, rerr := st.ReadSnapshot(ctx)
		if rerr != nil {
			item.Status = "preserved_on_error"
			item.Error = rerr.Error()
			rep.Items = append(rep.Items, item)
			if firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		trialSnap := curSnap
		trialEntries := map[int64][]configdb.DAERulesetEntry{}
		for k, v := range curSnap.DAERulesetEntries {
			trialEntries[k] = v
		}
		trialEntries[rs.ID] = entries
		trialSnap.DAERulesetEntries = trialEntries
		for i := range trialSnap.DAERulesets {
			if trialSnap.DAERulesets[i].ID == rs.ID {
				trialSnap.DAERulesets[i].ActiveGeneration = candGen
			}
		}

		daeArt, gerr := configgen.GenerateDAE(trialSnap, nil, "", rtDir)
		if gerr != nil {
			item.Status = "preserved_on_error"
			item.Error = "candidate generation failed: " + gerr.Error()
			rep.Items = append(rep.Items, item)
			if firstErr == nil {
				firstErr = gerr
			}
			continue
		}
		if bin := daeSourcesResolveBin(); bin != "" && daeArt.ConfigText != "" {
			tmpFile, terr := os.CreateTemp("", ".lrk-rs-val-*.dae")
			if terr != nil {
				item.Status = "preserved_on_error"
				item.Error = terr.Error()
				rep.Items = append(rep.Items, item)
				if firstErr == nil {
					firstErr = terr
				}
				continue
			}
			tmpPath := tmpFile.Name()
			_, werr := tmpFile.Write([]byte(daeArt.ConfigText))
			_ = tmpFile.Chmod(0640)
			_ = tmpFile.Close()
			if werr != nil {
				_ = os.Remove(tmpPath)
				item.Status = "preserved_on_error"
				item.Error = werr.Error()
				rep.Items = append(rep.Items, item)
				if firstErr == nil {
					firstErr = werr
				}
				continue
			}
			outTxt, verr := daeSourcesValidate(bin, tmpPath)
			_ = os.Remove(tmpPath)
			if verr != nil {
				item.Status = "preserved_on_error"
				item.Error = "candidate dae validate failed: " + strings.TrimSpace(outTxt+" "+verr.Error())
				rep.Items = append(rep.Items, item)
				if firstErr == nil {
					firstErr = errors.New(item.Error)
				}
				continue
			}
		}

		// Re-check current revision right before activating (prevents stale timer overwriting new config!).
		newRev, aerr := st.ActivateRulesetGeneration(ctx, curSnap.Meta.CurrentRevision, "ruleset-refresh", rs.ID, candGen)
		if aerr != nil {
			item.Status = "preserved_on_error"
			item.Error = aerr.Error()
			rep.Items = append(rep.Items, item)
			if firstErr == nil {
				firstErr = aerr
			}
			continue
		}
		rep.Revision = newRev
		item.Status = "updated"
		item.ActiveGeneration = candGen
		item.EntryCount = len(entries)
		item.SkippedCount = skipped
		rep.Items = append(rep.Items, item)
		anyUpdated = true
	}

	if anyUpdated {
		if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{Component: "dae", RuntimeDir: rtDir, DBPath: dbPath}); err != nil {
			return rep, err
		}
		cfgPath := filepath.Join(rtDir, "config.dae")
		if filesExist(cfgPath) && daeSourcesIsActive() {
			if outTxt, err := daeSourcesReload(); err != nil {
				return rep, fmt.Errorf("DAE reload after ruleset refresh failed: %s", strings.TrimSpace(outTxt+" "+err.Error()))
			}
			rep.Reloaded = true
		}
	}
	return rep, firstErr
}
