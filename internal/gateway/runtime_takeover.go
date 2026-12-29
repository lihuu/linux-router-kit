package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

// PlanFromSnapshot reconstructs a gateway Plan from a consistent configdb.Snapshot.
func PlanFromSnapshot(snap configdb.Snapshot) Plan {
	p := Plan{
		Config:   snap.Network.Router,
		LinkOnly: snap.Network.LinkOnly,
	}
	switch snap.DAE.Mode {
	case "builtin":
		p.Proxy = &Policy{
			Direct:        append([]string(nil), snap.DAE.ProxyDirect...),
			Ordinary:      append([]string(nil), snap.DAE.ProxyOrdinary...),
			Forced:        append([]string(nil), snap.DAE.ProxyForced...),
			AllowFallback: snap.DAE.ProxyAllowFallback,
			DirectDNS:     snap.DNS.DirectDNS,
			ProtectedDNS:  snap.DNS.ProtectedDNS,
			DirectDomains: append([]string(nil), snap.DNS.DirectDomains...),
		}
	case "managed_custom":
		p.CustomDAE = filepath.Join(runtimeArtifactsDir, "config.dae")
	case "external":
		if snap.DAE.CustomPath != "" {
			p.CustomDAE = snap.DAE.CustomPath
		} else {
			p.CustomDAE = customDAEFile
		}
	}
	return p
}

// decodeFromSQLite verifies a headerless pure Netplan file against the active
// SQLite configuration snapshot and hardware MAC identity binding.
func decodeFromSQLite(f nettxn.File) (Plan, error) {
	st, err := openConfigDBReadOnly()
	if err != nil {
		return Plan{}, fmt.Errorf("sqlite config unavailable for netplan verification: %w", err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return Plan{}, err
	}
	if !snap.Network.Configured {
		return Plan{}, nettxn.ErrConflict
	}
	inv := emptyInventoryForMACs(snap.Network.Router.ExpectedMAC)
	core, err := configgen.GenerateCore(snap, inv, false, true)
	if err != nil {
		return Plan{}, err
	}
	if !bytes.Equal(f.Data, []byte(core.NetplanYAML)) {
		return Plan{}, nettxn.ErrConflict
	}
	p := PlanFromSnapshot(snap)
	return p, sysMatches(p.Config)
}

// encodeForSQLiteManaged renders a pure Netplan candidate without embedding
// business JSON in the # lrk header comment.
func encodeForSQLiteManaged(snap configdb.Snapshot, inv router.Inventory) (nettxn.File, error) {
	core, err := configgen.GenerateCore(snap, inv, false, true)
	if err != nil {
		return nettxn.File{}, err
	}
	return nettxn.File{Mode: 0600, Data: []byte(core.NetplanYAML)}, nil
}

// ServiceApplyHooks abstracts service validation and lifecycle for deterministic
// ordered apply and mid-flight rollback testing.
type ServiceApplyHooks struct {
	ValidateMITM func(tomlPath string) error
	RestartMITM  func() error
	StopMITM     func() error
	CheckMITM    func(listenAddr string) error
	ValidateDAE  func(configPath string) error
	ReloadDAE    func() error
	StopDAE      func() error
}

// ApplyManagedSnapshot applies a validated SQLite Snapshot to runtimeDir with:
//   - MITM-before-DAE ordering on enable / port update
//   - DAE-before-MITM ordering on disable
//   - Automatic rollback to previous revision snapshot on mid-flight failure
//   - Separation of desired revision vs apply_state
func ApplyManagedSnapshot(ctx context.Context, st *configdb.Store, runtimeDir string, prevRev int64, hooks ServiceApplyHooks) error {
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return err
	}
	if runtimeDir == "" {
		runtimeDir = runtimeArtifactsDir
	}
	if err := mkdirAllWithMode(runtimeDir, 0755); err != nil {
		return err
	}

	// Build candidate artifacts first (fail before mutating runtime or services).
	mitmArt, err := configgen.GenerateMITM(snap, runtimeDir)
	if err != nil {
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component: "mitm", DesiredRevision: snap.Meta.CurrentRevision, Status: "failed", LastError: err.Error(),
		})
		return err
	}
	desc := mitmArt.Descriptor
	builtinNode := ""
	if snap.DAE.Mode == "builtin" {
		builtinNode = textFile(nodeFile)
	}
	daeArt, err := configgen.GenerateDAE(snap, &desc, builtinNode, runtimeDir)
	if err != nil {
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component: "dae", DesiredRevision: snap.Meta.CurrentRevision, Status: "failed", LastError: err.Error(),
		})
		return err
	}

	// Stage and validate candidates in a temp directory before touching live runtimeDir.
	stageDir, err := os.MkdirTemp(runtimeDir, ".lrk-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	if snap.MITM.ServiceEnabled {
		stageMITM, serr := configgen.GenerateMITM(snap, stageDir)
		if serr != nil {
			return serr
		}
		if err := materializeCandidateFiles(stageMITM.Files, stageDir, false); err != nil {
			return err
		}
		if hooks.ValidateMITM != nil {
			if err := hooks.ValidateMITM(stageMITM.Files[0].Path); err != nil {
				_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
					Component: "mitm", DesiredRevision: snap.Meta.CurrentRevision, Status: "failed", LastError: err.Error(),
				})
				return fmt.Errorf("candidate MITM validation failed: %w", err)
			}
		}
	}
	if daeArt.ConfigText != "" {
		stageDAE := filepath.Join(stageDir, "config.dae")
		if err := writeAtomicWithMode(stageDAE, []byte(daeArt.ConfigText), 0640); err != nil {
			return err
		}
		if hooks.ValidateDAE != nil {
			if err := hooks.ValidateDAE(stageDAE); err != nil {
				_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
					Component: "dae", DesiredRevision: snap.Meta.CurrentRevision, Status: "failed", LastError: err.Error(),
				})
				return fmt.Errorf("candidate DAE validation failed: %w", err)
			}
		}
	}

	// Capture rollback helper using previous snapshot if available.
	rollback := func(cause error) error {
		if prevRev <= 0 {
			return cause
		}
		prevSnap, lerr := st.LoadRevisionSnapshot(ctx, prevRev)
		if lerr != nil {
			return errors.Join(cause, fmt.Errorf("load previous snapshot rev %d: %w", prevRev, lerr))
		}
		if prevMITM, merr := configgen.GenerateMITM(prevSnap, runtimeDir); merr == nil {
			if prevSnap.MITM.ServiceEnabled {
				_ = materializeCandidateFiles(prevMITM.Files, runtimeDir, true)
				if hooks.RestartMITM != nil {
					_ = hooks.RestartMITM()
				}
			} else if hooks.StopMITM != nil {
				_ = hooks.StopMITM()
			}
			prevDesc := prevMITM.Descriptor
			if prevDAE, derr := configgen.GenerateDAE(prevSnap, &prevDesc, builtinNode, runtimeDir); derr == nil && prevDAE.ConfigText != "" {
				_ = stageDAERelativeSubscriptionFiles(prevSnap, runtimeDir)
				cfgPath := filepath.Join(runtimeDir, "config.dae")
				_ = writeAtomicWithMode(cfgPath, []byte(prevDAE.ConfigText), 0640)
				daeSourcesChown(cfgPath)
				_ = writeAtomicWithMode(filepath.Join(runtimeDir, "dae.env"), []byte("DAE_CONFIG="+cfgPath+"\n"), 0640)
				if hooks.ReloadDAE != nil {
					_ = hooks.ReloadDAE()
				}
			}
		}
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component:       "dae",
			DesiredRevision: snap.Meta.CurrentRevision,
			AppliedRevision: prevRev,
			Status:          "failed",
			LastError:       cause.Error(),
		})
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component:       "mitm",
			DesiredRevision: snap.Meta.CurrentRevision,
			AppliedRevision: prevRev,
			Status:          "failed",
			LastError:       cause.Error(),
		})
		return cause
	}

	daeCfgPath := filepath.Join(runtimeDir, "config.dae")
	daeEnvFilePath := filepath.Join(runtimeDir, "dae.env")

	applyDAE := func() error {
		if daeArt.Mode == "disabled" {
			if hooks.StopDAE != nil {
				if err := hooks.StopDAE(); err != nil {
					return err
				}
			}
			_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
				Component:       "dae",
				DesiredRevision: snap.Meta.CurrentRevision,
				AppliedRevision: snap.Meta.CurrentRevision,
				Status:          "applied",
			})
			return nil
		}
		if daeArt.Mode == "external" {
			_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
				Component:       "dae",
				DesiredRevision: snap.Meta.CurrentRevision,
				AppliedRevision: snap.Meta.CurrentRevision,
				Status:          "applied",
				ArtifactPath:    daeArt.TargetPath,
			})
			return nil
		}
		if err := stageDAERelativeSubscriptionFiles(snap, runtimeDir); err != nil {
			return err
		}
		if err := writeAtomicWithMode(daeCfgPath, []byte(daeArt.ConfigText), 0640); err != nil {
			return err
		}
		daeSourcesChown(daeCfgPath)
		if err := writeAtomicWithMode(daeEnvFilePath, []byte("DAE_CONFIG="+daeCfgPath+"\n"), 0640); err != nil {
			return err
		}
		if hooks.ReloadDAE != nil {
			if err := hooks.ReloadDAE(); err != nil {
				return fmt.Errorf("dae reload failed: %w", err)
			}
		}
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component:       "dae",
			DesiredRevision: snap.Meta.CurrentRevision,
			AppliedRevision: snap.Meta.CurrentRevision,
			Status:          "applied",
			ArtifactPath:    daeCfgPath,
			ArtifactDigest:  daeArt.SHA256,
		})
		return nil
	}

	applyMITM := func() error {
		if !snap.MITM.ServiceEnabled {
			if hooks.StopMITM != nil {
				if err := hooks.StopMITM(); err != nil {
					return err
				}
			}
			_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
				Component:       "mitm",
				DesiredRevision: snap.Meta.CurrentRevision,
				AppliedRevision: snap.Meta.CurrentRevision,
				Status:          "applied",
			})
			return nil
		}
		if err := materializeCandidateFiles(mitmArt.Files, runtimeDir, true); err != nil {
			return err
		}
		if hooks.RestartMITM != nil {
			if err := hooks.RestartMITM(); err != nil {
				return fmt.Errorf("mitm restart failed: %w", err)
			}
		}
		if hooks.CheckMITM != nil {
			if err := hooks.CheckMITM(snap.MITM.Listen); err != nil {
				return fmt.Errorf("mitm readiness check failed: %w", err)
			}
		}
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component:       "mitm",
			DesiredRevision: snap.Meta.CurrentRevision,
			AppliedRevision: snap.Meta.CurrentRevision,
			Status:          "applied",
			ArtifactPath:    mitmArt.Files[0].Path,
			ArtifactDigest:  mitmArt.Files[0].SHA256,
		})
		return nil
	}

	// Dependency order:
	// - When MITM is enabled: start/verify MITM FIRST, then point DAE at MITM.
	// - When MITM is disabled: remove MITM from DAE FIRST, then stop MITM.
	if snap.MITM.ServiceEnabled {
		if err := applyMITM(); err != nil {
			return rollback(err)
		}
		if err := applyDAE(); err != nil {
			return rollback(err)
		}
	} else {
		if err := applyDAE(); err != nil {
			return rollback(err)
		}
		if err := applyMITM(); err != nil {
			return rollback(err)
		}
	}

	// Persist last-known-good snapshot for power-loss recovery & future rollbacks.
	if err := st.SaveRevisionSnapshot(ctx, snap); err != nil {
		return err
	}
	return nil
}

// RollbackSQLiteRevision restores the database to a previous committed snapshot
// when a network transaction rolls back, preventing background tasks from
// re-applying the rejected revision.
func RollbackSQLiteRevision(ctx context.Context, st *configdb.Store, targetRev int64, reason string) (int64, error) {
	prevSnap, err := st.LoadRevisionSnapshot(ctx, targetRev)
	if err != nil {
		return 0, err
	}
	meta, err := st.Meta(ctx)
	if err != nil {
		return 0, err
	}
	newRev, err := st.ApplyFullSnapshot(ctx, meta.CurrentRevision, "nettxn-rollback", "rollback to rev "+fmt.Sprint(targetRev)+": "+reason, prevSnap)
	if err != nil {
		return 0, err
	}
	rolledSnap, err := st.ReadSnapshot(ctx)
	if err == nil {
		_ = st.SaveRevisionSnapshot(ctx, rolledSnap)
	}
	for _, comp := range []string{"core", "dae", "mitm"} {
		_, _ = st.SaveApplyState(ctx, configdb.ApplyState{
			Component:       comp,
			DesiredRevision: newRev,
			AppliedRevision: newRev,
			Status:          "rolled_back",
			LastError:       strings.TrimSpace(reason),
		})
	}
	return newRev, nil
}

func sumBytesHex(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

var _ = sumBytesHex
