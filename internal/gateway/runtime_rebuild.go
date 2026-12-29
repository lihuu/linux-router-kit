package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"linux-router-kit/internal/router"
)

// managedDAEConfigPath is the persistent on-disk path where SQLite-managed DAE
// config is written. Overridable in tests.
var managedDAEConfigPath = configgen.DefaultDAEConfigPath

func resolveManagedDAEConfigPath(rtDir string) string {
	if managedDAEConfigPath != configgen.DefaultDAEConfigPath {
		return managedDAEConfigPath
	}
	if rtDir != "" && rtDir != configgen.DefaultRuntimeDir {
		return filepath.Join(rtDir, "config.dae")
	}
	return managedDAEConfigPath
}

func backupExternalDAEOnce(cfgPath string) error {
	raw, err := os.ReadFile(cfgPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if bytes.HasPrefix(raw, []byte("# Generated from SQLite by linux-router-kit (unidirectional artifact)\n")) {
		return nil
	}
	bak := cfgPath + ".pre-sqlite.bak"
	info, err := os.Lstat(bak)
	if os.IsNotExist(err) {
		if err := writeAtomicWithMode(bak, raw, 0640); err != nil {
			return fmt.Errorf("backup original DAE: %w", err)
		}
		daeSourcesChown(bak)
	} else if err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular DAE backup: %s", bak)
	}
	saved, err := os.ReadFile(bak)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, saved) {
		return fmt.Errorf("DAE backup does not match original: %s", bak)
	}
	return nil
}

func withDAEGuard(fn func() error) error {
	if err := os.MkdirAll(store.State, 0700); err != nil {
		return err
	}
	return store.WithoutPending(fn)
}

// rebuildOptions controls offline-safe materialization of runtime and persistent
// service artifacts from router.db.
type rebuildOptions struct {
	Component  string // "" (all) | "dae" | "mitm" | "dns"
	RuntimeDir string
	DBPath     string
	publishDAE func([]byte) error
}

func rebuildCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rebuild", flag.ContinueOnError)
	fs.SetOutput(out)
	component := fs.String("component", "", "optional single component to rebuild: dae | mitm | dns")
	rtDir := fs.String("runtime-dir", runtimeArtifactsDir, "runtime output directory")
	dbPath := fs.String("db", configDBPath, "SQLite configuration database path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func() error {
		return rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
			Component:  strings.TrimSpace(*component),
			RuntimeDir: *rtDir,
			DBPath:     *dbPath,
		})
	}
	// A MITM-only systemd pre-start can run while its parent holds the
	// component guard. It never writes DAE, and must not relock the parent.
	if strings.TrimSpace(*component) == "mitm" {
		pending, err := store.PendingInfo()
		if err != nil {
			return err
		}
		if pending.Active {
			return errors.New("pending network transaction")
		}
		if err := run(); err != nil {
			return err
		}
	} else if err := withDAEGuard(run); err != nil {
		return err
	}
	fmt.Fprintln(out, "ok")
	return nil
}

func rebuildRuntimeArtifacts(ctx context.Context) error {
	return rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		RuntimeDir: runtimeArtifactsDir,
		DBPath:     configDBPath,
	})
}

func rebuildRuntimeArtifactsWithOptions(ctx context.Context, opts rebuildOptions) error {
	if opts.RuntimeDir == "" {
		opts.RuntimeDir = runtimeArtifactsDir
	}
	if opts.DBPath == "" {
		opts.DBPath = configDBPath
	}
	if _, err := os.Stat(opts.DBPath); os.IsNotExist(err) {
		// Unmigrated legacy installation: no-op so existing startup scripts keep working.
		return nil
	}
	st, err := configdb.Open(opts.DBPath, configdb.OpenOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("open configdb %s: %w", opts.DBPath, err)
	}
	defer st.Close()
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return err
	}
	return materializeSnapshot(snap, opts)
}

func materializeSnapshot(snap configdb.Snapshot, opts rebuildOptions) error {
	if snap.Meta.ActiveMode != "sqlite_managed" && snap.Meta.ActiveMode != "external_dae" {
		// Candidate/legacy DB has not taken over yet.
		return nil
	}
	if err := mkdirAllWithMode(opts.RuntimeDir, 0755); err != nil {
		return err
	}
	managedMarker := filepath.Join(opts.RuntimeDir, ".sqlite-managed")
	if snap.Meta.ActiveMode == "sqlite_managed" {
		if err := writeAtomicWithMode(managedMarker, []byte("sqlite_managed\n"), 0644); err != nil {
			return err
		}
	} else {
		_ = os.Remove(managedMarker)
	}

	want := func(c string) bool { return opts.Component == "" || opts.Component == c }

	var mitmDesc *configgen.MITMDescriptor
	if want("mitm") || want("dae") {
		mitmArt, err := configgen.GenerateMITM(snap, opts.RuntimeDir)
		if err != nil {
			return err
		}
		d := mitmArt.Descriptor
		mitmDesc = &d
		if want("mitm") {
			if snap.MITM.ServiceEnabled {
				if err := materializeCandidateFiles(mitmArt.Files, opts.RuntimeDir, true); err != nil {
					return err
				}
			} else {
				_ = os.Remove(filepath.Join(opts.RuntimeDir, "mitm.toml"))
				_ = os.RemoveAll(filepath.Join(opts.RuntimeDir, "mitm"))
			}
		}
	}

	if want("dae") {
		cfgPath := resolveManagedDAEConfigPath(opts.RuntimeDir)
		legacyRunCfg := filepath.Join(opts.RuntimeDir, "config.dae")
		legacyRunEnv := filepath.Join(opts.RuntimeDir, "dae.env")
		legacyRunPersist := filepath.Join(opts.RuntimeDir, "persist.d")
		if snap.Meta.ActiveMode == "sqlite_managed" && (snap.DAE.Mode == "managed_custom" || snap.DAE.Mode == "builtin") {
			builtinNode := ""
			if snap.DAE.Mode == "builtin" {
				builtinNode = textFile(nodeFile)
			}
			daeArt, err := configgen.GenerateDAE(snap, mitmDesc, builtinNode, opts.RuntimeDir)
			if err != nil {
				return err
			}
			if daeArt.ConfigText != "" {
				if opts.publishDAE != nil {
					if err := opts.publishDAE([]byte(daeArt.ConfigText)); err != nil {
						return err
					}
				} else {
					if err := backupExternalDAEOnce(cfgPath); err != nil {
						return err
					}
					if err := writeAtomicWithMode(cfgPath, []byte(daeArt.ConfigText), 0640); err != nil {
						return err
					}
					daeSourcesChown(cfgPath)
				}
				// Clean up legacy tmpfs DAE artifacts/symlinks when writing to persistent /etc/dae/config.dae.
				if filepath.Clean(legacyRunCfg) != filepath.Clean(cfgPath) {
					_ = os.Remove(legacyRunCfg)
					_ = os.Remove(legacyRunEnv)
					_ = os.RemoveAll(legacyRunPersist)
				}
			}
		} else {
			// Mode switched to external or disabled: never touch persistent /etc/dae/config.dae,
			// only clean up any stale tmpfs runtime DAE files under opts.RuntimeDir.
			_ = os.Remove(legacyRunCfg)
			_ = os.Remove(legacyRunEnv)
			_ = os.RemoveAll(legacyRunPersist)
		}
	}

	if want("dns") && snap.Network.Configured {
		core, err := configgen.GenerateCore(snap, emptyInventoryForMACs(snap.Network.Router.ExpectedMAC), sysHomeDNSOK(), true)
		if err != nil {
			return err
		}
		if err := writeAtomicWithMode(filepath.Join(opts.RuntimeDir, "dnsmasq.conf"), []byte(core.DNSMasqConf), 0644); err != nil {
			return err
		}
	}
	return nil
}

// mkdirAllWithMode creates dir and explicitly chmods every directory from
// baseRoot down to dir so process UMask(0027) never blocks unprivileged service
// users (such as lrk-mitm) from traversing /run/linux-router-kit.
func mkdirAllWithMode(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

func mkdirTreeWithMode(baseDir, targetDir string, mode os.FileMode) error {
	if err := os.MkdirAll(targetDir, mode); err != nil {
		return err
	}
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(targetDir)
	cur := cleanTarget
	for {
		if err := os.Chmod(cur, mode); err != nil {
			return err
		}
		if cur == cleanBase || cur == filepath.Dir(cur) {
			break
		}
		cur = filepath.Dir(cur)
	}
	return nil
}

func materializeCandidateFiles(files []configgen.CandidateFile, baseDir string, mitmPerms bool) error {
	for _, f := range files {
		dir := filepath.Dir(f.Path)
		if err := mkdirTreeWithMode(baseDir, dir, 0755); err != nil {
			return err
		}
		if err := writeAtomicWithMode(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
			return err
		}
		if mitmPerms {
			fixMITMReadableFilePerms(f.Path)
		}
	}
	return nil
}

func writeAtomicWithMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lrk-gen-*")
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
	return os.Rename(tmpName, path)
}

func fileSHA256Hex(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Helper returning an inventory populated from ExpectedMAC for pure offline rendering.
func emptyInventoryForMACs(expected map[string]string) (inv router.Inventory) {
	for n, mac := range expected {
		inv.Interfaces = append(inv.Interfaces, router.Interface{Name: n, MAC: mac, Ownership: "managed"})
	}
	return inv
}

var _ = errors.New
