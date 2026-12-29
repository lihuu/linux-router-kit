package gateway

import (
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

// daePersistBaseDir is the persistent directory under which relative `file://`
// subscription files (e.g. `file://persist.d/jms_sub.sub`) live. Overridable in tests.
var daePersistBaseDir = "/etc/dae"

// rebuildOptions controls offline-safe materialization of /run/linux-router-kit/*
// from router.db before service startup or after a configuration update.
type rebuildOptions struct {
	Component string // "" (all) | "dae" | "mitm" | "dns"
	RuntimeDir string
	DBPath     string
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
	if err := rebuildRuntimeArtifactsWithOptions(ctx, rebuildOptions{
		Component:  strings.TrimSpace(*component),
		RuntimeDir: *rtDir,
		DBPath:     *dbPath,
	}); err != nil {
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
		cfgPath := filepath.Join(opts.RuntimeDir, "config.dae")
		envPath := filepath.Join(opts.RuntimeDir, "dae.env")
		if snap.DAE.Mode == "managed_custom" || snap.DAE.Mode == "builtin" {
			builtinNode := ""
			if snap.DAE.Mode == "builtin" {
				builtinNode = textFile(nodeFile)
			}
			daeArt, err := configgen.GenerateDAE(snap, mitmDesc, builtinNode, opts.RuntimeDir)
			if err != nil {
				return err
			}
			if daeArt.ConfigText != "" {
				if err := stageDAERelativeSubscriptionFiles(snap, opts.RuntimeDir); err != nil {
					return err
				}
				if err := writeAtomicWithMode(cfgPath, []byte(daeArt.ConfigText), 0640); err != nil {
					return err
				}
				daeSourcesChown(cfgPath)
				if err := writeAtomicWithMode(envPath, []byte("DAE_CONFIG="+cfgPath+"\n"), 0640); err != nil {
					return err
				}
			}
		} else {
			// Mode switched to external or disabled: remove stale generated DAE runtime files!
			_ = os.Remove(cfgPath)
			_ = os.Remove(envPath)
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

// stageDAERelativeSubscriptionFiles ensures every enabled relative `file://<rel>`
// subscription referenced by /run/linux-router-kit/config.dae resolves to the
// persistent file under daePersistBaseDir (/etc/dae/<rel>). dae rejects absolute
// file:/// paths at runtime and resolves relative file:// paths against the
// directory containing config.dae, which lives on tmpfs (/run/linux-router-kit).
func stageDAERelativeSubscriptionFiles(snap configdb.Snapshot, runtimeDir string) error {
	for _, s := range snap.DAESubscriptions {
		if !s.Enabled || !strings.HasPrefix(s.URL, "file://") {
			continue
		}
		if strings.HasPrefix(s.URL, "file:///") {
			return fmt.Errorf("subscription %q uses absolute file:/// path %q which dae rejects at runtime", s.Name, s.URL)
		}
		rel := filepath.Clean(strings.TrimPrefix(s.URL, "file://"))
		if rel == "." || rel == "" || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("subscription %q has invalid relative file:// path %q", s.Name, s.URL)
		}
		src := filepath.Join(daePersistBaseDir, rel)
		srcInfo, err := os.Stat(src)
		if err != nil {
			return fmt.Errorf("relative subscription %q source %s unavailable: %w", s.Name, src, err)
		}
		dst := filepath.Join(runtimeDir, rel)
		if dstInfo, serr := os.Stat(dst); serr == nil && os.SameFile(srcInfo, dstInfo) {
			continue
		}
		if err := mkdirTreeWithMode(runtimeDir, filepath.Dir(dst), 0755); err != nil {
			return fmt.Errorf("prepare runtime dir for subscription %q: %w", s.Name, err)
		}
		if _, lerr := os.Lstat(dst); lerr == nil {
			if err := os.Remove(dst); err != nil {
				return fmt.Errorf("replace stale runtime subscription link %s: %w", dst, err)
			}
		}
		if err := os.Symlink(src, dst); err != nil {
			return fmt.Errorf("link runtime subscription %s -> %s: %w", dst, src, err)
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
