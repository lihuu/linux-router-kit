package gateway

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"linux-router-kit/internal/nettxn"
)

const daeServiceUnitContent = `[Unit]
Description=Router Kit optional DAE
Requires=linux-router-kit-guard.service
Wants=linux-router-kit-core.target
PartOf=linux-router-kit-components.target
After=linux-router-kit-guard.service linux-router-kit-core.target systemd-networkd.service linux-router-kit-xray.service linux-router-kit-node-dns.service linux-router-kit-home-dns.service
[Service]
Slice=linux-router-kit.slice
EnvironmentFile=-/run/linux-router-kit-dae.env
ExecStartPre=/bin/sh -c '[ -f "${DAE_CONFIG:-/etc/dae/config.dae}" ] || /usr/bin/router-kit rebuild --component dae'
ExecStart=/bin/sh -c 'if [ -z "${DAE_LOCATION_ASSET:-}" ]; then for d in /usr/local/share/dae /usr/share/linux-router-kit/dae /usr/share/dae; do [ -f "$d/geoip.dat" ] && export DAE_LOCATION_ASSET="$d" && break; done; fi; CFG="${DAE_CONFIG:-/etc/dae/config.dae}"; for b in /usr/lib/linux-router-kit/dae /usr/local/bin/dae /usr/bin/dae; do [ -x "$b" ] && exec "$b" run --disable-pidfile -c "$CFG"; done; echo "optional dae binary not found" >&2; exit 127'
ExecReload=/bin/sh -c 'for b in /usr/lib/linux-router-kit/dae /usr/local/bin/dae /usr/bin/dae; do [ -x "$b" ] && exec "$b" reload $MAINPID; done; exit 127'
Restart=on-failure
RestartSec=5s
UMask=0077
LimitMEMLOCK=infinity
`

const xrayServiceUnitContent = `[Unit]
Description=Router Kit optional xray
Requires=linux-router-kit-guard.service
Wants=linux-router-kit-core.target
PartOf=linux-router-kit-components.target
After=linux-router-kit-core.target network.target
[Service]
Slice=linux-router-kit.slice
DynamicUser=yes
User=lrk-xray
LoadCredential=config.json:/etc/linux-router-kit/addons/xray.json
Environment=XRAY_LOCATION_ASSET=/usr/share/linux-router-kit/xray
ExecStartPre=/usr/lib/linux-router-kit/xray run -test -c %d/config.json
ExecStart=/usr/lib/linux-router-kit/xray run -c %d/config.json
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077
StandardOutput=null
StandardError=null
Restart=on-failure
RestartSec=5s
[Install]
WantedBy=multi-user.target
`

const mitmServiceUnitContent = `[Unit]
Description=Router Kit optional MITM rewrite engine (lrk-mitm)
Requires=linux-router-kit-guard.service
Wants=linux-router-kit-core.target
PartOf=linux-router-kit-components.target
After=linux-router-kit-core.target network.target

[Service]
Slice=linux-router-kit.slice
Type=simple
User=lrk-mitm
Group=lrk-mitm
Environment=RUST_LOG=info
StateDirectory=lrk-mitm
StateDirectoryMode=0700
ConfigurationDirectory=lrk-mitm
ExecStartPre=+/usr/bin/router-kit rebuild --component mitm
ExecStartPre=/bin/sh -c 'if [ -f /run/linux-router-kit/.sqlite-managed ]; then CFG=/run/linux-router-kit/mitm.toml; [ -r "$CFG" ] || { echo "sqlite-managed mitm.toml unreadable: $CFG" >&2; exit 1; }; else CFG=/etc/lrk-mitm/config.toml; [ -r /run/linux-router-kit/mitm.toml ] && CFG=/run/linux-router-kit/mitm.toml; fi; exec /usr/lib/linux-router-kit/lrk-mitm validate --config "$CFG"'
ExecStart=/bin/sh -c 'if [ -f /run/linux-router-kit/.sqlite-managed ]; then CFG=/run/linux-router-kit/mitm.toml; [ -r "$CFG" ] || { echo "sqlite-managed mitm.toml unreadable: $CFG" >&2; exit 1; }; else CFG=/etc/lrk-mitm/config.toml; [ -r /run/linux-router-kit/mitm.toml ] && CFG=/run/linux-router-kit/mitm.toml; fi; exec /usr/lib/linux-router-kit/lrk-mitm serve --config "$CFG" --auto-init-ca'
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/lrk-mitm
ReadOnlyPaths=/etc/lrk-mitm -/run/linux-router-kit
UMask=0077
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
`

type componentActionOpts struct {
	Repo      string
	FromFile  string
	AssetsDir string
	Version   string
	SubURL    string
	NodeURL   string
	Purge     bool
}

func parseComponentActionFlags(args []string) (componentActionOpts, error) {
	var opts componentActionOpts
	f := flag.NewFlagSet("components", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&opts.Repo, "repo", "", "GitHub release repo OWNER/REPO for dae (default: daeuniverse/dae)")
	f.StringVar(&opts.FromFile, "from-file", "", "install binary from local file path")
	f.StringVar(&opts.AssetsDir, "assets-dir", "", "directory containing geoip.dat and geosite.dat")
	f.StringVar(&opts.Version, "version", "", "optional release tag (defaults to latest)")
	f.StringVar(&opts.SubURL, "sub-url", "", "optional starter DAE subscription URL")
	f.StringVar(&opts.NodeURL, "node-url", "", "optional starter DAE node URL")
	f.BoolVar(&opts.Purge, "purge", false, "also remove configuration/CA directories on remove")
	if err := f.Parse(args); err != nil {
		return opts, err
	}
	if f.NArg() != 0 {
		return opts, fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	return opts, nil
}

func canonicalComponentName(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "dae":
		return "dae", nil
	case "tailscale", "ts":
		return "tailscale", nil
	case "lrk-mitm", "mitm":
		return "lrk-mitm", nil
	case "xray":
		return "xray", nil
	default:
		return "", fmt.Errorf("unknown component %q (supported: dae, lrk-mitm, tailscale, xray)", name)
	}
}

func installComponent(name string, opts componentActionOpts, out io.Writer) error {
	canon, err := canonicalComponentName(name)
	if err != nil {
		return err
	}
	switch canon {
	case "tailscale":
		return installTailscaleOfficial(out)
	case "dae":
		return installDAEComponent(opts, out)
	case "lrk-mitm":
		return installMITMComponent(opts, out)
	case "xray":
		return installXrayComponent(opts, out)
	default:
		return fmt.Errorf("unsupported component %q", name)
	}
}

var (
	componentDo            = do
	componentUnitInstalled = unitInstalled
	componentRemove        = os.Remove
	componentRemoveAll     = os.RemoveAll
	componentRunTimeout    = runTimeout
	componentAptRemove     = func(pkg string) error {
		cmd := exec.Command("apt-get", "remove", "-y", pkg)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if raw, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("apt-get remove %s: %w: %s", pkg, err, strings.TrimSpace(string(raw)))
		}
		return nil
	}
)

func removeManagedFile(path string) error {
	if err := componentRemove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func removeManagedDir(path string) error {
	if err := componentRemoveAll(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func enableComponent(name string, out io.Writer) error {
	canon, err := canonicalComponentName(name)
	if err != nil {
		return err
	}
	return withComponentGuardTxn(func(ls *nettxn.LockedStore, files nettxn.Snapshot) error {
		return enableComponentLocked(canon, out, ls, files)
	})
}

func enableComponentLocked(canon string, out io.Writer, ls *nettxn.LockedStore, files nettxn.Snapshot) error {
	switch canon {
	case "tailscale":
		current, owned, err := planFromComponentGuard(ls, files)
		if err != nil {
			return err
		}
		st, err := setTailscaleComponentStateLocked(true, current, owned, ls)
		if err != nil {
			return err
		}
		if _, _, err := setComponentConsumerLocked(tailscaleUnit, "external-integration", true); err != nil {
			return err
		}
		fmt.Fprintf(out, "tailscale enabled (active=%t, backend=%s)\n", st.UnitActive, st.BackendState)
		return nil
	case "dae":
		bin := resolveDAEExecutable()
		if bin == "" {
			return errors.New("dae is not installed (run: sudo router-kit components install dae)")
		}
		if err := ensureSystemUser("dae"); err != nil {
			return err
		}
		if !filesExist(customDAEFile) {
			if err := writeStarterDAEConfig(customDAEFile, "br-lan", "", ""); err != nil {
				return err
			}
		}
		if outTxt, err := componentRunTimeout(25*time.Second, "", bin, "validate", "-c", customDAEFile); err != nil {
			return fmt.Errorf("dae config validation failed: %s", strings.TrimSpace(outTxt+" "+err.Error()))
		}
		if err := os.MkdirAll("/var/lib/dae", 0700); err != nil {
			return err
		}
		if err := private(daeEnvPath, []byte("DAE_CONFIG="+customDAEFile+"\n")); err != nil {
			return err
		}
		if err := componentDo("systemctl", "enable", "--now", daeService); err != nil {
			return err
		}
		fmt.Fprintln(out, "dae enabled and started.")
		return nil
	case "lrk-mitm":
		if _, err := handleMITMOpWithSync(request{MITMAction: "enable"}, syncDAEMITMUnderGuard); err != nil {
			return err
		}
		if _, _, err := setComponentConsumerLocked(mitmService, "components", true); err != nil {
			return err
		}
		fmt.Fprintln(out, "lrk-mitm enabled, started, and synced with DAE.")
		return nil
	case "xray":
		bin := resolveXrayExecutable()
		if bin == "" {
			return errors.New("xray is not installed (run: sudo router-kit components install xray)")
		}
		if err := componentDo("systemctl", "enable", "--now", xrayService); err != nil {
			return err
		}
		if _, _, err := setComponentConsumerLocked(xrayService, "components", true); err != nil {
			return err
		}
		fmt.Fprintln(out, "xray enabled and started.")
		return nil
	default:
		return fmt.Errorf("unsupported component %q", canon)
	}
}

func disableComponent(name string, out io.Writer) error {
	canon, err := canonicalComponentName(name)
	if err != nil {
		return err
	}
	return withComponentGuardTxn(func(ls *nettxn.LockedStore, files nettxn.Snapshot) error {
		return disableComponentLocked(canon, out, ls, files)
	})
}

func disableComponentLocked(canon string, out io.Writer, ls *nettxn.LockedStore, files nettxn.Snapshot) error {
	switch canon {
	case "tailscale":
		current, owned, err := planFromComponentGuard(ls, files)
		if err != nil {
			return err
		}
		if _, err := setTailscaleComponentStateLocked(false, current, owned, ls); err != nil {
			return err
		}
		if _, _, err := setComponentConsumerLocked(tailscaleUnit, "external-integration", false); err != nil {
			return err
		}
		fmt.Fprintln(out, "tailscale disabled.")
		return nil
	case "dae":
		if componentUnitInstalled(daeService) {
			if err := componentDo("systemctl", "disable", "--now", daeService); err != nil {
				return err
			}
		}
		fmt.Fprintln(out, "dae disabled.")
		return nil
	case "lrk-mitm":
		if _, err := handleMITMOpWithSync(request{MITMAction: "disable"}, syncDAEMITMUnderGuard); err != nil {
			return err
		}
		if _, _, err := setComponentConsumerLocked(mitmService, "components", false); err != nil {
			return err
		}
		fmt.Fprintln(out, "lrk-mitm disabled and unsynced from DAE.")
		return nil
	case "xray":
		others, err := otherComponentConsumersLocked(xrayService, "components")
		if err != nil {
			return err
		}
		if len(others) > 0 {
			// Preserve existing demand unchanged when refusing to stop a shared unit.
			return formatConsumerBlockError(xrayService, "components", others)
		}
		if componentUnitInstalled(xrayService) {
			if err := componentDo("systemctl", "disable", "--now", xrayService); err != nil {
				return err
			}
		}
		if _, _, err := setComponentConsumerLocked(xrayService, "components", false); err != nil {
			return err
		}
		fmt.Fprintln(out, "xray disabled.")
		return nil
	default:
		return fmt.Errorf("unsupported component %q", canon)
	}
}

func removeComponent(name string, purge bool, out io.Writer) error {
	canon, err := canonicalComponentName(name)
	if err != nil {
		return err
	}
	return withComponentGuardTxn(func(ls *nettxn.LockedStore, files nettxn.Snapshot) error {
		return removeComponentLocked(canon, purge, out, ls, files)
	})
}

func removeComponentLocked(canon string, purge bool, out io.Writer, ls *nettxn.LockedStore, files nettxn.Snapshot) error {
	// Validate registry integrity and shared consumers before any destructive action.
	if _, _, err := loadComponentConsumersLocked(); err != nil {
		return err
	}
	if canon == "xray" {
		others, err := otherComponentConsumersLocked(xrayService, "components")
		if err != nil {
			return err
		}
		if len(others) > 0 {
			return formatConsumerBlockError(xrayService, "components", others)
		}
	}
	// Verify component ownership manifest before disabling or deleting anything.
	ownership, _, err := loadComponentOwnershipLocked()
	if err != nil {
		return err
	}
	entry, ok := ownership[canon]
	if !ok {
		return fmt.Errorf("refusing to remove %s: ownership is unknown (not recorded as router-kit managed); disable integration or remove manually", canon)
	}
	if entry.Ownership != "router-kit" {
		return fmt.Errorf("refusing to remove %s: ownership is %q (not router-kit managed); disable integration or remove manually", canon, entry.Ownership)
	}
	if err := disableComponentLocked(canon, io.Discard, ls, files); err != nil {
		return err
	}
	switch canon {
	case "tailscale":
		if err := componentAptRemove("tailscale"); err != nil {
			return err
		}
		if err := clearComponentOwnershipLocked(canon); err != nil {
			return err
		}
		fmt.Fprintln(out, "tailscale removed.")
		return nil
	case "dae":
		for _, p := range []string{"/usr/local/bin/dae", "/usr/lib/linux-router-kit/dae", "/etc/systemd/system/" + daeService} {
			if err := removeManagedFile(p); err != nil {
				return err
			}
		}
		if err := componentDo("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if purge {
			for _, p := range []string{"/etc/dae", "/usr/local/share/dae"} {
				if err := removeManagedDir(p); err != nil {
					return err
				}
			}
		}
		if err := clearComponentOwnershipLocked(canon); err != nil {
			return err
		}
		fmt.Fprintln(out, "dae removed.")
		return nil
	case "lrk-mitm":
		if purge {
			if bin := resolveMITMExecutable(); bin != "" && filesExist(filepath.Join(mitmCADir, "ca.key")) {
				if _, err := componentRunTimeout(10*time.Second, "", bin, "ca", "destroy", "--ca-dir", mitmCADir, "--yes"); err != nil {
					return err
				}
			}
			for _, p := range []string{mitmConfigDir, "/var/lib/lrk-mitm"} {
				if err := removeManagedDir(p); err != nil {
					return err
				}
			}
		}
		for _, p := range []string{"/usr/bin/lrk-mitm", "/usr/lib/linux-router-kit/lrk-mitm", "/usr/local/bin/lrk-mitm", "/etc/systemd/system/" + mitmService} {
			if err := removeManagedFile(p); err != nil {
				return err
			}
		}
		if err := componentDo("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := clearComponentOwnershipLocked(canon); err != nil {
			return err
		}
		fmt.Fprintln(out, "lrk-mitm removed.")
		return nil
	case "xray":
		for _, p := range []string{"/usr/local/bin/xray", "/usr/lib/linux-router-kit/xray", "/etc/systemd/system/linux-router-kit-xray.service"} {
			if err := removeManagedFile(p); err != nil {
				return err
			}
		}
		if err := componentDo("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if purge {
			if err := removeManagedDir("/usr/local/share/xray"); err != nil {
				return err
			}
		}
		if err := clearComponentOwnershipLocked(canon); err != nil {
			return err
		}
		fmt.Fprintln(out, "xray removed.")
		return nil
	default:
		return fmt.Errorf("unsupported component %q", canon)
	}
}

func parseDAEReleaseRepo(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "daeuniverse", "dae", nil
	}
	owner, repo, ok := strings.Cut(s, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return "", "", fmt.Errorf("invalid GitHub repo %q (expected OWNER/REPO)", raw)
	}
	validPart := func(p string) bool {
		if p == "." || p == ".." {
			return false
		}
		for _, r := range p {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
				return false
			}
		}
		return true
	}
	if !validPart(owner) || !validPart(repo) {
		return "", "", fmt.Errorf("invalid GitHub repo %q (expected OWNER/REPO)", raw)
	}
	return owner, repo, nil
}

func installDAEComponent(opts componentActionOpts, out io.Writer) error {
	if err := ensureSystemUser("dae"); err != nil {
		return err
	}
	const targetBin = "/usr/local/bin/dae"
	const targetAssetDir = "/usr/local/share/dae"
	if err := mkdirAllWithMode(targetAssetDir, 0755); err != nil {
		return err
	}

	if opts.FromFile != "" {
		if err := copyExecutableFile(opts.FromFile, targetBin); err != nil {
			return fmt.Errorf("install dae from %s: %w", opts.FromFile, err)
		}
		if err := recordComponentOwnership("dae", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      "from-file",
			Paths:       []string{targetBin},
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "Installed dae binary from %s -> %s\n", opts.FromFile, targetBin)
	} else if existing := resolveDAEExecutable(); existing != "" {
		if err := recordExternalOwnershipIfAbsent("dae", componentOwnershipEntry{
			Source: "preexisting",
			Paths:  []string{existing},
		}); err != nil {
			return err
		}
		if strings.TrimSpace(opts.Repo) != "" || strings.TrimSpace(opts.Version) != "" {
			fmt.Fprintf(out, "dae binary already installed at %s (skipping --repo/--version; run `router-kit components remove dae` first to switch)\n", existing)
		} else {
			fmt.Fprintf(out, "dae binary already installed at %s\n", existing)
		}
	} else {
		archName, err := daeReleaseArch(goruntime.GOARCH)
		if err != nil {
			return err
		}
		owner, repo, err := parseDAEReleaseRepo(opts.Repo)
		if err != nil {
			return err
		}
		assetPrefix := fmt.Sprintf("dae-linux-%s.zip", archName)
		var tag string
		var zipAsset, dgstAsset ghReleaseAsset
		var hasZip, hasDgst bool
		// Prefer quota-free direct release redirect over api.github.com (60/hr unauth limit).
		if resolvedTag, rErr := resolveGitHubReleaseTag(owner, repo, opts.Version); rErr == nil {
			tag = resolvedTag
			base := fmt.Sprintf("https://github.com/%s/%s/releases/download/%s/%s", owner, repo, tag, assetPrefix)
			zipAsset = ghReleaseAsset{Name: assetPrefix, BrowserDownloadURL: base}
			dgstAsset = ghReleaseAsset{Name: assetPrefix + ".dgst", BrowserDownloadURL: base + ".dgst"}
			hasZip, hasDgst = true, true
		} else if apiTag, assets, err := fetchGitHubRelease(owner, repo, opts.Version); err == nil {
			tag = apiTag
			zipAsset, hasZip = findReleaseAsset(assets, func(n string) bool { return n == assetPrefix })
			dgstAsset, hasDgst = findReleaseAsset(assets, func(n string) bool { return n == assetPrefix+".dgst" })
		} else {
			return fmt.Errorf("fetch dae release from %s/%s: %v (API fallback: %w; you can pass --from-file /path/to/dae offline)", owner, repo, rErr, err)
		}
		if !hasZip {
			return fmt.Errorf("dae release %s/%s@%s missing asset %s", owner, repo, tag, assetPrefix)
		}
		fmt.Fprintf(out, "Downloading dae %s/%s %s (%s)...\n", owner, repo, tag, zipAsset.Name)
		zipBytes, err := httpDownloadBytes(zipAsset.BrowserDownloadURL, 128<<20)
		if err != nil {
			return err
		}
		if hasDgst {
			if dgstRaw, err := httpDownloadBytes(dgstAsset.BrowserDownloadURL, 64<<10); err == nil {
				if err := verifyDigestFile(zipBytes, string(dgstRaw)); err != nil {
					return fmt.Errorf("dae checksum verification failed: %w", err)
				}
			}
		}
		if err := extractSingleBinaryFromZip(zipBytes, targetBin, func(name string) bool {
			base := filepath.Base(name)
			return base == "dae" || strings.HasPrefix(base, "dae-linux-")
		}); err != nil {
			return fmt.Errorf("extract dae binary: %w", err)
		}
		if err := recordComponentOwnership("dae", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      fmt.Sprintf("github:%s/%s@%s", owner, repo, tag),
			Paths:       []string{targetBin},
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "Installed dae %s -> %s\n", tag, targetBin)
	}

	// Ensure geoip.dat and geosite.dat exist in /usr/local/share/dae (or /usr/share/linux-router-kit/dae).
	if opts.AssetsDir != "" {
		for _, f := range []string{"geoip.dat", "geosite.dat"} {
			src := filepath.Join(opts.AssetsDir, f)
			if err := copyDataFile(src, filepath.Join(targetAssetDir, f), 0644); err != nil {
				return fmt.Errorf("copy %s from %s: %w", f, opts.AssetsDir, err)
			}
		}
	} else if !filesExist(filepath.Join(resolveDAEAssetDir(), "geoip.dat"), filepath.Join(resolveDAEAssetDir(), "geosite.dat")) {
		fmt.Fprintln(out, "Downloading geoip.dat and geosite.dat...")
		if err := downloadGeoAssets(targetAssetDir); err != nil {
			return fmt.Errorf("download geoip/geosite: %w (pass --assets-dir offline)", err)
		}
	}

	if err := os.MkdirAll("/var/lib/dae", 0700); err != nil {
		return err
	}
	if !unitInstalled(daeService) {
		if err := writeWorldReadableUnit("/etc/systemd/system/"+daeService, daeServiceUnitContent); err != nil {
			return err
		}
		_ = do("systemctl", "daemon-reload")
	}
	if !filesExist(customDAEFile) {
		if err := writeStarterDAEConfig(customDAEFile, "br-lan", opts.SubURL, opts.NodeURL); err != nil {
			return err
		}
		fmt.Fprintf(out, "Generated starter DAE config at %s\n", customDAEFile)
	}
	bin := resolveDAEExecutable()
	if bin != "" && filesExist(customDAEFile) {
		if outTxt, err := runTimeout(25*time.Second, "", bin, "validate", "-c", customDAEFile); err != nil {
			return fmt.Errorf("dae validate %s failed: %s", customDAEFile, strings.TrimSpace(outTxt+" "+err.Error()))
		}
	}
	return nil
}

func installMITMComponent(opts componentActionOpts, out io.Writer) error {
	if err := ensureSystemUser("lrk-mitm"); err != nil {
		return err
	}
	if opts.FromFile != "" {
		if err := copyExecutableFile(opts.FromFile, "/usr/lib/linux-router-kit/lrk-mitm"); err != nil {
			return fmt.Errorf("install lrk-mitm from %s: %w", opts.FromFile, err)
		}
		_ = os.Remove("/usr/bin/lrk-mitm")
		_ = os.Symlink("/usr/lib/linux-router-kit/lrk-mitm", "/usr/bin/lrk-mitm")
		if err := recordComponentOwnership("lrk-mitm", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      "from-file",
			Paths:       []string{"/usr/lib/linux-router-kit/lrk-mitm", "/usr/bin/lrk-mitm"},
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "Installed lrk-mitm from %s\n", opts.FromFile)
	} else if existing := resolveMITMExecutable(); existing == "" {
		return errors.New("lrk-mitm binary not found; install full deb package or pass --from-file /path/to/lrk-mitm")
	} else {
		if err := recordExternalOwnershipIfAbsent("lrk-mitm", componentOwnershipEntry{
			Source: "preexisting",
			Paths:  []string{existing},
		}); err != nil {
			return err
		}
	}
	if !unitInstalled(mitmService) {
		if err := writeWorldReadableUnit("/etc/systemd/system/"+mitmService, mitmServiceUnitContent); err != nil {
			return err
		}
		_ = do("systemctl", "daemon-reload")
	}
	p := defaultMITMPaths()
	if err := ensureMITMDirs(p); err != nil {
		return err
	}
	if !filesExist(p.configFile) {
		if _, err := saveMITMConfig(p, defaultMITMConfig(p)); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "lrk-mitm component ready (disabled by default until enabled).")
	return nil
}

func installXrayComponent(opts componentActionOpts, out io.Writer) error {
	const targetBin = "/usr/local/bin/xray"
	const targetAssetDir = "/usr/local/share/xray"
	if err := mkdirAllWithMode(targetAssetDir, 0755); err != nil {
		return err
	}
	if opts.FromFile != "" {
		if err := copyExecutableFile(opts.FromFile, targetBin); err != nil {
			return fmt.Errorf("install xray from %s: %w", opts.FromFile, err)
		}
		if err := recordComponentOwnership("xray", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      "from-file",
			Paths:       []string{targetBin},
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "Installed xray from %s -> %s\n", opts.FromFile, targetBin)
	} else if existing := resolveXrayExecutable(); existing != "" {
		if err := recordExternalOwnershipIfAbsent("xray", componentOwnershipEntry{
			Source: "preexisting",
			Paths:  []string{existing},
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "xray binary already installed at %s\n", existing)
	} else {
		archName, err := xrayReleaseArch(goruntime.GOARCH)
		if err != nil {
			return err
		}
		zipName := fmt.Sprintf("Xray-linux-%s.zip", archName)
		var tag string
		var zipAsset ghReleaseAsset
		var ok bool
		if resolvedTag, rErr := resolveGitHubReleaseTag("XTLS", "Xray-core", opts.Version); rErr == nil {
			tag = resolvedTag
			zipAsset = ghReleaseAsset{
				Name:               zipName,
				BrowserDownloadURL: fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", tag, zipName),
			}
			ok = true
		} else if apiTag, assets, err := fetchGitHubRelease("XTLS", "Xray-core", opts.Version); err == nil {
			tag = apiTag
			zipAsset, ok = findReleaseAsset(assets, func(n string) bool { return n == zipName })
		} else {
			return fmt.Errorf("fetch Xray-core release: %v (API fallback: %w; pass --from-file /path/to/xray offline)", rErr, err)
		}
		if !ok {
			return fmt.Errorf("xray release %s missing asset %s", tag, zipName)
		}
		fmt.Fprintf(out, "Downloading xray %s (%s)...\n", tag, zipAsset.Name)
		zipBytes, err := httpDownloadBytes(zipAsset.BrowserDownloadURL, 128<<20)
		if err != nil {
			return err
		}
		if err := extractSingleBinaryFromZip(zipBytes, targetBin, func(name string) bool {
			return filepath.Base(name) == "xray"
		}); err != nil {
			return fmt.Errorf("extract xray binary: %w", err)
		}
		if err := recordComponentOwnership("xray", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      fmt.Sprintf("github:XTLS/Xray-core@%s", tag),
			Paths:       []string{targetBin},
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "Installed xray %s -> %s\n", tag, targetBin)
	}
	if opts.AssetsDir != "" {
		for _, f := range []string{"geoip.dat", "geosite.dat"} {
			src := filepath.Join(opts.AssetsDir, f)
			if err := copyDataFile(src, filepath.Join(targetAssetDir, f), 0644); err != nil {
				return fmt.Errorf("copy %s: %w", f, err)
			}
		}
	} else if !filesExist(filepath.Join(targetAssetDir, "geoip.dat"), filepath.Join(targetAssetDir, "geosite.dat")) {
		if err := downloadGeoAssets(targetAssetDir); err != nil {
			return fmt.Errorf("download xray geo assets: %w", err)
		}
	}
	if !unitInstalled("linux-router-kit-xray.service") {
		if err := writeWorldReadableUnit("/etc/systemd/system/linux-router-kit-xray.service", xrayServiceUnitContent); err != nil {
			return err
		}
		_ = do("systemctl", "daemon-reload")
	}
	return nil
}

func writeWorldReadableUnit(path, content string) error {
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return err
	}
	return os.Chmod(path, 0644)
}

func validateDAESingleQuotedToken(name, val string) (string, error) {
	v := strings.TrimSpace(val)
	if v == "" {
		return "", nil
	}
	if strings.ContainsAny(v, "'\r\n\\") {
		return "", fmt.Errorf("%s contains unsupported quotes or control characters", name)
	}
	return v, nil
}

func renderStarterDAEConfig(lanIface, subURL, nodeURL string) (string, error) {
	lan := strings.TrimSpace(lanIface)
	if lan == "" {
		lan = "br-lan"
	}
	if strings.ContainsAny(lan, " \t\r\n'\"\\{}") {
		return "", fmt.Errorf("invalid lan_interface %q", lan)
	}
	sub, err := validateDAESingleQuotedToken("subscription URL", subURL)
	if err != nil {
		return "", err
	}
	node, err := validateDAESingleQuotedToken("node URL", nodeURL)
	if err != nil {
		return "", err
	}
	if sub != "" && node != "" {
		return "", errors.New("specify either subscription URL or node URL, not both")
	}

	if sub == "" && node == "" {
		return fmt.Sprintf(`global {
  lan_interface: %s
  wan_interface: auto
  auto_config_kernel_parameter: false
  disable_waiting_network: true
  dial_mode: domain
  log_level: warn
}

dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    localdns: 'tcp+udp://127.0.0.1:5354'
    cn: 'udp://223.5.5.5:53'
  }
  routing {
    request {
      qname(suffix: home.arpa, suffix: local) -> localdns
      fallback: cn
    }
  }
}

node {
}

group {
  proxy {
    policy: min_moving_avg
  }
}

routing {
  dip(127.0.0.1) -> direct
  dip(geoip:private) -> direct
  fallback: direct
}
`, lan), nil
	}

	subBlock := ""
	nodeBlock := "node {\n}"
	filterLine := "filter: subtag(main_sub)"
	if sub != "" {
		subBlock = fmt.Sprintf("subscription {\n  main_sub: '%s'\n}\n\n", sub)
	} else {
		nodeBlock = fmt.Sprintf("node {\n  main_node: '%s'\n}", node)
		filterLine = "filter: name(main_node)"
	}

	return fmt.Sprintf(`global {
  lan_interface: %s
  wan_interface: auto
  auto_config_kernel_parameter: false
  disable_waiting_network: true
  dial_mode: domain
  log_level: warn
}

dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    localdns: 'tcp+udp://127.0.0.1:5354'
    cn: 'udp://223.5.5.5:53'
    foreign: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      qname(suffix: home.arpa, suffix: local) -> localdns
      qname(geosite:cn) -> cn
      fallback: foreign
    }
  }
}

%s%s

group {
  proxy {
    %s
    policy: min_moving_avg
  }
}

routing {
  dip(127.0.0.1) -> direct
  dip(geoip:private) -> direct
  dip(geoip:cn) -> direct
  domain(geosite:cn) -> direct
  fallback: proxy
}
`, lan, subBlock, nodeBlock, filterLine), nil
}

func writeStarterDAEConfig(path, lanIface, subURL, nodeURL string) error {
	text, err := renderStarterDAEConfig(lanIface, subURL, nodeURL)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	if err := private(path, []byte(text)); err != nil {
		return err
	}
	chownSystemGroup(dir, "dae")
	chownSystemGroup(path, "dae")
	return nil
}

func ensureSystemUser(name string) error {
	if do("getent", "group", name) != nil {
		if err := do("groupadd", "--system", name); err != nil {
			return err
		}
	}
	if do("getent", "passwd", name) != nil {
		if err := do("useradd", "--system", "--gid", name, "--no-create-home", "--shell", "/usr/sbin/nologin", name); err != nil {
			return err
		}
	}
	return nil
}

func chownSystemGroup(path, group string) {
	_ = do("chown", "root:"+group, path)
}

func copyExecutableFile(src, dst string) error {
	return copyDataFile(src, dst, 0755)
}

func copyDataFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lrk-inst-*")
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
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dst)
}

type ghReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func fetchGitHubRelease(owner, repo, tag string) (string, []ghReleaseAsset, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", owner, repo)
	if strings.TrimSpace(tag) != "" {
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/tags/%s", owner, repo, strings.TrimSpace(tag))
	}
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", "linux-router-kit")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	} else if tok := strings.TrimSpace(os.Getenv("GH_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("GitHub API %s returned HTTP %d", apiURL, resp.StatusCode)
	}
	var payload struct {
		TagName string           `json:"tag_name"`
		Assets  []ghReleaseAsset `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload); err != nil {
		return "", nil, err
	}
	return payload.TagName, payload.Assets, nil
}

func parseGitHubReleaseRedirectTag(location string) (string, error) {
	loc := strings.TrimSpace(location)
	const marker = "/releases/tag/"
	_, rest, ok := strings.Cut(loc, marker)
	if !ok || rest == "" {
		return "", fmt.Errorf("unexpected release redirect location %q", location)
	}
	tag := strings.Split(strings.Split(rest, "?")[0], "#")[0]
	tag = strings.Trim(tag, "/")
	if tag == "" || strings.Contains(tag, "/") || tag == "." || tag == ".." {
		return "", fmt.Errorf("invalid release tag %q in redirect", tag)
	}
	return tag, nil
}

func resolveGitHubReleaseTag(owner, repo, tag string) (string, error) {
	if t := strings.TrimSpace(tag); t != "" {
		return t, nil
	}
	latestURL := fmt.Sprintf("https://github.com/%s/%s/releases/latest", owner, repo)
	req, err := http.NewRequest(http.MethodHead, latestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "linux-router-kit")
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("GET %s returned HTTP %d", latestURL, resp.StatusCode)
	}
	return parseGitHubReleaseRedirectTag(resp.Header.Get("Location"))
}

func findReleaseAsset(assets []ghReleaseAsset, match func(string) bool) (ghReleaseAsset, bool) {
	for _, a := range assets {
		if match(a.Name) {
			return a, true
		}
	}
	return ghReleaseAsset{}, false
}

func httpDownloadBytes(rawURL string, maxBytes int64) ([]byte, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return nil, fmt.Errorf("refusing non-HTTPS download URL: %s", rawURL)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "linux-router-kit")
	client := &http.Client{Timeout: 180 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("download exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

func verifyDigestFile(data []byte, dgstContent string) error {
	var wantSHA256 string
	for _, line := range strings.Split(dgstContent, "\n") {
		upper := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(upper, "SHA2-256=") || strings.HasPrefix(upper, "SHA256=") {
			_, val, _ := strings.Cut(line, "=")
			wantSHA256 = strings.ToLower(strings.TrimSpace(val))
			break
		}
	}
	if wantSHA256 == "" {
		return nil
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != wantSHA256 {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, wantSHA256)
	}
	return nil
}

func extractSingleBinaryFromZip(zipBytes []byte, dstPath string, match func(string) bool) error {
	r, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return err
	}
	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.Contains(f.Name, "..") || filepath.IsAbs(f.Name) {
			continue
		}
		if !match(f.Name) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(rc, 128<<20))
		_ = rc.Close()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".lrk-bin-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(raw); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Chmod(0755); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		return os.Rename(tmpName, dstPath)
	}
	return errors.New("matching binary not found in archive")
}

func downloadGeoAssets(targetDir string) error {
	files := map[string]string{
		"geoip.dat":   "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
		"geosite.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
	}
	for name, url := range files {
		data, err := httpDownloadBytes(url, 64<<20)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		dst := filepath.Join(targetDir, name)
		tmp, err := os.CreateTemp(targetDir, ".lrk-geo-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		_ = tmp.Chmod(0644)
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if err := os.Rename(tmpName, dst); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
	}
	return nil
}

func daeReleaseArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported arch %s for dae release", goarch)
	}
}

func xrayReleaseArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "64", nil
	case "arm64":
		return "arm64-v8a", nil
	default:
		return "", fmt.Errorf("unsupported arch %s for xray release", goarch)
	}
}
