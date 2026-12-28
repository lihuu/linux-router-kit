package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
	"os"
	"strings"
	"syscall"
	"time"
)

var needrestartDropIn = "/etc/needrestart/conf.d/90-linux-router-kit.conf"

func needrestartProtected() bool {
	raw, err := os.ReadFile(needrestartDropIn)
	if err != nil {
		return false
	}
	s := string(raw)
	return strings.Contains(s, "qr(^linux-router-kit)") &&
		strings.Contains(s, "qr(^systemd-networkd)") &&
		strings.Contains(s, "qr(^systemd-resolved)")
}

func Run(args []string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	// Ubuntu Netplan generates root:systemd-network 0640 files.
	// A caller umask of 077 silently breaks networkd's group access.
	// All private inputs and journals use explicit 0600/0700 modes.
	syscall.Umask(0027)
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	os.Setenv("LC_ALL", "C")
	if os.Getenv("DAE_LOCATION_ASSET") == "" {
		os.Setenv("DAE_LOCATION_ASSET", resolveDAEAssetDir())
	}
	readOnlyTimers := args[0] == "timers" && (len(args) == 1 || args[1] == "status" || args[1] == "list" || strings.HasPrefix(args[1], "-"))
	readOnlyReady := args[0] == "ready"
	readOnlyMigrate := args[0] == "migrate" && len(args) >= 2 && (args[1] == "inspect" || args[1] == "verify")
	if args[0] != "status" && args[0] != "services" && !readOnlyTimers && !readOnlyReady && !readOnlyMigrate {
		if err := os.MkdirAll(state, 0700); err != nil {
			return err
		}
	}
	r := runtime{}
	switch args[0] {
	case "ready":
		return readyCommand(args, out)
	case "services":
		return servicesCommand(args, out)
	case "addons":
		return addonCommand(args, out)
	case "components":
		return componentsCommand(args, out)
	case "timers":
		return timersCommand(args, out)
	case "dhcp6c":
		return dhcp6cCommand(args, out)
	case "mitm":
		return mitmCommand(args, out)
	case "migrate":
		return migrateCommand(args, out)
	case "rebuild":
		return rebuildCommand(args, out)
	case "rulesets":
		return rulesetsCommand(args, out)
	case "netstate":
		return netstateCommand(args, out)
	case "pppoe":
		return pppoeCommand(args, out)
	case "ssh":
		return sshCommand(args, out)
	case "ssh-audit":
		return sshCommand([]string{"ssh", "audit"}, out)
	case "tailscale":
		return tailscaleCommand(args, out)
	case "web-init":
		return webInit(out)
	case "web-password":
		b, e := io.ReadAll(io.LimitReader(os.Stdin, 256))
		if e != nil {
			return e
		}
		return webPassword(string(b))
	case "web":
		return serve()
	case "daemon":
		return runDaemon()
	case "removable":
		return store.Inspect(func(files nettxn.Snapshot, pending bool) error {
			if _, ok := files[nettxn.Managed]; ok || pending {
				return errors.New("active or pending transaction")
			}
			return nil
		})
	case "lease-check":
		return reconcile()
	case "install":
		return enableCoreUnits()
	case "init":
		return runInitCommand(args[1:], out)
	case "bootstrap":
		return runBootstrap(args[1:], out)
	case "status":
		p, owned, e := live()
		if e != nil {
			return e
		}
		inv := newServiceProbe(runWithOutput).inventory(p, owned, timersDropInDir)
		result := map[string]any{"owned": owned, "plan": p, "forwarding": textFile("/proc/sys/net/ipv4/ip_forward"), "forwarding6": textFile("/proc/sys/net/ipv6/conf/all/forwarding"), "dns": inv.DNSActive}
		result["dae_active"] = inv.DAEActive
		inv.addToStatus(result)
		result["needrestart_protected"] = needrestartProtected()
		result["pppoe"] = readPPPoEStatus(p)
		result["ipv6"] = readIPv6Status(p)
		result["ssh_audit"] = auditSSH()
		if owned {
			if e = r.Verify(); e != nil {
				result["error"] = e.Error()
			}
		}
		return json.NewEncoder(out).Encode(result)
	case "plan", "configure":
		if len(args) < 3 || args[2] != "links" && args[2] != "router" && args[2] != "proxy" && args[2] != "dae" {
			return errors.New("plan CONFIG links|router|proxy|dae or configure CONFIG links|router|proxy|dae DIGEST --confirm-migration-isolation-console")
		}
		f, e := os.Open(args[1])
		if e != nil {
			return e
		}
		defer f.Close()
		c, e := router.Decode[router.Config](f)
		if e != nil {
			return e
		}
		plan := Plan{Config: c, LinkOnly: args[2] == "links"}
		if args[2] == "proxy" || args[2] == "dae" {
			// Single DAE config file: always use /etc/dae/config.dae (preset or user-edited).
			plan.CustomDAE = customDAEFile
		}
		v, e := Prepare(plan)
		if e != nil {
			return e
		}
		r.preview = &v
		flag := "--confirm-migration-isolation-console"
		if current, ok, err := live(); err != nil {
			return err
		} else if ok && (current.Proxy != nil || current.CustomDAE != "") && plan.Proxy == nil && plan.CustomDAE == "" {
			flag = "--confirm-disable-proxy-and-restore-direct"
			fmt.Fprintf(os.Stderr, "Disabling proxy restores direct routing and WAN DNS for protected traffic. Confirm with %s\n", flag)
		}
		if args[0] == "plan" {
			if e = r.Check(v.After); e != nil {
				return e
			}
			fmt.Fprintf(out, "Migrate %s, protect WAN, require independent console and isolated LAN. Restore via rollback timer.\n%s\nDigest %s\n", v.Source, v.After["90-linux-router-kit.yaml"].Data, v.Digest)
			return nil
		}
		if len(args) != 5 || args[3] != v.Digest || args[4] != flag {
			return errors.New("fresh digest and explicit migration, isolation and console confirmation required")
		}
		if err := writeManagedState(c.WAN.Interface, c.WAN.Mode); err != nil {
			return err
		}
		id, e := store.Begin(v.Before, v.After, v.Source, time.Now().Add(120*time.Second), r)
		if e != nil {
			syncManagedMarkerAfterTxn()
			return e
		}
		if id == "" {
			fmt.Fprintln(out, "unchanged")
		} else {
			fmt.Fprintln(out, id)
		}
		return nil
	case "confirm":
		if len(args) != 3 || args[2] != "--verified-new-management" {
			return errors.New("confirm TOKEN --verified-new-management")
		}
		err := store.Confirm(args[1], r)
		syncManagedMarkerAfterTxn()
		return err
	case "retry-restore":
		if len(args) != 2 {
			return errors.New("retry-restore TOKEN")
		}
		err := store.Retry(args[1], r)
		syncManagedMarkerAfterTxn()
		return err
	case "recover":
		if len(args) != 2 {
			return errors.New("recover TOKEN")
		}
		err := store.Recover(args[1], false, r)
		syncManagedMarkerAfterTxn()
		return err
	case "guard":
		return runGuard()
	case "online":
		return online()
	case "uninstall":
		if len(args) < 2 || len(args) > 3 || args[1] != "--restore-original" {
			return errors.New("uninstall --restore-original [--skip-uplink-wait]")
		}
		if len(args) == 3 {
			if args[2] != "--skip-uplink-wait" {
				return errors.New("uninstall --restore-original [--skip-uplink-wait]")
			}
			r.skipUplinkWait = true
		}
		token, e := store.RestoreOriginal(time.Now().Add(120*time.Second), r)
		if e == nil {
			fmt.Fprintln(out, token)
		}
		return e
	}
	return errors.New("unknown operation")
}

func online() error {
	if _, e := os.Stat(state + "/journal.json"); os.IsNotExist(e) {
		if hasManagedArtifacts() {
			return errors.New("managed state missing; refusing online forwarding")
		}
		return nil
	}
	return store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		if pending {
			return errors.New("unconfirmed configuration")
		}
		f, ok := files[nettxn.Managed]
		if !ok {
			return nil
		}
		p, e := decode(f)
		if e != nil {
			return e
		}
		if e = enable(p); e != nil {
			if p.Config.WAN.Mode == "pppoe" && lanLink(p) == nil && checkGuard(p) == nil {
				_ = ensureLANDNS(p)
			}
			return e
		}
		return nil
	})
}

var legacyRetiredUnits = []string{
	"linux-router-kit-web.service",
	"linux-router-kit-online.service",
	"linux-router-kit-lease.service",
	"linux-router-kit-lease.path",
	"linux-router-kit-lease.timer",
}

func disableLegacyUnits() {
	for _, u := range legacyRetiredUnits {
		_ = do("systemctl", "disable", "--now", u)
	}
}

var coreUnitsDo = do

func coreUnitList() []string {
	units := []string{guardService, daemonService}
	if coreUnitsDo("systemctl", "cat", "linux-router-kit-core.target") == nil {
		units = append(units, "linux-router-kit-core.target")
	}
	return units
}

// enableCoreUnits enables only core router lifecycle units. Optional components
// and DAE update timers must be enabled by explicit component intent.
func enableCoreUnits() error {
	disableLegacyUnits()
	args := append([]string{"enable", "--now"}, coreUnitList()...)
	return coreUnitsDo("systemctl", args...)
}
