package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linux-router-kit/internal/router"
)

func TestServiceInventoryReadOnlyAndSharedInstances(t *testing.T) {
	oldStat, oldLook := componentStat, componentLookPath
	t.Cleanup(func() { componentStat, componentLookPath = oldStat, oldLook })
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	componentLookPath = func(name string) (string, error) {
		if name == "xray" || name == "dnsmasq" {
			return "/usr/bin/" + name, nil
		}
		return "", os.ErrNotExist
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "local.conf"), []byte("metrics.timer\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	probe := newServiceProbe(testSystemctlShow(func(unit string) (string, error) {
		if slices.Contains(calls, unit) {
			t.Fatalf("unit queried twice in one inventory: %s", unit)
		}
		calls = append(calls, unit)
		switch unit {
		case dnsService, daemonService, guardService:
			return "LoadState=loaded\nActiveState=active\nUnitFileState=static", nil
		case xrayService:
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nFragmentPath=/etc/systemd/system/" + xrayService, nil
		case nodeDNSService:
			return "LoadState=loaded\nActiveState=failed\nUnitFileState=enabled", nil
		case homeDNSService:
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled", nil
		case "xray.service":
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nFragmentPath=/etc/systemd/system/xray.service", nil
		case "dae.service":
			return "Id=" + daeService + "\nNames=dae.service " + daeService + "\nLoadState=not-found\nActiveState=inactive", nil
		case "linux-router-kit-dae-sub.timer":
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nTriggers=linux-router-kit-dae-sub.service", nil
		case "linux-router-kit-dae-sub.service":
			return "ActiveState=inactive\nResult=success", nil
		case "metrics.timer":
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", nil
		case mitmService:
			return "", errors.New("systemd unavailable")
		default:
			return "LoadState=not-found\nActiveState=inactive", nil
		}
	}))
	p := Plan{Config: router.Config{WAN: router.WAN{Mode: "dhcp"}}}
	got := probe.inventory(p, true, dir)
	byUnit := func(unit string) ServiceStatus {
		t.Helper()
		for _, s := range got.Services {
			if s.Unit == unit {
				return s
			}
		}
		t.Fatalf("missing inventory entry for %s", unit)
		return ServiceStatus{}
	}
	if dns := byUnit(dnsService); dns.DesiredState != "enabled" || dns.ObservedState != "active" || dns.FunctionState != "unknown" {
		t.Fatalf("unexpected core DNS state: %+v", dns)
	}
	if dae := byUnit(daeService); dae.DesiredState != "disabled" || dae.ObservedState != "not-installed" {
		t.Fatalf("unexpected optional DAE state: %+v", dae)
	}
	xray := byUnit(xrayService)
	if xray.DesiredState != "unknown" || xray.ObservedState != "active" || xray.Ownership != "unknown" || len(xray.Consumers) < 2 {
		t.Fatalf("shared Xray observation lost provenance: %+v", xray)
	}
	if ext := byUnit("xray.service"); ext.Ownership != "unmanaged" || ext.DesiredState != "unknown" || ext.ObservedState != "active" {
		t.Fatalf("external Xray attributed to Router Kit: %+v", ext)
	}
	if slices.ContainsFunc(got.Services, func(s ServiceStatus) bool { return s.Unit == "dae.service" }) {
		t.Fatalf("aliased dae.service duplicated alongside %s: %+v", daeService, got.Services)
	}
	if len(got.Addons) != 3 || got.Addons[0].Name != xray.Unit || !got.Addons[0].Active || !got.Addons[0].Enabled {
		t.Fatalf("legacy addon view disagrees: %+v", got.Addons)
	}
	components := got.Components
	i := slices.IndexFunc(components, func(c ComponentStatus) bool { return c.Name == "xray" })
	if i < 0 || !components[i].Active || !components[i].Enabled || !components[i].UnitPresent {
		t.Fatalf("legacy component view disagrees: %+v", components)
	}
	if failed := byUnit(nodeDNSService); failed.ObservedState != "failed" {
		t.Fatalf("failed unit concealed: %+v", failed)
	}
	if wait := byUnit("linux-router-kit-dae-sub.timer"); wait.FunctionState != "waiting-dependency" {
		t.Fatalf("DAE timer dependency concealed: %+v", wait)
	}
	if unknown := byUnit(mitmService); unknown.ObservedState != "unknown" {
		t.Fatalf("probe failure presented as absence: %+v", unknown)
	}
	if local := byUnit("metrics.timer"); local.Source != "extension" || local.Ownership != "unknown" || local.ObservedState != "inactive" {
		t.Fatalf("extension registration treated as ownership: %+v", local)
	}
	if len(got.Timers) != 2 || got.Timers[0].ServiceResult != "success" || got.Timers[1].Enabled {
		t.Fatalf("legacy timer view disagrees: %+v", got.Timers)
	}
}

func TestInventoryCharacterizesMissingDAEWithExistingPlan(t *testing.T) {
	oldStat, oldLook := componentStat, componentLookPath
	t.Cleanup(func() { componentStat, componentLookPath = oldStat, oldLook })
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }

	p := Plan{Config: router.Config{
		WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
		LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "192.168.10.1/24", Management: []router.Service{{Protocol: "tcp", Port: 8443}}},
	}}
	baseDNS := p.dns()
	p.CustomDAE = customDAEFile
	beforeDNS, beforeRules := p.dns(), p.rules()
	if !strings.Contains(baseDNS, "resolv-file=/run/systemd/resolve/resolv.conf") ||
		!strings.Contains(beforeDNS, "server=127.0.0.1#15353") {
		t.Fatalf("unexpected baseline or custom DAE DNS target:\n%s\n%s", baseDNS, beforeDNS)
	}
	if p.Config.LAN.AddressCIDR != "192.168.10.1/24" || len(p.Config.LAN.Management) != 1 || p.Config.LAN.Management[0].Port != 8443 {
		t.Fatalf("unexpected management binding config: %+v", p.Config.LAN)
	}
	for _, up := range []bool{true, false} {
		probe := newServiceProbe(testSystemctlShow(func(unit string) (string, error) {
			switch unit {
			case dnsService, daemonService:
				return "LoadState=loaded\nActiveState=active", nil
			case daeService:
				if up {
					return "LoadState=loaded\nActiveState=active", nil
				}
				return "LoadState=not-found\nActiveState=inactive", nil
			}
			return "", nil
		}))
		got := probe.inventory(p, true, t.TempDir())
		if (p.verifyProxy(got.DAEActive) == nil) != up {
			t.Fatalf("existing plan verification coupling changed with DAE active=%t", up)
		}
		for _, item := range got.Services {
			if item.Unit == daeService && (item.DesiredState != "enabled" || (!up && item.ObservedState != "not-installed") || (up && item.ObservedState != "active")) {
				t.Fatalf("DAE plan intent and observation conflated: %+v", item)
			}
		}
		if !got.DNSActive || p.LinkOnly || p.dns() != beforeDNS || p.rules() != beforeRules {
			t.Fatal("status collection changed DNS, forwarding policy, or firewall")
		}
	}
}

func TestServiceInventoryEdgeCases(t *testing.T) {
	oldStat, oldLook := componentStat, componentLookPath
	t.Cleanup(func() { componentStat, componentLookPath = oldStat, oldLook })
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }

	// Unreadable timer directory (regular file triggers ENOTDIR on ReadDir).
	badTimerDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badTimerDir, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	probe := newServiceProbe(testSystemctlShow(func(unit string) (string, error) {
		switch unit {
		case guardService:
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=static", nil
		case daeService:
			// Simulate primary query failure; alias dae.service still resolves to daeService.
			return "", errors.New("partial failure")
		case "dae.service":
			return "Id=" + daeService + "\nNames=dae.service " + daeService + "\nLoadState=loaded\nActiveState=active", nil
		case xrayService:
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", nil
		case nodeDNSService:
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled", nil
		case tailscaleUnit:
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled", nil
		case "linux-router-kit-dae-sub.timer":
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nTriggers=linux-router-kit-dae-sub.service", nil
		case "linux-router-kit-dae-sub.service":
			return "ActiveState=inactive\nResult=success", nil
		default:
			return "LoadState=not-found\nActiveState=inactive", nil
		}
	}))

	// Unconfigured host keeps desired_state unknown and tailscale unmanaged.
	unconf := probe.inventory(Plan{}, false, badTimerDir)
	byUnit := func(inv serviceInventory, unit string) ServiceStatus {
		t.Helper()
		for _, s := range inv.Services {
			if s.Unit == unit {
				return s
			}
		}
		t.Fatalf("missing inventory entry for %s", unit)
		return ServiceStatus{}
	}
	if dns := byUnit(unconf, dnsService); dns.DesiredState != "unknown" || dns.DesiredSource != "" {
		t.Fatalf("unconfigured DNS claimed intent: %+v", dns)
	}
	if ts := byUnit(unconf, tailscaleUnit); ts.Ownership != "unmanaged" || ts.DesiredState != "unknown" {
		t.Fatalf("unconfigured Tailscale attributed to Router Kit: %+v", ts)
	}
	if slices.ContainsFunc(unconf.Services, func(s ServiceStatus) bool { return s.Unit == "dae.service" }) {
		t.Fatalf("aliased dae.service duplicated despite primary query failure: %+v", unconf.Services)
	}
	if nd := byUnit(unconf, nodeDNSService); nd.FunctionState != "waiting-dependency" {
		t.Fatalf("expected node-dns waiting on inactive xray: %+v", nd)
	}
	if unconf.TimersErr == nil || len(unconf.Timers) != 1 || unconf.Timers[0].Unit != "linux-router-kit-dae-sub.timer" {
		t.Fatalf("expected builtin timer preserved alongside discovery error, got timers=%+v err=%v", unconf.Timers, unconf.TimersErr)
	}
	status := map[string]any{}
	unconf.addToStatus(status)
	if warn, _ := status["service_inventory_warning"].(string); !strings.Contains(warn, "timer discovery:") {
		t.Fatalf("expected timer discovery warning, got %v", status["service_inventory_warning"])
	}

	// Configured host with DAE enabled while guard is inactive waits on dependency.
	p := Plan{Config: router.Config{WAN: router.WAN{Mode: "dhcp"}}, CustomDAE: customDAEFile}
	probe2 := newServiceProbe(testSystemctlShow(func(unit string) (string, error) {
		switch unit {
		case guardService:
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=static", nil
		case daeService:
			return "LoadState=loaded\nActiveState=inactive\nUnitFileState=static", nil
		default:
			return "LoadState=not-found\nActiveState=inactive", nil
		}
	}))
	conf := probe2.inventory(p, true, t.TempDir())
	if dae := byUnit(conf, daeService); dae.DesiredState != "enabled" || dae.FunctionState != "waiting-dependency" {
		t.Fatalf("expected DAE waiting on inactive guard: %+v", dae)
	}
	cleanStatus := map[string]any{}
	conf.addToStatus(cleanStatus)
	if _, ok := cleanStatus["service_inventory_warning"]; ok {
		t.Fatalf("unexpected warning when timer dir is healthy: %v", cleanStatus["service_inventory_warning"])
	}
}

func testSystemctlShow(show func(string) (string, error)) func(string, string, ...string) (string, error) {
	return func(input, name string, args ...string) (string, error) {
		if input != "" || name != "systemctl" {
			panic("unexpected inventory command: " + name)
		}
		if args[0] == "list-unit-files" {
			return "linux-router-kit-dae-sub.timer enabled enabled", nil
		}
		if args[0] != "show" {
			panic("unexpected systemctl operation: " + args[0])
		}
		var blocks []string
		var probeErr error
		for _, unit := range args[slices.Index(args, "--")+1:] {
			props, err := show(unit)
			if err != nil {
				probeErr = err
				continue
			}
			if !strings.HasPrefix(props, "Id=") {
				props = "Id=" + unit + "\n" + props
			}
			blocks = append(blocks, props)
		}
		return strings.Join(blocks, "\n\n"), probeErr
	}
}
