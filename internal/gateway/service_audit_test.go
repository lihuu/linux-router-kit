package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/router"
)

func TestAuditSystemdOverridesReadOnly(t *testing.T) {
	etcDir := t.TempDir()
	libDir := t.TempDir()

	// Packaged unit overridden by /etc unit.
	if err := os.WriteFile(filepath.Join(libDir, daeService), []byte("[Unit]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, daeService), []byte("[Unit]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Masked unit pointing to /dev/null.
	if err := os.Symlink("/dev/null", filepath.Join(etcDir, mitmService)); err != nil {
		t.Fatal(err)
	}
	// Drop-in override on daemonService.
	dropDir := filepath.Join(etcDir, daemonService+".d")
	if err := os.MkdirAll(dropDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-custom.conf"), []byte("[Service]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Unrelated host unit must be ignored.
	if err := os.WriteFile(filepath.Join(etcDir, "nginx.service"), []byte("[Unit]\n"), 0644); err != nil {
		t.Fatal(err)
	}

	reports := auditSystemdOverrides(etcDir, libDir)
	byUnit := map[string]UnitOverrideReport{}
	for _, r := range reports {
		byUnit[r.Unit] = r
	}
	if _, ok := byUnit["nginx.service"]; ok {
		t.Fatal("unrelated host unit leaked into router-kit override audit")
	}
	if r := byUnit[daeService]; !r.ShadowsLib || r.ActionHint == "" {
		t.Fatalf("expected /etc override to report shadows_lib: %+v", r)
	}
	if r := byUnit[mitmService]; !r.Masked || r.EtcLink != "/dev/null" {
		t.Fatalf("expected masked unit report: %+v", r)
	}
	if r := byUnit[daemonService]; len(r.DropIns) != 1 || !strings.Contains(r.DropIns[0], "10-custom.conf") {
		t.Fatalf("expected drop-in override report: %+v", r)
	}

	// CLI JSON output matches report.
	origEtc, origLib, origStore := servicesAuditEtc, servicesAuditLib, store
	t.Cleanup(func() { servicesAuditEtc, servicesAuditLib, store = origEtc, origLib, origStore })
	servicesAuditEtc = etcDir
	servicesAuditLib = libDir
	store.Netplan = t.TempDir()
	var buf bytes.Buffer
	if err := servicesCommand([]string{"services", "audit", "--json"}, &buf); err != nil {
		t.Fatalf("services audit --json failed: %v", err)
	}
	var payload struct {
		Overrides []UnitOverrideReport `json:"overrides"`
	}
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil || len(payload.Overrides) != 3 {
		t.Fatalf("unexpected audit JSON: %v %s", err, buf.String())
	}
}

func TestDaemonHealthProbeAndExtendedConsumers(t *testing.T) {
	origDNS := healthProbeDNS
	origSOCKS := healthProbeSOCKS5
	origFile := componentConsumersFile
	origHealthFile := healthStateFile
	origNow := healthNow
	origMITM := healthMITMListen
	origActive := sysActive
	origLive := sysLive
	origGuard := sysCheckGuard
	origLan := sysLanLink
	t.Cleanup(func() {
		healthProbeDNS = origDNS
		healthProbeSOCKS5 = origSOCKS
		componentConsumersFile = origFile
		healthStateFile = origHealthFile
		healthNow = origNow
		healthMITMListen = origMITM
		sysActive = origActive
		sysLive = origLive
		sysCheckGuard = origGuard
		sysLanLink = origLan
		daemonHealthMu.Lock()
		daemonHealthCache = map[string]HealthDiagnosis{}
		daemonHealthBackoff = map[string]healthBackoffState{}
		daemonHealthMu.Unlock()
	})

	dir := t.TempDir()
	healthStateFile = filepath.Join(dir, "health.json")
	baseNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	healthNow = func() time.Time { return baseNow }
	healthMITMListen = func() string { return "127.0.0.1:9999" }

	healthProbeDNS = func(addr string, _ time.Duration) error {
		if addr == "127.0.0.1:5354" {
			return nil
		}
		return errors.New("connection refused")
	}
	healthProbeSOCKS5 = func(addr string, _ time.Duration) error {
		if addr == "127.0.0.1:9999" {
			return nil
		}
		return errors.New("connection refused")
	}

	inv := serviceInventory{
		Services: []ServiceStatus{
			{Unit: homeDNSService, ObservedState: "active", DesiredState: "enabled"},
			{Unit: daeService, ObservedState: "active", DesiredState: "enabled"},
			{Unit: mitmService, ObservedState: "active", DesiredState: "enabled"},
			{Unit: xrayService, ObservedState: "inactive", DesiredState: "disabled"},
		},
	}
	runHealthProbePass(inv, baseNow)

	if h, ok := lookupDaemonHealth(homeDNSService); !ok || h.State != "healthy" || h.ShouldRestart || h.Stale {
		t.Fatalf("expected healthy home-dns probe, got %+v ok=%t", h, ok)
	}
	if h, ok := lookupDaemonHealth(mitmService); !ok || h.State != "healthy" || h.Endpoint != "127.0.0.1:9999" {
		t.Fatalf("expected custom MITM listen endpoint probed, got %+v ok=%t", h, ok)
	}
	if h, ok := lookupDaemonHealth(daeService); !ok || h.State != "local-fault" || !h.ShouldRestart {
		t.Fatalf("expected local-fault for unreachable active DAE listener, got %+v ok=%t", h, ok)
	}
	if _, ok := lookupDaemonHealth(xrayService); ok {
		t.Fatal("disabled inactive optional xray must not be probed")
	}

	// Cross-process read from persisted JSON after clearing in-memory cache.
	daemonHealthMu.Lock()
	daemonHealthCache = map[string]HealthDiagnosis{}
	daemonHealthMu.Unlock()
	if h, ok := lookupDaemonHealth(homeDNSService); !ok || h.State != "healthy" {
		t.Fatalf("expected cross-process read from health state file, got %+v ok=%t", h, ok)
	}

	// Expired sample must downgrade to unknown/stale.
	healthNow = func() time.Time { return baseNow.Add(healthTTL + 10*time.Second) }
	if h, ok := lookupDaemonHealth(homeDNSService); !ok || h.State != "unknown" || !h.Stale {
		t.Fatalf("expected expired sample downgraded to stale unknown, got %+v ok=%t", h, ok)
	}
	healthNow = func() time.Time { return baseNow }

	// Invalidation removes stopped/removed units.
	inv.Services = []ServiceStatus{{Unit: homeDNSService, ObservedState: "active", DesiredState: "enabled"}}
	runHealthProbePass(inv, baseNow)
	if _, ok := lookupDaemonHealth(daeService); ok {
		t.Fatal("removed/stopped DAE sample must be invalidated")
	}

	// readyCommand checks guard & LAN without requiring WAN or proxy.
	var buf bytes.Buffer
	sysActive = func(u string) bool { return u == guardService }
	sysLive = func() (Plan, bool, error) { return Plan{}, false, nil }
	if err := readyCommand([]string{"ready", "core"}, &buf); err != nil {
		t.Fatalf("ready core should succeed when guard active: %v", err)
	}
	if err := readyCommand([]string{"ready", "lan"}, &buf); err == nil {
		t.Fatal("ready lan must fail on unconfigured host")
	}
	sysLive = func() (Plan, bool, error) {
		return Plan{LinkOnly: true, Config: router.Config{LAN: router.LAN{Interfaces: []string{"eth1"}}}}, true, nil
	}
	sysCheckGuard = func(Plan) error { return nil }
	sysLanLink = func(Plan) error { return nil }
	if err := readyCommand([]string{"ready", "lan"}, &buf); err != nil {
		t.Fatalf("ready lan should succeed in LinkOnly mode without WAN: %v", err)
	}

	// Extended consumer tracking for MITM and Tailscale.
	componentConsumersFile = filepath.Join(dir, "consumers.json")
	if _, err := setComponentConsumer(mitmService, "components", true); err != nil {
		t.Fatal(err)
	}
	if _, err := setComponentConsumer(tailscaleUnit, "external-integration", true); err != nil {
		t.Fatal(err)
	}
	if got := mitmConsumers(); len(got) != 1 || got[0].State != "requested" {
		t.Fatalf("unexpected mitm consumers: %+v", got)
	}
	if got := tailscaleConsumers(true); len(got) != 2 || got[0].State != "requested" || got[1].Name != "tailscale-firewall" {
		t.Fatalf("unexpected tailscale consumers: %+v", got)
	}
}
