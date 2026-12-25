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
	origDial := healthDialTimeout
	origFile := componentConsumersFile
	t.Cleanup(func() {
		healthDialTimeout = origDial
		componentConsumersFile = origFile
		daemonHealthMu.Lock()
		daemonHealthCache = map[string]HealthDiagnosis{}
		daemonHealthBackoff = map[string]healthBackoffState{}
		daemonHealthMu.Unlock()
	})

	healthDialTimeout = func(_, addr string, _ time.Duration) error {
		if addr == "127.0.0.1:5354" {
			return nil
		}
		return errors.New("connection refused")
	}

	inv := serviceInventory{
		Services: []ServiceStatus{
			{Unit: homeDNSService, ObservedState: "active", DesiredState: "enabled"},
			{Unit: daeService, ObservedState: "active", DesiredState: "enabled"},
			{Unit: xrayService, ObservedState: "inactive", DesiredState: "disabled"},
		},
	}
	now := time.Now()
	runHealthProbePass(inv, now)

	if h, ok := lookupDaemonHealth(homeDNSService); !ok || h.State != "healthy" || h.ShouldRestart {
		t.Fatalf("expected healthy home-dns probe, got %+v ok=%t", h, ok)
	}
	if h, ok := lookupDaemonHealth(daeService); !ok || h.State != "local-fault" || !h.ShouldRestart {
		t.Fatalf("expected local-fault for unreachable active DAE listener, got %+v ok=%t", h, ok)
	}
	if _, ok := lookupDaemonHealth(xrayService); ok {
		t.Fatal("disabled inactive optional xray must not be probed")
	}

	// Extended consumer tracking for MITM and Tailscale.
	componentConsumersFile = filepath.Join(t.TempDir(), "consumers.json")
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
