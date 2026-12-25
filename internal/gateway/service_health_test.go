package gateway

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestClassifyComponentHealthAndBackoff(t *testing.T) {
	if got := classifyComponentHealth(false, true, false, true, false, false); got.State != "process-down" || got.Cause != "local" || !got.ShouldRestart {
		t.Fatalf("unexpected process-down diagnosis: %+v", got)
	}
	if got := classifyComponentHealth(true, true, false, true, true, false); got.State != "local-fault" || got.Cause != "local" || !got.ShouldRestart {
		t.Fatalf("unexpected local-fault diagnosis: %+v", got)
	}
	if got := classifyComponentHealth(true, true, true, true, true, false); got.State != "upstream-down" || got.Cause != "upstream" || got.ShouldRestart {
		t.Fatalf("healthy process must not restart on upstream outage: %+v", got)
	}
	if got := classifyComponentHealth(true, false, false, true, false, false); got.State != "unknown" || got.ShouldRestart {
		t.Fatalf("missing probe must stay unknown: %+v", got)
	}
	if got := classifyComponentHealth(true, true, true, true, true, true); got.State != "healthy" || got.ShouldRestart {
		t.Fatalf("unexpected healthy diagnosis: %+v", got)
	}
	if retryBackoff(0) != 5*time.Second || retryBackoff(2) != 45*time.Second || retryBackoff(99) != 5*time.Minute {
		t.Fatalf("unexpected retry backoff curve: 0=%v 2=%v 99=%v", retryBackoff(0), retryBackoff(2), retryBackoff(99))
	}
}

func TestServicesCommandJSONLogsRedactionAndAllowlist(t *testing.T) {
	origStore := store
	origRun := servicesRun
	origDir := timersDropInDir
	origStat := componentStat
	origLook := componentLookPath
	t.Cleanup(func() {
		store = origStore
		servicesRun = origRun
		timersDropInDir = origDir
		componentStat = origStat
		componentLookPath = origLook
	})

	dir := t.TempDir()
	store = nettxn.Store{Netplan: filepath.Join(dir, "netplan"), State: filepath.Join(dir, "state")}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}
	timersDropInDir = filepath.Join(dir, "timers")
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }

	showMock := testSystemctlShow(func(unit string) (string, error) {
		switch unit {
		case dnsService:
			return "LoadState=loaded\nActiveState=active\nUnitFileState=static\nResult=success\nExecMainStatus=0", nil
		case daeService:
			return "LoadState=loaded\nActiveState=failed\nUnitFileState=static\nResult=exit-code\nExecMainStatus=1", nil
		default:
			return "LoadState=not-found\nActiveState=inactive", nil
		}
	})
	servicesRun = func(input, name string, args ...string) (string, error) {
		if name == "journalctl" {
			return "2026-12-25T06:00:00Z router dae: failed sub https://example.com/sub?token=secret Authorization: Bearer supersecret", nil
		}
		return showMock(input, name, args...)
	}

	var buf bytes.Buffer
	if err := servicesCommand([]string{"services", "status", "--json"}, &buf); err != nil {
		t.Fatalf("services status --json failed: %v", err)
	}
	var payload struct {
		Services []ServiceStatus `json:"services"`
	}
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	foundDAE := false
	for _, st := range payload.Services {
		if st.Unit == daeService {
			foundDAE = true
			if st.LastResult != "exit-code" || st.LastExitCode != "1" || st.Impact == "" {
				t.Fatalf("missing diagnostic metadata on DAE status: %+v", st)
			}
		}
	}
	if !foundDAE {
		t.Fatal("missing dae entry in services JSON")
	}

	// Logs for an inventory unit are redacted.
	buf.Reset()
	if err := servicesCommand([]string{"services", "logs", daeService}, &buf); err != nil {
		t.Fatalf("services logs failed: %v", err)
	}
	logs := buf.String()
	if strings.Contains(logs, "supersecret") || strings.Contains(logs, "token=secret") || !strings.Contains(logs, "<redacted-uri>") || !strings.Contains(logs, "Bearer <redacted>") {
		t.Fatalf("logs were not properly redacted: %s", logs)
	}

	// Arbitrary host unit outside inventory is rejected.
	if err := servicesCommand([]string{"services", "logs", "sshd.service"}, &buf); err == nil {
		t.Fatal("expected arbitrary unit logs request to be rejected")
	}

	// Verify degraded mode/reason populated on inventory when DAE is down under CustomDAE.
	p := Plan{Config: router.Config{WAN: router.WAN{Mode: "dhcp"}}, CustomDAE: customDAEFile}
	inv := newServiceProbe(servicesRun).inventory(p, true, timersDropInDir)
	for _, st := range inv.Services {
		if st.Unit == daeService && (st.DegradedMode != "restricted" || st.Reason == "") {
			t.Fatalf("expected restricted degraded mode & reason for CustomDAE down, got %+v", st)
		}
	}
}
