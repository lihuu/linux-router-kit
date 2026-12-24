package gateway

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseAndLoadExtensionTimers(t *testing.T) {
	dir := t.TempDir()
	conf1 := `# Local extension timers
foo-monitor.timer
bar-report # inline comment, suffix auto-appended
../bad.timer
invalid unit!.timer
foo-monitor.timer
`
	if err := os.WriteFile(filepath.Join(dir, "10-local.conf"), []byte(conf1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("nope.timer\n"), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := loadExtensionTimers(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"foo-monitor.timer", "bar-report.timer"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// Missing directory is a clean empty list.
	missing, err := loadExtensionTimers(filepath.Join(dir, "nonexistent"))
	if err != nil || len(missing) != 0 {
		t.Fatalf("expected empty list for missing dir, got %v err=%v", missing, err)
	}
}

func TestTimersCommandListRunAndAllowlist(t *testing.T) {
	origDir := timersDropInDir
	origRun := timersRun
	origDo := timersDo
	t.Cleanup(func() {
		timersDropInDir = origDir
		timersRun = origRun
		timersDo = origDo
	})

	dir := t.TempDir()
	timersDropInDir = dir
	if err := os.WriteFile(filepath.Join(dir, "local.conf"), []byte("custom-metrics.timer\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var calls []string
	timersRun = func(_ string, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "systemctl" && len(args) > 0 && args[0] == "list-unit-files" {
			return "linux-router-kit-dae-sub.timer enabled enabled\n", nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			unit := args[len(args)-1]
			switch unit {
			case "linux-router-kit-dae-sub.timer":
				return "Description=Refresh DAE subscriptions\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\nTriggers=linux-router-kit-dae-sub.service\nNextElapseUSecRealtime=Fri 2026-12-25 04:12:00 UTC\nLastTriggerUSec=Thu 2026-12-24 04:12:33 UTC\n", nil
			case "custom-metrics.timer":
				return "Description=Custom metrics\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\nTriggers=custom-metrics.service\nNextElapseUSecRealtime=Thu 2026-12-24 08:00:00 UTC\nLastTriggerUSec=n/a\n", nil
			default:
				return "ActiveState=inactive\nResult=success\n", nil
			}
		}
		return "", nil
	}
	var doCalls []string
	timersDo = func(name string, args ...string) error {
		doCalls = append(doCalls, name+" "+strings.Join(args, " "))
		return nil
	}

	// JSON list returns both builtin and extension timers.
	var buf bytes.Buffer
	if err := timersCommand([]string{"timers", "list", "--json"}, &buf); err != nil {
		t.Fatal(err)
	}
	var list []TimerStatus
	if err := json.Unmarshal(buf.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 timers, got %d: %+v", len(list), list)
	}
	if list[0].Unit != "linux-router-kit-dae-sub.timer" || list[0].Source != "builtin" || !list[0].Enabled || !list[0].Active || list[0].ServiceResult != "success" {
		t.Fatalf("unexpected builtin timer: %+v", list[0])
	}
	if list[1].Unit != "custom-metrics.timer" || list[1].Source != "extension" || list[1].Last != "" {
		t.Fatalf("unexpected extension timer: %+v", list[1])
	}

	// run accepts bare name without .timer suffix and starts the triggered service.
	buf.Reset()
	if err := timersCommand([]string{"timers", "run", "custom-metrics"}, &buf); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(doCalls, "systemctl start custom-metrics.service") {
		t.Fatalf("expected systemctl start custom-metrics.service, got %v", doCalls)
	}

	// Unregistered system timer must be rejected.
	if err := timersCommand([]string{"timers", "disable", "apt-daily.timer"}, &buf); err == nil {
		t.Fatal("expected unregistered timer to be rejected")
	}

	// Packaged slice must exist and declare Before=slices.target.
	sliceRaw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "linux-router-kit.slice"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sliceRaw), "Before=slices.target") {
		t.Fatalf("unexpected slice unit:\n%s", sliceRaw)
	}
}
