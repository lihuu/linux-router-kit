package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveBinaryPreferenceAndMissing(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	if err := os.WriteFile(second, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	origStat, origLook := componentStat, componentLookPath
	t.Cleanup(func() {
		componentStat = origStat
		componentLookPath = origLook
	})
	componentStat = os.Stat
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }

	if got := resolveBinary([]string{first, second}, "dae"); got != second {
		t.Fatalf("expected fallback to second candidate %q, got %q", second, got)
	}
	if err := os.WriteFile(first, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if got := resolveBinary([]string{first, second}, "dae"); got != first {
		t.Fatalf("expected priority candidate %q, got %q", first, got)
	}
	if got := resolveBinary([]string{filepath.Join(dir, "missing")}, "nonexistent"); got != "" {
		t.Fatalf("expected empty string when missing, got %q", got)
	}
}

func TestResolveDirWithFilePreference(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "geoip.dat"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	origStat := componentStat
	t.Cleanup(func() { componentStat = origStat })
	componentStat = os.Stat

	if got := resolveDirWithFile([]string{dir1, dir2}, "geoip.dat", "/fallback"); got != dir2 {
		t.Fatalf("expected %q, got %q", dir2, got)
	}
	if err := os.WriteFile(filepath.Join(dir1, "geoip.dat"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := resolveDirWithFile([]string{dir1, dir2}, "geoip.dat", "/fallback"); got != dir1 {
		t.Fatalf("expected %q, got %q", dir1, got)
	}
	if got := resolveDirWithFile([]string{filepath.Join(dir1, "none")}, "geoip.dat", "/fallback"); got != "/fallback" {
		t.Fatalf("expected /fallback, got %q", got)
	}
}
