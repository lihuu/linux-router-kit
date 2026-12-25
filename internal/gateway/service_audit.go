package gateway

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	systemdEtcDir = "/etc/systemd/system"
	systemdLibDir = "/usr/lib/systemd/system"
)

// UnitOverrideReport describes read-only unit path precedence between
// administrator/embedded units in /etc and packaged units in /usr/lib.
type UnitOverrideReport struct {
	Unit       string   `json:"unit"`
	EtcPath    string   `json:"etc_path,omitempty"`
	EtcLink    string   `json:"etc_link,omitempty"`
	LibPath    string   `json:"lib_path,omitempty"`
	DropIns    []string `json:"drop_ins,omitempty"`
	ShadowsLib bool     `json:"shadows_lib"`
	Masked     bool     `json:"masked"`
	ActionHint string   `json:"action_hint,omitempty"`
}

func isRouterKitUnitFile(name string) bool {
	if !strings.HasPrefix(name, "linux-router-kit") {
		return false
	}
	return strings.HasSuffix(name, ".service") ||
		strings.HasSuffix(name, ".timer") ||
		strings.HasSuffix(name, ".target") ||
		strings.HasSuffix(name, ".slice")
}

// auditSystemdOverrides inspects /etc/systemd/system and /usr/lib/systemd/system
// without modifying, deleting, or reloading any files.
func auditSystemdOverrides(etcDir, libDir string) []UnitOverrideReport {
	units := map[string]*UnitOverrideReport{}
	ensure := func(name string) *UnitOverrideReport {
		r, ok := units[name]
		if !ok {
			r = &UnitOverrideReport{Unit: name}
			units[name] = r
		}
		return r
	}

	if entries, err := os.ReadDir(libDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !isRouterKitUnitFile(e.Name()) {
				continue
			}
			ensure(e.Name()).LibPath = filepath.Join(libDir, e.Name())
		}
	}

	if entries, err := os.ReadDir(etcDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() && strings.HasSuffix(name, ".d") {
				unit := strings.TrimSuffix(name, ".d")
				if !isRouterKitUnitFile(unit) {
					continue
				}
				dropEntries, derr := os.ReadDir(filepath.Join(etcDir, name))
				if derr != nil {
					continue
				}
				r := ensure(unit)
				for _, de := range dropEntries {
					if !de.IsDir() && strings.HasSuffix(de.Name(), ".conf") {
						r.DropIns = append(r.DropIns, filepath.Join(etcDir, name, de.Name()))
					}
				}
				sort.Strings(r.DropIns)
				continue
			}
			if !isRouterKitUnitFile(name) {
				continue
			}
			path := filepath.Join(etcDir, name)
			r := ensure(name)
			r.EtcPath = path
			if target, lerr := os.Readlink(path); lerr == nil {
				r.EtcLink = target
				if target == "/dev/null" {
					r.Masked = true
				}
			}
		}
	}

	names := make([]string, 0, len(units))
	for name := range units {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]UnitOverrideReport, 0, len(names))
	for _, name := range names {
		r := units[name]
		if r.EtcPath != "" && r.LibPath != "" {
			r.ShadowsLib = true
			if r.Masked {
				r.ActionHint = "masked in /etc; verify intent before unmasking"
			} else {
				r.ActionHint = "review /etc override before migrating to packaged unit (preserved untouched)"
			}
		} else if r.Masked {
			r.ActionHint = "masked in /etc; preserved untouched"
		} else if len(r.DropIns) > 0 {
			r.ActionHint = "has /etc drop-in overrides; review before upgrading"
		}
		out = append(out, *r)
	}
	return out
}
