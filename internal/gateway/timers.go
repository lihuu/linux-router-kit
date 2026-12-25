package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const timersUsage = "usage: router-kit timers [status|list] [--json] | run <unit> | enable <unit> | disable <unit> | logs <unit> [N]"

var (
	timersDropInDir  = "/etc/linux-router-kit/timers.d"
	timersRun        = runWithOutput
	timersDo         = do
	timerUnitPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@_.-]{0,127}\.timer$`)
)

// TimerStatus describes one systemd timer managed directly by linux-router-kit
// (builtin linux-router-kit*.timer units) or registered locally via timers.d/*.conf.
type TimerStatus struct {
	Unit          string `json:"unit"`
	Source        string `json:"source"` // "builtin" | "extension"
	Activates     string `json:"activates,omitempty"`
	Description   string `json:"description,omitempty"`
	LoadState     string `json:"load_state,omitempty"`
	Enabled       bool   `json:"enabled"`
	Active        bool   `json:"active"`
	Next          string `json:"next,omitempty"`
	Last          string `json:"last,omitempty"`
	ServiceState  string `json:"service_state,omitempty"`
	ServiceResult string `json:"service_result,omitempty"`
}

func normalizeTimerUnit(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", errors.New("timer unit name is required")
	}
	if !strings.HasSuffix(u, ".timer") {
		u += ".timer"
	}
	if strings.Contains(u, "..") || !timerUnitPattern.MatchString(u) {
		return "", fmt.Errorf("invalid timer unit name %q", raw)
	}
	return u, nil
}

func parseTimerListFile(raw string) []string {
	var units []string
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		u, err := normalizeTimerUnit(entry)
		if err != nil {
			continue
		}
		units = append(units, u)
	}
	return units
}

func loadExtensionTimers(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		for _, u := range parseTimerListFile(string(data)) {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out, nil
}

type timerEntry struct {
	Unit   string
	Source string
}

func (s *serviceProbe) timerEntries(dir string) ([]timerEntry, error) {
	seen := map[string]bool{}
	var entries []timerEntry

	out, _ := s.run("", "systemctl", "list-unit-files", "--type=timer", "--no-legend", "--plain", "linux-router-kit*.timer")
	var builtin []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		u, err := normalizeTimerUnit(fields[0])
		if err != nil || seen[u] {
			continue
		}
		seen[u] = true
		builtin = append(builtin, u)
	}
	sort.Strings(builtin)
	for _, u := range builtin {
		entries = append(entries, timerEntry{Unit: u, Source: "builtin"})
	}

	ext, err := loadExtensionTimers(dir)
	if err != nil {
		return entries, err
	}
	sort.Strings(ext)
	for _, u := range ext {
		if seen[u] {
			continue
		}
		seen[u] = true
		entries = append(entries, timerEntry{Unit: u, Source: "extension"})
	}
	return entries, nil
}

func parseSystemctlShow(raw string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return kv
}

func collectTimerStatuses() ([]TimerStatus, error) {
	probe := newServiceProbe(timersRun)
	entries, err := probe.timerEntries(timersDropInDir)
	if err != nil {
		return nil, err
	}
	return probe.timerStatuses(entries), nil
}

func (s *serviceProbe) timerStatuses(entries []timerEntry) []TimerStatus {
	units := make([]string, 0, len(entries))
	for _, entry := range entries {
		units = append(units, entry.Unit)
	}
	s.load(units...)
	list := make([]TimerStatus, 0, len(entries))
	var services []string
	for _, e := range entries {
		st := TimerStatus{
			Unit:   e.Unit,
			Source: e.Source,
		}
		kv := s.unit(e.Unit)
		st.Description = kv["Description"]
		st.LoadState = kv["LoadState"]
		st.Activates = kv["Triggers"]
		st.Enabled = kv.enabled()
		st.Active = kv.active()
		if v := kv["NextElapseUSecRealtime"]; v != "" && v != "n/a" {
			st.Next = v
		}
		if v := kv["LastTriggerUSec"]; v != "" && v != "n/a" {
			st.Last = v
		}
		if st.Activates == "" && st.LoadState == "loaded" {
			st.Activates = strings.TrimSuffix(e.Unit, ".timer") + ".service"
		}
		if st.Activates != "" {
			services = append(services, st.Activates)
		}
		list = append(list, st)
	}
	s.load(services...)
	for i := range list {
		svc := s.units[list[i].Activates]
		list[i].ServiceState = svc["ActiveState"]
		list[i].ServiceResult = svc["Result"]
	}
	return list
}

func requireManagedTimer(raw string) (TimerStatus, error) {
	unit, err := normalizeTimerUnit(raw)
	if err != nil {
		return TimerStatus{}, err
	}
	list, err := collectTimerStatuses()
	if err != nil {
		return TimerStatus{}, err
	}
	for _, st := range list {
		if st.Unit == unit {
			return st, nil
		}
	}
	return TimerStatus{}, fmt.Errorf("timer %q is not managed by linux-router-kit (register local timers in %s/*.conf)", unit, timersDropInDir)
}

func timersCommand(args []string, out io.Writer) error {
	action := "list"
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		action = rest[0]
		rest = rest[1:]
	}
	switch action {
	case "status", "list":
		asJSON := false
		for _, a := range rest {
			if a == "--json" || a == "-json" {
				asJSON = true
			} else {
				return errors.New(timersUsage)
			}
		}
		list, err := collectTimerStatuses()
		if err != nil {
			return err
		}
		if asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(list)
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "No managed timers found.")
			return nil
		}
		fmt.Fprintf(out, "%-34s %-9s %-7s %-6s %-10s %s\n", "UNIT", "SOURCE", "ENABLED", "ACTIVE", "RESULT", "NEXT")
		for _, st := range list {
			next := st.Next
			if next == "" {
				next = "-"
			}
			res := st.ServiceResult
			if res == "" {
				res = "-"
			}
			fmt.Fprintf(out, "%-34s %-9s %-7t %-6t %-10s %s\n",
				st.Unit, st.Source, st.Enabled, st.Active, res, next)
		}
		return nil
	case "run":
		if len(rest) != 1 {
			return errors.New(timersUsage)
		}
		st, err := requireManagedTimer(rest[0])
		if err != nil {
			return err
		}
		target := st.Activates
		if target == "" {
			target = strings.TrimSuffix(st.Unit, ".timer") + ".service"
		}
		if err := timersDo("systemctl", "start", target); err != nil {
			return err
		}
		fmt.Fprintf(out, "Triggered %s (via %s)\n", target, st.Unit)
		return nil
	case "enable":
		if len(rest) != 1 {
			return errors.New(timersUsage)
		}
		st, err := requireManagedTimer(rest[0])
		if err != nil {
			return err
		}
		if err := timersDo("systemctl", "enable", "--now", st.Unit); err != nil {
			return err
		}
		fmt.Fprintf(out, "Enabled and started %s\n", st.Unit)
		return nil
	case "disable":
		if len(rest) != 1 {
			return errors.New(timersUsage)
		}
		st, err := requireManagedTimer(rest[0])
		if err != nil {
			return err
		}
		if err := timersDo("systemctl", "disable", "--now", st.Unit); err != nil {
			return err
		}
		fmt.Fprintf(out, "Disabled and stopped %s\n", st.Unit)
		return nil
	case "logs":
		if len(rest) < 1 || len(rest) > 2 {
			return errors.New(timersUsage)
		}
		n := 40
		if len(rest) == 2 {
			parsed, err := strconv.Atoi(rest[1])
			if err != nil || parsed < 1 || parsed > 500 {
				return errors.New("log line count must be between 1 and 500")
			}
			n = parsed
		}
		st, err := requireManagedTimer(rest[0])
		if err != nil {
			return err
		}
		jArgs := []string{"--no-pager", "-n", strconv.Itoa(n), "-u", st.Unit}
		if st.Activates != "" {
			jArgs = append(jArgs, "-u", st.Activates)
		}
		logs, err := timersRun("", "journalctl", jArgs...)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, logs)
		return nil
	default:
		return errors.New(timersUsage)
	}
}
