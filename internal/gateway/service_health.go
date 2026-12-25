package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const servicesUsage = "usage: router-kit services [status|list|audit] [--json] | logs <unit>"

var (
	servicesRun       = runWithOutput
	servicesAuditEtc  = systemdEtcDir
	servicesAuditLib  = systemdLibDir
	healthDialTimeout = func(network, addr string, d time.Duration) error {
		c, err := net.DialTimeout(network, addr, d)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	daemonHealthMu      sync.RWMutex
	daemonHealthCache   = map[string]HealthDiagnosis{}
	daemonHealthBackoff = map[string]healthBackoffState{}
)

type healthBackoffState struct {
	failures      int
	nextAttemptAt time.Time
}

func lookupDaemonHealth(unit string) (HealthDiagnosis, bool) {
	daemonHealthMu.RLock()
	h, ok := daemonHealthCache[unit]
	daemonHealthMu.RUnlock()
	return h, ok
}

func recordDaemonHealth(unit string, diag HealthDiagnosis, now time.Time) time.Duration {
	daemonHealthMu.Lock()
	defer daemonHealthMu.Unlock()
	daemonHealthCache[unit] = diag
	if diag.ShouldRestart {
		st := daemonHealthBackoff[unit]
		wait := retryBackoff(st.failures)
		st.failures++
		st.nextAttemptAt = now.Add(wait)
		daemonHealthBackoff[unit] = st
		return wait
	}
	delete(daemonHealthBackoff, unit)
	return 0
}

// runHealthProbePass performs lightweight, lock-free functional checks against
// loopback listeners of active managed services and classifies local vs upstream
// faults with bounded backoff. It never acquires nettxn locks or restarts healthy
// services on upstream outages.
func runHealthProbePass(inv serviceInventory, now time.Time) {
	byUnit := map[string]ServiceStatus{}
	for _, st := range inv.Services {
		byUnit[st.Unit] = st
	}
	probes := []struct {
		unit     string
		addr     string
		network  string
		hasProbe bool
	}{
		{unit: daeService, addr: "127.0.0.1:15353", network: "tcp4", hasProbe: true},
		{unit: homeDNSService, addr: "127.0.0.1:5354", network: "tcp4", hasProbe: true},
		{unit: nodeDNSService, addr: "127.0.0.1:5355", network: "tcp4", hasProbe: true},
		{unit: xrayService, addr: "127.0.0.1:10808", network: "tcp4", hasProbe: true},
		{unit: mitmService, addr: "127.0.0.1:8888", network: "tcp4", hasProbe: true},
	}
	for _, pr := range probes {
		st, ok := byUnit[pr.unit]
		if !ok || st.ObservedState == "not-installed" || st.ObservedState == "unknown" {
			continue
		}
		if st.ObservedState == "inactive" && st.DesiredState != "enabled" {
			continue
		}
		procActive := st.ObservedState == "active"
		localOK := false
		if procActive && pr.hasProbe {
			localOK = healthDialTimeout(pr.network, pr.addr, 500*time.Millisecond) == nil
		}
		diag := classifyComponentHealth(procActive, pr.hasProbe, localOK, false, false, false)
		recordDaemonHealth(pr.unit, diag, now)
	}
}

func startDaemonHealthProbe(ctx context.Context) {
	go func() {
		// Delay initial pass slightly so boot reconcile finishes first.
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				p, owned, err := live()
				if err == nil {
					inv := newServiceProbe(servicesRun).inventory(p, owned, timersDropInDir)
					runHealthProbePass(inv, time.Now())
				}
				timer.Reset(30 * time.Second)
			}
		}
	}()
}

func serviceImpact(unit string) string {
	switch unit {
	case guardService:
		return "early firewall and recovery protection"
	case daemonService:
		return "control plane, LAN console, and firewall reconciliation"
	case dnsService:
		return "LAN DHCP and base DNS"
	case pppoeService:
		return "PPPoE WAN uplink"
	case dhcp6cService:
		return "IPv6 prefix delegation (IPv4 unaffected)"
	case daeService:
		return "proxy routing and restricted DNS"
	case tailscaleUnit:
		return "external Tailscale linkage"
	case xrayService:
		return "optional proxy core (shared)"
	case nodeDNSService:
		return "optional proxy node DNS"
	case homeDNSService:
		return "local .home.arpa/.local resolution (falls back to local-only)"
	case mitmService:
		return "optional MITM rewrite engine"
	}
	if isDAETimer(unit) {
		return "DAE update schedule (does not affect core routing)"
	}
	return ""
}

// HealthDiagnosis distinguishes local process/service faults from upstream
// outages so coordinators never restart a healthy process due to WAN loss.
type HealthDiagnosis struct {
	State         string `json:"state"`
	Cause         string `json:"cause"`
	ShouldRestart bool   `json:"should_restart"`
	Detail        string `json:"detail,omitempty"`
}

func classifyComponentHealth(processActive, localProbeKnown, localProbeOK, hasUpstream, upstreamProbeKnown, upstreamProbeOK bool) HealthDiagnosis {
	if !processActive {
		return HealthDiagnosis{
			State:         "process-down",
			Cause:         "local",
			ShouldRestart: true,
			Detail:        "process is inactive; defer process restart to systemd",
		}
	}
	if !localProbeKnown {
		return HealthDiagnosis{
			State:  "unknown",
			Cause:  "unknown",
			Detail: "process active but no local functional probe available",
		}
	}
	if !localProbeOK {
		return HealthDiagnosis{
			State:         "local-fault",
			Cause:         "local",
			ShouldRestart: true,
			Detail:        "process active but local functional probe failed",
		}
	}
	if hasUpstream && upstreamProbeKnown && !upstreamProbeOK {
		return HealthDiagnosis{
			State:         "upstream-down",
			Cause:         "upstream",
			ShouldRestart: false,
			Detail:        "local service healthy; upstream unreachable (skip restart)",
		}
	}
	if hasUpstream && !upstreamProbeKnown {
		return HealthDiagnosis{
			State:  "local-ok-upstream-unknown",
			Cause:  "unknown",
			Detail: "local functional probe succeeded; upstream probe unavailable",
		}
	}
	return HealthDiagnosis{
		State:  "healthy",
		Cause:  "none",
		Detail: "process and functional probes healthy",
	}
}

// retryBackoff returns bounded exponential backoff for local recovery attempts.
func retryBackoff(attempt int) time.Duration {
	if attempt <= 0 {
		return 5 * time.Second
	}
	steps := []time.Duration{
		5 * time.Second,
		15 * time.Second,
		45 * time.Second,
		2 * time.Minute,
		5 * time.Minute,
	}
	if attempt >= len(steps) {
		return steps[len(steps)-1]
	}
	return steps[attempt]
}

// servicesCommand provides a read-only CLI view sharing the exact same
// serviceInventory and redaction helper used by the Web API.
func servicesCommand(args []string, out io.Writer) error {
	action := "status"
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		action = rest[0]
		rest = rest[1:]
	}
	p, owned, err := live()
	if err != nil {
		return err
	}
	inv := newServiceProbe(servicesRun).inventory(p, owned, timersDropInDir)
	switch action {
	case "status", "list":
		asJSON := false
		for _, a := range rest {
			if a == "--json" || a == "-json" {
				asJSON = true
			} else {
				return errors.New(servicesUsage)
			}
		}
		if asJSON {
			payload := map[string]any{}
			inv.addToStatus(payload)
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(payload)
		}
		for _, st := range inv.Services {
			line := fmt.Sprintf("%-38s kind=%-9s ownership=%-20s desired=%-8s observed=%-13s function=%s",
				st.Unit, st.Kind, st.Ownership, st.DesiredState, st.ObservedState, st.FunctionState)
			if st.DegradedMode != "" {
				line += " mode=" + st.DegradedMode
			}
			if st.LastResult != "" && st.LastResult != "success" {
				line += " result=" + st.LastResult
			}
			fmt.Fprintln(out, line)
		}
		if inv.TimersErr != nil {
			fmt.Fprintf(out, "warning: timer discovery: %v\n", inv.TimersErr)
		}
		return nil
	case "audit":
		asJSON := false
		for _, a := range rest {
			if a == "--json" || a == "-json" {
				asJSON = true
			} else {
				return errors.New(servicesUsage)
			}
		}
		reports := auditSystemdOverrides(servicesAuditEtc, servicesAuditLib)
		if asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"overrides": reports})
		}
		if len(reports) == 0 {
			fmt.Fprintln(out, "No linux-router-kit systemd unit files found.")
			return nil
		}
		for _, r := range reports {
			state := "packaged-only"
			if r.Masked {
				state = "masked"
			} else if r.ShadowsLib {
				state = "shadows-lib"
			} else if r.EtcPath != "" {
				state = "etc-only"
			}
			line := fmt.Sprintf("%-40s state=%-13s drop_ins=%d", r.Unit, state, len(r.DropIns))
			if r.ActionHint != "" {
				line += " hint=" + r.ActionHint
			}
			fmt.Fprintln(out, line)
		}
		return nil
	case "logs":
		if len(rest) != 1 || strings.TrimSpace(rest[0]) == "" {
			return errors.New(servicesUsage)
		}
		unit := strings.TrimSpace(rest[0])
		if !slices.ContainsFunc(inv.Services, func(st ServiceStatus) bool { return st.Unit == unit }) {
			return fmt.Errorf("unit %q is not in the router-kit service inventory", unit)
		}
		raw, err := servicesRun("", "journalctl", "--no-pager", "-o", "short-iso", "-n", "60", "-u", unit)
		if err != nil && raw == "" {
			return err
		}
		_, err = fmt.Fprintln(out, redactSecrets(raw))
		return err
	default:
		return errors.New(servicesUsage)
	}
}
