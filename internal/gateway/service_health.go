package gateway

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	servicesUsage          = "usage: router-kit services [status|list|audit] [--json] | logs <unit>"
	defaultHealthStateFile = "/run/linux-router-kit-health.json"
	defaultHealthTTL       = 90 * time.Second
)

var (
	servicesRun       = runWithOutput
	servicesAuditEtc  = systemdEtcDir
	servicesAuditLib  = systemdLibDir
	healthStateFile   = defaultHealthStateFile
	healthTTL         = defaultHealthTTL
	healthNow         = time.Now
	healthDialTimeout = func(network, addr string, d time.Duration) error {
		c, err := net.DialTimeout(network, addr, d)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	healthProbeDNS        = probeDNSUDP
	healthProbeSOCKS5     = probeSOCKS5Greeting
	healthBaseDNSEndpoint = defaultBaseDNSEndpoint
	healthMITMListen      = func() string { return loadMITMConfig(defaultMITMPaths()).Listen }
	daemonHealthMu      sync.RWMutex
	daemonHealthCache   = map[string]HealthDiagnosis{}
	daemonHealthBackoff = map[string]healthBackoffState{}
)

type healthBackoffState struct {
	failures      int
	nextAttemptAt time.Time
}

type persistedHealthState struct {
	UpdatedAt string                     `json:"updated_at"`
	Samples   map[string]HealthDiagnosis `json:"samples"`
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
// CheckedAt and TTL let both CLI and Web expire stale observations.
type HealthDiagnosis struct {
	State         string `json:"state"`
	Cause         string `json:"cause"`
	ShouldRestart bool   `json:"should_restart"`
	Detail        string `json:"detail,omitempty"`
	CheckedAt     string `json:"checked_at,omitempty"`
	Stale         bool   `json:"stale,omitempty"`
	Endpoint      string `json:"endpoint,omitempty"`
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

func isHealthExpired(h HealthDiagnosis, now time.Time) bool {
	if h.CheckedAt == "" {
		return true
	}
	ts, err := time.Parse(time.RFC3339, h.CheckedAt)
	if err != nil {
		return true
	}
	return now.Sub(ts) > healthTTL
}

func loadPersistedHealth() map[string]HealthDiagnosis {
	raw, err := os.ReadFile(healthStateFile)
	if err != nil {
		return nil
	}
	var st persistedHealthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}
	return st.Samples
}

func savePersistedHealthLocked(now time.Time) {
	if healthStateFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(healthStateFile), 0700); err != nil {
		return
	}
	data, err := json.MarshalIndent(persistedHealthState{
		UpdatedAt: now.UTC().Format(time.RFC3339),
		Samples:   daemonHealthCache,
	}, "", "  ")
	if err != nil {
		return
	}
	_ = private(healthStateFile, append(data, '\n'))
}

// lookupDaemonHealth reads the in-memory sample first, falling back to the
// daemon-published state file so independent CLI invocations see the same data.
// Stale samples are downgraded to State="unknown" with Stale=true.
func lookupDaemonHealth(unit string) (HealthDiagnosis, bool) {
	daemonHealthMu.RLock()
	h, ok := daemonHealthCache[unit]
	daemonHealthMu.RUnlock()
	if !ok {
		if disk := loadPersistedHealth(); disk != nil {
			h, ok = disk[unit]
		}
	}
	if !ok {
		return HealthDiagnosis{}, false
	}
	if isHealthExpired(h, healthNow()) {
		h.State = "unknown"
		h.Cause = "unknown"
		h.ShouldRestart = false
		h.Stale = true
		h.Detail = "cached health sample expired"
	}
	return h, true
}

func recordDaemonHealth(unit string, diag HealthDiagnosis, now time.Time) time.Duration {
	diag.CheckedAt = now.UTC().Format(time.RFC3339)
	diag.Stale = false
	daemonHealthMu.Lock()
	defer daemonHealthMu.Unlock()
	daemonHealthCache[unit] = diag
	if diag.ShouldRestart {
		st := daemonHealthBackoff[unit]
		wait := retryBackoff(st.failures)
		st.failures++
		st.nextAttemptAt = now.Add(wait)
		daemonHealthBackoff[unit] = st
		savePersistedHealthLocked(now)
		return wait
	}
	delete(daemonHealthBackoff, unit)
	savePersistedHealthLocked(now)
	return 0
}

func canAttemptRecovery(unit string, now time.Time) bool {
	daemonHealthMu.RLock()
	st, ok := daemonHealthBackoff[unit]
	daemonHealthMu.RUnlock()
	return !ok || !now.Before(st.nextAttemptAt)
}

// probeDNSUDP sends a minimal RFC 1035 A query for localhost. and verifies a
// matching TXID with the QR response bit set.
func probeDNSUDP(addr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	var txID [2]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return err
	}
	query := []byte{
		txID[0], txID[1], // ID
		0x01, 0x00, // Flags: RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT=0
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x00, // ARCOUNT=0
		9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00,
		0x00, 0x01, // QTYPE=A
		0x00, 0x01, // QCLASS=IN
	}
	if _, err := conn.Write(query); err != nil {
		return err
	}
	var reply [512]byte
	n, err := conn.Read(reply[:])
	if err != nil {
		return err
	}
	if n < 12 {
		return fmt.Errorf("short DNS reply (%d bytes)", n)
	}
	if reply[0] != txID[0] || reply[1] != txID[1] {
		return errors.New("DNS reply TXID mismatch")
	}
	if reply[2]&0x80 == 0 {
		return errors.New("DNS reply missing QR response bit")
	}
	return nil
}

// probeSOCKS5Greeting verifies a SOCKS5 listener responds with version 0x05
// to a minimal no-auth greeting.
func probeSOCKS5Greeting(addr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("unexpected SOCKS5 reply version 0x%02x", reply[0])
	}
	return nil
}

// defaultBaseDNSEndpoint returns the LAN IP:53 endpoint for dnsmasq.
// Because dnsmasq sets except-interface=lo, 127.0.0.1:53 must never be probed.
func defaultBaseDNSEndpoint() string {
	p, owned, err := sysLive()
	if err != nil || !owned {
		return ""
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(p.Config.LAN.AddressCIDR))
	if err != nil || !prefix.Addr().IsValid() {
		return ""
	}
	return net.JoinHostPort(prefix.Addr().String(), "53")
}

func configuredHealthEndpoint(unit string) string {
	switch unit {
	case dnsService:
		return healthBaseDNSEndpoint()
	case daeService:
		return "127.0.0.1:15353"
	case homeDNSService:
		return "127.0.0.1:5354"
	case nodeDNSService:
		return "127.0.0.1:5355"
	case xrayService:
		return "127.0.0.1:10808"
	case mitmService:
		if listen := strings.TrimSpace(healthMITMListen()); listen != "" {
			return listen
		}
		return "127.0.0.1:8888"
	default:
		return ""
	}
}

func probeComponentEndpoint(unit, endpoint string) (bool, bool) {
	if endpoint == "" {
		return false, false
	}
	const timeout = 500 * time.Millisecond
	switch unit {
	case dnsService, homeDNSService, nodeDNSService, daeService:
		return true, healthProbeDNS(endpoint, timeout) == nil
	case xrayService, mitmService:
		return true, healthProbeSOCKS5(endpoint, timeout) == nil
	default:
		return false, false
	}
}

// runHealthProbePass performs lightweight, lock-free protocol-level functional
// checks against active managed services and publishes timestamped samples
// shared by both CLI and Web. Stale/disabled/removed entries are invalidated.
func runHealthProbePass(inv serviceInventory, now time.Time) {
	byUnit := map[string]ServiceStatus{}
	for _, st := range inv.Services {
		byUnit[st.Unit] = st
	}
	units := []string{dnsService, daeService, homeDNSService, nodeDNSService, xrayService, mitmService}
	activeUnits := map[string]bool{}
	for _, unit := range units {
		st, ok := byUnit[unit]
		if !ok || st.ObservedState == "not-installed" || st.ObservedState == "unknown" {
			continue
		}
		if st.ObservedState == "inactive" && st.DesiredState != "enabled" {
			continue
		}
		activeUnits[unit] = true
		endpoint := configuredHealthEndpoint(unit)
		procActive := st.ObservedState == "active"
		localKnown := endpoint != ""
		localOK := false
		if procActive && localKnown {
			localKnown, localOK = probeComponentEndpoint(unit, endpoint)
		}
		diag := classifyComponentHealth(procActive, localKnown, localOK, false, false, false)
		diag.Endpoint = endpoint
		if diag.ShouldRestart && !canAttemptRecovery(unit, now) {
			diag.Detail += " (in retry backoff window)"
		}
		recordDaemonHealth(unit, diag, now)
	}
	// Invalidate samples for stopped, disabled, or uninstalled units.
	daemonHealthMu.Lock()
	changed := false
	for unit := range daemonHealthCache {
		if !activeUnits[unit] {
			delete(daemonHealthCache, unit)
			delete(daemonHealthBackoff, unit)
			changed = true
		}
	}
	if changed {
		savePersistedHealthLocked(now)
	}
	daemonHealthMu.Unlock()
}

func startDaemonHealthProbe(ctx context.Context) {
	go func() {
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
					runHealthProbePass(inv, healthNow())
				}
				timer.Reset(30 * time.Second)
			}
		}
	}()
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
			if st.Health != nil {
				line += " health=" + st.Health.State
			}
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
