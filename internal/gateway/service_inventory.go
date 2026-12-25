package gateway

import (
	"fmt"
	"strings"
)

const (
	guardService   = "linux-router-kit-guard.service"
	xrayService    = "linux-router-kit-xray.service"
	nodeDNSService = "linux-router-kit-node-dns.service"
	homeDNSService = "linux-router-kit-home-dns.service"
)

// ServiceStatus identifies a systemd instance by unit. Legacy enablement, the
// requested configuration, the process and the function are separate evidence.
type ServiceStatus struct {
	Unit          string            `json:"unit"`
	Kind          string            `json:"kind"`
	Source        string            `json:"source"`
	Ownership     string            `json:"ownership"`
	Consumers     []ServiceConsumer `json:"consumers,omitempty"`
	Dependencies  []string          `json:"dependencies,omitempty"`
	DesiredState  string            `json:"desired_state"`
	DesiredSource string            `json:"desired_source,omitempty"`
	ObservedState string            `json:"observed_state"`
	FunctionState string            `json:"function_state"`
	LoadState     string            `json:"load_state,omitempty"`
	UnitFileState string            `json:"unit_file_state,omitempty"`
	ActiveState   string            `json:"active_state,omitempty"`
	LastResult    string            `json:"last_result,omitempty"`
	LastExitCode  string            `json:"last_exit_code,omitempty"`
	Impact        string            `json:"impact,omitempty"`
	DegradedMode  string            `json:"degraded_mode,omitempty"`
	Reason        string            `json:"reason,omitempty"`
	Health        *HealthDiagnosis  `json:"health,omitempty"`
	FragmentPath  string            `json:"fragment_path,omitempty"`
	DropInPaths   string            `json:"drop_in_paths,omitempty"`
}

type ServiceConsumer struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

type serviceInventory struct {
	Services   []ServiceStatus
	Components []ComponentStatus
	Addons     []unitStatus
	Timers     []TimerStatus
	DNSActive  bool
	DAEActive  bool
	TimersErr  error
}

type unitObservation map[string]string

func (o unitObservation) active() bool { return o["ActiveState"] == "active" }
func (o unitObservation) present() bool {
	return o["LoadState"] == "loaded" || (o["FragmentPath"] != "" && o["LoadState"] != "masked")
}
func (o unitObservation) enabled() bool {
	return o["UnitFileState"] == "enabled" || o["UnitFileState"] == "enabled-runtime"
}

type serviceProbe struct {
	run   func(string, string, ...string) (string, error)
	units map[string]unitObservation
}

func newServiceProbe(run func(string, string, ...string) (string, error)) *serviceProbe {
	return &serviceProbe{run: run, units: make(map[string]unitObservation)}
}

// load collects each unit at most once per response. A failed query leaves
// unknown observations and never supplies evidence that a unit is missing.
func (s *serviceProbe) load(units ...string) {
	var pending []string
	for _, unit := range units {
		if unit == "" {
			continue
		}
		if _, ok := s.units[unit]; ok {
			continue
		}
		s.units[unit] = nil
		pending = append(pending, unit)
	}
	if len(pending) == 0 {
		return
	}
	args := []string{"show", "--property=Id,Names,Description,LoadState,UnitFileState,ActiveState,FragmentPath,DropInPaths,Triggers,NextElapseUSecRealtime,LastTriggerUSec,Result,ExecMainStatus,ConditionResult", "--"}
	raw, _ := s.run("", "systemctl", append(args, pending...)...)
	for _, block := range strings.Split(raw, "\n\n") {
		kv := unitObservation(parseSystemctlShow(block))
		if len(kv) == 0 {
			continue
		}
		names := append(strings.Fields(kv["Names"]), kv["Id"])
		if len(pending) == 1 && kv["Id"] == "" {
			names = append(names, pending[0])
		}
		for _, name := range names {
			if _, ok := s.units[name]; ok {
				s.units[name] = kv
			}
		}
	}
}

func (s *serviceProbe) unit(unit string) unitObservation {
	s.load(unit)
	return s.units[unit]
}

func (s *serviceProbe) service(unit, kind, source string) ServiceStatus {
	o := s.unit(unit)
	st := ServiceStatus{
		Unit: unit, Kind: kind, Source: source, Ownership: "unknown",
		DesiredState: "unknown", ObservedState: "unknown", FunctionState: "unknown",
		LoadState: o["LoadState"], UnitFileState: o["UnitFileState"], ActiveState: o["ActiveState"],
		LastResult: o["Result"], LastExitCode: o["ExecMainStatus"],
		Impact:       serviceImpact(unit),
		FragmentPath: o["FragmentPath"], DropInPaths: o["DropInPaths"],
	}
	switch {
	case st.ActiveState == "failed" || st.LoadState == "error" || st.LoadState == "bad-setting":
		st.ObservedState = "failed"
	case st.LoadState == "not-found":
		st.ObservedState = "not-installed"
	case st.ActiveState != "":
		st.ObservedState = st.ActiveState
	}
	return st
}

func (st *ServiceStatus) planIntent(configured, enabled bool) {
	if !configured {
		return
	}
	st.DesiredSource = "live-plan"
	st.DesiredState = "disabled"
	if enabled {
		st.DesiredState = "enabled"
	}
}

func (s *serviceProbe) dependencies(st *ServiceStatus, wanted bool, units ...string) {
	st.Dependencies = units
	if !wanted || st.ObservedState == "not-installed" || st.ObservedState == "failed" {
		return
	}
	for _, unit := range units {
		o := s.unit(unit)
		if o["LoadState"] == "not-found" || o["ActiveState"] == "inactive" || o["ActiveState"] == "failed" {
			st.FunctionState = "waiting-dependency"
			return
		}
	}
}

func (s *serviceProbe) inventory(p Plan, configured bool, timerDir string) serviceInventory {
	core := []string{guardService, daemonService, dnsService, pppoeService, dhcp6cService}
	optional := []string{daeService, tailscaleUnit, xrayService, nodeDNSService, homeDNSService, mitmService}
	external := []string{"dae.service", "xray.service"}
	timerEntries, timerErr := s.timerEntries(timerDir)
	units := append(append(append([]string{}, core...), optional...), external...)
	for _, timer := range timerEntries {
		units = append(units, timer.Unit)
	}
	s.load(units...)
	inv := serviceInventory{
		Components: s.components(p), Addons: s.addons(), Timers: s.timerStatuses(timerEntries), TimersErr: timerErr,
		DNSActive: s.unit(dnsService).active(), DAEActive: s.unit(daeService).active(),
	}
	for _, unit := range core {
		st := s.service(unit, "core", "router-kit-unit")
		switch unit {
		case dnsService:
			st.planIntent(configured, !p.LinkOnly)
		case pppoeService:
			st.planIntent(configured, !p.LinkOnly && p.Config.WAN.Mode == "pppoe")
		case dhcp6cService:
			st.planIntent(configured, dhcp6cNeeded(p))
		}
		inv.Services = append(inv.Services, st)
	}
	for _, unit := range optional {
		st := s.service(unit, "component", "router-kit-unit")
		switch unit {
		case daeService:
			st.planIntent(configured, p.Proxy != nil || p.CustomDAE != "")
			if st.DesiredState == "enabled" {
				st.Consumers = []ServiceConsumer{{"router-proxy", "configured"}}
				dec := proxyFallbackDecision(p, st.ObservedState == "active", true)
				st.DegradedMode = dec.Mode
				st.Reason = dec.Reason
			}
			s.dependencies(&st, st.DesiredState == "enabled", guardService)
		case tailscaleUnit:
			st.Source, st.Ownership = "host-unit", "unmanaged"
			st.planIntent(configured, p.Config.Tailscale != nil && p.Config.Tailscale.Enabled)
			if st.DesiredState == "enabled" {
				st.Ownership = "external-integration"
			}
			st.Consumers = tailscaleConsumers(st.DesiredState == "enabled")
		case xrayService:
			// Use persisted consumer records when present; otherwise keep demand
			// uncertain because legacy commands wrote the same systemd state.
			st.Consumers = xrayConsumers()
		case mitmService:
			st.Consumers = mitmConsumers()
		case nodeDNSService, homeDNSService:
			st.Kind = "addon"
			st.Consumers = []ServiceConsumer{{"addons", "unknown"}}
			if unit == nodeDNSService {
				s.dependencies(&st, s.unit(unit).enabled(), xrayService)
			} else {
				s.dependencies(&st, s.unit(unit).enabled(), dnsService)
			}
		}
		inv.Services = append(inv.Services, st)
	}
	for _, t := range inv.Timers {
		st := s.service(t.Unit, "timer", t.Source)
		if isDAETimer(t.Unit) {
			st.Consumers = []ServiceConsumer{{"dae-updates", "dependency"}}
			s.dependencies(&st, t.Enabled || t.Active, daeService)
		}
		inv.Services = append(inv.Services, st)
	}
	for _, unit := range external {
		st := s.service(unit, "external", "host-unit")
		o := s.unit(unit)
		canonical := o["Id"]
		// An unprefixed alias can resolve to the same service as a Router
		// Kit name. Keep the Router Kit entry and its uncertain ownership.
		if canonical != "" && (canonical == daeService || canonical == xrayService || canonical == s.unit(daeService)["Id"] || canonical == s.unit(xrayService)["Id"]) {
			continue
		}
		if st.ObservedState != "not-installed" && st.ObservedState != "unknown" {
			st.Ownership = "unmanaged"
			inv.Services = append(inv.Services, st)
		}
	}
	for i := range inv.Services {
		if h, ok := lookupDaemonHealth(inv.Services[i].Unit); ok {
			copyH := h
			inv.Services[i].Health = &copyH
		}
	}
	return inv
}

func isDAETimer(unit string) bool {
	switch unit {
	case "linux-router-kit-dae-sub.timer", "linux-router-kit-dae-rules.timer", "linux-router-kit-dae-geo.timer":
		return true
	}
	return false
}

func (inv serviceInventory) addToStatus(result map[string]any) {
	result["services"] = inv.Services
	if inv.TimersErr != nil {
		// Keep general status usable even when local timer discovery fails.
		result["service_inventory_warning"] = fmt.Sprintf("timer discovery: %v", inv.TimersErr)
	}
}
