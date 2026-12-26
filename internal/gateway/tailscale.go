package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

const (
	tailscaleUnit    = "tailscaled.service"
	tailscaleKeyring = "/usr/share/keyrings/tailscale-archive-keyring.gpg"
	tailscaleSource  = "/etc/apt/sources.list.d/tailscale.list"
)

var (
	osCodenameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	tsInstalled   = tailscaleInstalled
	tsUnitEnabled = unitEnabled
	tsUnitActive  = active
	tsRunTimeout  = runTimeout
	tsDo          = do
)

type tailscaleStatus struct {
	Installed       bool     `json:"installed"`
	UnitEnabled     bool     `json:"unit_enabled"`
	UnitActive      bool     `json:"unit_active"`
	BackendState    string   `json:"backend_state"`
	Online          bool     `json:"online"`
	TailscaleIPs    []string `json:"tailscale_ips,omitempty"`
	DNSName         string   `json:"dns_name,omitempty"`
	HostName        string   `json:"host_name,omitempty"`
	Relay           string   `json:"relay,omitempty"`
	AuthURL         string   `json:"auth_url,omitempty"`
	AdvertiseRoutes []string `json:"advertise_routes,omitempty"`
	ExitNode        bool     `json:"exit_node"`
	ConfigEnabled   bool     `json:"config_enabled"`
	Management      bool     `json:"management"`
	AllowWANDirect  bool     `json:"allow_wan_direct"`
	AdvertiseLAN    bool     `json:"advertise_lan"`
	ConfigRoutes    []string `json:"config_routes,omitempty"`
	ConfigExitNode  bool     `json:"config_exit_node"`
	UDP41641Open    bool     `json:"udp_41641_open"`
	DualStackDirect bool     `json:"dual_stack_direct,omitempty"`
	DirectPeerCount int      `json:"direct_peer_count,omitempty"`
	IPv6PeerCount   int      `json:"ipv6_peer_count,omitempty"`
}

func tailscaleInstalled() bool {
	if _, err := exec.LookPath("tailscale"); err != nil {
		return false
	}
	return do("systemctl", "cat", tailscaleUnit) == nil
}

func unitEnabled(unit string) bool {
	out, err := run("", "systemctl", "is-enabled", unit)
	if err != nil {
		return false
	}
	state := strings.TrimSpace(out)
	return state == "enabled" || state == "enabled-runtime"
}

func desiredTailscalePrefs(c router.Config) (routes []string, exitNode bool) {
	if c.Tailscale == nil || !c.Tailscale.Enabled {
		return nil, false
	}
	p := Plan{Config: c}
	for _, tgt := range p.tailscaleAdvertiseTargets() {
		routes = append(routes, tgt.cidr)
	}
	return routes, c.Tailscale.ExitNode
}

func parseTailscaleStatusJSON(statusRaw, prefsRaw []byte, st *tailscaleStatus) {
	if len(bytes.TrimSpace(statusRaw)) > 0 {
		var raw struct {
			BackendState string   `json:"BackendState"`
			AuthURL      string   `json:"AuthURL"`
			TailscaleIPs []string `json:"TailscaleIPs"`
			Self         struct {
				HostName string `json:"HostName"`
				DNSName  string `json:"DNSName"`
				Relay    string `json:"Relay"`
				Online   bool   `json:"Online"`
			} `json:"Self"`
			Peer map[string]struct {
				CurAddr string `json:"CurAddr"`
				Relay   string `json:"Relay"`
				Online  bool   `json:"Online"`
				Active  bool   `json:"Active"`
			} `json:"Peer"`
		}
		if json.Unmarshal(statusRaw, &raw) == nil {
			if raw.BackendState != "" {
				st.BackendState = raw.BackendState
			}
			if strings.HasPrefix(raw.AuthURL, "https://") {
				st.AuthURL = raw.AuthURL
			}
			st.TailscaleIPs = append([]string(nil), raw.TailscaleIPs...)
			st.HostName = raw.Self.HostName
			st.DNSName = strings.TrimSuffix(raw.Self.DNSName, ".")
			st.Relay = raw.Self.Relay
			st.Online = raw.Self.Online
			st.DirectPeerCount = 0
			st.IPv6PeerCount = 0
			for _, peer := range raw.Peer {
				curAddr := strings.TrimSpace(peer.CurAddr)
				if curAddr == "" {
					continue
				}
				st.DirectPeerCount++
				if ap, err := netip.ParseAddrPort(curAddr); err == nil {
					if ap.Addr().Is6() && !ap.Addr().Is4In6() {
						st.IPv6PeerCount++
					}
				} else if addr, err := netip.ParseAddr(strings.Trim(curAddr, "[]")); err == nil {
					if addr.Is6() && !addr.Is4In6() {
						st.IPv6PeerCount++
					}
				}
			}
		}
	}
	if len(bytes.TrimSpace(prefsRaw)) > 0 {
		var prefs struct {
			AdvertiseRoutes []string `json:"AdvertiseRoutes"`
		}
		if json.Unmarshal(prefsRaw, &prefs) == nil {
			var subnets []string
			for _, r := range prefs.AdvertiseRoutes {
				if r == "0.0.0.0/0" || r == "::/0" {
					if r == "0.0.0.0/0" {
						st.ExitNode = true
					}
					continue
				}
				if pfx, err := netip.ParsePrefix(r); err == nil && !pfx.Addr().Is4In6() && pfx.Bits() > 0 {
					subnets = append(subnets, pfx.Masked().String())
				}
			}
			st.AdvertiseRoutes = subnets
		}
	}
}

func readTailscaleStatus(p Plan) tailscaleStatus {
	c := p.Config
	st := tailscaleStatus{
		Installed:     tsInstalled(),
		ConfigEnabled: c.TailscaleEnabled(),
		Management:    c.LAN.TailscaleManagement,
		BackendState:  "NotInstalled",
	}
	if c.Tailscale != nil {
		st.AllowWANDirect = c.Tailscale.AllowWANDirect
		st.AdvertiseLAN = c.Tailscale.AdvertiseLAN
		st.ConfigRoutes = append([]string(nil), c.Tailscale.AdvertiseRoutes...)
		st.ConfigExitNode = c.Tailscale.ExitNode
	}
	st.UDP41641Open = !p.LinkOnly && c.Tailscale != nil && c.Tailscale.Enabled && c.Tailscale.AllowWANDirect
	st.DualStackDirect = st.UDP41641Open && c.IPv6Enabled()

	if !st.Installed {
		return st
	}
	st.UnitEnabled = tsUnitEnabled(tailscaleUnit)
	st.UnitActive = tsUnitActive(tailscaleUnit)
	if !st.UnitActive {
		st.BackendState = "Stopped"
		return st
	}
	st.BackendState = "Starting"
	statusOut, _ := tsRunTimeout(4*time.Second, "", "tailscale", "status", "--json")
	prefsOut, _ := tsRunTimeout(4*time.Second, "", "tailscale", "debug", "prefs")
	parseTailscaleStatusJSON([]byte(statusOut), []byte(prefsOut), &st)
	return st
}

func waitTailscaleDaemon() {
	for i := 0; i < 15; i++ {
		if _, err := tsRunTimeout(2*time.Second, "", "tailscale", "debug", "prefs"); err == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func syncTailscalePrefs(c router.Config) error {
	if !tailscaleInstalled() || !active(tailscaleUnit) {
		return nil
	}
	waitTailscaleDaemon()
	var cur tailscaleStatus
	prefsOut, err := runTimeout(4*time.Second, "", "tailscale", "debug", "prefs")
	if err == nil {
		parseTailscaleStatusJSON(nil, []byte(prefsOut), &cur)
	}
	routes, exitNode := desiredTailscalePrefs(c)
	if err == nil && slices.Equal(cur.AdvertiseRoutes, routes) && cur.ExitNode == exitNode {
		return nil
	}
	exitFlag := "--advertise-exit-node=false"
	if exitNode {
		exitFlag = "--advertise-exit-node=true"
	}
	_, err = runTimeout(10*time.Second, "", "tailscale", "set", "--advertise-routes="+strings.Join(routes, ","), exitFlag)
	return err
}

func clonePlan(p Plan) Plan {
	var out Plan
	b, _ := json.Marshal(p)
	_ = json.Unmarshal(b, &out)
	return out
}

var (
	prepareDirectCommit  = Prepare
	directCommitRuntimes = func(v Preview) (nettxn.Runtime, nettxn.Runtime) {
		return runtime{preview: &v}, runtime{}
	}
)

func commitPlanDirect(next Plan, ls *nettxn.LockedStore) error {
	v, err := prepareDirectCommit(next)
	if err != nil {
		return err
	}
	beginRuntime, confirmRuntime := directCommitRuntimes(v)
	var id string
	if ls != nil {
		id, err = ls.Begin(v.Before, v.After, v.Source, time.Now().Add(120*time.Second), beginRuntime)
		if err == nil && id != "" {
			err = ls.Confirm(id, confirmRuntime)
		}
	} else {
		id, err = store.Begin(v.Before, v.After, v.Source, time.Now().Add(120*time.Second), beginRuntime)
		if err == nil && id != "" {
			err = store.Confirm(id, confirmRuntime)
		}
	}
	syncManagedMarkerAfterTxnLocked(ls)
	return err
}

func planFromComponentGuard(_ *nettxn.LockedStore, files nettxn.Snapshot) (Plan, bool, error) {
	f, ok := files[nettxn.Managed]
	if !ok {
		return Plan{}, false, nil
	}
	p, err := decode(f)
	return p, true, err
}

func restoreUnitState(unit string, wasEnabled, wasActive bool) {
	if wasActive {
		_ = tsDo("systemctl", "start", unit)
	} else {
		_ = tsDo("systemctl", "stop", unit)
	}
	if wasEnabled {
		_ = tsDo("systemctl", "enable", unit)
	} else {
		_ = tsDo("systemctl", "disable", unit)
	}
}

func setTailscaleComponentState(enable bool) (tailscaleStatus, error) {
	var status tailscaleStatus
	err := withComponentGuardTxn(func(ls *nettxn.LockedStore, files nettxn.Snapshot) error {
		current, owned, err := planFromComponentGuard(ls, files)
		if err != nil {
			status = readTailscaleStatus(Plan{})
			return err
		}
		status, err = setTailscaleComponentStateLocked(enable, current, owned, ls)
		return err
	})
	return status, err
}

func setTailscaleComponentStateLocked(enable bool, current Plan, owned bool, ls *nettxn.LockedStore) (tailscaleStatus, error) {
	if owned && current.LinkOnly {
		return readTailscaleStatus(current), errors.New("complete router setup before managing Tailscale component")
	}

	if enable {
		if !tsInstalled() {
			return readTailscaleStatus(current), errors.New("tailscale is not installed (run: sudo router-kit tailscale install)")
		}
		wasEnabled, wasActive := tsUnitEnabled(tailscaleUnit), tsUnitActive(tailscaleUnit)
		if !wasEnabled {
			if err := tsDo("systemctl", "enable", tailscaleUnit); err != nil {
				return readTailscaleStatus(current), err
			}
		}
		if !wasActive {
			if err := tsDo("systemctl", "start", tailscaleUnit); err != nil {
				restoreUnitState(tailscaleUnit, wasEnabled, wasActive)
				return readTailscaleStatus(current), err
			}
		}
		waitTailscaleDaemon()
		var st tailscaleStatus
		raw, _ := tsRunTimeout(4*time.Second, "", "tailscale", "status", "--json")
		parseTailscaleStatusJSON([]byte(raw), nil, &st)
		if st.BackendState == "Stopped" {
			_, _ = tsRunTimeout(6*time.Second, "", "tailscale", "up", "--accept-dns=false", "--timeout=4s")
		}
		if owned {
			next := clonePlan(current)
			if next.Config.Tailscale == nil {
				next.Config.Tailscale = &router.TailscaleConfig{
					Enabled:        true,
					AllowWANDirect: true,
				}
			} else {
				ts := *next.Config.Tailscale
				ts.Enabled = true
				next.Config.Tailscale = &ts
			}
			if err := commitPlanDirect(next, ls); err != nil {
				restoreUnitState(tailscaleUnit, wasEnabled, wasActive)
				return readTailscaleStatus(current), err
			}
			current = next
		}
		return readTailscaleStatus(current), nil
	}

	// Disable component and reclaim firewall exposure.
	installed := tsInstalled()
	wasEnabled, wasActive := false, false
	if installed {
		wasEnabled, wasActive = tsUnitEnabled(tailscaleUnit), tsUnitActive(tailscaleUnit)
		if wasActive {
			_, _ = tsRunTimeout(5*time.Second, "", "tailscale", "down")
			if err := tsDo("systemctl", "stop", tailscaleUnit); err != nil {
				return readTailscaleStatus(current), err
			}
		}
		if wasEnabled {
			if err := tsDo("systemctl", "disable", tailscaleUnit); err != nil {
				restoreUnitState(tailscaleUnit, wasEnabled, wasActive)
				return readTailscaleStatus(current), err
			}
		}
	}
	if owned {
		next := clonePlan(current)
		next.Config.LAN.TailscaleManagement = false
		if next.Config.Tailscale != nil {
			ts := *next.Config.Tailscale
			ts.Enabled = false
			next.Config.Tailscale = &ts
		}
		if err := commitPlanDirect(next, ls); err != nil {
			if installed {
				restoreUnitState(tailscaleUnit, wasEnabled, wasActive)
			}
			return readTailscaleStatus(current), err
		}
		current = next
	}
	return readTailscaleStatus(current), nil
}

func parseOSCodename(raw string) (string, error) {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || k != "VERSION_CODENAME" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if osCodenameRe.MatchString(v) {
			return v, nil
		}
	}
	return "", errors.New("unable to detect Ubuntu VERSION_CODENAME from /etc/os-release")
}

func installTailscaleOfficial(out io.Writer) error {
	if tailscaleInstalled() {
		if err := recordExternalOwnershipIfAbsent("tailscale", componentOwnershipEntry{
			Source:  "preexisting",
			Package: "tailscale",
		}); err != nil {
			return err
		}
		fmt.Fprintln(out, "tailscale is already installed.")
		return nil
	}
	osRaw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return err
	}
	codename, err := parseOSCodename(string(osRaw))
	if err != nil {
		return err
	}
	keyURL := fmt.Sprintf("https://pkgs.tailscale.com/stable/ubuntu/%s.noarmor.gpg", codename)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(keyURL)
	if err != nil {
		return fmt.Errorf("download tailscale apt key: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download tailscale apt key: HTTP %d", resp.StatusCode)
	}
	keyData, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(keyData) < 256 || (keyData[0]&0x80) == 0 {
		return errors.New("downloaded tailscale key is not a valid binary OpenPGP keyring")
	}
	if err := os.WriteFile(tailscaleKeyring, keyData, 0644); err != nil {
		return err
	}
	sourceLine := fmt.Sprintf("deb [signed-by=%s] https://pkgs.tailscale.com/stable/ubuntu %s main\n", tailscaleKeyring, codename)
	if err := os.WriteFile(tailscaleSource, []byte(sourceLine), 0644); err != nil {
		return err
	}
	if _, err := runTimeout(120*time.Second, "", "apt-get", "update"); err != nil {
		return err
	}
	cmd := exec.Command("apt-get", "install", "-y", "tailscale")
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if raw, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("apt-get install tailscale: %w: %s", err, strings.TrimSpace(string(raw)))
	}
	if err := recordComponentOwnership("tailscale", componentOwnershipEntry{
		Ownership:   "router-kit",
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Source:      "apt:pkgs.tailscale.com",
		Package:     "tailscale",
		Paths:       []string{tailscaleKeyring, tailscaleSource},
	}); err != nil {
		return err
	}
	fmt.Fprintln(out, "tailscale installed. Run 'sudo router-kit tailscale enable' (and 'sudo tailscale up' if login is needed).")
	return nil
}

func tailscaleCommand(args []string, out io.Writer) error {
	if len(args) < 2 || len(args) > 3 {
		return errors.New("tailscale status [--json]|install|enable|disable|sync")
	}
	switch args[1] {
	case "status":
		p, _, err := live()
		if err != nil {
			return err
		}
		st := readTailscaleStatus(p)
		if len(args) == 3 && args[2] == "--json" {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Fprintf(out, "installed=%t unit_enabled=%t unit_active=%t backend=%s config_enabled=%t management=%t allow_wan_direct=%t dual_stack_direct=%t direct_peers=%d ipv6_peers=%d advertise_lan=%t exit_node=%t ips=%s routes=%s\n",
			st.Installed, st.UnitEnabled, st.UnitActive, st.BackendState, st.ConfigEnabled, st.Management, st.AllowWANDirect, st.DualStackDirect, st.DirectPeerCount, st.IPv6PeerCount, st.AdvertiseLAN, st.ConfigExitNode, strings.Join(st.TailscaleIPs, ","), strings.Join(st.AdvertiseRoutes, ","))
		return nil
	case "install":
		return installTailscaleOfficial(out)
	case "enable":
		st, err := setTailscaleComponentState(true)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(st)
	case "disable":
		st, err := setTailscaleComponentState(false)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(st)
	case "sync":
		p, owned, err := live()
		if err != nil {
			return err
		}
		if !owned {
			return errors.New("router is not configured")
		}
		if err := syncTailscalePrefs(p.Config); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(readTailscaleStatus(p))
	default:
		return errors.New("tailscale status [--json]|install|enable|disable|sync")
	}
}
