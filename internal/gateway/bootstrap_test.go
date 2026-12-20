package gateway

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"linux-router-kit/internal/router"
)

func sampleInventory(wanAddr string) router.Inventory {
	addrs := []string{}
	if wanAddr != "" {
		addrs = append(addrs, wanAddr)
	}
	return router.Inventory{
		Interfaces: []router.Interface{
			{Name: "lo", Kind: "loopback", MAC: "00:00:00:00:00:00", Up: true},
			{Name: "tailscale0", Kind: "tun", Up: true, Addresses: []string{"100.64.0.42/32"}},
			{Name: "wlan0", Kind: "ether", MAC: "aa:bb:cc:dd:ee:01", Up: false},
			{Name: "enp1s0", Kind: "ether", MAC: "02:00:00:00:00:01", Up: true, OperState: "UP", Addresses: addrs},
			{Name: "enp2s0", Kind: "ether", MAC: "02:00:00:00:00:02", Up: true, OperState: "UP"},
			{Name: "enp3s0", Kind: "ether", MAC: "02:00:00:00:00:03", Up: true, OperState: "DOWN"},
		},
	}
}

func TestBuildBootstrapPlanAutoDetectAndShift(t *testing.T) {
	inv := sampleInventory("192.168.2.50/24")
	routes, err := parseDefaultRoutes(`[{"dev":"enp1s0","gateway":"192.168.2.1"}]`)
	if err != nil {
		t.Fatal(err)
	}
	bp, err := buildBootstrapPlan(inv, routes, bootstrapOpts{}, true, false, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bp.WANAuto || bp.WAN.Iface.Name != "enp1s0" {
		t.Fatalf("expected auto WAN enp1s0, got %+v (auto=%v)", bp.WAN.Iface.Name, bp.WANAuto)
	}
	if !bp.LANShifted || bp.LANCIDR != "192.168.3.1/24" {
		t.Fatalf("expected shifted LAN 192.168.3.1/24, got %s (shifted=%v)", bp.LANCIDR, bp.LANShifted)
	}
	if bp.DHCPStart != "192.168.3.100" || bp.DHCPEnd != "192.168.3.199" {
		t.Fatalf("unexpected DHCP range: %s - %s", bp.DHCPStart, bp.DHCPEnd)
	}
	if got := strings.Join(bp.Config.LAN.Interfaces, ","); got != "enp2s0,enp3s0" {
		t.Fatalf("expected enp2s0,enp3s0 in LAN, got %q", got)
	}
	if !bp.Config.LAN.TailscaleManagement {
		t.Fatal("expected TailscaleManagement auto-enabled when tailscaled is active")
	}
	if bp.Config.ExpectedMAC["enp1s0"] != "02:00:00:00:00:01" || bp.Config.ExpectedMAC["enp2s0"] != "02:00:00:00:00:02" {
		t.Fatalf("missing expected_mac entries: %+v", bp.Config.ExpectedMAC)
	}
	if len(bp.Config.LAN.Management) != 4 {
		t.Fatalf("expected default management ports 22, 80, 443, and 8443, got %+v", bp.Config.LAN.Management)
	}
	if rep := router.Validate(bp.Config, inv); len(rep.Errors) != 0 {
		t.Fatalf("generated config failed validation: %+v", rep.Errors)
	}
}

func TestBootstrapNonInteractiveGuards(t *testing.T) {
	inv := sampleInventory("192.168.1.50/24")

	// No default route -> --yes must fail safely unless --wan is explicit.
	bpNoRoute, err := buildBootstrapPlan(inv, map[string][]string{}, bootstrapOpts{Yes: true}, false, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateBootstrapNonInteractive(bpNoRoute, bootstrapOpts{Yes: true}); err == nil || !strings.Contains(err.Error(), "no interface has an IPv4 default route") {
		t.Fatalf("expected no-default-route refusal, got %v", err)
	}
	// Explicit --wan allows offline bootstrap with --yes.
	bpExplicit, err := buildBootstrapPlan(inv, map[string][]string{}, bootstrapOpts{Yes: true, WAN: "enp1s0"}, false, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateBootstrapNonInteractive(bpExplicit, bootstrapOpts{Yes: true, WAN: "enp1s0"}); err != nil {
		t.Fatalf("unexpected error with explicit --wan: %v", err)
	}

	// Multiple default routes -> ambiguous WAN refused in --yes mode.
	routesMulti, err := parseDefaultRoutes(`[{"dev":"enp1s0","gateway":"192.168.1.1"},{"dev":"enp2s0","gateway":"192.168.5.1"}]`)
	if err != nil {
		t.Fatal(err)
	}
	bpMulti, err := buildBootstrapPlan(inv, routesMulti, bootstrapOpts{Yes: true}, false, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateBootstrapNonInteractive(bpMulti, bootstrapOpts{Yes: true}); err == nil || !strings.Contains(err.Error(), "ambiguous WAN") {
		t.Fatalf("expected ambiguous WAN error, got %v", err)
	}

	// Single physical port rejected cleanly.
	singleInv := router.Inventory{Interfaces: []router.Interface{{Name: "eth0", Kind: "ether", MAC: "00:11:22:33:44:55"}}}
	if _, err := buildBootstrapPlan(singleInv, map[string][]string{}, bootstrapOpts{}, false, false, "", ""); err == nil || !strings.Contains(err.Error(), "at least 2 physical") {
		t.Fatalf("expected <2 ports error, got %v", err)
	}
}

func TestBootstrapSSHWANLockoutDetection(t *testing.T) {
	inv := sampleInventory("192.168.1.50/24")
	routes, _ := parseDefaultRoutes(`[{"dev":"enp1s0","gateway":"192.168.1.1"}]`)

	// SSH via SSH_CONNECTION on WAN IP.
	bp, err := buildBootstrapPlan(inv, routes, bootstrapOpts{Yes: true}, false, false, "192.168.1.10 55555 192.168.1.50 22", "")
	if err != nil {
		t.Fatal(err)
	}
	if bp.SSHWANRisk == "" {
		t.Fatal("expected SSH WAN lockout risk from SSH_CONNECTION")
	}
	if err := validateBootstrapNonInteractive(bp, bootstrapOpts{Yes: true}); err == nil || !strings.Contains(err.Error(), "--confirm-wan-disconnect") {
		t.Fatalf("expected --confirm-wan-disconnect requirement, got %v", err)
	}
	if err := validateBootstrapNonInteractive(bp, bootstrapOpts{Yes: true, ConfirmWANDisconnect: true}); err != nil {
		t.Fatalf("expected confirmation to pass, got %v", err)
	}

	// sudo stripped SSH_CONNECTION -> ss fallback catches active WAN :22 socket, ignores Tailscale/loopback.
	ssOut := "0 0 100.64.0.42:22 100.64.0.1:50000\n0 0 [::ffff:192.168.1.50]:22 [::ffff:192.168.1.10]:50001\n"
	bpSS, err := buildBootstrapPlan(inv, routes, bootstrapOpts{Yes: true}, true, false, "", ssOut)
	if err != nil {
		t.Fatal(err)
	}
	if bpSS.SSHWANRisk == "" || !strings.Contains(bpSS.SSHWANRisk, "192.168.1.50") {
		t.Fatalf("expected ss fallback to catch WAN socket, got %q", bpSS.SSHWANRisk)
	}

	// Tailscale-only SSH should report zero WAN risk.
	bpTS, err := buildBootstrapPlan(inv, routes, bootstrapOpts{Yes: true}, true, false, "100.64.0.1 50000 100.64.0.42 22", "0 0 100.64.0.42:22 100.64.0.1:50000")
	if err != nil {
		t.Fatal(err)
	}
	if bpTS.SSHWANRisk != "" {
		t.Fatalf("unexpected WAN risk for Tailscale SSH: %q", bpTS.SSHWANRisk)
	}
}

func TestBootstrapInteractivePromptsAndConflicts(t *testing.T) {
	inv := sampleInventory("192.168.1.50/24")
	routes := map[string][]string{}
	bp, err := buildBootstrapPlan(inv, routes, bootstrapOpts{}, false, true, "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Confirm defaults (enter, enter, enter, skip DAE, confirm apply).
	var out bytes.Buffer
	in := strings.NewReader("\n\n\nn\ny\n")
	res, err := promptBootstrapInteractive(in, &out, bp, bootstrapOpts{}, false, true, inv, routes, "", "")
	if err != nil {
		t.Fatalf("interactive defaults failed: %v\n%s", err, out.String())
	}
	if res.WAN.Iface.Name != "enp1s0" || res.LANCIDR != "192.168.2.1/24" || res.UseDAE {
		t.Fatalf("unexpected interactive result: %+v", res)
	}

	// Abort when SSH WAN risk is present and user declines.
	bpRisk, err := buildBootstrapPlan(inv, routes, bootstrapOpts{}, false, false, "192.168.1.10 55555 192.168.1.50 22", "")
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_, err = promptBootstrapInteractive(strings.NewReader("1\n\n\nno\n"), &out, bpRisk, bootstrapOpts{}, false, false, inv, routes, "192.168.1.10 55555 192.168.1.50 22", "")
	if err == nil || !strings.Contains(err.Error(), "WAN SSH lockout") {
		t.Fatalf("expected SSH lockout abort, got %v", err)
	}

	// Explicit --lan-cidr colliding with WAN is rejected.
	if _, _, err := resolveLANCIDR("192.168.1.1/24", []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}); err == nil {
		t.Fatal("expected explicit overlapping --lan-cidr to fail")
	}

	// Smaller /28 subnet derives valid non-gateway DHCP bounds.
	s, e, err := defaultDHCPRange("10.0.0.1/28")
	if err != nil || s != "10.0.0.2" || e != "10.0.0.14" {
		t.Fatalf("unexpected /28 range: %s-%s (%v)", s, e, err)
	}
}

func TestBootstrapPPPoEPlanAndFlags(t *testing.T) {
	opts, help, err := parseBootstrapFlags([]string{"--wan", "enp1s0", "--wan-mode", "pppoe", "--pppoe-user", "broadband@isp", "--pppoe-mtu", "1480", "--pppoe-password-stdin", "--yes"})
	if err != nil || help {
		t.Fatalf("parseBootstrapFlags failed: help=%v err=%v", help, err)
	}
	if opts.WANMode != "pppoe" || opts.PPPoEUser != "broadband@isp" || opts.PPPoEMTU != 1480 || !opts.PPPoEPasswordStdin {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}

	inv := sampleInventory("")
	bp, err := buildBootstrapPlan(inv, map[string][]string{}, opts, false, false, "", "")
	if err != nil {
		t.Fatalf("buildBootstrapPlan pppoe failed: %v", err)
	}
	if bp.Config.WAN.Mode != "pppoe" || bp.Config.WAN.PPPoE == nil || bp.Config.WAN.PPPoE.Username != "broadband@isp" || bp.Config.WAN.PPPoE.MTU != 1480 {
		t.Fatalf("unexpected pppoe config: %+v", bp.Config.WAN)
	}
	if rep := router.Validate(bp.Config, inv); len(rep.Errors) != 0 {
		t.Fatalf("generated pppoe bootstrap config failed validation: %+v", rep.Errors)
	}

	// Missing --pppoe-user must fail cleanly in non-interactive mode.
	badOpts := opts
	badOpts.PPPoEUser = ""
	if _, err := buildBootstrapPlan(inv, map[string][]string{}, badOpts, false, false, "", ""); err == nil {
		t.Fatal("expected error when --pppoe-user omitted")
	}

	// Interactive mode with --wan-mode pppoe prompts for username and password.
	var out bytes.Buffer
	interOpts := bootstrapOpts{WANMode: "pppoe"}
	bpInit, err := buildBootstrapPlan(inv, map[string][]string{}, bootstrapOpts{}, false, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	in := strings.NewReader("enp1s0\n\n\nuser@isp\n1480\nsecretpw1\ny\n")
	res, pw, err := promptBootstrapInteractiveWithSecret(in, &out, bpInit, interOpts, false, false, inv, map[string][]string{}, "", "", false)
	if err != nil {
		t.Fatalf("interactive pppoe failed: %v\n%s", err, out.String())
	}
	if res.Config.WAN.Mode != "pppoe" || res.Config.WAN.PPPoE == nil || res.Config.WAN.PPPoE.Username != "user@isp" || res.Config.WAN.PPPoE.MTU != 1480 || pw != "secretpw1" {
		t.Fatalf("unexpected interactive pppoe result: %+v pw=%q", res.Config.WAN, pw)
	}
}
