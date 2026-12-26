package gateway

import (
	"strings"
	"testing"

	"linux-router-kit/internal/router"
)

func baseGuardTestPlan() Plan {
	return Plan{
		Config: router.Config{
			WAN: router.WAN{
				Interface: "enp1s0",
				Mode:      "dhcp",
			},
			LAN: router.LAN{
				Interfaces:  []string{"enp2s0", "enp3s0"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.100",
				DHCPEnd:     "192.168.2.199",
			},
		},
	}
}

func TestCheckGuardRulesChainScoped(t *testing.T) {
	t.Run("custom dae requires forward DNS drop matching lan", func(t *testing.T) {
		p := baseGuardTestPlan()
		p.CustomDAE = customDAEFile
		rules := p.rules()
		if err := checkGuardRules(p, rules); err != nil {
			t.Fatalf("expected generated custom_dae rules to pass: %v", err)
		}

		// Normalized nft list output (spaces inside braces) must also pass.
		normalized := strings.ReplaceAll(rules, "{tcp, udp}", "{ tcp, udp }")
		if err := checkGuardRules(p, normalized); err != nil {
			t.Fatalf("expected normalized custom_dae rules to pass: %v", err)
		}

		// Counterexample: removing forward DNS drop while input chain still has LAN DNS accept MUST fail.
		withoutFwdDNSDrop := strings.Replace(rules, `iifname "br-lan" meta l4proto {tcp, udp} th dport 53 counter drop`, "", 1)
		if !strings.Contains(withoutFwdDNSDrop, "th dport 53") {
			t.Fatal("test setup error: input chain should still contain th dport 53 accept rule")
		}
		if err := checkGuardRules(p, withoutFwdDNSDrop); err == nil {
			t.Fatal("expected checkGuardRules to fail when forward DNS drop is missing even though input has th dport 53 accept")
		}

		// Counterexample: wrong iifname on forward DNS drop MUST fail.
		wrongIface := strings.Replace(rules, `iifname "br-lan" meta l4proto {tcp, udp} th dport 53 counter drop`, `iifname "enp1s0" meta l4proto {tcp, udp} th dport 53 counter drop`, 1)
		if err := checkGuardRules(p, wrongIface); err == nil {
			t.Fatal("expected checkGuardRules to fail when forward DNS drop references wrong iifname")
		}
	})

	t.Run("proxy requires protect_output drop and forward drops", func(t *testing.T) {
		p := baseGuardTestPlan()
		p.Proxy = &Policy{
			Forced: []string{"1.1.1.1"},
			Direct: []string{"2.2.2.2"},
		}
		rules := p.rules()
		if err := checkGuardRules(p, rules); err != nil {
			t.Fatalf("expected generated proxy rules to pass: %v", err)
		}

		// Missing drop rule in protect_output (even if chain header and ip daddr != exist elsewhere) MUST fail.
		missingProtectDrop := strings.Replace(rules, `oifname "enp1s0" ip daddr { 1.1.1.1 } counter drop`, "", 1)
		if err := checkGuardRules(p, missingProtectDrop); err == nil {
			t.Fatal("expected checkGuardRules to fail when protect_output drop rule is missing")
		}

		// Missing forward ip daddr != drop MUST fail.
		missingFwdBypass := strings.Replace(rules, `iifname "br-lan" oifname "enp1s0" ip daddr != { 2.2.2.2 } counter drop`, "", 1)
		if err := checkGuardRules(p, missingFwdBypass); err == nil {
			t.Fatal("expected checkGuardRules to fail when forward ip daddr != drop is missing")
		}

		// Missing forward DNS drop MUST fail.
		missingFwdDNS := strings.Replace(rules, `iifname "br-lan" meta l4proto {tcp, udp} th dport 53 counter drop`, "", 1)
		if err := checkGuardRules(p, missingFwdDNS); err == nil {
			t.Fatal("expected checkGuardRules to fail when proxy forward DNS drop is missing")
		}
	})

	t.Run("masquerade must be in postrouting chain", func(t *testing.T) {
		p := baseGuardTestPlan()
		rules := p.rules()
		if err := checkGuardRules(p, rules); err != nil {
			t.Fatalf("expected generated rules to pass: %v", err)
		}

		moved := strings.Replace(rules, `oifname "enp1s0" ip saddr 192.168.2.0/24 counter masquerade`, "", 1)
		moved = strings.Replace(moved, `iifname "lo" accept`, "iifname \"lo\" accept\n # masquerade moved", 1)
		if err := checkGuardRules(p, moved); err == nil {
			t.Fatal("expected checkGuardRules to fail when masquerade is not in postrouting chain")
		}
	})

	t.Run("dnat must be in prerouting_nat chain", func(t *testing.T) {
		p := baseGuardTestPlan()
		p.Config.PortForwards = []router.PortForward{
			{Name: "web", Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.10", InternalPort: 80},
		}
		rules := p.rules()
		if err := checkGuardRules(p, rules); err != nil {
			t.Fatalf("expected generated port-forward rules to pass: %v", err)
		}

		moved := strings.Replace(rules, `iifname "enp1s0" tcp dport 8080 counter dnat ip to 192.168.2.10:80`, "", 1)
		moved = strings.Replace(moved, `iifname "lo" accept`, "iifname \"lo\" accept\n # dnat moved", 1)
		if err := checkGuardRules(p, moved); err == nil {
			t.Fatal("expected checkGuardRules to fail when dnat is not in prerouting_nat chain")
		}
	})
}
