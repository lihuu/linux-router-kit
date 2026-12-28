// Package configfixture builds deterministic synthetic legacy filesystem roots
// for testing migration inspection, import, verification, redaction, and
// startup baselines without ever touching host paths.
package configfixture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Scenario identifies a synthetic legacy installation fixture.
type Scenario string

const (
	ScenarioFreshInstall             Scenario = "fresh_install"
	ScenarioBuiltinProxy             Scenario = "builtin_proxy"
	ScenarioCustomDAESingle          Scenario = "custom_dae_single"
	ScenarioCustomDAEInclude         Scenario = "custom_dae_include"
	ScenarioLegacyScripts            Scenario = "legacy_scripts"
	ScenarioStandaloneMITM           Scenario = "standalone_mitm"
	ScenarioDualStackPPPoETailscale  Scenario = "dual_stack_pppoe_tailscale"
	ScenarioRulesConflictDrift       Scenario = "rules_conflict_drift"
	ScenarioBrokenMarkersNoSnapshot  Scenario = "broken_markers_no_snapshot"
	ScenarioCorruptJSONTOML          Scenario = "corrupt_json_toml"
	ScenarioPendingTxn               Scenario = "pending_txn"
	ScenarioExternalOwnershipMulti   Scenario = "external_ownership_multi"
)

// AllScenarios returns all canonical P0-P5 synthetic scenarios in stable order.
func AllScenarios() []Scenario {
	return []Scenario{
		ScenarioFreshInstall,
		ScenarioBuiltinProxy,
		ScenarioCustomDAESingle,
		ScenarioCustomDAEInclude,
		ScenarioLegacyScripts,
		ScenarioStandaloneMITM,
		ScenarioDualStackPPPoETailscale,
		ScenarioRulesConflictDrift,
		ScenarioBrokenMarkersNoSnapshot,
		ScenarioCorruptJSONTOML,
		ScenarioPendingTxn,
		ScenarioExternalOwnershipMulti,
	}
}

// ExpectedRedaction lists synthetic secrets injected into a scenario that must
// never appear verbatim in redacted reports, API responses, or logs.
type ExpectedRedaction struct {
	ForbiddenLiterals []string
	ExpectedMode      string // "fresh" | "builtin_proxy" | "managed_custom_dae" | "external_dae" | "router_only" | "blocked"
	ExpectBlocking    bool
}

// BuiltFixture holds a materialized synthetic root directory and expectations.
type BuiltFixture struct {
	Scenario Scenario
	Root     string
	Expect   ExpectedRedaction
}

// Materialize creates a complete synthetic root filesystem under baseDir/<scenario>.
func Materialize(baseDir string, s Scenario) (BuiltFixture, error) {
	root := filepath.Join(baseDir, string(s))
	if err := os.MkdirAll(root, 0755); err != nil {
		return BuiltFixture{}, err
	}
	bf := BuiltFixture{Scenario: s, Root: root}

	write := func(rel string, mode os.FileMode, content string) error {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			return err
		}
		return os.Chmod(full, mode)
	}
	writeJSON := func(rel string, mode os.FileMode, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return write(rel, mode, string(b)+"\n")
	}

	switch s {
	case ScenarioFreshInstall:
		bf.Expect = ExpectedRedaction{ExpectedMode: "fresh"}
		if err := write("etc/netplan/50-cloud-init.yaml", 0600, "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n"); err != nil {
			return bf, err
		}

	case ScenarioBuiltinProxy:
		bf.Expect = ExpectedRedaction{
			ForbiddenLiterals: []string{"proxy-pass-synthetic-001"},
			ExpectedMode:      "builtin_proxy",
		}
		plan := sampleBuiltinProxyPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/linux-router-kit/node.url", 0600, "socks5://user:proxy-pass-synthetic-001@198.51.100.20:1080\n"); err != nil {
			return bf, err
		}
		if err := write("run/linux-router-kit-dae.env", 0600, "DAE_CONFIG=/run/linux-router-kit.dae\n"); err != nil {
			return bf, err
		}
		if err := write("run/linux-router-kit.dae", 0600, "global {\n  lan_interface: br-lan\n}\n"); err != nil {
			return bf, err
		}

	case ScenarioCustomDAESingle:
		bf.Expect = ExpectedRedaction{
			ForbiddenLiterals: []string{"SYNTHETIC_SUB_TOKEN_A", "SYNTHETIC_NODE_UUID_B"},
			ExpectedMode:      "managed_custom_dae",
		}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/dae/config.dae", 0640, sampleManagedDAEConfigWithMITM()); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/dae-rules.json", 0640, map[string]any{
			"rules": []string{
				"IP-CIDR,127.0.0.1,direct",
				"GEOIP,private,direct",
				"DOMAIN,ads.example.test,reject",
				"DOMAIN-SUFFIX,example.test,proxy",
			},
			"rule_sets": []string{},
			"fallback":  "direct",
		}); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/config.toml", 0644, sampleMITMTOML(false)); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/modules/demo.sgmodule", 0644, sampleSGModule()); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/modules/scripts/shared.js", 0644, "const x = 1;\n$done({});\n"); err != nil {
			return bf, err
		}
		if err := write("var/lib/lrk-mitm/ca/ca.crt", 0644, "-----BEGIN CERTIFICATE-----\nSYNTHETIC-CERT\n-----END CERTIFICATE-----\n"); err != nil {
			return bf, err
		}
		if err := write("var/lib/lrk-mitm/ca/ca.key", 0600, "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-KEY\n-----END PRIVATE KEY-----\n"); err != nil {
			return bf, err
		}
		if err := write("var/lib/lrk-mitm/persistent_store.json", 0600, "{\"k\":\"v\"}\n"); err != nil {
			return bf, err
		}
		if err := writeJSON("var/lib/linux-router-kit/component-ownership.json", 0600, map[string]any{
			"dae":      map[string]any{"ownership": "router-kit", "installed_at": "2026-12-20T00:00:00Z"},
			"lrk-mitm": map[string]any{"ownership": "router-kit", "installed_at": "2026-12-20T00:00:00Z"},
		}); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/component-consumers.json", 0600, map[string]any{
			"linux-router-kit-mitm.service": []string{"components"},
		}); err != nil {
			return bf, err
		}

	case ScenarioCustomDAEInclude:
		bf.Expect = ExpectedRedaction{
			ForbiddenLiterals: []string{"SYNTHETIC_INCLUDE_PASS"},
			ExpectedMode:      "external_dae",
		}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/dae/config.dae", 0640, `global {
  lan_interface: br-lan
}
include {
  "conf.d/extra.dae"
}
node {
  n1: 'trojan://SYNTHETIC_INCLUDE_PASS@node.example.test:443#inc'
}
group {
  proxy {
    filter: name(n1)
    policy: min_moving_avg
  }
}
`); err != nil {
			return bf, err
		}
		if err := write("etc/dae/conf.d/extra.dae", 0640, `routing {
  dip(geoip:cn) && !dport(53) -> direct
  fallback: proxy
}
`); err != nil {
			return bf, err
		}

	case ScenarioLegacyScripts:
		bf.Expect = ExpectedRedaction{
			ForbiddenLiterals: []string{"SYNTHETIC_LEGACY_SUB_TOKEN"},
			ExpectedMode:      "external_dae",
		}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/dae/config.dae", 0640, sampleBasicDAEConfig()); err != nil {
			return bf, err
		}
		if err := write("etc/dae/subscription-sources.env", 0600, "SUB_MAIN=https://sub.example.test/feed?token=SYNTHETIC_LEGACY_SUB_TOKEN\n"); err != nil {
			return bf, err
		}
		if err := write("etc/dae/update-subscriptions.sh", 0700, "#!/bin/sh\necho never-exec\n"); err != nil {
			return bf, err
		}
		if err := write("etc/dae/rules-src/remote-rule-sources.conf", 0640, "proxy https://rules.example.test/ai.list\n"); err != nil {
			return bf, err
		}
		if err := write("etc/dae/tools/apply-routing-rules.sh", 0700, "#!/bin/sh\necho never-exec\n"); err != nil {
			return bf, err
		}

	case ScenarioStandaloneMITM:
		bf.Expect = ExpectedRedaction{ExpectedMode: "router_only"}
		plan := sampleRouterOnlyPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/config.toml", 0644, sampleMITMTOML(true)); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/modules/mod_a.sgmodule", 0644, sampleSGModule()); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/modules/mod_b.plugin", 0644, "#!name=Mod B\n[Script]\nb = type=http-response,pattern=^https://b\\.example\\.test/api$,script-path=scripts/shared.js\n"); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/modules/scripts/shared.js", 0644, "// shared across mod_a and mod_b\n$done({});\n"); err != nil {
			return bf, err
		}
		if err := write("var/lib/lrk-mitm/ca/ca.crt", 0644, "-----BEGIN CERTIFICATE-----\nSYNTHETIC-CERT\n-----END CERTIFICATE-----\n"); err != nil {
			return bf, err
		}
		if err := write("var/lib/lrk-mitm/ca/ca.key", 0600, "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-KEY\n-----END PRIVATE KEY-----\n"); err != nil {
			return bf, err
		}
		if err := write("var/lib/lrk-mitm/persistent_store.json", 0600, "{\"counter\":42}\n"); err != nil {
			return bf, err
		}

	case ScenarioDualStackPPPoETailscale:
		bf.Expect = ExpectedRedaction{
			ForbiddenLiterals: []string{"SYNTHETIC_PPPOE_SECRET_99", "SYNTHETIC_WEB_HASH_00"},
			ExpectedMode:      "router_only",
		}
		plan := sampleDualStackPPPoETailscalePlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/linux-router-kit/pppoe.secret", 0600, "SYNTHETIC_PPPOE_SECRET_99\n"); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/pppoe.draft.json", 0600, map[string]any{
			"username": "isp-draft-user@example.test",
			"mtu":      1480,
		}); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/web/credentials.json", 0600, map[string]any{
			"username":    "admin",
			"hash":        "pbkdf2$00112233445566778899aabbccddeeff$SYNTHETIC_WEB_HASH_00",
			"must_change": false,
		}); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/component-consumers.json", 0600, map[string]any{
			"linux-router-kit-xray.service": []string{"addons", "components"},
		}); err != nil {
			return bf, err
		}
		if err := writeJSON("var/lib/linux-router-kit/component-ownership.json", 0600, map[string]any{
			"xray":      map[string]any{"ownership": "router-kit", "installed_at": "2026-12-20T00:00:00Z"},
			"tailscale": map[string]any{"ownership": "external", "package": "tailscale"},
		}); err != nil {
			return bf, err
		}

	case ScenarioRulesConflictDrift:
		bf.Expect = ExpectedRedaction{
			ExpectedMode:   "blocked",
			ExpectBlocking: true,
		}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		// config.dae has rules B while dae-rules.json still has stale profile A.
		if err := write("etc/dae/config.dae", 0640, `global {
  lan_interface: br-lan
}
dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    cn: 'udp://223.5.5.5:53'
  }
  routing {
    request {
      # BEGIN LRK-MITM DNS
      qname(full: ads.example.test) -> reject
      # END LRK-MITM DNS
      fallback: cn
    }
  }
}
routing {
  domain(suffix: b-only.example.test) -> proxy
  fallback: direct
}
`); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/dae-rules.json", 0640, map[string]any{
			"rules":     []string{"DOMAIN-SUFFIX,a-stale.example.test,proxy"},
			"rule_sets": []string{},
			"fallback":  "proxy",
		}); err != nil {
			return bf, err
		}

	case ScenarioBrokenMarkersNoSnapshot:
		bf.Expect = ExpectedRedaction{
			ExpectedMode:   "blocked",
			ExpectBlocking: true,
		}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		// Unclosed MITM routing marker + rule_set without local snapshot.
		if err := write("etc/dae/config.dae", 0640, `global {
  lan_interface: br-lan
}
routing {
  # BEGIN LRK-MITM ROUTING
  sip(192.168.2.10/32) && domain(full: api.example.test) -> mitm_local
  domain(suffix: example.test) -> proxy
  fallback: direct
}
`); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/dae-rules.json", 0640, map[string]any{
			"rules":     []string{"DOMAIN-SUFFIX,example.test,proxy"},
			"rule_sets": []string{"https://rules.example.test/missing.list,proxy"},
			"fallback":  "direct",
		}); err != nil {
			return bf, err
		}

	case ScenarioCorruptJSONTOML:
		bf.Expect = ExpectedRedaction{
			ExpectedMode:   "blocked",
			ExpectBlocking: true,
		}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/dae/config.dae", 0640, sampleBasicDAEConfig()); err != nil {
			return bf, err
		}
		if err := write("etc/linux-router-kit/dae-rules.json", 0640, "{bad-json\n"); err != nil {
			return bf, err
		}
		if err := write("etc/lrk-mitm/config.toml", 0644, "listen = [unterminated\n"); err != nil {
			return bf, err
		}
		if err := write("etc/linux-router-kit/component-consumers.json", 0600, "{broken\n"); err != nil {
			return bf, err
		}

	case ScenarioPendingTxn:
		bf.Expect = ExpectedRedaction{
			ExpectedMode:   "blocked",
			ExpectBlocking: true,
		}
		plan := sampleRouterOnlyPlan()
		if err := writeManagedNetplanAndJournal(root, plan, true); err != nil {
			return bf, err
		}

	case ScenarioExternalOwnershipMulti:
		bf.Expect = ExpectedRedaction{ExpectedMode: "external_dae"}
		plan := sampleCustomDAEPlan()
		if err := writeManagedNetplanAndJournal(root, plan, false); err != nil {
			return bf, err
		}
		if err := write("etc/dae/config.dae", 0640, sampleBasicDAEConfig()); err != nil {
			return bf, err
		}
		if err := writeJSON("var/lib/linux-router-kit/component-ownership.json", 0600, map[string]any{
			"dae":  map[string]any{"ownership": "external", "source": "preexisting-binary"},
			"xray": map[string]any{"ownership": "external", "package": "xray"},
		}); err != nil {
			return bf, err
		}
		if err := writeJSON("etc/linux-router-kit/component-consumers.json", 0600, map[string]any{
			"linux-router-kit-xray.service": []string{"addons", "components"},
		}); err != nil {
			return bf, err
		}

	default:
		return bf, fmt.Errorf("unknown scenario %q", s)
	}

	return bf, nil
}

func sampleRouterOnlyPlan() map[string]any {
	return map[string]any{
		"Config": map[string]any{
			"wan": map[string]any{
				"interface": "eth0",
				"mode":      "dhcp",
			},
			"lan": map[string]any{
				"interfaces":   []string{"eth1", "eth2"},
				"address_cidr": "192.168.2.1/24",
				"dhcp_start":   "192.168.2.50",
				"dhcp_end":     "192.168.2.200",
				"management":   []map[string]any{{"protocol": "tcp", "port": 22}, {"protocol": "tcp", "port": 8443}},
				"static_leases": []map[string]any{
					{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.2.10", "name": "desktop"},
				},
			},
			"expected_mac": map[string]string{
				"eth0": "02:00:00:00:00:01",
				"eth1": "02:00:00:00:00:02",
				"eth2": "02:00:00:00:00:03",
			},
		},
		"LinkOnly": false,
	}
}

func sampleBuiltinProxyPlan() map[string]any {
	p := sampleRouterOnlyPlan()
	p["Proxy"] = map[string]any{
		"direct":         []string{"223.5.5.5"},
		"ordinary":       []string{"198.51.100.30"},
		"forced":         []string{"1.1.1.1"},
		"allow_fallback": true,
		"direct_dns":     "223.5.5.5",
		"protected_dns":  "1.1.1.1",
		"direct_domains": []string{"cn.example.test"},
	}
	return p
}

func sampleCustomDAEPlan() map[string]any {
	p := sampleRouterOnlyPlan()
	p["custom_dae"] = "/etc/dae/config.dae"
	return p
}

func sampleDualStackPPPoETailscalePlan() map[string]any {
	reqPD := true
	return map[string]any{
		"Config": map[string]any{
			"wan": map[string]any{
				"interface": "eth0",
				"mode":      "pppoe",
				"pppoe": map[string]any{
					"username": "broadband-user@example.test",
					"mtu":      1492,
				},
			},
			"lan": map[string]any{
				"interfaces":           []string{"eth1"},
				"address_cidr":         "192.168.10.1/24",
				"dhcp_start":           "192.168.10.100",
				"dhcp_end":             "192.168.10.200",
				"management":           []map[string]any{{"protocol": "tcp", "port": 22}, {"protocol": "tcp", "port": 8443}},
				"tailscale_management": true,
				"static_leases": []map[string]any{
					{"mac": "aa:bb:cc:dd:ee:10", "ip": "192.168.10.10", "name": "nas"},
				},
			},
			"ipv6": map[string]any{
				"enabled": true,
				"wan": map[string]any{
					"mode":           "auto",
					"request_pd":     reqPD,
					"pd_hint_length": 60,
				},
				"lan": map[string]any{
					"mode":        "slaac",
					"ula_enabled": true,
					"ula_prefix":  "fd12:3456:789a::/64",
				},
			},
			"routes": []map[string]any{
				{"to": "10.20.0.0/16", "via": "192.168.10.2", "scope": "lan", "name": "lab-lan"},
			},
			"port_forwards": []map[string]any{
				{"name": "https-nas", "protocol": "tcp", "external_port": 8444, "internal_ip": "192.168.10.10", "internal_port": 443, "disabled": false},
				{"name": "disabled-udp", "protocol": "udp", "external_port": 9000, "internal_ip": "192.168.10.10", "internal_port": 9000, "disabled": true},
			},
			"ipv6_rules": []map[string]any{
				{"name": "nas-v6", "protocol": "tcp", "match_mode": "suffix", "target": "::1234:5678:9abc:def0", "port": 8000, "port_end": 8010, "disabled": false},
			},
			"tailscale": map[string]any{
				"enabled":          true,
				"allow_wan_direct": true,
				"advertise_lan":    true,
				"advertise_routes": []string{"10.20.0.0/16"},
				"exit_node":        true,
			},
			"expected_mac": map[string]string{
				"eth0": "02:00:00:00:00:11",
				"eth1": "02:00:00:00:00:12",
			},
		},
		"LinkOnly": false,
	}
}

func writeManagedNetplanAndJournal(root string, plan map[string]any, withPending bool) error {
	header, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	netplanData := append([]byte("# lrk "), header...)
	netplanData = append(netplanData, []byte("\nnetwork:\n  version: 2\n  renderer: networkd\n")...)

	netplanDir := filepath.Join(root, "etc/netplan")
	stateDir := filepath.Join(root, "var/lib/linux-router-kit")
	if err := os.MkdirAll(netplanDir, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	managedPath := filepath.Join(netplanDir, "90-linux-router-kit.yaml")
	if err := os.WriteFile(managedPath, netplanData, 0600); err != nil {
		return err
	}
	orig := map[string]any{
		"50-cloud-init.yaml": map[string]any{
			"Data": []byte("network:\n  version: 2\n"),
			"Mode": os.FileMode(0600),
		},
	}
	cur := map[string]any{
		"90-linux-router-kit.yaml": map[string]any{
			"Data": netplanData,
			"Mode": os.FileMode(0600),
		},
	}
	journal := map[string]any{
		"Original": orig,
		"Current":  cur,
	}
	if withPending {
		journal["Pending"] = map[string]any{
			"ID":       "0123456789abcdef0123456789abcdef",
			"Deadline": time.Now().Add(90 * time.Second).UTC(),
			"Before":   cur,
			"After":    cur,
			"Stopped":  false,
		}
	}
	jBytes, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stateDir, "journal.json"), jBytes, 0600); err != nil {
		return err
	}
	return nil
}

func sampleBasicDAEConfig() string {
	return `global {
  lan_interface: br-lan
  auto_config_kernel_parameter: true
  dial_mode: domain
  log_level: warn
}
dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    localdns: 'tcp+udp://127.0.0.1:5354'
    cn: 'udp://223.5.5.5:53'
  }
  routing {
    request {
      qname(suffix: home.arpa, suffix: local) -> localdns
      fallback: cn
    }
  }
}
node {
}
group {
  proxy {
    policy: min_moving_avg
  }
}
routing {
  dip(127.0.0.1) -> direct
  dip(geoip:private) -> direct
  fallback: direct
}
`
}

func sampleManagedDAEConfigWithMITM() string {
	return `global {
  lan_interface: br-lan
  auto_config_kernel_parameter: true
  dial_mode: domain
  log_level: warn
}
subscription {
  main_sub: 'https://sub.example.test/api/sub?token=SYNTHETIC_SUB_TOKEN_A'
}
node {
  static_hk: 'vless://SYNTHETIC_NODE_UUID_B@hk.example.test:443?security=tls#hk'
  # BEGIN LRK-MITM NODE
  mitm_local: 'socks5://127.0.0.1:8888'
  # END LRK-MITM NODE
}
dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    localdns: 'tcp+udp://127.0.0.1:5354'
    cn: 'udp://223.5.5.5:53'
    foreign: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      # BEGIN LRK-MITM DNS
      qname(full: ads.example.test) -> reject
      # END LRK-MITM DNS
      qname(suffix: home.arpa, suffix: local) -> localdns
      qname(geosite:cn) -> cn
      fallback: foreign
    }
  }
}
group {
  proxy {
    filter: subtag(main_sub)
    filter: name(static_hk)
    policy: min_moving_avg
  }
  # BEGIN LRK-MITM GROUP
  mitm_local {
    filter: name(mitm_local)
    policy: fixed(0)
  }
  # END LRK-MITM GROUP
}
routing {
  # BEGIN LRK-MITM ROUTING
  sip(192.168.2.10/32) && domain(full: api.example.test) -> mitm_local
  # END LRK-MITM ROUTING
  dip(127.0.0.1) -> direct
  dip(geoip:private) -> direct
  domain(full: ads.example.test) -> reject
  domain(suffix: example.test) -> proxy
  fallback: direct
}
`
}

func sampleMITMTOML(allowWildcard bool) string {
	return fmt.Sprintf(`# Managed by linux-router-kit
listen = "127.0.0.1:8888"
inspect_listen = "127.0.0.1:8889"
capture_enabled = false
ca_dir = "/var/lib/lrk-mitm/ca"
allowed_clients = ["127.0.0.1/32", "192.168.2.10/32"]
allowed_domains = ["api.example.test"]
allow_wildcard_mitm = %t
max_body_bytes = 2097152
js_timeout_ms = 100
modules = ["/etc/lrk-mitm/modules"]
store_path = "/var/lib/lrk-mitm/persistent_store.json"
`, allowWildcard)
}

func sampleSGModule() string {
	return `#!name=Synthetic Demo Module
#!desc=Fixture for SQLite config migration

[Rule]
DOMAIN,ads.example.test,REJECT

[MITM]
hostname = %APPEND% api.example.test, -pay.example.test

[Script]
clean = type=http-response,pattern=^https://api\.example\.test/v1/feed$,requires-body=1,timeout=100,script-path=scripts/shared.js
`
}
