package configgen

import (
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/router"
)

func sampleManagedSnapshot() configdb.Snapshot {
	return configdb.Snapshot{
		SchemaVersion: 1,
		Meta:          configdb.ConfigMeta{CurrentRevision: 5, ActiveMode: "sqlite_managed"},
		Network: configdb.NetworkConfig{
			Configured: true,
			Router: router.Config{
				WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
				LAN: router.LAN{
					Interfaces:  []string{"eth1", "eth2"},
					AddressCIDR: "192.168.2.1/24",
					DHCPStart:   "192.168.2.50",
					DHCPEnd:     "192.168.2.200",
					Management:  []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
				},
				ExpectedMAC: map[string]string{
					"eth0": "02:00:00:00:00:01",
					"eth1": "02:00:00:00:00:02",
					"eth2": "02:00:00:00:00:03",
				},
			},
		},
		DNS: configdb.DNSConfig{
			BindAddr: "tcp+udp://127.0.0.1:15353",
			Upstreams: []configdb.DNSUpstream{
				{Name: "localdns", URL: "tcp+udp://127.0.0.1:5354"},
				{Name: "cn", URL: "udp://223.5.5.5:53"},
				{Name: "foreign", URL: "udp://1.1.1.1:53"},
			},
			FallbackUpstream: "foreign",
		},
		DNSRules: []configdb.DNSRule{
			{ID: 1, Position: 10, Enabled: true, Kind: "qname_geosite", Value: "cn", Target: "cn"},
		},
		DAE: configdb.DAEConfig{
			Mode:                      "managed_custom",
			LANInterface:              "br-lan",
			DialMode:                  "domain",
			LogLevel:                  "warn",
			AutoConfigKernelParameter: true,
			DisableWaitingNetwork:     true,
			FallbackOutbound:          "proxy",
		},
		DAESubscriptions: []configdb.DAESubscription{
			{ID: 1, Name: "main_sub", URL: "https://sub.example.test/sub?token=SYNTHETIC_TOK", Enabled: true, Position: 10},
		},
		DAEGroups: []configdb.DAEGroup{
			{
				ID:       10,
				Name:     "proxy",
				Policy:   "min_moving_avg",
				Position: 10,
				Members:  []configdb.DAEGroupMember{{MemberKind: "subscription", SubscriptionID: 1, Position: 10}},
			},
		},
		DAERules: []configdb.DAERule{
			{ID: 1, Position: 10, Enabled: true, Kind: configdb.RuleKindDomain, Value: "ads.example.test", Outbound: "block"},
			{ID: 2, Position: 20, Enabled: true, Kind: configdb.RuleKindDomainSuffix, Value: "example.test", Outbound: "proxy", OutboundGroupID: 10},
		},
		MITM: configdb.MITMConfig{
			ServiceEnabled:    true,
			DAEHTTPSRedirect:  true,
			DAEDNSIntercept:   true,
			Listen:            "127.0.0.1:8888",
			InspectListen:     "127.0.0.1:8889",
			CADir:             "/var/lib/lrk-mitm/ca",
			StorePath:         "/var/lib/lrk-mitm/persistent_store.json",
			AllowedClients:    []string{"127.0.0.1/32", "192.168.2.10/32"},
			AllowedDomains:    []string{"api.example.test"},
			ExcludedDomains:   []string{"pay.example.test"},
			AllowWildcardMITM: true,
			MaxBodyBytes:      2 << 20,
			JSTimeoutMS:       100,
		},
		MITMModules: []configdb.MITMModule{
			{
				ID:       1,
				Filename: "demo.sgmodule",
				Position: 10,
				Enabled:  true,
				Content: `#!name=Demo
[Rule]
DOMAIN,tracker.example.test,REJECT
[MITM]
hostname = %APPEND% *.example.test, -pay.example.test
[Script]
s1 = type=http-response,pattern=^https://api\.example\.test/feed$,script-path=scripts/shared.js
`,
			},
		},
		MITMScripts: []configdb.MITMScript{
			{ID: 1, Filename: "scripts/shared.js", Content: "$done({});\n"},
		},
	}
}

func TestGenerateDAE_ExcludedDomainNeverInsertsGlobalDirectAndPreservesMITMOnRuleEdits(t *testing.T) {
	snap := sampleManagedSnapshot()
	art, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("GenerateDAE: %v", err)
	}
	// Excluded domain pay.example.test MUST NOT emit a global `-> direct` rule!
	if strings.Contains(art.ConfigText, "pay.example.test) -> direct") {
		t.Fatalf("excluded MITM domain must NEVER insert global direct:\n%s", art.ConfigText)
	}
	// Instead wildcard rule excludes pay.example.test inline so it falls through to normal routing.
	if !strings.Contains(art.ConfigText, "domain(suffix: example.test) && !domain(full: pay.example.test) -> mitm_local") {
		t.Fatalf("expected inline negation for excluded domain in wildcard MITM rule:\n%s", art.ConfigText)
	}
	if !strings.Contains(art.ConfigText, "qname(full: tracker.example.test) -> reject") {
		t.Fatalf("expected MITM DNS reject rule:\n%s", art.ConfigText)
	}
	if art.MITMRoutingCnt == 0 || art.MITMDNSCnt == 0 {
		t.Fatalf("expected both MITM routing and DNS counts > 0, got %+v", art)
	}

	// Simulate editing manual rules (P0 counterexample #1): regenerating MUST preserve MITM routing & DNS without loss or duplication!
	snap.DAERules = []configdb.DAERule{
		{ID: 3, Position: 10, Enabled: true, Kind: configdb.RuleKindDomainSuffix, Value: "openai.com", Outbound: "proxy", OutboundGroupID: 10},
	}
	art2, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("GenerateDAE after rule edit: %v", err)
	}
	if strings.Count(art2.ConfigText, "-> mitm_local") != art.MITMRoutingCnt {
		t.Fatalf("MITM routing count changed or duplicated after rule edit:\n%s", art2.ConfigText)
	}
	if !strings.Contains(art2.ConfigText, "domain(suffix: openai.com) -> proxy") {
		t.Fatalf("updated manual rule missing:\n%s", art2.ConfigText)
	}

	// Disabling DAEHTTPSRedirect removes HTTPS redirect & mitm_local node while keeping DNS intercept independent!
	snap.MITM.DAEHTTPSRedirect = false
	art3, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("GenerateDAE with HTTPS redirect disabled: %v", err)
	}
	if strings.Contains(art3.ConfigText, "mitm_local") {
		t.Fatalf("mitm_local node/routing must not appear when dae_https_redirect=false:\n%s", art3.ConfigText)
	}
	if !strings.Contains(art3.ConfigText, "qname(full: tracker.example.test) -> reject") {
		t.Fatalf("independent dae_dns_intercept must remain active:\n%s", art3.ConfigText)
	}
}

func TestGenerateDAE_LoopbackClientsDoNotWidenAndExternalModeIsReadOnly(t *testing.T) {
	snap := sampleManagedSnapshot()
	snap.MITM.AllowedClients = []string{"127.0.0.1/32", "::1/128"}
	art, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatal(err)
	}
	if art.MITMRoutingCnt != 0 || strings.Contains(art.ConfigText, "-> mitm_local") {
		t.Fatalf("loopback-only allowed_clients must emit zero HTTPS redirect rules:\n%s", art.ConfigText)
	}

	snap.DAE.Mode = "external"
	snap.DAE.CustomPath = "/etc/dae/config.dae"
	ext, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatal(err)
	}
	if ext.ConfigText != "" || len(ext.Warnings) == 0 {
		t.Fatalf("external DAE mode must not generate config text: %+v", ext)
	}
}

func TestGenerateMITM_StandaloneWithoutDAEAndMissingScriptRejected(t *testing.T) {
	snap := sampleManagedSnapshot()
	snap.DAE.Mode = "disabled"

	mitmArt, err := GenerateMITM(snap, "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("standalone GenerateMITM failed: %v", err)
	}
	if !strings.Contains(mitmArt.TOML, `modules = ["/run/linux-router-kit/mitm/modules"]`) {
		t.Fatalf("expected runtime modules path in TOML:\n%s", mitmArt.TOML)
	}
	if !strings.Contains(mitmArt.TOML, `ca_dir = "/var/lib/lrk-mitm/ca"`) {
		t.Fatalf("expected preserved ca_dir in TOML:\n%s", mitmArt.TOML)
	}
	if len(mitmArt.Files) != 3 { // mitm.toml + shared.js + demo.sgmodule
		t.Fatalf("expected 3 candidate files, got %d", len(mitmArt.Files))
	}

	// Removing shared.js referenced by enabled module must fail validation.
	snap.MITMScripts = nil
	if _, err := GenerateMITM(snap, "/run/linux-router-kit"); err == nil {
		t.Fatal("expected GenerateMITM to fail when enabled module references missing script")
	}
}

func TestGenerateCore_PureNetplanNoHeaderAndFailClosedWhenDAEInactive(t *testing.T) {
	snap := sampleManagedSnapshot()
	core, err := GenerateCore(snap, router.Inventory{}, false, false)
	if err != nil {
		t.Fatalf("GenerateCore: %v", err)
	}
	if strings.Contains(core.NetplanYAML, "# lrk ") {
		t.Fatalf("pure SQLite Netplan output must NOT embed business JSON header:\n%s", core.NetplanYAML)
	}
	if !strings.Contains(core.NFTablesRules, `comment "lrk: custom_dae restricted"`) {
		t.Fatalf("expected fail-closed LAN->WAN drop when DAE is inactive:\n%s", core.NFTablesRules)
	}
	if !strings.Contains(core.DNSMasqConf, "server=127.0.0.1#15353") || !strings.Contains(core.DNSMasqConf, "local=/home.arpa/local/") {
		t.Fatalf("expected restricted DNS and safe local home.arpa fallback:\n%s", core.DNSMasqConf)
	}
}

func TestReviewFixes_SingleQuoteRejectedEmptyAllowedValidAndExtraFilterMITMExclusion(t *testing.T) {
	// 1. Single-quote breakout in subscription URL must be rejected.
	snap := sampleManagedSnapshot()
	snap.DAESubscriptions[0].URL = "https://sub.example.test/'injected"
	if _, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit"); err == nil {
		t.Fatal("expected single-quote subscription URL to be rejected")
	}

	// 2. Group with only negative ExtraFilters must STILL receive !name(mitm_local) exclusion.
	snap2 := sampleManagedSnapshot()
	snap2.DAEGroups[0].Members = nil
	snap2.DAEGroups[0].ExtraFilters = []string{"!keyword(test)"}
	art, err := GenerateDAE(snap2, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("GenerateDAE with ExtraFilters: %v", err)
	}
	if !strings.Contains(art.ConfigText, "filter: !name(mitm_local)") {
		t.Fatalf("expected !name(mitm_local) even when ExtraFilters present:\n%s", art.ConfigText)
	}

	// 3. Builtin proxy mode with empty ProxyDirect must not emit invalid empty nftables set `{  }`.
	snap3 := sampleManagedSnapshot()
	snap3.DAE.Mode = "builtin"
	snap3.DAE.ProxyDirect = nil
	snap3.DAE.ProxyOrdinary = nil
	snap3.DAE.ProxyAllowFallback = false
	core, err := GenerateCore(snap3, router.Inventory{}, false, true)
	if err != nil {
		t.Fatalf("GenerateCore builtin empty direct: %v", err)
	}
	if strings.Contains(core.NFTablesRules, "{  }") || strings.Contains(core.NFTablesRules, "{ }") {
		t.Fatalf("invalid empty nftables set emitted:\n%s", core.NFTablesRules)
	}

	// 4. Finding A (real dae v2.1.3): `reject` is NOT a built-in routing outbound (`block` is required).
	snap4 := sampleManagedSnapshot()
	snap4.DAERules = []configdb.DAERule{
		{ID: 1, Position: 10, Enabled: true, Kind: configdb.RuleKindDomain, Value: "ads.example.test", Outbound: "reject"},
	}
	if _, err := GenerateDAE(snap4, nil, "", "/run/linux-router-kit"); err == nil || !strings.Contains(err.Error(), "block") {
		t.Fatalf("expected reject routing outbound to fail with guidance toward block, got %v", err)
	}
	// If the user explicitly defines a group named `reject`, it is allowed without guessing.
	snap4.DAEGroups = append(snap4.DAEGroups, configdb.DAEGroup{ID: 99, Name: "reject", Policy: "fixed(0)", Position: 20})
	if _, err := GenerateDAE(snap4, nil, "", "/run/linux-router-kit"); err != nil {
		t.Fatalf("expected explicit group named reject to succeed, got %v", err)
	}
}

func TestGenerateDAE_FileSubscriptionPathValidation(t *testing.T) {
	// Real dae rejects absolute file:/// subscription URLs at runtime even though `dae validate` passes.
	snap := sampleManagedSnapshot()
	snap.DAESubscriptions[0].URL = "file:///etc/dae/persist.d/jms_sub.sub"
	if _, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit"); err == nil || !strings.Contains(err.Error(), "file:///") {
		t.Fatalf("expected absolute file:/// subscription URL to be rejected, got %v", err)
	}

	// Path traversal in relative file:// must also be rejected.
	snap.DAESubscriptions[0].URL = "file://../etc/shadow"
	if _, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit"); err == nil {
		t.Fatalf("expected traversal file:// subscription URL to be rejected")
	}

	// Clean relative file:// path must be preserved verbatim.
	snap.DAESubscriptions[0].URL = "file://persist.d/jms_sub.sub"
	art, err := GenerateDAE(snap, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("expected relative file:// subscription URL to succeed, got %v", err)
	}
	if !strings.Contains(art.ConfigText, "main_sub: 'file://persist.d/jms_sub.sub'") {
		t.Fatalf("expected relative file:// subscription preserved verbatim:\n%s", art.ConfigText)
	}
}
