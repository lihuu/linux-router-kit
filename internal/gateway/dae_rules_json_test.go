package gateway

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCompileDAERulesProfileAndRuleSets(t *testing.T) {
	profile := DAERulesProfile{
		Rules: []string{
			"DOMAIN-SUFFIX,openai.com,proxy",
			"DOMAIN-KEYWORD,claude,proxy",
			"DOMAIN,example.org,direct",
			"GEOSITE,cn,direct",
			"GEOIP,cn,direct",
			"IP-CIDR,192.168.0.0/16,direct,no-resolve",
			"sip(192.168.2.5) && dport(443) -> proxy",
		},
		RuleSets: []string{
			"https://rules.example.com/ai.list,proxy",
			"https://rules.example.com/offline.list,direct",
		},
		Fallback: "proxy",
	}
	fetched := map[string]string{
		"https://rules.example.com/ai.list": `# Quantumult X sample
HOST-SUFFIX,anthropic.com,AI
USER-AGENT,ignored*
.cursor.sh
`,
	}

	body, count, warnings, err := compileDAERulesProfile(profile, fetched)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	if count != 9 {
		t.Fatalf("expected 9 compiled rules (7 local + 2 remote), got %d:\n%s", count, body)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "rules.example.com") {
		t.Fatalf("expected 1 warning for unfetched rule set, got %v", warnings)
	}
	for _, want := range []string{
		"domain(suffix: openai.com) -> proxy",
		"domain(keyword: claude) -> proxy",
		"domain(full: example.org) -> direct",
		"domain(geosite: cn) -> direct",
		"dip(geoip: cn) -> direct",
		"dip(192.168.0.0/16) -> direct",
		"sip(192.168.2.5) && dport(443) -> proxy",
		"domain(suffix: anthropic.com) -> proxy",
		"domain(suffix: cursor.sh) -> proxy",
		"fallback: proxy",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing compiled line %q in:\n%s", want, body)
		}
	}
}

func TestNormalizeAndDeriveDAERulesProfile(t *testing.T) {
	if _, err := normalizeDAERulesProfile(DAERulesProfile{Rules: []string{"no-comma-rule"}}); err == nil {
		t.Fatal("expected rule without comma or -> to be rejected")
	}
	if _, err := normalizeDAERulesProfile(DAERulesProfile{RuleSets: []string{"ftp://bad.example/list,proxy"}}); err == nil {
		t.Fatal("expected non-http(s) rule set URL to be rejected")
	}
	if _, err := normalizeDAERulesProfile(DAERulesProfile{Fallback: "bad outbound"}); err == nil {
		t.Fatal("expected invalid fallback outbound to be rejected")
	}

	derived := deriveDAERulesProfileFromRoutingBody(`
dip(127.0.0.1) -> direct
dip(geoip:cn) -> direct
domain(geosite:cn) -> direct
domain(suffix: openai.com) -> proxy
fallback: proxy
`)
	want := []string{
		"IP-CIDR,127.0.0.1,direct",
		"GEOIP,cn,direct",
		"GEOSITE,cn,direct",
		"DOMAIN-SUFFIX,openai.com,proxy",
	}
	if !slices.Equal(derived.Rules, want) || derived.Fallback != "proxy" {
		t.Fatalf("unexpected derived profile: %+v", derived)
	}
}

func TestHandleDAESourceOpSaveRulesProfile(t *testing.T) {
	origCfg := daeSourcesConfigPath
	origJSON := daeRulesJSONPath
	origLegacy := daeSourcesLegacyRulesCheck
	origSubLegacy := daeSourcesLegacyCheck
	origBin := daeSourcesResolveBin
	origVal := daeSourcesValidate
	origActive := daeSourcesIsActive
	origReload := daeSourcesReload
	origChown := daeSourcesChown
	origFetch := daeRuleSetFetcherFn
	t.Cleanup(func() {
		daeSourcesConfigPath = origCfg
		daeRulesJSONPath = origJSON
		daeSourcesLegacyRulesCheck = origLegacy
		daeSourcesLegacyCheck = origSubLegacy
		daeSourcesResolveBin = origBin
		daeSourcesValidate = origVal
		daeSourcesIsActive = origActive
		daeSourcesReload = origReload
		daeSourcesChown = origChown
		daeRuleSetFetcherFn = origFetch
	})

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.dae")
	jsonPath := filepath.Join(tmp, "dae-rules.json")
	daeSourcesConfigPath = func() string { return cfgPath }
	daeRulesJSONPath = jsonPath
	daeSourcesLegacyRulesCheck = func() bool { return false }
	daeSourcesLegacyCheck = func() bool { return false }
	daeSourcesResolveBin = func() string { return "/usr/bin/dae" }
	daeSourcesValidate = func(_, _ string) (string, error) { return "", nil }
	daeSourcesIsActive = func() bool { return true }
	reloaded := false
	daeSourcesReload = func() (string, error) { reloaded = true; return "", nil }
	daeSourcesChown = func(string) {}
	daeRuleSetFetcherFn = func(u string) (string, error) {
		return "DOMAIN-SUFFIX,openai.com,AI\n", nil
	}

	initial := `global {
  lan_interface: br-lan
}
routing {
  dip(127.0.0.1) -> direct
  fallback: direct
}
`
	if err := os.WriteFile(cfgPath, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}

	res, err := handleDAESourceOp(request{
		DAESourceOp: "save_rules_profile",
		DAERulesProfile: &DAERulesProfile{
			Rules:    []string{"GEOSITE,cn,direct", "GEOIP,cn,direct"},
			RuleSets: []string{"https://rules.example.com/openai.list,proxy"},
			Fallback: "proxy",
		},
	})
	if err != nil {
		t.Fatalf("save_rules_profile failed: %v", err)
	}
	if !reloaded {
		t.Fatal("expected DAE reload after saving rules profile")
	}
	resp := res.(*daeSourcesResponse)
	if resp.RulesProfile == nil || resp.RulesProfile.Fallback != "proxy" || len(resp.RulesProfile.Rules) != 2 || len(resp.RulesProfile.RuleSets) != 1 {
		t.Fatalf("unexpected response profile: %+v", resp.RulesProfile)
	}
	savedJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("expected JSON profile file saved: %v", err)
	}
	if !strings.Contains(string(savedJSON), `"rule_sets"`) {
		t.Fatalf("unexpected JSON content:\n%s", savedJSON)
	}
	savedDAE, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(savedDAE), "domain(suffix: openai.com) -> proxy") || !strings.Contains(string(savedDAE), "fallback: proxy") {
		t.Fatalf("unexpected compiled DAE:\n%s", savedDAE)
	}
}
