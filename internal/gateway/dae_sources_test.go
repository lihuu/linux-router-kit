package gateway

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupDAESourceTestEnv(t *testing.T, cfgContent string) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.dae")
	if cfgContent != "" {
		if err := os.WriteFile(cfgPath, []byte(cfgContent), 0640); err != nil {
			t.Fatal(err)
		}
	}

	origCfg := daeSourcesConfigPath
	origResolve := daeSourcesResolveBin
	origValidate := daeSourcesValidate
	origReload := daeSourcesReload
	origActive := daeSourcesIsActive
	origLegacy := daeSourcesLegacyCheck
	origChown := daeSourcesChown

	daeSourcesConfigPath = func() string { return cfgPath }
	daeSourcesResolveBin = func() string { return "/usr/local/bin/dae" }
	daeSourcesValidate = func(bin, path string) (string, error) {
		if !strings.HasSuffix(path, ".dae") {
			return "invalid config filename " + path + ": must has suffix .dae", errors.New("exit 1")
		}
		return "ok", nil
	}
	daeSourcesReload = func() (string, error) { return "", nil }
	daeSourcesIsActive = func() bool { return false }
	daeSourcesLegacyCheck = func() bool { return false }
	daeSourcesChown = func(string) {}

	t.Cleanup(func() {
		daeSourcesConfigPath = origCfg
		daeSourcesResolveBin = origResolve
		daeSourcesValidate = origValidate
		daeSourcesReload = origReload
		daeSourcesIsActive = origActive
		daeSourcesLegacyCheck = origLegacy
		daeSourcesChown = origChown
	})

	return cfgPath
}

func TestDAESourceMaskURL(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		wantScheme string
		wantHost   string
		wantMasked string
		secrets    []string
	}{
		{
			name:       "https subscription with token",
			raw:        "https://sub.example.com/api/v1/client/subscribe?token=SUPERSECRET123#myplan",
			wantScheme: "https",
			wantHost:   "sub.example.com",
			wantMasked: "https://sub.example.com/***",
			secrets:    []string{"SUPERSECRET123", "myplan", "subscribe"},
		},
		{
			name:       "https with userinfo and port",
			raw:        "https://alice:hunter2@sub.example.com:8443/feed?k=secret",
			wantScheme: "https",
			wantHost:   "sub.example.com:8443",
			wantMasked: "https://***@sub.example.com:8443/***",
			secrets:    []string{"alice", "hunter2", "secret", "feed"},
		},
		{
			name:       "vless reality node",
			raw:        "vless://11111111-2222-3333-4444-555555555555@node.example.com:443?encryption=none&security=reality&pbk=PUBKEY#hk-01",
			wantScheme: "vless",
			wantHost:   "node.example.com:443",
			wantMasked: "vless://***@node.example.com:443/***",
			secrets:    []string{"11111111-2222", "PUBKEY", "hk-01"},
		},
		{
			name:       "legacy ss base64 without userinfo",
			raw:        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@#node",
			wantScheme: "ss",
			wantHost:   "",
			wantMasked: "ss://***",
			secrets:    []string{"YWVzLTI1Ni1nY206cGFzc3dvcmQ=", "node"},
		},
		{
			name:       "legacy ss base64 no at-sign",
			raw:        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ6aG9zdDo4Mzg4#hk",
			wantScheme: "ss",
			wantHost:   "",
			wantMasked: "ss://***",
			secrets:    []string{"YWVzLTI1Ni1nY206", "hk"},
		},
		{
			name:       "sip002 ss with userinfo",
			raw:        "ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example.com:8388#sg",
			wantScheme: "ss",
			wantHost:   "ss.example.com:8388",
			wantMasked: "ss://***@ss.example.com:8388/***",
			secrets:    []string{"YWVzLTI1Ni1nY206cGFzcw==", "sg"},
		},
		{
			name:       "vmess base64 payload",
			raw:        "vmess://eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjQ0MyIsImlkIjoiYWJjZGVmIn0=",
			wantScheme: "vmess",
			wantHost:   "",
			wantMasked: "vmess://***",
			secrets:    []string{"eyJhZGQiOiIx"},
		},
		{
			name:       "ssr base64 payload",
			raw:        "ssr://c2VydmVyOjQ0MzpvcmlnaW46YWVzLTI1Ni1jZmI6cGxhaW46Y0dGemMzZHZjbVE=",
			wantScheme: "ssr",
			wantHost:   "",
			wantMasked: "ssr://***",
			secrets:    []string{"c2VydmVyOjQ0"},
		},
		{
			name:       "hysteria2 node",
			raw:        "hysteria2://mysecretpass@hy.example.com:8443/?sni=cdn.example.com#jp",
			wantScheme: "hysteria2",
			wantHost:   "hy.example.com:8443",
			wantMasked: "hysteria2://***@hy.example.com:8443/***",
			secrets:    []string{"mysecretpass", "cdn.example.com", "jp"},
		},
		{
			name:       "ipv6 host with port",
			raw:        "trojan://topsecret@[2001:db8::1]:443?sni=a.example.com#v6",
			wantScheme: "trojan",
			wantHost:   "[2001:db8::1]:443",
			wantMasked: "trojan://***@[2001:db8::1]:443/***",
			secrets:    []string{"topsecret", "a.example.com", "v6"},
		},
		{
			name:       "unparseable url",
			raw:        "://bad-url?secret=1",
			wantScheme: "",
			wantHost:   "",
			wantMasked: "***",
			secrets:    []string{"bad-url", "secret"},
		},
		{
			name:       "empty url",
			raw:        "   ",
			wantScheme: "",
			wantHost:   "",
			wantMasked: "***",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme, host, masked := maskDAESourceURL(tc.raw)
			if scheme != tc.wantScheme || host != tc.wantHost || masked != tc.wantMasked {
				t.Fatalf("maskDAESourceURL(%q) = (%q, %q, %q), want (%q, %q, %q)",
					tc.raw, scheme, host, masked, tc.wantScheme, tc.wantHost, tc.wantMasked)
			}
			for _, sec := range tc.secrets {
				if strings.Contains(host, sec) || strings.Contains(masked, sec) {
					t.Fatalf("secret %q leaked in host=%q masked=%q", sec, host, masked)
				}
			}
		})
	}
}

func TestDAESourceParseStarterConfigs(t *testing.T) {
	directCfg, err := renderStarterDAEConfig("enp1s0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	setupDAESourceTestEnv(t, directCfg)
	rawResp, err := daeSourcesPayload()
	if err != nil {
		t.Fatal(err)
	}
	resp := rawResp.(*daeSourcesResponse)
	if !resp.Editable || resp.LegacySubScript || !resp.DAEInstalled || resp.DAEActive {
		t.Fatalf("unexpected direct response flags: %+v", resp)
	}
	if resp.Entries == nil || len(resp.Entries) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", resp.Entries)
	}
	js, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"entries":[]`) {
		t.Fatalf("expected entries serialized as [], got %s", js)
	}

	// Subscription starter config.
	subSecret := "https://provider.example.com/sub?token=SUB_SECRET_999"
	subCfg, err := renderStarterDAEConfig("enp1s0", subSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	entries := parseDAESources(subCfg)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %+v", entries)
	}
	if entries[0].Kind != "subscription" || entries[0].Name != "main_sub" || !entries[0].InProxyGroup || entries[0].MaskedURL != "https://provider.example.com/***" {
		t.Fatalf("unexpected sub entry: %+v", entries[0])
	}
	if strings.Contains(entries[0].MaskedURL, "SUB_SECRET_999") {
		t.Fatal("subscription token leaked")
	}

	// Node starter config.
	nodeSecret := "vless://SECRET-UUID-1234@hk.example.com:443?security=reality#hk-node"
	nodeCfg, err := renderStarterDAEConfig("enp1s0", "", nodeSecret)
	if err != nil {
		t.Fatal(err)
	}
	entries = parseDAESources(nodeCfg)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %+v", entries)
	}
	if entries[0].Kind != "node" || entries[0].Name != "main_node" || !entries[0].InProxyGroup || entries[0].MaskedURL != "vless://***@hk.example.com:443/***" {
		t.Fatalf("unexpected node entry: %+v", entries[0])
	}
	if strings.Contains(entries[0].MaskedURL, "SECRET-UUID-1234") {
		t.Fatal("node uuid leaked")
	}

	// Comments, double quotes, comma-separated filters, negated filter, inline `#` inside quotes.
	complexCfg := `
# subscription { fake: 'https://fake.example.com/sub' }
subscription {
  sub_a: "https://a.example.com/feed?t=AAA#frag" # primary feed
  sub_b: 'https://b.example.com/feed?t=BBB'
  # sub_commented: 'https://c.example.com/feed'
}
node {
  n1: 'trojan://PASS1@n1.example.com:443#tag-in-quote'
  n2: "vless://UUID2@n2.example.com:443?sni=x.example.com#n2"
  mitm_local: 'socks5://127.0.0.1:8080'
}
group {
  other {
    filter: name(n2)
  }
  proxy {
    filter: subtag(sub_a, 'sub_b')
    filter: name(n1) && !name(mitm_local) # keep mitm out
    policy: min_moving_avg
  }
}
`
	got := parseDAESources(complexCfg)
	if len(got) != 5 {
		t.Fatalf("expected 5 entries, got %d: %+v", len(got), got)
	}
	byKey := map[string]daeSourceEntry{}
	for _, e := range got {
		byKey[e.Kind+":"+e.Name] = e
	}
	if !byKey["subscription:sub_a"].InProxyGroup || !byKey["subscription:sub_b"].InProxyGroup {
		t.Fatalf("expected sub_a and sub_b in proxy group: %+v", byKey)
	}
	if !byKey["node:n1"].InProxyGroup {
		t.Fatalf("expected n1 in proxy group: %+v", byKey["node:n1"])
	}
	if byKey["node:n2"].InProxyGroup {
		t.Fatalf("n2 is only in 'other' group, not 'proxy': %+v", byKey["node:n2"])
	}
	if byKey["node:mitm_local"].InProxyGroup {
		t.Fatalf("negated !name(mitm_local) must not count as in_proxy_group: %+v", byKey["node:mitm_local"])
	}
	for _, e := range got {
		for _, sec := range []string{"AAA", "BBB", "PASS1", "UUID2", "tag-in-quote"} {
			if strings.Contains(e.MaskedURL, sec) || strings.Contains(e.Host, sec) {
				t.Fatalf("secret %q leaked in %+v", sec, e)
			}
		}
	}
}

func TestDAESourceAddUpsertAndDelete(t *testing.T) {
	directCfg, err := renderStarterDAEConfig("enp1s0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := setupDAESourceTestEnv(t, directCfg)
	reloads := 0
	daeSourcesIsActive = func() bool { return true }
	daeSourcesReload = func() (string, error) {
		reloads++
		return "", nil
	}

	// Add subscription (creates subscription {} block before group {} and adds filter line).
	res, err := handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "subscription",
		DAESourceName: "main_sub",
		DAESourceURL:  "https://sub.example.com/path?token=TOK1",
	})
	if err != nil {
		t.Fatalf("add subscription failed: %v", err)
	}
	resp := res.(*daeSourcesResponse)
	if len(resp.Entries) != 1 || !resp.Entries[0].InProxyGroup {
		t.Fatalf("unexpected entries after add sub: %+v", resp.Entries)
	}
	if reloads != 1 {
		t.Fatalf("expected 1 reload, got %d", reloads)
	}
	diskBytes, _ := os.ReadFile(cfgPath)
	disk := string(diskBytes)
	subIdx := strings.Index(disk, "subscription {")
	grpIdx := strings.Index(disk, "group {")
	if subIdx < 0 || grpIdx < 0 || subIdx > grpIdx {
		t.Fatalf("expected subscription block created before group block:\n%s", disk)
	}
	for _, preserved := range []string{"global {", "dns {", "routing {", "lan_interface: enp1s0"} {
		if !strings.Contains(disk, preserved) {
			t.Fatalf("lost %q in config:\n%s", preserved, disk)
		}
	}

	// Idempotent upsert (same URL -> no duplicate filter, no reload).
	if _, err := handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "subscription",
		DAESourceName: "main_sub",
		DAESourceURL:  "https://sub.example.com/path?token=TOK1",
	}); err != nil {
		t.Fatalf("idempotent upsert failed: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("expected no extra reload for identical upsert, got %d", reloads)
	}

	// Upsert with new URL (replaces entry, no duplicate filter line).
	if _, err := handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "subscription",
		DAESourceName: "main_sub",
		DAESourceURL:  "https://sub2.example.com/path?token=TOK2",
	}); err != nil {
		t.Fatalf("update upsert failed: %v", err)
	}
	diskBytes, _ = os.ReadFile(cfgPath)
	disk = string(diskBytes)
	if strings.Count(disk, "filter: subtag(main_sub)") != 1 {
		t.Fatalf("expected single filter line for main_sub:\n%s", disk)
	}
	if strings.Contains(disk, "TOK1") || !strings.Contains(disk, "TOK2") {
		t.Fatalf("expected TOK1 replaced by TOK2:\n%s", disk)
	}

	// Add node (creates node {} block before group {} and adds filter line).
	res, err = handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "node",
		DAESourceName: "hk_node",
		DAESourceURL:  "vless://UUID-HK@hk.example.com:443?security=reality#hk",
	})
	if err != nil {
		t.Fatalf("add node failed: %v", err)
	}
	resp = res.(*daeSourcesResponse)
	if len(resp.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %+v", resp.Entries)
	}
	for _, e := range resp.Entries {
		if !e.InProxyGroup {
			t.Fatalf("expected %s in proxy group", e.Name)
		}
		if strings.Contains(e.MaskedURL, "TOK2") || strings.Contains(e.MaskedURL, "UUID-HK") {
			t.Fatalf("secret leaked in response: %+v", e)
		}
	}

	// Delete subscription (removes entry and filter line, leaves node intact).
	res, err = handleDAESourceOp(request{
		DAESourceOp:   "delete",
		DAESourceKind: "subscription",
		DAESourceName: "main_sub",
	})
	if err != nil {
		t.Fatalf("delete sub failed: %v", err)
	}
	resp = res.(*daeSourcesResponse)
	if len(resp.Entries) != 1 || resp.Entries[0].Name != "hk_node" {
		t.Fatalf("unexpected entries after delete sub: %+v", resp.Entries)
	}
	diskBytes, _ = os.ReadFile(cfgPath)
	disk = string(diskBytes)
	if strings.Contains(disk, "subtag(main_sub)") || strings.Contains(disk, "TOK2") {
		t.Fatalf("deleted subscription remained in config:\n%s", disk)
	}

	// Delete node (removes entry and filter line).
	res, err = handleDAESourceOp(request{
		DAESourceOp:   "delete",
		DAESourceKind: "node",
		DAESourceName: "hk_node",
	})
	if err != nil {
		t.Fatalf("delete node failed: %v", err)
	}
	resp = res.(*daeSourcesResponse)
	if len(resp.Entries) != 0 {
		t.Fatalf("expected 0 entries after delete node, got %+v", resp.Entries)
	}
	diskBytes, _ = os.ReadFile(cfgPath)
	disk = string(diskBytes)
	if strings.Contains(disk, "name(hk_node)") || strings.Contains(disk, "UUID-HK") {
		t.Fatalf("deleted node remained in config:\n%s", disk)
	}

	// Deleting nonexistent entry returns error.
	if _, err := handleDAESourceOp(request{
		DAESourceOp:   "delete",
		DAESourceKind: "node",
		DAESourceName: "hk_node",
	}); err == nil {
		t.Fatal("expected error deleting missing entry")
	}

	// Verify file mode is 0640.
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("expected mode 0640, got %o", info.Mode().Perm())
	}
}

func TestDAESourceRejectsInvalidInputsAndGuards(t *testing.T) {
	directCfg, err := renderStarterDAEConfig("enp1s0", "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Missing config.
	setupDAESourceTestEnv(t, "")
	rawResp, err := daeSourcesPayload()
	if err != nil {
		t.Fatal(err)
	}
	resp := rawResp.(*daeSourcesResponse)
	if resp.Editable || !strings.Contains(resp.ReadOnlyReason, "尚未生成 /etc/dae/config.dae") || resp.Entries == nil || len(resp.Entries) != 0 {
		t.Fatalf("unexpected missing-config response: %+v", resp)
	}
	if _, err := handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "subscription",
		DAESourceName: "s1",
		DAESourceURL:  "https://example.com/sub",
	}); err == nil {
		t.Fatal("expected error adding when config is missing")
	}

	// Legacy subscription script guard.
	setupDAESourceTestEnv(t, directCfg)
	daeSourcesLegacyCheck = func() bool { return true }
	rawResp, err = daeSourcesPayload()
	if err != nil {
		t.Fatal(err)
	}
	resp = rawResp.(*daeSourcesResponse)
	if resp.Editable || !resp.LegacySubScript || !strings.Contains(resp.ReadOnlyReason, "subscription-sources.env") {
		t.Fatalf("unexpected legacy response: %+v", resp)
	}
	if _, err := handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "subscription",
		DAESourceName: "s1",
		DAESourceURL:  "https://example.com/sub",
	}); err == nil {
		t.Fatal("expected legacy add rejection")
	}
	if _, err := handleDAESourceOp(request{
		DAESourceOp:   "delete",
		DAESourceKind: "subscription",
		DAESourceName: "s1",
	}); err == nil {
		t.Fatal("expected legacy delete rejection")
	}

	// Invalid inputs.
	setupDAESourceTestEnv(t, directCfg)
	badReqs := []request{
		{DAESourceOp: "unknown"},
		{DAESourceOp: "add", DAESourceKind: "invalid", DAESourceName: "ok", DAESourceURL: "https://example.com/sub"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "", DAESourceURL: "https://example.com/sub"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "-bad", DAESourceURL: "https://example.com/sub"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "bad name", DAESourceURL: "https://example.com/sub"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: strings.Repeat("a", 65), DAESourceURL: "https://example.com/sub"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: ""},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: "vless://uuid@h:443"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: "https:///nohost"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: "https://example.com/'inject"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: "https://example.com/\nline2"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: "https://example.com/a\rb"},
		{DAESourceOp: "add", DAESourceKind: "subscription", DAESourceName: "s1", DAESourceURL: `https://example.com/a\b`},
		{DAESourceOp: "add", DAESourceKind: "node", DAESourceName: "n1", DAESourceURL: "ftp://example.com/x"},
		{DAESourceOp: "add", DAESourceKind: "node", DAESourceName: "n1", DAESourceURL: "file:///etc/passwd"},
	}
	for i, req := range badReqs {
		if _, err := handleDAESourceOp(req); err == nil {
			t.Fatalf("case %d: expected error for %+v", i, req)
		}
	}
}

func TestDAESourceValidateAndReloadRollback(t *testing.T) {
	directCfg, err := renderStarterDAEConfig("enp1s0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := setupDAESourceTestEnv(t, directCfg)
	secretURL := "hysteria2://MY_HY2_SECRET@hy.example.com:8443/?sni=s.example.com#n"

	// Validation failure must leave original file untouched and redact secrets.
	daeSourcesValidate = func(bin, path string) (string, error) {
		return "syntax error near " + secretURL, errors.New("exit status 1")
	}
	_, err = handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "node",
		DAESourceName: "hy1",
		DAESourceURL:  secretURL,
	})
	if err == nil {
		t.Fatal("expected validate error")
	}
	if strings.Contains(err.Error(), "MY_HY2_SECRET") {
		t.Fatalf("secret leaked in validate error: %v", err)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(after) != directCfg {
		t.Fatal("original config modified on validate failure")
	}

	// Reload failure must roll back original file atomically and redact secrets.
	daeSourcesValidate = func(bin, path string) (string, error) { return "", nil }
	daeSourcesIsActive = func() bool { return true }
	daeSourcesReload = func() (string, error) {
		return "failed loading " + secretURL, errors.New("exit status 1")
	}
	_, err = handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "node",
		DAESourceName: "hy1",
		DAESourceURL:  secretURL,
	})
	if err == nil {
		t.Fatal("expected reload error")
	}
	if strings.Contains(err.Error(), "MY_HY2_SECRET") {
		t.Fatalf("secret leaked in reload error: %v", err)
	}
	after, _ = os.ReadFile(cfgPath)
	if string(after) != directCfg {
		t.Fatalf("original config was not rolled back on reload failure:\n%s", after)
	}
}

func TestDAESourceWebAPIWiring(t *testing.T) {
	directCfg, err := renderStarterDAEConfig("enp1s0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	setupDAESourceTestEnv(t, directCfg)
	token := strings.Repeat("t", 44)
	h := handler(token, "10.77.0.1:8443")

	post := func(body string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://10.77.0.1:8443/api", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}

	code, body := post(`{"action":"dae_sources"}`)
	if code != 200 {
		t.Fatalf("dae_sources code=%d body=%s", code, body)
	}
	var resp daeSourcesResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("unmarshal dae_sources: %v", err)
	}
	if !resp.Editable || len(resp.Entries) != 0 {
		t.Fatalf("unexpected dae_sources response: %+v", resp)
	}

	code, body = post(`{"action":"dae_source_op","dae_source_op":"add","dae_source_kind":"subscription","dae_source_name":"main_sub","dae_source_url":"https://api.example.com/sub?token=API_SECRET"}`)
	if code != 200 {
		t.Fatalf("dae_source_op add code=%d body=%s", code, body)
	}
	if strings.Contains(body, "API_SECRET") {
		t.Fatalf("secret leaked in HTTP response: %s", body)
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("unmarshal add response: %v", err)
	}
	if len(resp.Entries) != 1 || resp.Entries[0].MaskedURL != "https://api.example.com/***" {
		t.Fatalf("unexpected add response: %+v", resp)
	}
	if resp.RoutingMode != "smart_split" {
		t.Fatalf("expected auto-switch to smart_split after first source, got %q", resp.RoutingMode)
	}
}

func TestDAESourceAutoSwitchRoutingMode(t *testing.T) {
	directStarter, err := renderStarterDAEConfig("br-lan", "", "")
	if err != nil {
		t.Fatalf("renderStarterDAEConfig failed: %v", err)
	}
	cfgPath := setupDAESourceTestEnv(t, directStarter)

	if detectDAERoutingMode(directStarter) != "direct_skeleton" {
		t.Fatalf("expected direct_skeleton, got %q", detectDAERoutingMode(directStarter))
	}

	// 0 -> 1 auto-switches direct_skeleton to smart_split.
	resAny, err := handleDAESourceOp(request{
		DAESourceOp:   "add",
		DAESourceKind: "subscription",
		DAESourceName: "main_sub",
		DAESourceURL:  "https://sub.example.com/feed?token=SECRET",
	})
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	res := resAny.(*daeSourcesResponse)
	if res.RoutingMode != "smart_split" || !strings.Contains(res.Message, "智能分流") {
		t.Fatalf("expected smart_split auto-switch, got mode=%q msg=%q", res.RoutingMode, res.Message)
	}
	rawAfterAdd, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rawAfterAdd), "fallback: proxy") || !strings.Contains(string(rawAfterAdd), "foreign: 'udp://1.1.1.1:53'") {
		t.Fatalf("expected smart_split dns & routing after add:\n%s", rawAfterAdd)
	}

	// 1 -> 0 auto-falls back to direct_skeleton.
	resAny, err = handleDAESourceOp(request{
		DAESourceOp:   "delete",
		DAESourceKind: "subscription",
		DAESourceName: "main_sub",
	})
	if err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	res = resAny.(*daeSourcesResponse)
	if res.RoutingMode != "direct_skeleton" || !strings.Contains(res.Message, "纯净直连") {
		t.Fatalf("expected direct_skeleton fallback, got mode=%q msg=%q", res.RoutingMode, res.Message)
	}
	rawAfterDel, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rawAfterDel), "fallback: direct") || strings.Contains(string(rawAfterDel), "foreign:") {
		t.Fatalf("expected direct_skeleton dns & routing after delete:\n%s", rawAfterDel)
	}

	// Custom routing block must never be overwritten.
	customCfg := strings.Replace(directStarter, "fallback: direct", "dip(8.8.8.8) -> proxy\n  fallback: direct", 1)
	if detectDAERoutingMode(customCfg) != "custom" {
		t.Fatalf("expected custom mode, got %q", detectDAERoutingMode(customCfg))
	}
	if out, note := syncStarterRoutingAndDNS(customCfg, true); out != customCfg || note != "" {
		t.Fatalf("expected custom config untouched, got note=%q", note)
	}
}

func TestDAESourceRoutingEditor(t *testing.T) {
	directStarter, err := renderStarterDAEConfig("br-lan", "", "")
	if err != nil {
		t.Fatalf("renderStarterDAEConfig failed: %v", err)
	}
	cfgPath := setupDAESourceTestEnv(t, directStarter)

	resp, err := buildDAESourcesResponse("")
	if err != nil {
		t.Fatalf("buildDAESourcesResponse failed: %v", err)
	}
	if !resp.RoutingEditable || !strings.Contains(resp.RoutingBody, "fallback: direct") {
		t.Fatalf("unexpected routing payload: editable=%v body=%q", resp.RoutingEditable, resp.RoutingBody)
	}

	// Save custom routing rules and confirm other blocks remain untouched.
	newBody := "dip(127.0.0.1) -> direct\ndip(geoip:private) -> direct\ndomain(suffix:example.org) -> proxy\nfallback: direct"
	resAny, err := handleDAESourceOp(request{
		DAESourceOp:    "save_routing",
		DAERoutingBody: newBody,
	})
	if err != nil {
		t.Fatalf("save_routing failed: %v", err)
	}
	res := resAny.(*daeSourcesResponse)
	if res.RoutingMode != "custom" || !strings.Contains(res.RoutingBody, "domain(suffix:example.org) -> proxy") {
		t.Fatalf("unexpected save_routing response: mode=%q body=%q", res.RoutingMode, res.RoutingBody)
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), "lan_interface: br-lan") || !strings.Contains(string(raw), "  domain(suffix:example.org) -> proxy") {
		t.Fatalf("expected global preserved and routing updated:\n%s", raw)
	}

	// Reject unbalanced braces and unclosed quotes.
	for _, bad := range []string{"dip(1.1.1.1) -> direct }", "dip(1.1.1.1 -> 'open"} {
		if _, err := handleDAESourceOp(request{DAESourceOp: "save_routing", DAERoutingBody: bad}); err == nil {
			t.Fatalf("expected rejection for invalid routing body %q", bad)
		}
	}

	// Legacy rules script blocks save_routing while keeping routing readable.
	prevRules := daeSourcesLegacyRulesCheck
	daeSourcesLegacyRulesCheck = func() bool { return true }
	defer func() { daeSourcesLegacyRulesCheck = prevRules }()
	if _, err := handleDAESourceOp(request{DAESourceOp: "save_routing", DAERoutingBody: "fallback: proxy"}); err == nil {
		t.Fatal("expected legacy rules script guard to reject save_routing")
	}
	roResp, err := buildDAESourcesResponse("")
	if err != nil || roResp.RoutingEditable || !roResp.LegacyRulesScript {
		t.Fatalf("expected read-only routing response when legacyRules=true: %+v err=%v", roResp, err)
	}
}
