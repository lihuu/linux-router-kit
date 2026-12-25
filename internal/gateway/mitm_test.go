package gateway

import (
	"fmt"
	"linux-router-kit/internal/router"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func tempMITMPaths(t *testing.T) mitmPaths {
	t.Helper()
	root := t.TempDir()
	return mitmPaths{
		configDir:  filepath.Join(root, "etc"),
		configFile: filepath.Join(root, "etc", "config.toml"),
		modulesDir: filepath.Join(root, "etc", "modules"),
		caDir:      filepath.Join(root, "var", "ca"),
		storeFile:  filepath.Join(root, "var", "persistent_store.json"),
		exampleDir: filepath.Join(root, "share", "examples"),
	}
}

func TestMITMConfigValidationAndTOMLRoundtrip(t *testing.T) {
	p := tempMITMPaths(t)
	cfg := mitmConfig{
		Listen:            "192.168.2.1:8888",
		AllowedClients:    []string{"192.168.2.10", "10.0.0.0/24", "192.168.2.10/32"},
		AllowedDomains:    []string{"API.Example.com", "sub.example.com"},
		AllowWildcardMITM: true,
		MaxBodyBytes:      1048576,
		JSTimeoutMS:       150,
	}
	norm, err := cfg.normalizeAndValidate(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(norm.AllowedClients) != 2 || norm.AllowedClients[0] != "192.168.2.10/32" || norm.AllowedClients[1] != "10.0.0.0/24" {
		t.Fatalf("unexpected clients: %+v", norm.AllowedClients)
	}
	if norm.AllowedDomains[0] != "api.example.com" {
		t.Fatalf("expected lowercase domain, got %+v", norm.AllowedDomains)
	}

	rendered := norm.renderTOML()
	parsed := parseMITMTOML(rendered, p)
	if parsed.Listen != norm.Listen || parsed.MaxBodyBytes != norm.MaxBodyBytes || parsed.JSTimeoutMS != norm.JSTimeoutMS || parsed.AllowWildcardMITM != norm.AllowWildcardMITM {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", parsed, norm)
	}
	if len(parsed.AllowedClients) != 2 || parsed.AllowedClients[0] != "192.168.2.10/32" {
		t.Fatalf("clients roundtrip mismatch: %+v", parsed.AllowedClients)
	}

	// Reject unspecified bind address, invalid client IP, out-of-range JS timeout.
	bad := norm
	bad.Listen = "0.0.0.0:8888"
	if _, err := bad.normalizeAndValidate(p); err == nil {
		t.Fatal("expected error for 0.0.0.0 bind")
	}
	bad = norm
	bad.AllowedClients = []string{"not-an-ip"}
	if _, err := bad.normalizeAndValidate(p); err == nil {
		t.Fatal("expected error for bad allowed_clients")
	}
	bad = norm
	bad.AllowedDomains = []string{"bad\"quote.com"}
	if _, err := bad.normalizeAndValidate(p); err == nil {
		t.Fatal("expected error for quote in domain")
	}
	bad = norm
	bad.JSTimeoutMS = 99999
	if _, err := bad.normalizeAndValidate(p); err == nil {
		t.Fatal("expected error for out-of-range js_timeout_ms")
	}
}

func TestMITMModuleValidationAndCRUD(t *testing.T) {
	p := tempMITMPaths(t)

	for _, bad := range []string{"", "../etc/passwd", "/tmp/a.sgmodule", "a.txt", "scripts/../bad.js", "scripts/bad.sh", "bad name.sgmodule"} {
		if _, err := validateMITMModuleName(bad); err == nil {
			t.Fatalf("expected invalid module name for %q", bad)
		}
	}
	for _, good := range []string{"demo.sgmodule", "adblock.plugin", "rules.conf", "scripts/clean-feed.js"} {
		if _, err := validateMITMModuleName(good); err != nil {
			t.Fatalf("expected valid module name for %q: %v", good, err)
		}
	}

	// Ensure importMITMExample works with fallback even when share/examples doesn't exist,
	// and validate module listing/reading/deleting.
	origLookup := componentLookPath
	origStat := componentStat
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	defer func() {
		componentLookPath = origLookup
		componentStat = origStat
	}()

	if err := importMITMExample(p); err != nil {
		t.Fatalf("importMITMExample: %v", err)
	}
	mods := listMITMModules(p)
	if len(mods) != 2 || mods[0].Name != "demo-adblock.sgmodule" || mods[1].Name != "scripts/clean-feed.js" {
		t.Fatalf("unexpected modules list: %+v", mods)
	}
	got, err := readMITMModule(p, "demo-adblock.sgmodule")
	if err != nil || !strings.Contains(got, "api.example.com") {
		t.Fatalf("readMITMModule failed: %v %q", err, got)
	}
	if err := deleteMITMModule(p, "demo-adblock.sgmodule"); err != nil {
		t.Fatalf("deleteMITMModule failed: %v", err)
	}
	mods = listMITMModules(p)
	if len(mods) != 1 {
		t.Fatalf("expected 1 module left after delete, got %+v", mods)
	}
}

func TestPatchCustomDAEConfigIdempotentAndCleanRemoval(t *testing.T) {
	orig := `global {
  lan_interface: br0
  # brace inside comment { should be ignored
}
node {
  main: 'socks5://10.0.0.1:1080'
}
dns {
  upstream {
    safe: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      fallback: safe
    }
  }
}
group {
  proxy {
    policy: min_moving_avg
  }
  filtered_group {
    filter: subtag(my_sub)
    policy: min_avg10
  }
}
routing {
  dip(127.0.0.1) -> direct
  fallback: proxy
}
`
	exp := &daeExportJSON{
		NodeName:        "mitm_local",
		NodeURL:         "socks5://127.0.0.1:8888",
		DNSRoutingLines: []string{"qname(full: ads.example.com) -> reject"},
		RoutingLines:    []string{"sip(192.168.2.10/32) && domain(full: api.example.com) -> mitm_local"},
	}

	patched1, err := patchCustomDAEConfig(orig, exp)
	if err != nil {
		t.Fatalf("patchCustomDAEConfig failed: %v", err)
	}
	for _, want := range []string{
		"mitm_local: 'socks5://127.0.0.1:8888'",
		"filter: name(mitm_local)",
		"filter: !name(mitm_local)",
		"qname(full: ads.example.com) -> reject",
		"sip(192.168.2.10/32) && domain(full: api.example.com) -> mitm_local",
	} {
		if !strings.Contains(patched1, want) {
			t.Fatalf("patched DAE missing %q:\n%s", want, patched1)
		}
	}
	// filtered_group already had a filter:, so it should not receive a duplicate filter: !name(mitm_local)
	if strings.Count(patched1, "filter: !name(mitm_local)") != 1 {
		t.Fatalf("expected exactly 1 group-filter injection, got:\n%s", patched1)
	}

	// Idempotent second patch
	patched2, err := patchCustomDAEConfig(patched1, exp)
	if err != nil {
		t.Fatalf("second patch failed: %v", err)
	}
	if patched2 != patched1 {
		t.Fatalf("expected idempotent patch:\n---1---\n%s\n---2---\n%s", patched1, patched2)
	}

	// Clean removal restores exact original
	restored, err := patchCustomDAEConfig(patched2, nil)
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	if restored != orig {
		t.Fatalf("expected exact original restored:\n---orig---\n%s\n---restored---\n%s", orig, restored)
	}
}

func TestBuiltinPolicyConfigWithMITM(t *testing.T) {
	pol := Policy{
		DirectDNS:    "223.5.5.5",
		ProtectedDNS: "1.1.1.1",
		Direct:       []string{"192.168.2.0/24"},
	}
	plain := pol.config("br0", "192.168.2.1", "socks5://10.0.0.1:1080")
	if strings.Contains(plain, "mitm_local") {
		t.Fatalf("plain config should not contain mitm_local:\n%s", plain)
	}
	exp := &daeExportJSON{
		NodeName:        "mitm_local",
		NodeURL:         "socks5://127.0.0.1:8888",
		DNSRoutingLines: []string{"qname(full: ads.example.com) -> reject"},
		RoutingLines:    []string{"sip(192.168.2.10/32) && domain(full: api.example.com) -> mitm_local"},
	}
	withMITM := pol.configWithMITM("br0", "192.168.2.1", "socks5://10.0.0.1:1080", exp)
	for _, want := range []string{
		"mitm_local: 'socks5://127.0.0.1:8888'",
		"filter: !name(mitm_local)",
		"filter: name(mitm_local)",
		"qname(full: ads.example.com) -> reject",
		"sip(192.168.2.10/32) && domain(full: api.example.com) -> mitm_local",
	} {
		if !strings.Contains(withMITM, want) {
			t.Fatalf("builtin configWithMITM missing %q:\n%s", want, withMITM)
		}
	}
}

func TestPlanCustomDAEBundleWithIncludeAndFailoverGroup(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(dir, "config.dae")
	routingPath := filepath.Join(rulesDir, "routing.dae")

	mainOrig := `global {
  lan_interface: br-lan
}
dns {
  routing {
    request {
      fallback: cn
    }
  }
}
node {
  xray_local: 'socks5://127.0.0.1:10808'
}
group {
  proxy_failover {
    primary: name('n1')
    fallback: name(xray_local)
    policy: failover
  }
}
include {
  rules.d/routing.dae
}
`
	routingOrig := `routing {
  dip(geoip:private) -> direct
  fallback: proxy_failover
}
`
	if err := os.WriteFile(mainPath, []byte(mainOrig), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(routingPath, []byte(routingOrig), 0640); err != nil {
		t.Fatal(err)
	}

	exp := &daeExportJSON{
		NodeName:        "mitm_local",
		NodeURL:         "socks5://127.0.0.1:8888",
		DNSRoutingLines: []string{"qname(full: ads.example.com) -> reject"},
		RoutingLines:    []string{"sip(192.168.2.10/32) && domain(full: api.example.com) -> mitm_local"},
	}

	origMap, changedMap, err := planCustomDAEBundlePatch(mainPath, exp)
	if err != nil {
		t.Fatalf("planCustomDAEBundlePatch failed: %v", err)
	}
	if len(origMap) != 2 || len(changedMap) != 2 {
		t.Fatalf("expected 2 changed files, got %d / %d", len(origMap), len(changedMap))
	}
	patchedMain := string(changedMap[mainPath].data)
	patchedRouting := string(changedMap[routingPath].data)
	if strings.Contains(patchedMain, "filter: !name(mitm_local)") {
		t.Fatalf("failover group with primary: should not get filter: !name(mitm_local):\n%s", patchedMain)
	}
	if !strings.Contains(patchedMain, "qname(full: ads.example.com) -> reject") || !strings.Contains(patchedMain, "mitm_local: 'socks5://127.0.0.1:8888'") {
		t.Fatalf("patched main missing mitm blocks:\n%s", patchedMain)
	}
	if !strings.Contains(patchedRouting, "sip(192.168.2.10/32) && domain(full: api.example.com) -> mitm_local") {
		t.Fatalf("patched routing missing mitm rule:\n%s", patchedRouting)
	}

	// Apply and then remove cleanly
	for p, pf := range changedMap {
		if err := writeFilePreserveMeta(p, pf.data, pf.meta); err != nil {
			t.Fatal(err)
		}
	}
	_, removedMap, err := planCustomDAEBundlePatch(mainPath, nil)
	if err != nil {
		t.Fatalf("remove patch failed: %v", err)
	}
	if string(removedMap[mainPath].data) != mainOrig {
		t.Fatalf("main not cleanly restored:\n%s", string(removedMap[mainPath].data))
	}
	if string(removedMap[routingPath].data) != routingOrig {
		t.Fatalf("routing not cleanly restored:\n%s", string(removedMap[routingPath].data))
	}
}

func TestMITMDeviceTrustToggleAndInspectLoopback(t *testing.T) {
	p := tempMITMPaths(t)
	origLookup := componentLookPath
	origStat := componentStat
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	defer func() {
		componentLookPath = origLookup
		componentStat = origStat
	}()

	// Default config sets inspect_listen to loopback and rejects non-loopback inspect_listen.
	bad := defaultMITMConfig(p)
	bad.InspectListen = "192.168.2.1:8889"
	if _, err := bad.normalizeAndValidate(p); err == nil {
		t.Fatal("expected error for non-loopback inspect_listen")
	}

	if err := toggleMITMDeviceTrust(p, "192.168.2.50", true); err != nil {
		t.Fatalf("trust_device failed: %v", err)
	}
	cfg := loadMITMConfig(p)
	if len(cfg.AllowedClients) != 2 || cfg.AllowedClients[0] != "127.0.0.1/32" || cfg.AllowedClients[1] != "192.168.2.50/32" {
		t.Fatalf("unexpected allowed_clients after trust: %+v", cfg.AllowedClients)
	}

	devs := buildMITMLANDevices(cfg, []leaseEntry{
		{IP: "192.168.2.50", MAC: "aa:bb:cc:dd:ee:01", Hostname: "iPhone"},
		{IP: "192.168.2.60", MAC: "aa:bb:cc:dd:ee:02", Hostname: "MacBook"},
	}, []router.StaticLease{
		{IP: "192.168.2.70", MAC: "aa:bb:cc:dd:ee:03", Name: "AppleTV"},
	})
	if len(devs) != 3 {
		t.Fatalf("expected 3 devices, got %d: %+v", len(devs), devs)
	}
	if devs[0].IP != "192.168.2.50" || !devs[0].Trusted {
		t.Fatalf("expected trusted iPhone first, got %+v", devs[0])
	}
	if devs[1].Trusted || devs[2].Trusted {
		t.Fatalf("expected MacBook and AppleTV untrusted: %+v", devs)
	}

	if err := toggleMITMDeviceTrust(p, "192.168.2.50", false); err != nil {
		t.Fatalf("untrust_device failed: %v", err)
	}
	cfg2 := loadMITMConfig(p)
	if len(cfg2.AllowedClients) != 1 || cfg2.AllowedClients[0] != "127.0.0.1/32" {
		t.Fatalf("expected only loopback after untrust, got %+v", cfg2.AllowedClients)
	}

	// Test callMITMInspect against loopback httptest server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/flows" {
			_, _ = w.Write([]byte(`[{"id":1,"url":"https://api.example.com/feed"}]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	cfg2.InspectListen = strings.TrimPrefix(ts.URL, "http://")
	res, err := callMITMInspect(cfg2, http.MethodGet, "/flows")
	if err != nil {
		t.Fatalf("callMITMInspect failed: %v", err)
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 1 {
		t.Fatalf("unexpected inspect result: %#v", res)
	}
}

func TestMITMRemoteModuleImportAndScriptFetch(t *testing.T) {
	p := tempMITMPaths(t)
	origLookup := componentLookPath
	origStat := componentStat
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	defer func() {
		componentLookPath = origLookup
		componentStat = origStat
	}()

	modBody := `#!name=Remote Demo
[Script]
demo = type=http-response,pattern=^https://api\.test\.com/a$,requires-body=1,script-path=https://cdn.example.com/scripts/demo-clean.js?v=2
[URL Rewrite]
^https://ads\.test\.com/qx$ url script-response-body https://cdn.example.com/qx-helper.js
`
	mockFetcher := func(rawURL string, maxBytes int64) ([]byte, error) {
		switch rawURL {
		case "https://example.com/sub/Remote%20Module.sgmodule":
			return []byte(modBody), nil
		case "https://cdn.example.com/scripts/demo-clean.js?v=2":
			return []byte("$done({});\n"), nil
		case "https://cdn.example.com/qx-helper.js":
			return []byte("$done({ body: '{}' });\n"), nil
		default:
			return nil, fmt.Errorf("unexpected url %s", rawURL)
		}
	}

	name, count, err := importMITMModuleFromURL(p, mockFetcher, "https://example.com/sub/Remote%20Module.sgmodule", "")
	if err != nil {
		t.Fatalf("importMITMModuleFromURL failed: %v", err)
	}
	if name != "Remote_Module.sgmodule" || count != 2 {
		t.Fatalf("unexpected import result name=%q count=%d", name, count)
	}
	if _, err := os.Stat(filepath.Join(p.modulesDir, "scripts", "demo-clean.js")); err != nil {
		t.Fatalf("expected demo-clean.js cached: %v", err)
	}
	if _, err := os.Stat(filepath.Join(p.modulesDir, "scripts", "qx-helper.js")); err != nil {
		t.Fatalf("expected qx-helper.js cached: %v", err)
	}

	// Non-HTTPS URLs rejected by production fetcher
	if _, err := fetchHTTPSBytes("http://example.com/test.sgmodule", 1024); err == nil {
		t.Fatal("expected error for plain http URL")
	}
	if _, err := fetchHTTPSBytes("https://127.0.0.1/test.sgmodule", 1024); err == nil {
		t.Fatal("expected error for loopback URL")
	}
}

func TestMITMConfigAndModulesReadableUnderStrictUMask(t *testing.T) {
	p := tempMITMPaths(t)
	origLookup := componentLookPath
	origStat := componentStat
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	defer func() {
		componentLookPath = origLookup
		componentStat = origStat
	}()

	oldMask := syscall.Umask(0027)
	defer syscall.Umask(oldMask)

	if _, err := saveMITMConfig(p, defaultMITMConfig(p)); err != nil {
		t.Fatalf("saveMITMConfig failed: %v", err)
	}
	if err := saveMITMModule(p, "test.sgmodule", "[MITM]\nhostname = example.com\n"); err != nil {
		t.Fatalf("saveMITMModule failed: %v", err)
	}
	for _, f := range []string{p.configFile, filepath.Join(p.modulesDir, "test.sgmodule")} {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if st.Mode().Perm() != 0644 {
			t.Fatalf("%s perm = %o, want 0644 even under umask 0027", f, st.Mode().Perm())
		}
	}
}

func TestMITMIPv6NDPDevicesAndTrustToggle(t *testing.T) {
	p := tempMITMPaths(t)
	cfg := defaultMITMConfig(p)
	cfg.AllowedClients = []string{"127.0.0.1/32", "::1/128"}
	if _, err := saveMITMConfig(p, cfg); err != nil {
		t.Fatalf("saveMITMConfig failed: %v", err)
	}

	// Trust an IPv6 ULA device and confirm both loopback entries are preserved.
	if err := toggleMITMDeviceTrust(p, "fd00::50", true); err != nil {
		t.Fatalf("trust IPv6 device failed: %v", err)
	}
	cfg = loadMITMConfig(p)
	if !slices.Contains(cfg.AllowedClients, "127.0.0.1/32") || !slices.Contains(cfg.AllowedClients, "::1/128") || !slices.Contains(cfg.AllowedClients, "fd00::50/128") {
		t.Fatalf("unexpected allowed_clients after IPv6 trust: %+v", cfg.AllowedClients)
	}

	leases := []leaseEntry{{IP: "192.168.2.50", MAC: "aa:bb:cc:dd:ee:01", Hostname: "iPhone"}}
	ndp := []neighEntry{
		{IP: "fd00::50", MAC: "AA:BB:CC:DD:EE:01", State: "REACHABLE"},
		{IP: "2001:db8::99", MAC: "aa:bb:cc:dd:ee:02", State: "STALE"},
		{IP: "fe80::1", MAC: "aa:bb:cc:dd:ee:03", State: "REACHABLE"}, // link-local skipped
	}
	devs := buildMITMLANDevicesWithNDP(cfg, leases, nil, ndp)
	var foundULA, foundGUA bool
	for _, d := range devs {
		if d.IP == "fe80::1" {
			t.Fatal("link-local IPv6 address must not appear in MITM LAN devices")
		}
		if d.IP == "fd00::50" {
			foundULA = true
			if !d.Trusted || d.Source != "ndp" || d.Hostname != "iPhone" {
				t.Fatalf("unexpected ULA NDP device: %+v", d)
			}
		}
		if d.IP == "2001:db8::99" {
			foundGUA = true
			if d.Trusted || d.Source != "ndp" {
				t.Fatalf("unexpected GUA NDP device: %+v", d)
			}
		}
	}
	if !foundULA || !foundGUA {
		t.Fatalf("missing expected IPv6 NDP devices: ula=%v gua=%v devs=%+v", foundULA, foundGUA, devs)
	}

	// Untrust IPv6 device cleanly while preserving ::1/128.
	if err := toggleMITMDeviceTrust(p, "fd00::50", false); err != nil {
		t.Fatalf("untrust IPv6 device failed: %v", err)
	}
	cfg = loadMITMConfig(p)
	if slices.Contains(cfg.AllowedClients, "fd00::50/128") || !slices.Contains(cfg.AllowedClients, "::1/128") {
		t.Fatalf("unexpected allowed_clients after IPv6 untrust: %+v", cfg.AllowedClients)
	}
}
