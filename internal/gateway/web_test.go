package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"linux-router-kit/internal/netstate"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLANAPI(t *testing.T) {
	token := strings.Repeat("a", 43)
	h := handler(token, "10.77.0.1:8443")
	for _, c := range []struct {
		host, key, origin string
		want              int
	}{
		{"10.77.0.1:8443", "", "", 401},
		{"10.77.0.1:8443", token, "https://foreign.invalid", 403},
		{"foreign.invalid", token, "", 403},
		{"10.77.0.1:8443", token, "", 409},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://"+c.host+"/api", strings.NewReader(`{"action":"invalid"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+c.key)
		r.Header.Set("Origin", c.origin)
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Fatal(w.Code)
		}
	}
}

func TestWebUsernamePasswordDefaultAndForcedChange(t *testing.T) {
	dir := t.TempDir()
	auth := &webAuth{credFile: filepath.Join(dir, "credentials.json"), tokFile: filepath.Join(dir, "token")}
	h := handlerWithAuth(auth, "192.168.2.1:8443")
	call := func(body, key string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://192.168.2.1:8443/api", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if !auth.isDefault() {
		t.Fatal("expected default login enabled")
	}
	if code, _ := call(`{"action":"login","username":"admin","password":"wrong"}`, ""); code != 401 {
		t.Fatalf("wrong login=%d", code)
	}
	sid, mustChange, err := auth.login("admin", "admin")
	if err != nil || !mustChange || sid == "" {
		t.Fatalf("default login failed: %v %v", mustChange, err)
	}
	if code, _ := call(`{"action":"invalid"}`, sid); code != 403 {
		t.Fatalf("expected 403 before password change, got %d", code)
	}
	if code, _ := call(`{"action":"change_password","new_password":"admin"}`, sid); code != 400 {
		t.Fatalf("expected 400 keeping admin, got %d", code)
	}
	if code, _ := call(`{"action":"change_password","new_password":"myrouter123"}`, sid); code != 200 {
		t.Fatalf("expected 200 on password change, got %d", code)
	}
	if auth.isDefault() {
		t.Fatal("default login should now be false")
	}
	if code, _ := call(`{"action":"invalid"}`, sid); code != 409 {
		t.Fatalf("expected 409 after password change, got %d", code)
	}
	if _, _, err := auth.login("admin", "admin"); err == nil {
		t.Fatal("old default password should no longer work")
	}
	if _, mc, err := auth.login("admin", "myrouter123"); err != nil || mc {
		t.Fatalf("new password login failed: %v %v", mc, err)
	}
	// Logged-in password change without mustChange must require valid current_password.
	sid2, mc2, err := auth.login("admin", "myrouter123")
	if err != nil || mc2 {
		t.Fatalf("re-login failed: %v %v", mc2, err)
	}
	if code, _ := call(`{"action":"change_password","new_password":"anotherpass1"}`, sid2); code != 400 {
		t.Fatalf("expected 400 without current_password, got %d", code)
	}
	if code, _ := call(`{"action":"change_password","current_password":"wrongpw","new_password":"anotherpass1"}`, sid2); code != 400 {
		t.Fatalf("expected 400 with wrong current_password, got %d", code)
	}
	if code, _ := call(`{"action":"change_password","current_password":"myrouter123","new_password":"anotherpass1"}`, sid2); code != 200 {
		t.Fatalf("expected 200 with valid current_password, got %d", code)
	}
	if _, _, err := auth.login("admin", "anotherpass1"); err != nil {
		t.Fatalf("updated password login failed: %v", err)
	}
}

func TestWebSessionRevocationLogoutAndRateLimit(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	tokPath := filepath.Join(dir, "token")
	// Legacy token login skips default admin/admin; password change must verify token, enforce >= 8 chars, and deactivate token.
	tokVal := strings.Repeat("x", 44)
	if err := os.WriteFile(tokPath, []byte(tokVal+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	auth := &webAuth{
		credFile: filepath.Join(dir, "credentials.json"),
		tokFile:  tokPath,
		now:      func() time.Time { return now },
	}
	h := handlerWithAuth(auth, "192.168.2.1:8443")
	callFrom := func(remote, body, key string) (int, string, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://192.168.2.1:8443/api", strings.NewReader(body))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String(), w.Header().Get("Retry-After")
	}

	sid0, mc, err := auth.loginFrom("admin", tokVal, "192.168.2.10:5000")
	if err != nil || mc {
		t.Fatalf("legacy token login failed: mc=%v err=%v", mc, err)
	}
	if code, _, _ := callFrom("192.168.2.10:5000", `{"action":"change_password","current_password":"`+tokVal+`","new_password":"short77"}`, sid0); code != 400 {
		t.Fatalf("expected 400 for 7-char password, got %d", code)
	}
	if code, _, _ := callFrom("192.168.2.10:5000", `{"action":"change_password","current_password":"`+tokVal+`","new_password":"strongpass88"}`, sid0); code != 200 {
		t.Fatalf("expected 200 for 12-char password, got %d", code)
	}
	if _, err := os.Stat(tokPath); !os.IsNotExist(err) {
		t.Fatalf("expected legacy token file renamed after password change")
	}
	if _, err := os.Stat(tokPath + ".inactive"); err != nil {
		t.Fatalf("expected token.inactive after password change: %v", err)
	}

	// Open two concurrent sessions, verify logout only invalidates caller session.
	var loginRes struct {
		Session string `json:"session"`
	}
	code, body, _ := callFrom("192.168.2.10:5001", `{"action":"login","username":"admin","password":"strongpass88"}`, "")
	if code != 200 || json.Unmarshal([]byte(body), &loginRes) != nil || loginRes.Session == "" {
		t.Fatalf("sidA login failed: %d %s", code, body)
	}
	sidA := loginRes.Session
	code, body, _ = callFrom("192.168.2.10:5002", `{"action":"login","username":"admin","password":"strongpass88"}`, "")
	if code != 200 || json.Unmarshal([]byte(body), &loginRes) != nil || loginRes.Session == "" {
		t.Fatalf("sidB login failed: %d %s", code, body)
	}
	sidB := loginRes.Session

	if code, _, _ := callFrom("192.168.2.10:5001", `{"action":"logout"}`, sidA); code != 200 {
		t.Fatalf("logout failed: %d", code)
	}
	if code, _, _ := callFrom("192.168.2.10:5001", `{"action":"invalid"}`, sidA); code != 401 {
		t.Fatalf("logged-out session must return 401, got %d", code)
	}
	if code, _, _ := callFrom("192.168.2.10:5002", `{"action":"invalid"}`, sidB); code != 409 {
		t.Fatalf("other active session sidB should stay valid (409), got %d", code)
	}

	// Password change on sidB must revoke sid0 and keep only sidB.
	if code, _, _ := callFrom("192.168.2.10:5002", `{"action":"change_password","current_password":"strongpass88","new_password":"newerpass99"}`, sidB); code != 200 {
		t.Fatalf("second password change failed: %d", code)
	}
	if code, _, _ := callFrom("192.168.2.10:5000", `{"action":"invalid"}`, sid0); code != 401 {
		t.Fatalf("stale session sid0 must be revoked (401), got %d", code)
	}
	if code, _, _ := callFrom("192.168.2.10:5002", `{"action":"invalid"}`, sidB); code != 409 {
		t.Fatalf("caller session sidB must stay valid (409), got %d", code)
	}

	// Failed login throttling: 5 failures from one host lock out that host (429) without blocking another host.
	for i := 0; i < 4; i++ {
		if code, _, _ := callFrom("192.168.2.50:1111", `{"action":"login","username":"admin","password":"bad"}`, ""); code != 401 {
			t.Fatalf("attempt %d want 401, got %d", i+1, code)
		}
	}
	if code, _, ra := callFrom("192.168.2.50:2222", `{"action":"login","username":"admin","password":"bad"}`, ""); code != 429 || ra != "60" {
		t.Fatalf("5th bad login should lock with 429 Retry-After=60, got %d %q", code, ra)
	}
	// Even correct password is blocked during lockout.
	if code, _, _ := callFrom("192.168.2.50:3333", `{"action":"login","username":"admin","password":"newerpass99"}`, ""); code != 429 {
		t.Fatalf("correct password during lockout must return 429, got %d", code)
	}
	// Separate LAN client IP is unaffected.
	if code, _, _ := callFrom("192.168.2.51:1111", `{"action":"login","username":"admin","password":"newerpass99"}`, ""); code != 200 {
		t.Fatalf("separate IP should log in cleanly, got %d", code)
	}
	// Advancing clock past lockout allows login and clears failure state.
	now = now.Add(61 * time.Second)
	if code, _, _ := callFrom("192.168.2.50:4444", `{"action":"login","username":"admin","password":"newerpass99"}`, ""); code != 200 {
		t.Fatalf("expected unlock after cooldown, got %d", code)
	}
}

func TestWebParsersAndRedaction(t *testing.T) {
	if got := parseUptime("12345.67 999.00"); got != 12345 {
		t.Fatalf("uptime=%d", got)
	}
	if got := parseLoadavg("0.15 0.22 0.18 1/200 1234"); got != "0.15 0.22 0.18" {
		t.Fatalf("load=%q", got)
	}
	tot, avail := parseMeminfo("MemTotal:       12123456 kB\nMemFree:         1000000 kB\nMemAvailable:    8123456 kB\n")
	if tot != 12123456 || avail != 8123456 {
		t.Fatalf("mem=%d/%d", tot, avail)
	}
	leases := parseLeases("1797200000 aa:bb:cc:dd:ee:02 192.168.2.110 * *\n1797200100 02:00:00:00:00:03 192.168.2.3 mini 01:02\n", []router.StaticLease{
		{MAC: "02:00:00:00:00:03", IP: "192.168.2.3", Name: "mini"},
	})
	if len(leases) != 2 || leases[0].IP != "192.168.2.3" || !leases[0].Static || leases[0].Hostname != "mini" || leases[1].Static || leases[1].Hostname != "" {
		t.Fatalf("leases=%+v", leases)
	}
	props := parseSystemctlProps("UnitFileState=enabled\nActiveState=active\nLastTriggerUSec=Sun 2026-12-13\n")
	if props["UnitFileState"] != "enabled" || props["ActiveState"] != "active" || props["LastTriggerUSec"] != "Sun 2026-12-13" {
		t.Fatalf("props=%+v", props)
	}
	redacted := redactSecrets("node vless://secret-uuid@1.2.3.4:443?pbk=xyz and https://sub.example.com/tok and Bearer abcdefg")
	if strings.Contains(redacted, "secret-uuid") || strings.Contains(redacted, "sub.example.com/tok") || strings.Contains(redacted, "abcdefg") {
		t.Fatalf("secret leaked: %s", redacted)
	}
}

func TestValidateDiagHostAndBadOps(t *testing.T) {
	for _, good := range []string{"223.5.5.5", "192.168.2.1", "accounts.google.com", "accounts.google.com."} {
		if _, err := validateDiagHost(good); err != nil {
			t.Fatalf("rejected %s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "-c", "8.8.8.8;id", "foo bar", "0.0.0.0", "224.0.0.1", "fe80::1", "bad..host"} {
		if _, err := validateDiagHost(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := api(request{Action: "diag", DiagMode: "rm", DiagHost: "8.8.8.8"}); err == nil {
		t.Fatal("accepted bad diag_mode")
	}
	if _, err := api(request{Action: "diag", DiagMode: "ping", DiagHost: "8.8.8.8;id"}); err == nil {
		t.Fatal("accepted bad diag_host")
	}
	if _, err := api(request{Action: "addon_op", AddonAction: "reboot"}); err == nil {
		t.Fatal("accepted bad addon_action")
	}
	if _, err := api(request{Action: "tailscale_op", TSAction: "bad"}); err == nil {
		t.Fatal("accepted bad ts_action")
	}
	if _, err := api(request{Action: "pppoe_op", PPPoEAction: "bad"}); err == nil {
		t.Fatal("accepted bad pppoe_action")
	}
	if _, err := api(request{Action: "ssh_op", SSHAction: "bad"}); err == nil {
		t.Fatal("accepted bad ssh_action")
	}
	if _, err := api(request{Action: "mitm_op", MITMAction: "bad"}); err == nil {
		t.Fatal("accepted bad mitm_action")
	}
}

func TestPort80DirectHTTPAndHostValidation(t *testing.T) {
	token := strings.Repeat("b", 43)
	h := handlerWithAuth(&webAuth{static: token}, webAllowedHosts("192.168.2.1")...)
	for _, host := range []string{"192.168.2.1", "192.168.2.1:80"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://"+host+"/", nil)
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("GET http://%s/ want 200 direct HTTP, got %d", host, w.Code)
		}
	}
	wBad := httptest.NewRecorder()
	rBad := httptest.NewRequest("GET", "http://evil.invalid/", nil)
	h.ServeHTTP(wBad, rBad)
	if wBad.Code != 403 {
		t.Fatalf("foreign host want 403, got %d", wBad.Code)
	}

	for _, tc := range []struct {
		scheme, host, origin string
		want                 int
	}{
		{"http", "192.168.2.1", "http://192.168.2.1", 409},
		{"http", "192.168.2.1:80", "http://192.168.2.1:80", 409},
		{"http", "192.168.2.1", "https://192.168.2.1", 403},
		{"https", "192.168.2.1", "https://192.168.2.1", 409},
		{"https", "192.168.2.1:443", "https://192.168.2.1:443", 409},
		{"https", "192.168.2.1:8443", "https://192.168.2.1:8443", 409},
		{"https", "192.168.2.1", "http://192.168.2.1", 403},
		{"https", "192.168.2.1", "https://192.168.2.1:8443", 403},
		{"https", "foreign.invalid", "", 403},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", tc.scheme+"://"+tc.host+"/api", strings.NewReader(`{"action":"invalid"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("scheme=%q host=%q origin=%q want %d, got %d", tc.scheme, tc.host, tc.origin, tc.want, w.Code)
		}
	}
}

func TestEmbeddedWebConsoleAssetsAndCSP(t *testing.T) {
	h := handlerWithAuth(&webAuth{static: strings.Repeat("c", 43)}, "192.168.2.1:8443")

	// Allowed host GET /
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://192.168.2.1:8443/", nil)
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("GET / want 200, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET / Cache-Control want no-store, got %q", cc)
	}
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self'", "img-src 'self' data:", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP %q missing %q", csp, want)
		}
	}
	html := w.Body.String()
	// Ensure zero inline script bodies in index.html.
	inlineScriptRe := regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
	for _, m := range inlineScriptRe.FindAllStringSubmatch(html, -1) {
		if strings.TrimSpace(m[1]) != "" {
			t.Fatalf("found inline script body in index.html: %s", m[1])
		}
	}

	// Fetch every referenced /assets/* JS & CSS file and verify MIME + immutable caching.
	assetRe := regexp.MustCompile(`["'](/assets/[^"']+)["']`)
	matches := assetRe.FindAllStringSubmatch(html, -1)
	if len(matches) < 2 {
		t.Fatalf("expected JS and CSS /assets/ references in index.html, got %v", matches)
	}
	for _, m := range matches {
		assetPath := m[1]
		aw := httptest.NewRecorder()
		ar := httptest.NewRequest("GET", "https://192.168.2.1:8443"+assetPath, nil)
		h.ServeHTTP(aw, ar)
		if aw.Code != 200 {
			t.Fatalf("GET %s want 200, got %d", assetPath, aw.Code)
		}
		if cc := aw.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
			t.Fatalf("asset %s want immutable cache header, got %q", assetPath, cc)
		}
		ct := aw.Header().Get("Content-Type")
		if strings.HasSuffix(assetPath, ".js") && !strings.Contains(ct, "javascript") {
			t.Fatalf("asset %s unexpected Content-Type %q", assetPath, ct)
		}
		if strings.HasSuffix(assetPath, ".css") && !strings.Contains(ct, "text/css") {
			t.Fatalf("asset %s unexpected Content-Type %q", assetPath, ct)
		}
	}

	// Foreign Host rejected on / and /assets/*
	for _, p := range []string{"/", matches[0][1]} {
		fw := httptest.NewRecorder()
		fr := httptest.NewRequest("GET", "https://foreign.invalid"+p, nil)
		h.ServeHTTP(fw, fr)
		if fw.Code != 403 {
			t.Fatalf("foreign host GET %s want 403, got %d", p, fw.Code)
		}
	}

	// SPA route allowlist returns index.html with strict CSP; unknown route returns 404.
	for _, route := range []string{"/login", "/overview", "/traffic"} {
		rw := httptest.NewRecorder()
		rr := httptest.NewRequest("GET", "https://192.168.2.1:8443"+route, nil)
		h.ServeHTTP(rw, rr)
		if rw.Code != 200 {
			t.Fatalf("GET %s want 200, got %d", route, rw.Code)
		}
		if ct := rw.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s unexpected Content-Type: %q", route, ct)
		}
		if !strings.Contains(rw.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("GET %s missing strict CSP", route)
		}
	}
	uw := httptest.NewRecorder()
	ur := httptest.NewRequest("GET", "https://192.168.2.1:8443/not-a-route", nil)
	h.ServeHTTP(uw, ur)
	if uw.Code != 404 {
		t.Fatalf("GET /not-a-route want 404, got %d", uw.Code)
	}

	// Path traversal blocked
	for _, bad := range []string{"/assets/../index.html", "/../web.go", "/assets/../../go.mod"} {
		tw := httptest.NewRecorder()
		tr := httptest.NewRequest("GET", "https://192.168.2.1:8443"+bad, nil)
		h.ServeHTTP(tw, tr)
		if tw.Code != 404 {
			t.Fatalf("traversal GET %s want 404, got %d", bad, tw.Code)
		}
	}

	// Scan all embedded webdist files for forbidden external CDN URLs.
	forbidden := []string{"fonts.googleapis.com", "fonts.gstatic.com", "cdn.jsdelivr.net", "unpkg.com", "rsms.me", "cdnjs.cloudflare.com"}
	err := fs.WalkDir(webDist, "webdist", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(webDist, p)
		if err != nil {
			return err
		}
		txt := string(raw)
		for _, bad := range forbidden {
			if strings.Contains(txt, bad) {
				t.Fatalf("embedded asset %s contains forbidden external CDN reference %q", p, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk webDist: %v", err)
	}
}

func TestParsePreroutingCounters(t *testing.T) {
	raw := `table inet lrk {
	chain prerouting_nat {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "eth0" tcp dport 8088 counter packets 1428 bytes 1843200 dnat ip to 192.168.2.17:8080
		iifname "eth0" udp dport 9099 counter packets 5 bytes 320 dnat ip to 192.168.2.17:9999
	}
}`
	got := parsePreroutingCounters(raw)
	if got["tcp:8088"] != [2]uint64{1428, 1843200} || got["udp:9099"] != [2]uint64{5, 320} {
		t.Fatalf("unexpected prerouting counters: %+v", got)
	}
}

func TestTrafficParsersAndClientMerge(t *testing.T) {
	ifaces := parseProcNetDev(`Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 2 0 0 0 0 0 0 100 2 0 0 0 0 0 0
enp1s0: 919013278 807275 0 14 0 0 0 563 510745218 574885 0 0 0 0 0 0
br-lan: 17008746 100935 0 0 0 0 0 2397 449308907 99479 0 2 0 0 0 0
`)
	if len(ifaces) != 2 || ifaces[0].Name != "enp1s0" || ifaces[0].RxBytes != 919013278 || ifaces[1].TxBytes != 449308907 {
		t.Fatalf("ifaces=%+v", ifaces)
	}
	neigh := parseIPNeigh(`[{"dst":"192.168.2.5","lladdr":"02:00:00:00:00:05","state":["REACHABLE"]},{"dst":"fe80::1","state":["STALE"]}]`)
	if len(neigh) != 1 || neigh[0].IP != "192.168.2.5" || neigh[0].MAC != "02:00:00:00:00:05" || neigh[0].State != "REACHABLE" {
		t.Fatalf("neigh=%+v", neigh)
	}
	up := parseNFTSetCounters(`{"nftables":[{"set":{"name":"client_up","elem":[{"elem":{"val":"192.168.2.5","counter":{"packets":7,"bytes":417}}}]}}]}`)
	down := parseNFTSetCounters(`{"nftables":[{"set":{"name":"client_down","elem":[{"elem":{"val":"192.168.2.5","counter":{"packets":9,"bytes":8192}}}]}}]}`)
	if up["192.168.2.5"] != [2]uint64{7, 417} || down["192.168.2.5"] != [2]uint64{9, 8192} {
		t.Fatalf("nft=%v %v", up, down)
	}
	daily := parseDAEStats("Last saved 2026-12-13T23:59:05+08:00\nDATE (UTC+08:00)  UPLOAD (GB)  DOWNLOAD (GB)  TOTAL (GB)\n2026-12-12  5.112  14.160  19.272\n2026-12-13  1.213  8.660  9.873\n")
	if daily.LastSaved != "2026-12-13T23:59:05+08:00" || len(daily.Rows) != 2 || daily.Rows[0].Date != "2026-12-13" || daily.Rows[0].TotalGB != "9.873" {
		t.Fatalf("daily=%+v", daily)
	}
	clients := mergeClients(
		[]router.StaticLease{{MAC: "02:00:00:00:00:03", IP: "192.168.2.3", Name: "mini"}},
		[]leaseEntry{{IP: "192.168.2.5", MAC: "02:00:00:00:00:05", Hostname: "desktop-pc", Expiry: 1797216198}},
		[]neighEntry{{IP: "192.168.2.5", MAC: "02:00:00:00:00:05", State: "REACHABLE"}, {IP: "192.168.2.66", MAC: "aa:bb:cc:dd:ee:66", State: "STALE"}},
		up, down,
	)
	if len(clients) != 3 || clients[0].IP != "192.168.2.5" || clients[0].RxBytes != 8192 || clients[0].TxBytes != 417 || clients[0].Source != "dhcp" || clients[0].NeighState != "REACHABLE" {
		t.Fatalf("clients=%+v", clients)
	}
	if clients[1].IP != "192.168.2.3" || clients[1].Source != "static" || clients[2].IP != "192.168.2.66" || clients[2].Source != "arp" {
		t.Fatalf("clients tail=%+v", clients)
	}
}

func TestValidateDiagHostV6AndHandleDiagIPv6(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"2606:4700:4700::1111", "2606:4700:4700::1111"},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"fd12:3456:789a::1", "fd12:3456:789a::1"},
		{"ipv6.google.com", "ipv6.google.com"},
		{"ipv6.google.com.", "ipv6.google.com"},
	} {
		got, err := validateDiagHostV6(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("validateDiagHostV6(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{
		"",
		"-6",
		"-c",
		"::1",
		"::",
		"fe80::1",
		"fe80::1%eth0",
		"2001:db8::1%eth0",
		"2001:db8::1%;id",
		"ff02::1",
		"ff00::1",
		"::ffff:192.0.2.1",
		"8.8.8.8",
		"2001:db8::1;id",
		"foo bar",
		"bad..host",
		"-bad.host",
		"bad-.host",
	} {
		if got, err := validateDiagHostV6(bad); err == nil {
			t.Fatalf("validateDiagHostV6(%q) unexpectedly accepted: %q", bad, got)
		}
	}

	origRun := webRunTimeout
	origPlan := webPlanFn
	t.Cleanup(func() {
		webRunTimeout = origRun
		webPlanFn = origPlan
	})

	var lastName string
	var lastArgs []string
	webRunTimeout = func(_ time.Duration, _ string, name string, args ...string) (string, error) {
		lastName = name
		lastArgs = append([]string(nil), args...)
		return "ok-output", nil
	}
	webPlanFn = func() (Plan, string, error) {
		return Plan{}, "192.168.2.1", nil
	}

	res, err := handleDiag(request{Action: "diag", DiagMode: "ping6", DiagHost: "2606:4700:4700::1111"})
	if err != nil || res != "ok-output" {
		t.Fatalf("ping6 failed: res=%v err=%v", res, err)
	}
	wantPing6 := []string{"-6", "-n", "-c", "4", "-W", "2", "--", "2606:4700:4700::1111"}
	if lastName != "ping" || !reflect.DeepEqual(lastArgs, wantPing6) {
		t.Fatalf("ping6 cmd = %s %v, want ping %v", lastName, lastArgs, wantPing6)
	}

	for _, mode := range []string{"dig6", "dig_aaaa"} {
		res, err = handleDiag(request{Action: "diag", DiagMode: mode, DiagHost: "ipv6.google.com."})
		if err != nil || res != "ok-output" {
			t.Fatalf("%s failed: res=%v err=%v", mode, res, err)
		}
		wantDig6 := []string{"+time=3", "+tries=1", "@192.168.2.1", "-p", "53", "ipv6.google.com", "AAAA"}
		if lastName != "dig" || !reflect.DeepEqual(lastArgs, wantDig6) {
			t.Fatalf("%s cmd = %s %v, want dig %v", mode, lastName, lastArgs, wantDig6)
		}
	}

	if _, err := api(request{Action: "diag", DiagMode: "ping6", DiagHost: "fe80::1"}); err == nil {
		t.Fatal("ping6 accepted link-local address")
	}
	if _, err := api(request{Action: "diag", DiagMode: "dig6", DiagHost: "::1"}); err == nil {
		t.Fatal("dig6 accepted loopback address")
	}
}

func TestDHCP6CLogsAction(t *testing.T) {
	origRun := webRunTimeout
	t.Cleanup(func() { webRunTimeout = origRun })

	var gotName string
	var gotArgs []string
	webRunTimeout = func(_ time.Duration, _ string, name string, args ...string) (string, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return "2026-12-21T10:00:00Z dhcpcd: delegated prefix 2001:db8:2::/60 Bearer secret-tok", nil
	}

	res, err := api(request{Action: "dhcp6c_logs"})
	if err != nil {
		t.Fatalf("dhcp6c_logs error: %v", err)
	}
	wantArgs := []string{"--no-pager", "-o", "short-iso", "-n", "120", "-u", dhcp6cService}
	if gotName != "journalctl" || !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("journalctl cmd = %s %v, want journalctl %v", gotName, gotArgs, wantArgs)
	}
	m, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("expected map response, got %T", res)
	}
	logs, _ := m["logs"].(string)
	if !strings.Contains(logs, "delegated prefix 2001:db8:2::/60") || strings.Contains(logs, "secret-tok") {
		t.Fatalf("unexpected dhcp6c logs payload: %q", logs)
	}
}

func TestStatusPayloadIncludesIPv6Fields(t *testing.T) {
	origPlan := webPlanFn
	origText := webTextFile
	origReader := newNetstateReader
	origSampler := currentWebSampler()
	origStatePath := ipv6StatePath
	origDHCP6CActive := dhcp6cActive
	origAddrs := dhcp6cIfaceIPv6Addrs
	origPrefixes := dhcp6cIfaceIPv6Prefix
	origTSInstalled := tsInstalled
	t.Cleanup(func() {
		webPlanFn = origPlan
		webTextFile = origText
		newNetstateReader = origReader
		setWebSampler(origSampler)
		ipv6StatePath = origStatePath
		dhcp6cActive = origDHCP6CActive
		dhcp6cIfaceIPv6Addrs = origAddrs
		dhcp6cIfaceIPv6Prefix = origPrefixes
		tsInstalled = origTSInstalled
	})

	setWebSampler(nil)
	tsInstalled = func() bool { return false }
	dhcp6cActive = func(string) bool { return true }
	dhcp6cIfaceIPv6Addrs = func(string) []string { return nil }
	dhcp6cIfaceIPv6Prefix = func(string) []string { return []string{"2001:db8:2::/64"} }

	dir := t.TempDir()
	ipv6StatePath = filepath.Join(dir, "ipv6-state.json")
	if err := saveIPv6RuntimeState(ipv6RuntimeState{
		Interface:      "eth0",
		WANAddresses:   []string{"2001:db8:1::2/128"},
		WANGateway:     "fe80::1",
		WANDNS:         []string{"2606:4700:4700::1111"},
		PDPrefix:       "2001:db8:2::/60",
		PDLength:       60,
		PDPreferredLft: 3600,
		PDValidLft:     7200,
		LANPrefixes:    []string{"2001:db8:2::/64"},
		LastEvent:      "DELEGATED6",
	}); err != nil {
		t.Fatal(err)
	}

	plan := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				Management:  []router.Service{{Protocol: "tcp", Port: 8443}},
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:        true,
				AllowWANDirect: true,
			},
		},
	}
	webPlanFn = func() (Plan, string, error) {
		return plan, "192.168.2.1", nil
	}
	webTextFile = func(p string) string {
		switch p {
		case "/proc/sys/net/ipv4/ip_forward":
			return "1"
		case "/proc/sys/net/ipv6/conf/all/forwarding":
			return "1"
		default:
			return ""
		}
	}
	snap := netstate.Snapshot{
		Timestamp: time.Now(),
		Links: []netstate.LinkState{
			{Name: "eth0", OperState: "UP", Up: true, Addresses: []string{"192.168.1.2/24", "2001:db8:1::2/128"}},
			{Name: "eth1", OperState: "UP", Up: true, Addresses: []string{"192.168.2.1/24", "2001:db8:2::1/64"}},
		},
		Routes: []netstate.RouteState{
			{Family: 4, Dst: "0.0.0.0/0", Gateway: "192.168.1.1", Dev: "eth0", IsDefault: true},
			{Family: 6, Dst: "::/0", Gateway: "fe80::1", Dev: "eth0", Protocol: "ra", IsDefault: true},
			{Family: 6, Dst: "2001:db8:2::/64", Dev: "eth1", Protocol: "kernel"},
		},
		Neighbors: []netstate.NeighborState{
			{Family: 4, IP: "192.168.2.50", MAC: "aa:bb:cc:dd:ee:50", Dev: "eth1", State: "REACHABLE"},
			{Family: 6, IP: "2001:db8:2::beef:1", MAC: "aa:bb:cc:dd:ee:50", Dev: "eth1", State: "REACHABLE"},
			{Family: 6, IP: "ff02::16", MAC: "33:33:00:00:00:16", Dev: "eth1", State: "NOARP"},
		},
	}
	newNetstateReader = func() netstate.Reader { return stubNetstateReader{snap: snap} }

	res, err := api(request{Action: "status"})
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	var decoded struct {
		Forwarding    bool                `json:"forwarding"`
		Forwarding6   bool                `json:"forwarding6"`
		RoutesLive    string              `json:"routes_live"`
		Routes6Live   string              `json:"routes6_live"`
		IPv6          ipv6Status          `json:"ipv6"`
		IPv6Neighbors []ipv6NeighborEntry `json:"ipv6_neighbors"`
		Tailscale     tailscaleStatus     `json:"tailscale"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !decoded.Forwarding || !decoded.Forwarding6 {
		t.Fatalf("expected forwarding=true forwarding6=true, got %v / %v", decoded.Forwarding, decoded.Forwarding6)
	}
	if !strings.Contains(decoded.RoutesLive, "192.168.1.1") || strings.Contains(decoded.RoutesLive, "fe80::1") {
		t.Fatalf("unexpected routes_live: %q", decoded.RoutesLive)
	}
	if !strings.Contains(decoded.Routes6Live, "default via fe80::1 dev eth0") || !strings.Contains(decoded.Routes6Live, "2001:db8:2::/64 dev eth1") {
		t.Fatalf("unexpected routes6_live: %q", decoded.Routes6Live)
	}
	if !decoded.IPv6.Enabled || decoded.IPv6.PDPrefix != "2001:db8:2::/60" || !decoded.IPv6.DHCP6CActive {
		t.Fatalf("unexpected ipv6 status: %+v", decoded.IPv6)
	}
	if len(decoded.IPv6Neighbors) != 1 || decoded.IPv6Neighbors[0].IP != "2001:db8:2::beef:1" || decoded.IPv6Neighbors[0].Suffix != "::beef:1" || !decoded.IPv6Neighbors[0].IsGlobal {
		t.Fatalf("unexpected ipv6_neighbors: %+v", decoded.IPv6Neighbors)
	}
	if !decoded.Tailscale.UDP41641Open || !decoded.Tailscale.DualStackDirect {
		t.Fatalf("unexpected tailscale dual_stack_direct: %+v", decoded.Tailscale)
	}
}

func writeTestCert(t *testing.T, path string, notBefore, notAfter time.Time, ips []net.IP) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Router Kit Test"},
		IPAddresses:  ips,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReadWebCertStatus(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	t.Run("missing", func(t *testing.T) {
		got := readWebCertStatus(filepath.Join(dir, "missing.crt"))
		if present, _ := got["present"].(bool); present {
			t.Fatalf("expected present=false, got %+v", got)
		}
	})

	t.Run("invalid-pem", func(t *testing.T) {
		p := filepath.Join(dir, "bad.crt")
		if err := os.WriteFile(p, []byte("not-a-cert"), 0600); err != nil {
			t.Fatal(err)
		}
		got := readWebCertStatus(p)
		if present, _ := got["present"].(bool); present {
			t.Fatalf("expected present=false for invalid PEM, got %+v", got)
		}
	})

	t.Run("valid", func(t *testing.T) {
		p := filepath.Join(dir, "valid.crt")
		writeTestCert(t, p, now.Add(-time.Hour), now.AddDate(1, 0, 0), []net.IP{net.ParseIP("192.168.2.1"), net.ParseIP("fd12:3456:789a::1")})
		got := readWebCertStatus(p)
		if present, _ := got["present"].(bool); !present {
			t.Fatalf("expected present=true, got %+v", got)
		}
		if expiring, _ := got["expiring_soon"].(bool); expiring {
			t.Fatalf("expected expiring_soon=false, got %+v", got)
		}
		if expired, _ := got["expired"].(bool); expired {
			t.Fatalf("expected expired=false, got %+v", got)
		}
		days, _ := got["days_remaining"].(int)
		if days < 300 {
			t.Fatalf("expected >=300 days remaining, got %+v", got)
		}
		sans, _ := got["san_ips"].([]string)
		if !reflect.DeepEqual(sans, []string{"192.168.2.1", "fd12:3456:789a::1"}) {
			t.Fatalf("unexpected san_ips: %+v", got["san_ips"])
		}
	})

	t.Run("expiring-soon", func(t *testing.T) {
		p := filepath.Join(dir, "soon.crt")
		writeTestCert(t, p, now.Add(-time.Hour), now.Add(10*24*time.Hour), []net.IP{net.ParseIP("192.168.2.1")})
		got := readWebCertStatus(p)
		if expiring, _ := got["expiring_soon"].(bool); !expiring {
			t.Fatalf("expected expiring_soon=true, got %+v", got)
		}
		if expired, _ := got["expired"].(bool); expired {
			t.Fatalf("expected expired=false, got %+v", got)
		}
	})

	t.Run("expired", func(t *testing.T) {
		p := filepath.Join(dir, "expired.crt")
		writeTestCert(t, p, now.Add(-48*time.Hour), now.Add(-2*time.Hour), []net.IP{net.ParseIP("192.168.2.1")})
		got := readWebCertStatus(p)
		if expired, _ := got["expired"].(bool); !expired {
			t.Fatalf("expected expired=true, got %+v", got)
		}
		if expiring, _ := got["expiring_soon"].(bool); !expiring {
			t.Fatalf("expected expiring_soon=true for expired cert, got %+v", got)
		}
	})
}

func TestBuildWebCertSANs(t *testing.T) {
	origAddrs := interfaceAddrsByName
	origTS := webReadTailscaleStatus
	t.Cleanup(func() {
		interfaceAddrsByName = origAddrs
		webReadTailscaleStatus = origTS
	})

	interfaceAddrsByName = func(name string) ([]net.Addr, error) {
		if name != "eth1" {
			return nil, errors.New("unexpected iface")
		}
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.2.1"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8:2::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("2001:db8:2::99"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fd12:3456:789a::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	webReadTailscaleStatus = func(Plan) tailscaleStatus {
		return tailscaleStatus{
			TailscaleIPs: []string{"100.64.1.2", "fd7a:115c:a1e0::1", "fe80::2", "not-an-ip", "192.168.2.1"},
		}
	}

	p := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:          []string{"eth1"},
				AddressCIDR:         "192.168.2.1/24",
				Management:          []router.Service{{Protocol: "tcp", Port: 8443}},
				TailscaleManagement: true,
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN: router.IPv6LAN{
					Mode:         "slaac",
					StaticPrefix: "2001:db8:2::/64",
					ULAEnabled:   true,
					ULAPrefix:    "fd12:3456:789a::/64",
				},
			},
		},
	}

	got := buildWebCertSANs(p)
	strs := make([]string, len(got))
	for i, ip := range got {
		strs[i] = ip.String()
	}
	want := []string{
		"192.168.2.1",
		"2001:db8:2::1",
		"fd12:3456:789a::1",
		"2001:db8:2::99",
		"100.64.1.2",
		"fd7a:115c:a1e0::1",
	}
	if !reflect.DeepEqual(strs, want) {
		t.Fatalf("buildWebCertSANs got %v, want %v", strs, want)
	}

	// Counterexample: when TailscaleManagement is false, Tailscale IPs must NOT be added.
	p.Config.LAN.TailscaleManagement = false
	gotNoTS := buildWebCertSANs(p)
	for _, ip := range gotNoTS {
		if ip.String() == "100.64.1.2" || ip.String() == "fd7a:115c:a1e0::1" {
			t.Fatalf("unexpected tailscale SAN %s when TailscaleManagement=false", ip)
		}
	}
}

func TestStatusPayloadIncludesPendingCertAndVersion(t *testing.T) {
	origPlan := webPlanFn
	origText := webTextFile
	origReader := newNetstateReader
	origSampler := currentWebSampler()
	origStore := store
	origCertPath := webCertPath
	origTSInstalled := tsInstalled
	origVer, origCommit := BuildVersion, BuildCommit
	t.Cleanup(func() {
		webPlanFn = origPlan
		webTextFile = origText
		newNetstateReader = origReader
		setWebSampler(origSampler)
		store = origStore
		webCertPath = origCertPath
		tsInstalled = origTSInstalled
		BuildVersion, BuildCommit = origVer, origCommit
	})

	setWebSampler(nil)
	tsInstalled = func() bool { return false }
	BuildVersion = "2.0.0-test"
	BuildCommit = "deadbeef"

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	store = nettxn.Store{Netplan: filepath.Join(dir, "netplan"), State: stateDir}
	webCertPath = filepath.Join(dir, "lan.crt")
	writeTestCert(t, webCertPath, time.Now().Add(-time.Hour), time.Now().Add(15*24*time.Hour), []net.IP{net.ParseIP("192.168.2.1")})

	plan := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				Management:  []router.Service{{Protocol: "tcp", Port: 8443}},
			},
		},
	}
	webPlanFn = func() (Plan, string, error) { return plan, "192.168.2.1", nil }
	webTextFile = func(string) string { return "" }
	newNetstateReader = func() netstate.Reader { return stubNetstateReader{snap: netstate.Snapshot{Timestamp: time.Now()}} }

	// No pending transaction yet.
	res, err := api(request{Action: "status"})
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	m := res.(map[string]any)
	if m["pending"] != nil {
		t.Fatalf("expected pending=nil, got %+v", m["pending"])
	}
	certMap, ok := m["tls_cert"].(map[string]any)
	if !ok || certMap["present"] != true || certMap["expiring_soon"] != true {
		t.Fatalf("unexpected tls_cert: %+v", m["tls_cert"])
	}
	verMap, ok := m["version"].(map[string]string)
	if !ok || verMap["version"] != "2.0.0-test" || verMap["commit"] != "deadbeef" {
		t.Fatalf("unexpected version: %+v", m["version"])
	}

	// Write a synthetic active pending journal.
	dl := time.Now().Add(95 * time.Second).UTC().Truncate(time.Second)
	snap := nettxn.Snapshot{nettxn.Managed: {Data: []byte("v1"), Mode: 0600}}
	jdata, err := json.Marshal(map[string]any{
		"Original": snap,
		"Current":  snap,
		"Pending": map[string]any{
			"ID":       "tok-abc",
			"Deadline": dl,
			"Before":   snap,
			"After":    snap,
			"Stopped":  false,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "journal.json"), jdata, 0600); err != nil {
		t.Fatal(err)
	}
	res, err = api(request{Action: "status"})
	if err != nil {
		t.Fatalf("status with pending error: %v", err)
	}
	pend, ok := res.(map[string]any)["pending"].(map[string]any)
	if !ok || pend["active"] != true || pend["token"] != "tok-abc" || pend["deadline_unix"] != dl.Unix() {
		t.Fatalf("unexpected pending payload: %+v", res.(map[string]any)["pending"])
	}
	rem, ok := pend["remaining_seconds"].(int64)
	if !ok || rem < 90 || rem > 96 {
		t.Fatalf("unexpected remaining_seconds: %+v", pend["remaining_seconds"])
	}
	if pend["stopped"] != false {
		t.Fatalf("expected stopped=false, got %+v", pend["stopped"])
	}
}

func TestPPPoEPreviewNoPersistenceAndApplyRollback(t *testing.T) {
	origPlan := webPlanFn
	origSecret := pppoeSecretFile
	origStore := store
	origPrepare := webPrepareFn
	origPrepareNoSecret := webPrepareNoSecretFn
	origCheck := webCheckFn
	origCheckNoSecret := webCheckNoSecretFn
	origWriteManaged := webWriteManagedStateFn
	t.Cleanup(func() {
		webPlanFn = origPlan
		pppoeSecretFile = origSecret
		store = origStore
		webPrepareFn = origPrepare
		webPrepareNoSecretFn = origPrepareNoSecret
		webCheckFn = origCheck
		webCheckNoSecretFn = origCheckNoSecret
		webWriteManagedStateFn = origWriteManaged
	})

	dir := t.TempDir()
	netplanDir := filepath.Join(dir, "netplan")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(netplanDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	store = nettxn.Store{Netplan: netplanDir, State: stateDir}
	pppoeSecretFile = filepath.Join(dir, "etc", "pppoe.secret")

	curPlan := Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				Management:  []router.Service{{Protocol: "tcp", Port: 8443}},
			},
		},
	}
	nextPlan := curPlan
	nextPlan.Config.WAN = router.WAN{
		Interface: "eth0",
		Mode:      "pppoe",
		PPPoE:     &router.PPPoEConfig{Username: "user@isp", MTU: 1492},
	}
	webPlanFn = func() (Plan, string, error) { return curPlan, "192.168.2.1", nil }

	fakeBefore := nettxn.Snapshot{"50-cloud-init.yaml": {Data: []byte("before"), Mode: 0600}}
	fakeAfter := nettxn.Snapshot{nettxn.Managed: {Data: []byte("after-no-secret"), Mode: 0600}}
	fakePreview := Preview{Digest: "digest-123", Source: "50-cloud-init.yaml", Before: fakeBefore, After: fakeAfter, Plan: nextPlan}

	webPrepareFn = func(p Plan) (Preview, error) {
		if p.Config.WAN.Mode == "pppoe" {
			if _, err := readPPPoESecret(); err != nil {
				return Preview{}, err
			}
		}
		return fakePreview, nil
	}
	webPrepareNoSecretFn = func(p Plan) (Preview, error) {
		if _, err := os.Stat(pppoeSecretFile); !os.IsNotExist(err) {
			t.Fatalf("secret file must not exist during preview")
		}
		return fakePreview, nil
	}
	webCheckFn = func(runtime, nettxn.Snapshot) error { return nil }
	webCheckNoSecretFn = func(Preview) error { return nil }
	webWriteManagedStateFn = func(string, string) error { return nil }

	fixtureVal := func(tag string) string { return "synthetic-" + tag + "-value" }

	// (a) Preview with unsaved pppoe_password must NOT write any secret file to disk.
	res, err := webChange(request{Action: "preview", Plan: nextPlan, PPPoEPassword: fixtureVal("preview")})
	if err != nil {
		t.Fatalf("preview with unsaved pppoe_password failed: %v", err)
	}
	if _, statErr := os.Stat(pppoeSecretFile); !os.IsNotExist(statErr) {
		t.Fatalf("preview must not create secret file, stat err=%v", statErr)
	}
	if res.(map[string]any)["digest"] != "digest-123" {
		t.Fatalf("unexpected preview digest: %+v", res)
	}

	// Counterexample: preview with control character password must be rejected without writing files.
	if _, err := webChange(request{Action: "preview", Plan: nextPlan, PPPoEPassword: "bad\nvalue"}); err == nil {
		t.Fatal("expected invalid pppoe_password error on preview")
	}
	if _, statErr := os.Stat(pppoeSecretFile); !os.IsNotExist(statErr) {
		t.Fatalf("rejected preview must not create secret file, stat err=%v", statErr)
	}

	// (b1) Failed apply when no previous secret existed must leave secret file absent.
	if _, err := webChange(request{Action: "apply", Plan: nextPlan, Digest: "digest-123", PPPoEPassword: fixtureVal("new")}); err == nil {
		t.Fatal("expected store.Begin failure on empty netplan dir")
	}
	if _, statErr := os.Stat(pppoeSecretFile); !os.IsNotExist(statErr) {
		t.Fatalf("failed apply must remove newly written secret file, stat err=%v", statErr)
	}

	// (b2) Failed apply when previous secret existed must restore exact previous bytes & mode.
	if err := os.MkdirAll(filepath.Dir(pppoeSecretFile), 0700); err != nil {
		t.Fatal(err)
	}
	origBytes := []byte(`{"password":"` + fixtureVal("old") + `"}` + "\n")
	if err := os.WriteFile(pppoeSecretFile, origBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := webChange(request{Action: "apply", Plan: nextPlan, Digest: "digest-123", PPPoEPassword: fixtureVal("replacement")}); err == nil {
		t.Fatal("expected store.Begin failure")
	}
	gotBytes, err := os.ReadFile(pppoeSecretFile)
	if err != nil {
		t.Fatalf("expected previous secret file restored, err=%v", err)
	}
	if string(gotBytes) != string(origBytes) {
		t.Fatalf("secret bytes not restored: got %q want %q", string(gotBytes), string(origBytes))
	}
	info, err := os.Stat(pppoeSecretFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secret file mode not preserved: %v %v", info, err)
	}

	// (b3) Failed apply on digest mismatch must also restore previous secret bytes.
	if _, err := webChange(request{Action: "apply", Plan: nextPlan, Digest: "wrong-digest", PPPoEPassword: fixtureVal("replacement")}); err == nil {
		t.Fatal("expected digest mismatch error")
	}
	gotBytes, err = os.ReadFile(pppoeSecretFile)
	if err != nil || string(gotBytes) != string(origBytes) {
		t.Fatalf("secret bytes not restored after digest mismatch: got %q err=%v", string(gotBytes), err)
	}
}
