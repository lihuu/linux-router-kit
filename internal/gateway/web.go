package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/netstate"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
	"math"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed all:webdist
var webDist embed.FS

const webCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

var webAssetMIME = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "application/javascript; charset=utf-8",
	".mjs":   "application/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".json":  "application/json; charset=utf-8",
	".woff":  "font/woff",
	".woff2": "font/woff2",
}

var spaRoutes = map[string]bool{
	"/":           true,
	"/index.html": true,
	"/login":      true,
	"/password":   true,
	"/overview":   true,
	"/traffic":    true,
	"/wan":        true,
	"/dhcp":       true,
	"/routes":     true,
	"/forwards":   true,
	"/security":   true,
	"/dae":        true,
	"/mitm":       true,
	"/diag":       true,
}

func serveWebAsset(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" && r.Method != "HEAD" {
		return false
	}
	rawPath := r.URL.Path
	if strings.Contains(rawPath, "..") || strings.Contains(rawPath, "\\") {
		return false
	}
	var rel string
	cacheControl := "no-store"
	switch {
	case spaRoutes[rawPath]:
		rel = "index.html"
	case rawPath == "/favicon.svg":
		rel = "favicon.svg"
	case strings.HasPrefix(rawPath, "/assets/"):
		cleaned := strings.TrimPrefix(path.Clean(rawPath), "/")
		if !strings.HasPrefix(cleaned, "assets/") {
			return false
		}
		for _, seg := range strings.Split(cleaned, "/") {
			if seg == "" || strings.HasPrefix(seg, ".") {
				return false
			}
		}
		rel = cleaned
		cacheControl = "public, max-age=31536000, immutable"
	default:
		return false
	}
	sub, err := fs.Sub(webDist, "webdist")
	if err != nil {
		return false
	}
	f, err := sub.Open(rel)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return false
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return false
	}
	ext := strings.ToLower(path.Ext(rel))
	ct := webAssetMIME[ext]
	if ct == "" {
		ct = mime.TypeByExtension(ext)
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	if r.Method != "HEAD" {
		_, _ = w.Write(data)
	}
	return true
}

const webdir = "/etc/linux-router-kit/web"
const (
	webPort      = 8443
	webHTTPSPort = 443
	webHTTPPort  = 80
)
const webCredFile = webdir + "/credentials.json"
const pbkdf2Rounds = 100000
const (
	webMinPasswordLen    = 8
	webLoginMaxFailures  = 5
	webLoginFailWindow   = 5 * time.Minute
	webLoginLockDuration = 60 * time.Second
	webMaxFailClients    = 1024
)

type rateLimitError struct {
	retryAfter time.Duration
}

func (e rateLimitError) Error() string {
	secs := int(e.retryAfter.Round(time.Second).Seconds())
	if secs < 1 {
		secs = 1
	}
	return fmt.Sprintf("too many failed login attempts, retry in %ds", secs)
}

func clientHost(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr)); err == nil && host != "" {
		return host
	}
	if h := strings.TrimSpace(remoteAddr); h != "" {
		return h
	}
	return "unknown"
}

type webCreds struct {
	Username   string `json:"username"`
	Hash       string `json:"hash"`
	MustChange bool   `json:"must_change"`
}

func pbkdf2SHA256(password, salt []byte) []byte {
	prf := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
	u := prf(password, append(append([]byte(nil), salt...), 0, 0, 0, 1))
	out := append([]byte(nil), u...)
	for i := 1; i < pbkdf2Rounds; i++ {
		u = prf(password, u)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func hashPassword(pw string) (string, error) {
	if len(pw) < webMinPasswordLen || len(pw) > 128 {
		return "", fmt.Errorf("password must be %d-128 characters", webMinPasswordLen)
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(pw), salt[:])
	return "pbkdf2$" + hex.EncodeToString(salt[:]) + "$" + hex.EncodeToString(dk), nil
}

func verifyPasswordHash(stored, pw string) bool {
	parts := strings.Split(strings.TrimSpace(stored), "$")
	if len(parts) != 3 || parts[0] != "pbkdf2" {
		return false
	}
	salt, err1 := hex.DecodeString(parts[1])
	want, err2 := hex.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(salt) != 16 || len(want) != 32 {
		return false
	}
	got := pbkdf2SHA256([]byte(pw), salt)
	return subtle.ConstantTimeCompare(got, want) == 1
}

type webSession struct {
	mustChange bool
	expires    time.Time
}

type loginFailState struct {
	count       int
	firstFail   time.Time
	lockedUntil time.Time
}

type webAuth struct {
	mu       sync.RWMutex
	credFile string
	tokFile  string
	static   string
	now      func() time.Time
	sessions map[string]webSession
	failures map[string]loginFailState
}

func (a *webAuth) currentTime() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *webAuth) pruneFailuresLocked(now time.Time) {
	for k, f := range a.failures {
		lockActive := !f.lockedUntil.IsZero() && now.Before(f.lockedUntil)
		windowActive := now.Sub(f.firstFail) <= webLoginFailWindow
		if !lockActive && (!windowActive || !f.lockedUntil.IsZero()) {
			delete(a.failures, k)
		}
	}
	for len(a.failures) > webMaxFailClients {
		for k := range a.failures {
			delete(a.failures, k)
			break
		}
	}
}

func (a *webAuth) recordFailureLocked(clientKey string, now time.Time) error {
	if a.failures == nil {
		a.failures = map[string]loginFailState{}
	}
	a.pruneFailuresLocked(now)
	f := a.failures[clientKey]
	if f.firstFail.IsZero() || now.Sub(f.firstFail) > webLoginFailWindow {
		f = loginFailState{firstFail: now}
	}
	f.count++
	if f.count >= webLoginMaxFailures {
		f.lockedUntil = now.Add(webLoginLockDuration)
		a.failures[clientKey] = f
		return rateLimitError{retryAfter: webLoginLockDuration}
	}
	a.failures[clientKey] = f
	return nil
}

func (a *webAuth) loadCreds() (webCreds, bool) {
	if data, err := os.ReadFile(a.credFile); err == nil {
		var c webCreds
		if json.Unmarshal(data, &c) == nil && c.Username != "" && c.Hash != "" {
			return c, true
		}
	}
	return webCreds{}, false
}

func (a *webAuth) isDefault() bool {
	if a.static != "" {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if c, ok := a.loadCreds(); ok {
		return c.MustChange
	}
	return len(strings.TrimSpace(textFile(a.tokFile))) < 40
}

func (a *webAuth) login(user, pw string) (string, bool, error) {
	return a.loginFrom(user, pw, "")
}

func (a *webAuth) loginFrom(user, pw, remoteAddr string) (string, bool, error) {
	if a.static != "" {
		return "", false, errors.New("invalid credentials")
	}
	clientKey := clientHost(remoteAddr)
	now := a.currentTime()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneFailuresLocked(now)
	if f, ok := a.failures[clientKey]; ok && now.Before(f.lockedUntil) {
		return "", false, rateLimitError{retryAfter: f.lockedUntil.Sub(now)}
	}
	mustChange := false
	if c, ok := a.loadCreds(); ok {
		if subtle.ConstantTimeCompare([]byte(user), []byte(c.Username)) != 1 || !verifyPasswordHash(c.Hash, pw) {
			if rl := a.recordFailureLocked(clientKey, now); rl != nil {
				return "", false, rl
			}
			return "", false, errors.New("invalid username or password")
		}
		mustChange = c.MustChange
	} else if tok := strings.TrimSpace(textFile(a.tokFile)); len(tok) >= 40 {
		if subtle.ConstantTimeCompare([]byte(pw), []byte(tok)) != 1 {
			if rl := a.recordFailureLocked(clientKey, now); rl != nil {
				return "", false, rl
			}
			return "", false, errors.New("invalid username or password")
		}
	} else {
		if user != "admin" || pw != "admin" {
			if rl := a.recordFailureLocked(clientKey, now); rl != nil {
				return "", false, rl
			}
			return "", false, errors.New("invalid username or password")
		}
		mustChange = true
	}
	delete(a.failures, clientKey)
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false, err
	}
	sid := base64.RawURLEncoding.EncodeToString(raw[:])
	if a.sessions == nil {
		a.sessions = map[string]webSession{}
	}
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[sid] = webSession{mustChange: mustChange, expires: now.Add(12 * time.Hour)}
	return sid, mustChange, nil
}

func (a *webAuth) check(bearer string) (ok bool, mustChange bool) {
	secret, has := strings.CutPrefix(bearer, "Bearer ")
	if !has || secret == "" {
		return false, false
	}
	if a.static != "" {
		return len(a.static) >= 40 && subtle.ConstantTimeCompare([]byte(secret), []byte(a.static)) == 1, false
	}
	a.mu.RLock()
	now := a.currentTime()
	if s, found := a.sessions[secret]; found && now.Before(s.expires) {
		a.mu.RUnlock()
		return true, s.mustChange
	}
	a.mu.RUnlock()
	if tok := strings.TrimSpace(textFile(a.tokFile)); len(tok) >= 40 && subtle.ConstantTimeCompare([]byte(secret), []byte(tok)) == 1 {
		return true, false
	}
	return false, false
}

func (a *webAuth) logout(bearer string) {
	secret, has := strings.CutPrefix(bearer, "Bearer ")
	if !has || secret == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, secret)
}

func (a *webAuth) changePassword(bearer, currentPW, newPW string) error {
	secret, has := strings.CutPrefix(bearer, "Bearer ")
	if !has || secret == "" {
		return errors.New("unauthorized")
	}
	newPW = strings.TrimSpace(newPW)
	if newPW == "admin" {
		return errors.New("cannot keep default password admin")
	}
	h, err := hashPassword(newPW)
	if err != nil {
		return err
	}
	now := a.currentTime()
	a.mu.Lock()
	defer a.mu.Unlock()
	s, found := a.sessions[secret]
	if !found || now.After(s.expires) {
		return errors.New("unauthorized")
	}
	user := "admin"
	c, hasCreds := a.loadCreds()
	if hasCreds {
		user = c.Username
	}
	if !s.mustChange {
		if currentPW == "" {
			return errors.New("current password is required")
		}
		if hasCreds {
			if !verifyPasswordHash(c.Hash, currentPW) {
				return errors.New("invalid current password")
			}
		} else if tok := strings.TrimSpace(textFile(a.tokFile)); len(tok) >= 40 {
			if subtle.ConstantTimeCompare([]byte(currentPW), []byte(tok)) != 1 {
				return errors.New("invalid current password")
			}
		} else if currentPW != "admin" {
			return errors.New("invalid current password")
		}
	}
	data, err := json.Marshal(webCreds{Username: user, Hash: h, MustChange: false})
	if err != nil {
		return err
	}
	if err := private(a.credFile, append(data, '\n')); err != nil {
		return err
	}
	if a.tokFile != "" {
		if _, err := os.Stat(a.tokFile); err == nil {
			_ = os.Rename(a.tokFile, a.tokFile+".inactive")
		}
	}
	s.mustChange = false
	// Revoke every other active session so stale logins cannot survive a password change.
	a.sessions = map[string]webSession{secret: s}
	return nil
}

func webPlan() (Plan, string, error) {
	p, ok, e := live()
	if e != nil || !ok {
		return p, "", errors.New("configure router first")
	}
	for _, s := range p.Config.LAN.Management {
		if s.Protocol == "tcp" && (s.Port == webPort || s.Port == webHTTPSPort || s.Port == webHTTPPort) {
			return p, netip.MustParsePrefix(p.Config.LAN.AddressCIDR).Addr().String(), nil
		}
	}
	return p, "", errors.New("explicitly allow LAN tcp/80, tcp/443, or tcp/8443 in the management list first")
}
func buildWebCertSANs(p Plan) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	addAddr := func(addr netip.Addr) {
		if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return
		}
		addr = addr.Unmap()
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			return
		}
		key := addr.String()
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, net.IP(addr.AsSlice()))
	}
	addStr := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" || strings.Contains(s, "%") {
			return
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addAddr(addr)
		}
	}
	if pfx, err := netip.ParsePrefix(strings.TrimSpace(p.Config.LAN.AddressCIDR)); err == nil {
		addAddr(pfx.Addr())
	}
	if p.Config.IPv6 != nil {
		for _, rawPfx := range []string{p.Config.IPv6.LAN.StaticPrefix, func() string {
			if p.Config.IPv6.LAN.ULAEnabled {
				return p.Config.IPv6.LAN.ULAPrefix
			}
			return ""
		}()} {
			if rawPfx == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(rawPfx)); err == nil {
				gw := router.PrefixGatewayAddr(pfx)
				if gw.IsValid() {
					addAddr(gw.Addr())
				}
			}
		}
	}
	if len(p.Config.LAN.Interfaces) > 0 {
		for _, raw := range collectLANIPv6Addrs(p.lan()) {
			addStr(raw)
		}
	}
	if p.Config.LAN.TailscaleManagement {
		ts := webReadTailscaleStatus(p)
		for _, raw := range ts.TailscaleIPs {
			addStr(raw)
		}
	}
	return out
}

func readWebCertStatus(certPath string) map[string]any {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return map[string]any{"present": false}
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return map[string]any{"present": false}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return map[string]any{"present": false}
	}
	now := time.Now()
	notAfter := cert.NotAfter.UTC()
	daysRemaining := int(math.Floor(notAfter.Sub(now).Hours() / 24))
	expired := !now.Before(notAfter)
	sanIPs := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		sanIPs = append(sanIPs, ip.String())
	}
	return map[string]any{
		"present":        true,
		"not_after":      notAfter.Format(time.RFC3339),
		"days_remaining": daysRemaining,
		"expiring_soon":  daysRemaining <= 30,
		"expired":        expired,
		"san_ips":        sanIPs,
	}
}

func webInit(w io.Writer) error {
	p, ip, e := webPlan()
	if e != nil {
		return e
	}
	if e = os.MkdirAll("/etc/linux-router-kit", 0700); e != nil {
		return e
	}
	if e = os.MkdirAll(webdir, 0700); e != nil {
		return e
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return e
	}
	sans := buildWebCertSANs(p)
	if len(sans) == 0 {
		sans = []net.IP{net.ParseIP(ip)}
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Router Kit LAN"}, IPAddresses: sans, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		return e
	}
	pk, e := x509.MarshalECPrivateKey(key)
	if e != nil {
		return e
	}
	for name, data := range map[string][]byte{"lan.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "lan.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pk})} {
		if e = private(webdir+"/"+name, data); e != nil {
			return e
		}
	}
	fmt.Fprintf(w, "https://%s/ (or https://%s:%d/) SHA256 %x\n", ip, ip, webPort, sha256.Sum256(der))
	return nil
}

func webPassword(pw string) error {
	pw = strings.TrimSpace(pw)
	if pw == "admin" {
		return errors.New("cannot use default password admin")
	}
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(webdir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(webCreds{Username: "admin", Hash: h, MustChange: false})
	if err != nil {
		return err
	}
	if err := private(webCredFile, append(data, '\n')); err != nil {
		return err
	}
	if _, err := os.Stat(webdir + "/token"); err == nil {
		_ = os.Rename(webdir+"/token", webdir+"/token.inactive")
	}
	return nil
}

type request struct {
	Action            string           `json:"action"`
	Plan              Plan             `json:"plan"`
	Digest            string           `json:"digest"`
	Token             string           `json:"token"`
	Username          string           `json:"username"`
	Password          string           `json:"password"`
	CurrentPassword   string           `json:"current_password"`
	NewPassword       string           `json:"new_password"`
	Disable           bool             `json:"disable_proxy"`
	DiagMode          string           `json:"diag_mode"`
	DiagHost          string           `json:"diag_host"`
	DAEAction         string           `json:"dae_action"`
	DAESourceOp       string           `json:"dae_source_op"`
	DAESourceKind     string           `json:"dae_source_kind"`
	DAESourceName     string           `json:"dae_source_name"`
	DAESourceURL      string           `json:"dae_source_url"`
	DAERoutingBody    string           `json:"dae_routing_body"`
	DAERulesProfile   *DAERulesProfile `json:"dae_rules_profile,omitempty"`
	TSAction          string           `json:"ts_action"`
	AddonAction       string           `json:"addon_action"`
	PPPoEAction       string           `json:"pppoe_action"`
	PPPoEPassword     string           `json:"pppoe_password"`
	PPPoEUsername     string           `json:"pppoe_username"`
	PPPoEMTU          uint16           `json:"pppoe_mtu"`
	SSHAction         string           `json:"ssh_action"`
	MITMAction        string           `json:"mitm_action"`
	MITMConfig        *mitmConfig      `json:"mitm_config"`
	MITMModuleName    string           `json:"mitm_module_name"`
	MITMModuleContent string           `json:"mitm_module_content"`
	MITMClientIP      string           `json:"mitm_client_ip"`
	MITMURL           string           `json:"mitm_url"`
	MITMFlowID        uint64           `json:"mitm_flow_id"`
	MITMCapture       bool             `json:"mitm_capture"`
	ServiceUnit       string           `json:"service_unit"`
	CaptureIface      string           `json:"capture_iface"`
	CaptureProto      string           `json:"capture_proto"`
	CapturePort       uint16           `json:"capture_port"`
	CaptureDuration    int                  `json:"capture_duration"`
	CaptureCount       int                  `json:"capture_count"`
	ConfigPageLimit    int                  `json:"config_page_limit,omitempty"`
	ConfigEnabledOnly  bool                 `json:"config_enabled_only,omitempty"`
	ConfigRuleKind     string               `json:"config_rule_kind,omitempty"`
	ConfigRuleOutbound string               `json:"config_rule_outbound,omitempty"`
	ConfigRuleSearch   string               `json:"config_rule_search,omitempty"`
	ConfigRuleCursor   *configRuleCursorReq `json:"config_rule_cursor,omitempty"`
	ConfigDAEMutate    *configDAEMutateReq  `json:"config_dae_mutate,omitempty"`
	ConfigMITMMutate   *configMITMMutateReq `json:"config_mitm_mutate,omitempty"`
}

type portInfo struct {
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Up        bool     `json:"up"`
	OperState string   `json:"oper_state"`
	SpeedMbps int      `json:"speed_mbps,omitempty"`
	Duplex    string   `json:"duplex,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	MAC       string   `json:"mac,omitempty"`
}

type systemInfo struct {
	UptimeSeconds int64  `json:"uptime_seconds"`
	LoadAvg       string `json:"loadavg"`
	MemTotalKB    int64  `json:"mem_total_kb"`
	MemAvailKB    int64  `json:"mem_avail_kb"`
}

type unitStatus struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Active  bool   `json:"active"`
}

type leaseEntry struct {
	Expiry   int64  `json:"expiry"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	Static   bool   `json:"static"`
}

type ifaceTraffic struct {
	Name      string  `json:"name"`
	RxBytes   uint64  `json:"rx_bytes"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxPackets uint64  `json:"rx_packets"`
	TxPackets uint64  `json:"tx_packets"`
	RxBps     float64 `json:"rx_bps,omitempty"`
	TxBps     float64 `json:"tx_bps,omitempty"`
}

type neighEntry struct {
	IP    string
	MAC   string
	State string
}

type clientTraffic struct {
	IP          string   `json:"ip"`
	MAC         string   `json:"mac"`
	Name        string   `json:"name"`
	Source      string   `json:"source"`
	NeighState  string   `json:"neigh_state,omitempty"`
	RxBytes     uint64   `json:"rx_bytes"`
	TxBytes     uint64   `json:"tx_bytes"`
	RxPackets   uint64   `json:"rx_packets"`
	TxPackets   uint64   `json:"tx_packets"`
	RxBps       float64  `json:"rx_bps,omitempty"`
	TxBps       float64  `json:"tx_bps,omitempty"`
	IPv4RxBytes uint64   `json:"ipv4_rx_bytes,omitempty"`
	IPv4TxBytes uint64   `json:"ipv4_tx_bytes,omitempty"`
	IPv6RxBytes uint64   `json:"ipv6_rx_bytes,omitempty"`
	IPv6TxBytes uint64   `json:"ipv6_tx_bytes,omitempty"`
	IPv6Addrs   []string `json:"ipv6_addrs,omitempty"`
	Conns       int      `json:"conns,omitempty"`
	TCPConns    int      `json:"tcp_conns,omitempty"`
	UDPConns    int      `json:"udp_conns,omitempty"`
	Expiry      int64    `json:"expiry"`
}

type daeDailyStat struct {
	Date       string `json:"date"`
	UploadGB   string `json:"upload_gb"`
	DownloadGB string `json:"download_gb"`
	TotalGB    string `json:"total_gb"`
}

type daeStatsReport struct {
	LastSaved string         `json:"last_saved,omitempty"`
	Rows      []daeDailyStat `json:"rows"`
}

type daeTimerStatus struct {
	Name         string `json:"name"`
	Service      string `json:"service"`
	ScriptReady  bool   `json:"script_ready"`
	Enabled      string `json:"enabled"`
	Active       string `json:"active"`
	NextTrigger  string `json:"next_trigger"`
	LastTrigger  string `json:"last_trigger"`
	LastResult   string `json:"last_result"`
	LastExitCode string `json:"last_exit_code"`
	ConditionMet string `json:"condition_met"`
}

const leaseFile = state + "/dnsmasq.leases"

var (
	secretURIPattern = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|ssr|socks5h?|https?)://\S+`)
	bearerPattern    = regexp.MustCompile(`(?i)\bBearer\s+\S+`)

	webPlanFn              = webPlan
	webTextFile            = textFile
	webRunTimeout          = runTimeout
	webReadLogs            = readLogs
	webReadTailscaleStatus = readTailscaleStatus
	webCertPath            = webdir + "/lan.crt"
	webPrepareFn           = Prepare
	webPrepareNoSecretFn   = preparePreviewNoSecret
	webCheckFn             = func(r runtime, a nettxn.Snapshot) error { return r.Check(a) }
	webCheckNoSecretFn     = checkPreviewNoSecret
	webWriteManagedStateFn = writeManagedState
)

func readLogs(unit string, lines int) string {
	if lines <= 0 {
		lines = 100
	}
	out, err := webRunTimeout(5*time.Second, "", "journalctl", "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(lines), "-u", unit)
	if err != nil {
		return ""
	}
	return redactSecrets(out)
}

func runTimeout(timeout time.Duration, input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	if e != nil {
		detail := strings.TrimSpace(string(out) + "\n" + stderr.String())
		if detail != "" {
			return "", fmt.Errorf("%s: %w: %s", name, e, detail)
		}
		return "", fmt.Errorf("%s %v: %w", name, args, e)
	}
	return strings.TrimSpace(string(out)), nil
}

func redactSecrets(s string) string {
	s = secretURIPattern.ReplaceAllString(s, "<redacted-uri>")
	return bearerPattern.ReplaceAllString(s, "Bearer <redacted>")
}

func parseUptime(raw string) int64 {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || f < 0 {
		return 0
	}
	return int64(f)
}

func parseLoadavg(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		return ""
	}
	return strings.Join(fields[:3], " ")
}

func parseMeminfo(raw string) (totalKB, availKB int64) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
		}
	}
	return totalKB, availKB
}

func readSystemInfo() systemInfo {
	totalKB, availKB := parseMeminfo(textFile("/proc/meminfo"))
	return systemInfo{
		UptimeSeconds: parseUptime(textFile("/proc/uptime")),
		LoadAvg:       parseLoadavg(textFile("/proc/loadavg")),
		MemTotalKB:    totalKB,
		MemAvailKB:    availKB,
	}
}

func (s *serviceProbe) addons() []unitStatus {
	s.load(addons...)
	out := make([]unitStatus, 0, len(addons))
	for _, u := range addons {
		unit := s.unit(u)
		if !unit.present() {
			continue
		}
		out = append(out, unitStatus{
			Name:    u,
			Enabled: unit.enabled(),
			Active:  unit.active(),
		})
	}
	return out
}

func parseLeases(raw string, static []router.StaticLease) []leaseEntry {
	staticMAC := map[string]bool{}
	staticIP := map[string]bool{}
	for _, s := range static {
		if m, err := net.ParseMAC(strings.TrimSpace(s.MAC)); err == nil {
			staticMAC[strings.ToLower(m.String())] = true
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(s.IP)); err == nil {
			staticIP[a.String()] = true
		}
	}
	out := []leaseEntry{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		mac := strings.ToLower(fields[1])
		if m, err := net.ParseMAC(mac); err == nil {
			mac = strings.ToLower(m.String())
		}
		ip := fields[2]
		host := fields[3]
		if host == "*" {
			host = ""
		}
		out = append(out, leaseEntry{
			Expiry:   exp,
			MAC:      mac,
			IP:       ip,
			Hostname: host,
			Static:   staticMAC[mac] || staticIP[ip],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ai, ei := netip.ParseAddr(out[i].IP)
		aj, ej := netip.ParseAddr(out[j].IP)
		if ei == nil && ej == nil {
			return ai.Compare(aj) < 0
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func parseSystemctlProps(raw string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func filesExist(paths ...string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

func (probe *serviceProbe) daeTimers() []daeTimerStatus {
	specs := []struct {
		timer, service string
		deps           []string
	}{
		{"linux-router-kit-dae-sub.timer", "linux-router-kit-dae-sub.service", []string{"/etc/dae/update-subscriptions.sh", "/etc/dae/subscription-sources.env"}},
		{"linux-router-kit-dae-rules.timer", "linux-router-kit-dae-rules.service", []string{"/etc/dae/tools/apply-routing-rules.sh", "/etc/dae/rules-src/remote-rule-sources.conf"}},
		{"linux-router-kit-dae-geo.timer", "linux-router-kit-dae-geo.service", []string{"/etc/dae/update-geoip.sh"}},
	}
	units := []string{daeService}
	for _, s := range specs {
		units = append(units, s.timer, s.service)
	}
	probe.load(units...)
	managedSQLite := configDBActiveManaged()
	out := make([]daeTimerStatus, 0, len(specs))
	for _, s := range specs {
		tm := probe.unit(s.timer)
		sm := probe.unit(s.service)
		scriptReady := filesExist(s.deps...)
		if managedSQLite && s.timer == "linux-router-kit-dae-rules.timer" {
			scriptReady = true
		}
		// Skip unconfigured legacy timers (e.g. fresh installs without custom shell scripts).
		if !scriptReady && tm["ActiveState"] != "active" && tm["UnitFileState"] != "enabled" {
			continue
		}
		out = append(out, daeTimerStatus{
			Name:         s.timer,
			Service:      s.service,
			ScriptReady:  scriptReady,
			Enabled:      tm["UnitFileState"],
			Active:       tm["ActiveState"],
			NextTrigger:  tm["NextElapseUSecRealtime"],
			LastTrigger:  tm["LastTriggerUSec"],
			LastResult:   sm["Result"],
			LastExitCode: sm["ExecMainStatus"],
			ConditionMet: sm["ConditionResult"],
		})
	}
	return out
}

func daeStatusPayload() (any, error) {
	p, _, e := webPlan()
	if e != nil {
		return nil, e
	}
	logs, err := run("", "journalctl", "--no-pager", "-o", "short-iso", "-n", "60",
		"-u", daeService,
		"-u", "linux-router-kit-dae-sub.service",
		"-u", "linux-router-kit-dae-rules.service",
		"-u", "linux-router-kit-dae-geo.service",
	)
	if err != nil && logs == "" {
		logs = err.Error()
	}
	probe := newServiceProbe(runWithOutput)
	timers := probe.daeTimers()
	return map[string]any{
		"custom_dae": p.CustomDAE,
		"active":     probe.unit(daeService).active(),
		"timers":     timers,
		"logs":       redactSecrets(logs),
	}, nil
}

func handleDAEOp(q request) (any, error) {
	p, _, e := webPlan()
	if e != nil {
		return nil, e
	}
	if p.CustomDAE == "" {
		return nil, errors.New("custom DAE is not active")
	}
	switch q.DAEAction {
	case "validate":
		bin := resolveDAEExecutable()
		if bin == "" {
			return nil, errors.New("optional component 'dae' is not installed")
		}
		out, err := runTimeout(25*time.Second, "", bin, "validate", "-c", customDAEFile)
		if err != nil {
			return nil, errors.New(redactSecrets(err.Error()))
		}
		if out == "" {
			out = "配置校验通过（OK）"
		}
		return redactSecrets(out), nil
	case "reload":
		bin := resolveDAEExecutable()
		if bin == "" {
			return nil, errors.New("optional component 'dae' is not installed")
		}
		if _, err := runTimeout(25*time.Second, "", bin, "validate", "-c", customDAEFile); err != nil {
			return nil, errors.New(redactSecrets(err.Error()))
		}
		if _, err := runTimeout(25*time.Second, "", "systemctl", "reload", daeService); err != nil {
			return nil, errors.New(redactSecrets(err.Error()))
		}
		return "DAE 配置校验通过并已完成热重载", nil
	case "sub_refresh":
		if !active(daeService) {
			return nil, errors.New("DAE service is not active")
		}
		if !filesExist("/etc/dae/update-subscriptions.sh", "/etc/dae/subscription-sources.env") {
			return nil, errors.New("subscription script or sources file not found")
		}
		_, err := runTimeout(60*time.Second, "", "systemctl", "start", "linux-router-kit-dae-sub.service")
		j, _ := run("", "journalctl", "--no-pager", "-o", "cat", "-n", "25", "-u", "linux-router-kit-dae-sub.service")
		if err != nil {
			return nil, fmt.Errorf("%s\n%s", redactSecrets(err.Error()), redactSecrets(j))
		}
		return redactSecrets(j), nil
	case "rules_rebuild":
		if !active(daeService) {
			return nil, errors.New("DAE service is not active")
		}
		if !filesExist("/etc/dae/tools/apply-routing-rules.sh", "/etc/dae/rules-src/remote-rule-sources.conf") {
			return nil, errors.New("routing rules script or sources file not found")
		}
		_, err := runTimeout(60*time.Second, "", "systemctl", "start", "linux-router-kit-dae-rules.service")
		j, _ := run("", "journalctl", "--no-pager", "-o", "cat", "-n", "25", "-u", "linux-router-kit-dae-rules.service")
		if err != nil {
			return nil, fmt.Errorf("%s\n%s", redactSecrets(err.Error()), redactSecrets(j))
		}
		if unitInstalled(mitmService) && active(mitmService) {
			if st, syncErr := syncDAEMITM(true); syncErr != nil {
				return nil, fmt.Errorf("rules rebuilt, but MITM sync failed: %v", syncErr)
			} else if st.Message != "" {
				j += "\n" + st.Message
			}
		}
		return redactSecrets(j), nil
	case "geo_update":
		if !active(daeService) {
			return nil, errors.New("DAE service is not active")
		}
		if !filesExist("/etc/dae/update-geoip.sh") {
			return nil, errors.New("geoip update script not found")
		}
		if _, err := runTimeout(10*time.Second, "", "systemctl", "start", "--no-block", "linux-router-kit-dae-geo.service"); err != nil {
			return nil, errors.New(redactSecrets(err.Error()))
		}
		return "已异步触发 GeoIP/GeoSite 更新，请稍后刷新查看进度", nil
	default:
		return nil, errors.New("unsupported DAE operation")
	}
}

func handleTailscaleOp(q request) (any, error) {
	switch q.TSAction {
	case "", "status":
		p, _, err := webPlan()
		if err != nil {
			return nil, err
		}
		return readTailscaleStatus(p), nil
	case "enable":
		return setTailscaleComponentState(true)
	case "disable":
		return setTailscaleComponentState(false)
	case "sync":
		p, _, err := webPlan()
		if err != nil {
			return nil, err
		}
		if err := syncTailscalePrefs(p.Config); err != nil {
			return nil, err
		}
		return readTailscaleStatus(p), nil
	default:
		return nil, errors.New("unsupported Tailscale operation")
	}
}

func handleAddonOp(q request) (any, error) {
	switch q.AddonAction {
	case "enable":
		if err := setAddonsEnabled(true); err != nil {
			return nil, err
		}
		return newServiceProbe(runWithOutput).addons(), nil
	case "disable":
		if err := setAddonsEnabled(false); err != nil {
			return nil, err
		}
		return newServiceProbe(runWithOutput).addons(), nil
	default:
		return nil, errors.New("unsupported addon operation")
	}
}

func handlePPPoEOp(q request) (any, error) {
	switch q.PPPoEAction {
	case "", "status":
		p, _, err := webPlan()
		if err != nil {
			return nil, err
		}
		return readPPPoEStatus(p), nil
	case "set_secret":
		if _, _, err := webPlan(); err != nil {
			return nil, err
		}
		if err := savePPPoESecret(q.PPPoEPassword); err != nil {
			return nil, err
		}
		return map[string]bool{"secret_configured": true}, nil
	case "save_profile":
		if _, _, err := webPlan(); err != nil {
			return nil, err
		}
		if err := savePPPoEDraft(q.PPPoEUsername, q.PPPoEMTU); err != nil {
			return nil, err
		}
		if q.PPPoEPassword != "" {
			if err := savePPPoESecret(q.PPPoEPassword); err != nil {
				return nil, err
			}
		} else if !hasPPPoESecret() {
			return nil, errors.New("PPPoE password not configured (enter password first)")
		}
		draft := readPPPoEDraft()
		return map[string]any{"secret_configured": true, "username": draft.Username, "mtu": draft.MTU}, nil
	case "redial":
		return redialPPPoE()
	default:
		return nil, errors.New("unsupported PPPoE operation")
	}
}

func parsePreroutingCounters(raw string) map[string][2]uint64 {
	res := map[string][2]uint64{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		var proto, port string
		var pkts, bytes uint64
		var havePkts, haveBytes bool
		for i := 0; i+1 < len(f); i++ {
			switch f[i] {
			case "tcp", "udp":
				if i+2 < len(f) && f[i+1] == "dport" {
					proto = f[i]
					port = f[i+2]
				}
			case "packets":
				if v, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
					pkts = v
					havePkts = true
				}
			case "bytes":
				if v, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
					bytes = v
					haveBytes = true
				}
			}
		}
		if proto != "" && port != "" && havePkts && haveBytes {
			res[proto+":"+port] = [2]uint64{pkts, bytes}
		}
	}
	return res
}

func readSysfsLinkAttrs(name string) (int, string) {
	rawSpeed := strings.TrimSpace(textFile("/sys/class/net/" + name + "/speed"))
	speed := 0
	if v, err := strconv.Atoi(rawSpeed); err == nil && v > 0 {
		speed = v
	}
	duplex := strings.TrimSpace(textFile("/sys/class/net/" + name + "/duplex"))
	return speed, duplex
}

func collectPortInfos(p Plan) []portInfo {
	inv, err := router.Discover(context.Background())
	if err != nil {
		return nil
	}
	byName := map[string]router.Interface{}
	for _, it := range inv.Interfaces {
		byName[it.Name] = it
	}
	var order []struct{ name, role string }
	order = append(order, struct{ name, role string }{p.Config.WAN.Interface, "wan"})
	for _, n := range p.Config.LAN.Interfaces {
		order = append(order, struct{ name, role string }{n, "lan"})
	}
	out := make([]portInfo, 0, len(order))
	for _, item := range order {
		it := byName[item.name]
		speed, duplex := readSysfsLinkAttrs(item.name)
		state := it.OperState
		if state == "" {
			if it.Up {
				state = "UP"
			} else {
				state = "DOWN"
			}
		}
		out = append(out, portInfo{
			Name:      item.name,
			Role:      item.role,
			Up:        it.Up && strings.EqualFold(state, "UP"),
			OperState: strings.ToUpper(state),
			SpeedMbps: speed,
			Duplex:    duplex,
			Addresses: it.Addresses,
			MAC:       it.MAC,
		})
	}
	return out
}

func validateDiagHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 || strings.HasPrefix(h, "-") {
		return "", errors.New("invalid host or IP")
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return "", errors.New("host contains invalid characters")
		}
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			return "", errors.New("only usable IPv4 addresses are allowed")
		}
		return addr.String(), nil
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
	}
	return h, nil
}

func validateDiagHostV6(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" || len(h) > 253 || strings.HasPrefix(h, "-") {
		return "", errors.New("invalid IPv6 host or address")
	}
	if strings.ContainsRune(h, ':') {
		for i := 0; i < len(h); i++ {
			c := h[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':') {
				return "", errors.New("host contains invalid IPv6 characters")
			}
		}
		addr, err := netip.ParseAddr(h)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return "", errors.New("only usable IPv6 addresses are allowed")
		}
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return "", errors.New("only usable IPv6 unicast addresses are allowed")
		}
		return addr.String(), nil
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 || strings.HasPrefix(h, "-") {
		return "", errors.New("invalid host or IP")
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return "", errors.New("host contains invalid characters")
		}
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if !addr.Is6() {
			return "", errors.New("only usable IPv6 addresses or hostnames are allowed")
		}
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
	}
	return h, nil
}

func parseProcNetDev(raw string) []ifaceTraffic {
	out := []ifaceTraffic{}
	for _, line := range strings.Split(raw, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "lo" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 10 {
			continue
		}
		rxb, e1 := strconv.ParseUint(f[0], 10, 64)
		rxp, e2 := strconv.ParseUint(f[1], 10, 64)
		txb, e3 := strconv.ParseUint(f[8], 10, 64)
		txp, e4 := strconv.ParseUint(f[9], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			continue
		}
		out = append(out, ifaceTraffic{
			Name:      name,
			RxBytes:   rxb,
			TxBytes:   txb,
			RxPackets: rxp,
			TxPackets: txp,
		})
	}
	return out
}

func parseIPNeigh(raw string) []neighEntry {
	var items []struct {
		Dst    string   `json:"dst"`
		LLAddr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if json.Unmarshal([]byte(raw), &items) != nil {
		return nil
	}
	out := make([]neighEntry, 0, len(items))
	for _, it := range items {
		a, err := netip.ParseAddr(strings.TrimSpace(it.Dst))
		if err != nil || !a.Is4() {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(it.LLAddr))
		if m, err := net.ParseMAC(mac); err == nil {
			mac = strings.ToLower(m.String())
		}
		out = append(out, neighEntry{
			IP:    a.String(),
			MAC:   mac,
			State: strings.Join(it.State, ","),
		})
	}
	return out
}

func normalizeTrafficMAC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	m, err := net.ParseMAC(s)
	if err != nil {
		return ""
	}
	allZero := true
	for _, b := range m {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ""
	}
	return strings.ToLower(m.String())
}

func parseIP6Neigh(raw string) []neighEntry {
	var items []struct {
		Dst    string   `json:"dst"`
		LLAddr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if json.Unmarshal([]byte(raw), &items) != nil {
		return nil
	}
	out := make([]neighEntry, 0, len(items))
	for _, it := range items {
		a, err := netip.ParseAddr(strings.TrimSpace(it.Dst))
		if err != nil || !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			continue
		}
		mac := normalizeTrafficMAC(it.LLAddr)
		if mac == "" {
			continue
		}
		state := strings.Join(it.State, ",")
		if strings.Contains(state, "NOARP") {
			continue
		}
		out = append(out, neighEntry{
			IP:    a.String(),
			MAC:   mac,
			State: state,
		})
	}
	return out
}

func parseNFTSetCounters(raw string) map[string][2]uint64 {
	return parseNFTSetCountersFamily(raw, false)
}

func parseNFTSetCounters6(raw string) map[string][2]uint64 {
	return parseNFTSetCountersFamily(raw, true)
}

func parseNFTSetCountersFamily(raw string, wantIPv6 bool) map[string][2]uint64 {
	res := map[string][2]uint64{}
	var doc struct {
		NFTables []struct {
			Set *struct {
				Elem []struct {
					Elem *struct {
						Val     string `json:"val"`
						Counter *struct {
							Packets uint64 `json:"packets"`
							Bytes   uint64 `json:"bytes"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return res
	}
	for _, entry := range doc.NFTables {
		if entry.Set == nil {
			continue
		}
		for _, el := range entry.Set.Elem {
			if el.Elem == nil || el.Elem.Counter == nil {
				continue
			}
			a, err := netip.ParseAddr(el.Elem.Val)
			if err != nil {
				continue
			}
			if wantIPv6 {
				if !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
					continue
				}
			} else if !a.Is4() {
				continue
			}
			res[a.String()] = [2]uint64{el.Elem.Counter.Packets, el.Elem.Counter.Bytes}
		}
	}
	return res
}

func parseDAEStats(raw string) daeStatsReport {
	rep := daeStatsReport{Rows: []daeDailyStat{}}
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(s, "Last saved "); ok {
			rep.LastSaved = strings.TrimSpace(rest)
			continue
		}
		f := strings.Fields(s)
		if len(f) == 4 && len(f[0]) == 10 && f[0][4] == '-' && f[0][7] == '-' {
			rep.Rows = append(rep.Rows, daeDailyStat{
				Date:       f[0],
				UploadGB:   f[1],
				DownloadGB: f[2],
				TotalGB:    f[3],
			})
		}
	}
	for i, j := 0, len(rep.Rows)-1; i < j; i, j = i+1, j-1 {
		rep.Rows[i], rep.Rows[j] = rep.Rows[j], rep.Rows[i]
	}
	return rep
}

func mergeClients(static []router.StaticLease, leases []leaseEntry, neigh []neighEntry, upMap, downMap map[string][2]uint64) []clientTraffic {
	byIP := map[string]*clientTraffic{}
	ensure := func(ip, source string) *clientTraffic {
		if c, ok := byIP[ip]; ok {
			return c
		}
		c := &clientTraffic{IP: ip, Source: source}
		byIP[ip] = c
		return c
	}
	for _, s := range static {
		ip := strings.TrimSpace(s.IP)
		if ip == "" {
			continue
		}
		c := ensure(ip, "static")
		if m, err := net.ParseMAC(strings.TrimSpace(s.MAC)); err == nil {
			c.MAC = strings.ToLower(m.String())
		}
		if s.Name != "" {
			c.Name = s.Name
		}
	}
	for _, l := range leases {
		c := ensure(l.IP, "dhcp")
		if c.MAC == "" && l.MAC != "" {
			c.MAC = l.MAC
		}
		if c.Name == "" && l.Hostname != "" {
			c.Name = l.Hostname
		}
		if l.Expiry > c.Expiry {
			c.Expiry = l.Expiry
		}
	}
	for _, n := range neigh {
		c := ensure(n.IP, "arp")
		if c.MAC == "" && n.MAC != "" {
			c.MAC = n.MAC
		}
		c.NeighState = n.State
	}
	for ip, v := range upMap {
		c := ensure(ip, "traffic")
		c.TxPackets = v[0]
		c.TxBytes = v[1]
	}
	for ip, v := range downMap {
		c := ensure(ip, "traffic")
		c.RxPackets = v[0]
		c.RxBytes = v[1]
	}
	out := make([]clientTraffic, 0, len(byIP))
	for _, c := range byIP {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].RxBytes + out[i].TxBytes
		tj := out[j].RxBytes + out[j].TxBytes
		if ti != tj {
			return ti > tj
		}
		ai, ei := netip.ParseAddr(out[i].IP)
		aj, ej := netip.ParseAddr(out[j].IP)
		if ei == nil && ej == nil {
			return ai.Compare(aj) < 0
		}
		return out[i].IP < out[j].IP
	})
	return out
}

const maxClientIPv6Addrs = 4

func trafficSourceRank(source string) int {
	switch source {
	case "static":
		return 4
	case "dhcp":
		return 3
	case "arp":
		return 2
	case "traffic":
		return 1
	default:
		return 0
	}
}

func trafficNeighStateRank(state string) int {
	switch {
	case strings.Contains(state, "REACHABLE"):
		return 4
	case strings.Contains(state, "DELAY"):
		return 3
	case strings.Contains(state, "PROBE"):
		return 2
	case strings.Contains(state, "STALE"):
		return 1
	default:
		return 0
	}
}

func trafficIPv6SortTier(raw string) int {
	a, err := netip.ParseAddr(raw)
	if err != nil || !a.Is6() {
		return 3
	}
	return ipv6AddrTier(a)
}

func ipv6NeighEntriesFromNetstate(in []netstate.NeighborState, lanIf string) []neighEntry {
	out := make([]neighEntry, 0)
	for _, n := range in {
		if lanIf != "" && n.Dev != "" && n.Dev != lanIf {
			continue
		}
		if n.Family == 4 {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(n.IP))
		if err != nil || !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			continue
		}
		mac := normalizeTrafficMAC(n.MAC)
		if mac == "" {
			continue
		}
		out = append(out, neighEntry{IP: a.String(), MAC: mac, State: n.State})
	}
	return out
}

func mergeClientsDualStack(
	static []router.StaticLease,
	leases []leaseEntry,
	neigh4 []neighEntry,
	neigh6 []neighEntry,
	up4, down4, up6, down6 map[string][2]uint64,
	rates map[string]netstate.ClientRate,
	ct netstate.ConntrackSummary,
) []clientTraffic {
	type agg struct {
		c        clientTraffic
		srcRank  int
		ipRank   int
		ipIsV4   bool
		v4Addrs  map[string]struct{}
		v6Addrs  map[string]struct{}
		v6Display map[string]struct{}
	}
	ipToMAC := map[string]string{}
	recordMAC := func(ip, mac string) {
		if ip == "" || mac == "" {
			return
		}
		if _, exists := ipToMAC[ip]; !exists {
			ipToMAC[ip] = mac
		}
	}
	canonicalIP := func(raw string) (string, bool) {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			s := strings.TrimSpace(raw)
			if s == "" {
				return "", false
			}
			return s, !strings.Contains(s, ":")
		}
		if a.Is4In6() {
			a = a.Unmap()
		}
		return a.String(), a.Is4()
	}

	// Build IP -> normalized MAC map from all sources (static > lease > ARP > NDP).
	for _, s := range static {
		if ip, ok := canonicalIP(s.IP); ok {
			recordMAC(ip, normalizeTrafficMAC(s.MAC))
		}
	}
	for _, l := range leases {
		if ip, ok := canonicalIP(l.IP); ok {
			recordMAC(ip, normalizeTrafficMAC(l.MAC))
		}
	}
	for _, n := range neigh4 {
		if ip, ok := canonicalIP(n.IP); ok {
			recordMAC(ip, normalizeTrafficMAC(n.MAC))
		}
	}
	for _, n := range neigh6 {
		if ip, ok := canonicalIP(n.IP); ok {
			recordMAC(ip, normalizeTrafficMAC(n.MAC))
		}
	}

	byKey := map[string]*agg{}
	ensure := func(ip, mac, source string, isV4 bool) *agg {
		if mac == "" {
			mac = ipToMAC[ip]
		}
		key := mac
		if key == "" {
			key = ip
		}
		a, ok := byKey[key]
		if !ok {
			a = &agg{
				c:         clientTraffic{IP: ip, MAC: mac, Source: source},
				srcRank:   trafficSourceRank(source),
				ipRank:    trafficSourceRank(source),
				ipIsV4:    isV4,
				v4Addrs:   map[string]struct{}{},
				v6Addrs:   map[string]struct{}{},
				v6Display: map[string]struct{}{},
			}
			byKey[key] = a
		} else {
			if a.c.MAC == "" && mac != "" {
				a.c.MAC = mac
			}
			sr := trafficSourceRank(source)
			if sr > a.srcRank {
				a.c.Source = source
				a.srcRank = sr
			}
			// Prefer IPv4 over IPv6 for primary display IP; within IPv4 prefer higher source rank.
			if (isV4 && !a.ipIsV4) || (isV4 == a.ipIsV4 && sr > a.ipRank) {
				a.c.IP = ip
				a.ipIsV4 = isV4
				a.ipRank = sr
			}
		}
		if isV4 {
			a.v4Addrs[ip] = struct{}{}
		} else {
			a.v6Addrs[ip] = struct{}{}
		}
		return a
	}

	updateNeighState := func(a *agg, state string) {
		if state == "" {
			return
		}
		if a.c.NeighState == "" || trafficNeighStateRank(state) > trafficNeighStateRank(a.c.NeighState) {
			a.c.NeighState = state
		}
	}

	for _, s := range static {
		ip, isV4 := canonicalIP(s.IP)
		if ip == "" {
			continue
		}
		a := ensure(ip, normalizeTrafficMAC(s.MAC), "static", isV4)
		if s.Name != "" {
			a.c.Name = s.Name
		}
	}
	for _, l := range leases {
		ip, isV4 := canonicalIP(l.IP)
		if ip == "" {
			continue
		}
		a := ensure(ip, normalizeTrafficMAC(l.MAC), "dhcp", isV4)
		if a.c.Name == "" && l.Hostname != "" {
			a.c.Name = l.Hostname
		}
		if l.Expiry > a.c.Expiry {
			a.c.Expiry = l.Expiry
		}
	}
	for _, n := range neigh4 {
		ip, isV4 := canonicalIP(n.IP)
		if ip == "" {
			continue
		}
		a := ensure(ip, normalizeTrafficMAC(n.MAC), "arp", isV4)
		updateNeighState(a, n.State)
	}
	for _, n := range neigh6 {
		ip, isV4 := canonicalIP(n.IP)
		if ip == "" || isV4 {
			continue
		}
		parsed, err := netip.ParseAddr(ip)
		isLinkLocal := err == nil && parsed.IsLinkLocalUnicast()
		mac := normalizeTrafficMAC(n.MAC)
		// Avoid creating standalone rows for link-local-only NDP entries without traffic.
		if isLinkLocal {
			if existing, ok := byKey[mac]; ok && mac != "" {
				existing.v6Addrs[ip] = struct{}{}
				updateNeighState(existing, n.State)
			}
			continue
		}
		a := ensure(ip, mac, "arp", false)
		a.v6Display[ip] = struct{}{}
		updateNeighState(a, n.State)
	}
	for rawIP, v := range up4 {
		ip, isV4 := canonicalIP(rawIP)
		if ip == "" || !isV4 {
			continue
		}
		a := ensure(ip, "", "traffic", true)
		a.c.TxPackets += v[0]
		a.c.IPv4TxBytes += v[1]
	}
	for rawIP, v := range down4 {
		ip, isV4 := canonicalIP(rawIP)
		if ip == "" || !isV4 {
			continue
		}
		a := ensure(ip, "", "traffic", true)
		a.c.RxPackets += v[0]
		a.c.IPv4RxBytes += v[1]
	}
	for rawIP, v := range up6 {
		ip, isV4 := canonicalIP(rawIP)
		if ip == "" || isV4 {
			continue
		}
		a := ensure(ip, "", "traffic", false)
		a.v6Display[ip] = struct{}{}
		a.c.TxPackets += v[0]
		a.c.IPv6TxBytes += v[1]
	}
	for rawIP, v := range down6 {
		ip, isV4 := canonicalIP(rawIP)
		if ip == "" || isV4 {
			continue
		}
		a := ensure(ip, "", "traffic", false)
		a.v6Display[ip] = struct{}{}
		a.c.RxPackets += v[0]
		a.c.IPv6RxBytes += v[1]
	}

	out := make([]clientTraffic, 0, len(byKey))
	for _, a := range byKey {
		a.c.RxBytes = a.c.IPv4RxBytes + a.c.IPv6RxBytes
		a.c.TxBytes = a.c.IPv4TxBytes + a.c.IPv6TxBytes
		if len(a.v6Display) > 0 {
			addrs := make([]string, 0, len(a.v6Display))
			for addr := range a.v6Display {
				addrs = append(addrs, addr)
			}
			sort.Slice(addrs, func(i, j int) bool {
				ti, tj := trafficIPv6SortTier(addrs[i]), trafficIPv6SortTier(addrs[j])
				if ti != tj {
					return ti < tj
				}
				return addrs[i] < addrs[j]
			})
			if len(addrs) > maxClientIPv6Addrs {
				addrs = addrs[:maxClientIPv6Addrs]
			}
			a.c.IPv6Addrs = addrs
		}
		if len(rates) > 0 || len(ct.ByIP) > 0 {
			for ip := range a.v4Addrs {
				if r, ok := rates[ip]; ok {
					a.c.RxBps += r.RxBps
					a.c.TxBps += r.TxBps
				}
				if c, ok := ct.ByIP[ip]; ok {
					a.c.Conns += c.Total
					a.c.TCPConns += c.TCP
					a.c.UDPConns += c.UDP
				}
			}
			for ip := range a.v6Addrs {
				if r, ok := rates[ip]; ok {
					a.c.RxBps += r.RxBps
					a.c.TxBps += r.TxBps
				}
				if c, ok := ct.ByIP[ip]; ok {
					a.c.Conns += c.Total
					a.c.TCPConns += c.TCP
					a.c.UDPConns += c.UDP
				}
			}
		}
		out = append(out, a.c)
	}
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].RxBytes + out[i].TxBytes
		tj := out[j].RxBytes + out[j].TxBytes
		if ti != tj {
			return ti > tj
		}
		ai, ei := netip.ParseAddr(out[i].IP)
		aj, ej := netip.ParseAddr(out[j].IP)
		if ei == nil && ej == nil {
			return ai.Compare(aj) < 0
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func trafficPayloadFromTelemetry(p Plan, tel netstate.Telemetry, leases []leaseEntry, daily daeStatsReport) map[string]any {
	snap := tel.Snapshot
	ifaces := ifaceTrafficFromLinks(snap.Links)
	neigh4 := neighborsFromNetstate(snap.Neighbors, p.lan())
	neigh6 := ipv6NeighEntriesFromNetstate(snap.Neighbors, p.lan())
	up4 := counterMapFromNetstate(snap.ClientUp)
	down4 := counterMapFromNetstate(snap.ClientDown)
	up6 := counterMapFromNetstate(snap.ClientUp6)
	down6 := counterMapFromNetstate(snap.ClientDown6)
	clients := mergeClientsDualStack(p.Config.LAN.StaticLeases, leases, neigh4, neigh6, up4, down4, up6, down6, tel.ClientRates, snap.Conntrack)
	ts := tel.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	h2 := tel.History2s
	if h2 == nil {
		h2 = []netstate.RatePoint{}
	}
	h1 := tel.History1m
	if h1 == nil {
		h1 = []netstate.MinuteRatePoint{}
	}
	return map[string]any{
		"ts_ms":      ts.UnixMilli(),
		"wan_iface":  p.wanL3(),
		"lan_iface":  p.lan(),
		"live_rate":  tel.LiveRate,
		"interfaces": ifaces,
		"clients":    clients,
		"conntrack": map[string]any{
			"available": snap.Conntrack.Available,
			"count":     snap.Conntrack.Count,
			"count_v6":  snap.Conntrack.CountV6,
			"max":       snap.Conntrack.Max,
		},
		"history_2s": h2,
		"history_1m": h1,
		"dae_daily":  daily,
	}
}

func trafficPayload() (any, error) {
	p, _, e := webPlan()
	if e != nil {
		return nil, e
	}
	leases := parseLeases(textFile(leaseFile), p.Config.LAN.StaticLeases)
	var daily daeStatsReport
	if p.CustomDAE != "" || p.Proxy != nil {
		if bin := resolveDAEExecutable(); bin != "" {
			if raw, err := runTimeout(5*time.Second, "", bin, "stats"); err == nil {
				daily = parseDAEStats(raw)
			}
		}
	}
	if tel, ok := readLiveTelemetry(p); ok {
		return trafficPayloadFromTelemetry(p, tel, leases, daily), nil
	}
	// Fallback for non-Linux or when Netlink reader is unavailable.
	ifaces := parseProcNetDev(textFile("/proc/net/dev"))
	neighRaw, _ := runTimeout(5*time.Second, "", "ip", "-j", "neigh", "show", "dev", p.lan())
	neigh6Raw, _ := runTimeout(5*time.Second, "", "ip", "-6", "-j", "neigh", "show", "dev", p.lan())
	upRaw, _ := runTimeout(5*time.Second, "", "nft", "-j", "list", "set", "inet", "lrk", "client_up")
	downRaw, _ := runTimeout(5*time.Second, "", "nft", "-j", "list", "set", "inet", "lrk", "client_down")
	up6Raw, _ := runTimeout(5*time.Second, "", "nft", "-j", "list", "set", "inet", "lrk", "client_up6")
	down6Raw, _ := runTimeout(5*time.Second, "", "nft", "-j", "list", "set", "inet", "lrk", "client_down6")
	clients := mergeClientsDualStack(
		p.Config.LAN.StaticLeases,
		leases,
		parseIPNeigh(neighRaw),
		parseIP6Neigh(neigh6Raw),
		parseNFTSetCounters(upRaw),
		parseNFTSetCounters(downRaw),
		parseNFTSetCounters6(up6Raw),
		parseNFTSetCounters6(down6Raw),
		nil,
		netstate.ConntrackSummary{},
	)
	return map[string]any{
		"ts_ms":      time.Now().UnixMilli(),
		"wan_iface":  p.wanL3(),
		"lan_iface":  p.lan(),
		"interfaces": ifaces,
		"clients":    clients,
		"conntrack":  map[string]any{"available": false, "count": 0, "max": 0},
		"history_2s": []netstate.RatePoint{},
		"history_1m": []netstate.MinuteRatePoint{},
		"dae_daily":  daily,
	}, nil
}

func handleDiag(q request) (any, error) {
	switch q.DiagMode {
	case "ping":
		host, err := validateDiagHost(q.DiagHost)
		if err != nil {
			return nil, err
		}
		return webRunTimeout(15*time.Second, "", "ping", "-4", "-n", "-c", "4", "-W", "2", "--", host)
	case "dig":
		host, err := validateDiagHost(q.DiagHost)
		if err != nil {
			return nil, err
		}
		_, lanIP, e := webPlanFn()
		if e != nil {
			return nil, e
		}
		return webRunTimeout(10*time.Second, "", "dig", "+time=3", "+tries=1", "@"+lanIP, "-p", "53", host, "A")
	case "ping6":
		host, err := validateDiagHostV6(q.DiagHost)
		if err != nil {
			return nil, err
		}
		return webRunTimeout(15*time.Second, "", "ping", "-6", "-n", "-c", "4", "-W", "2", "--", host)
	case "dig6", "dig_aaaa":
		host, err := validateDiagHostV6(q.DiagHost)
		if err != nil {
			return nil, err
		}
		_, lanIP, e := webPlanFn()
		if e != nil {
			return nil, e
		}
		return webRunTimeout(10*time.Second, "", "dig", "+time=3", "+tries=1", "@"+lanIP, "-p", "53", host, "AAAA")
	default:
		return nil, errors.New("unsupported diagnostic mode")
	}
}

type pppoeSecretSnapshot struct {
	existed bool
	data    []byte
	mode    os.FileMode
}

func snapshotPPPoESecret() (pppoeSecretSnapshot, error) {
	info, err := os.Lstat(pppoeSecretFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pppoeSecretSnapshot{}, nil
		}
		return pppoeSecretSnapshot{}, err
	}
	if !info.Mode().IsRegular() {
		return pppoeSecretSnapshot{}, errors.New("pppoe.secret must be a regular file")
	}
	data, err := os.ReadFile(pppoeSecretFile)
	if err != nil {
		return pppoeSecretSnapshot{}, err
	}
	return pppoeSecretSnapshot{existed: true, data: data, mode: info.Mode().Perm()}, nil
}

func restorePPPoESecret(snap pppoeSecretSnapshot) error {
	if !snap.existed {
		if err := os.Remove(pppoeSecretFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := private(pppoeSecretFile, snap.data); err != nil {
		return err
	}
	return os.Chmod(pppoeSecretFile, snap.mode)
}

// preparePreviewNoSecret mirrors Prepare without requiring pppoe.secret on disk,
// allowing web preview to validate an unsaved PPPoE password with zero file writes.
func preparePreviewNoSecret(p Plan) (Preview, error) {
	var v Preview
	c := p.Config
	if e := checkSources(); e != nil {
		return v, e
	}
	if e := sysMatches(c); e != nil {
		return v, e
	}
	b, e := store.Snapshot()
	if e != nil {
		return v, e
	}
	inv, e := sysDiscover(context.Background())
	if e != nil {
		return v, e
	}
	if len(c.LAN.Interfaces) == 0 {
		return v, errors.New("LAN required")
	}
	if c.TailscaleEnabled() && !sysActive("tailscaled.service") {
		return v, errors.New("tailscaled.service required for tailscale")
	}
	if c.WAN.Mode == "pppoe" {
		if e := pppoeBinaryCheck(); e != nil {
			return v, e
		}
	}
	if dhcp6cNeeded(p) {
		if e := dhcpcdBinaryCheck(); e != nil {
			return v, e
		}
	}
	_, owned := b[nettxn.Managed]
	if len(b) > 1 {
		return v, errors.New("multiple Netplan sources require review")
	}
	source := ""
	for n := range b {
		if !owned {
			source = n
		}
	}
	prevMode := ""
	if !owned {
		if source != "50-cloud-init.yaml" && source != "00-installer-config.yaml" {
			return v, errors.New("unrecognized initial source")
		}
		if _, e := os.Lstat(cloud); !os.IsNotExist(e) {
			return v, errors.New("cloud-init override already present")
		}
		if sysTextFile("/proc/sys/net/ipv4/ip_forward") != "0" {
			return v, errors.New("existing forwarding")
		}
		rules, e := sysRun("", "nft", "list", "ruleset")
		if e != nil {
			return v, errors.New("existing or unreadable firewall")
		}
		if rules != "" {
			tables, te := sysRun("", "nft", "list", "tables")
			if te != nil || !c.LAN.TailscaleManagement || !sysActive("tailscaled.service") || !isTailscaleOnlyFirewall(tables, rules) {
				return v, errors.New("existing or unreadable firewall")
			}
		}
	} else {
		prev, e := decode(b[nettxn.Managed])
		if e != nil {
			return v, e
		}
		prevMode = prev.Config.WAN.Mode
		if prev.Config.WAN.Interface != c.WAN.Interface || !slices.Equal(prev.Config.LAN.Interfaces, c.LAN.Interfaces) {
			return v, errors.New("restore before changing interface roles")
		}
	}
	var writers []string
	for i := range inv.Interfaces {
		it := &inv.Interfaces[i]
		if it.Name == "lo" {
			continue
		}
		n := it.Name
		if n == "dae0" && owned && sysActive(daeService) {
			continue
		}
		if n == "tailscale0" && c.TailscaleEnabled() && sysActive("tailscaled.service") {
			continue
		}
		if n == pppoeInterface && (c.WAN.Mode == "pppoe" || prevMode == "pppoe") {
			continue
		}
		if n == router.Bridge && owned && len(c.LAN.Interfaces) > 1 {
			if it.Kind != "bridge" {
				return v, nettxn.ErrConflict
			}
			it.Ownership = "managed"
		} else if n != c.WAN.Interface && !slices.Contains(c.LAN.Interfaces, n) {
			return v, fmt.Errorf("unmanaged device %s on dedicated router", n)
		}
		f, e := networkFile(n)
		if e != nil {
			return v, e
		}
		writers = append(writers, f, sysTextFile(f))
		if owned || n == c.WAN.Interface {
			if f != "/run/systemd/network/10-netplan-"+n+".network" {
				return v, fmt.Errorf("unexpected network file %s", f)
			}
		} else if f != "" {
			if f != "/run/systemd/network/zzzz-dracut-default.network" || !strings.Contains(sysTextFile(f), "DHCP=yes") {
				return v, fmt.Errorf("unrecognized LAN fallback %s", f)
			}
			for _, a := range it.Addresses {
				if !strings.HasPrefix(a, "fe80:") {
					return v, fmt.Errorf("LAN already has address %s", a)
				}
			}
		}
		it.Ownership = "managed"
		if !owned {
			it.Ownership = "migratable"
			it.LosslessMigration = true
			it.Sources = []string{f}
		}
	}
	if owned && sysActive(dnsService) {
		if e := attributeDNS(&inv); e != nil {
			return v, e
		}
	}
	a := nettxn.Snapshot{}
	if !owned {
		rest, e := nettxn.Detach(b[source].Data, map[string]string{c.WAN.Interface: c.ExpectedMAC[c.WAN.Interface]})
		if e != nil {
			return v, e
		}
		if len(rest) != 0 {
			return v, errors.New("additional definitions require review")
		}
	}
	a[nettxn.Managed], e = encode(p, inv)
	if e != nil {
		return v, e
	}
	digest, _ := json.Marshal([]any{b, a, writers, inv.Interfaces})
	return Preview{fmt.Sprintf("%x", sha256.Sum256(digest)), source, b, a, p}, nil
}

// checkPreviewNoSecret mirrors runtime.Check without reading pppoe.secret from disk.
func checkPreviewNoSecret(preview Preview) error {
	v, e := preparePreviewNoSecret(preview.Plan)
	if e != nil {
		return e
	}
	if v.Digest != preview.Digest {
		return nettxn.ErrConflict
	}
	root, e := os.MkdirTemp(checkRootDir, "lrk-check-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	dir := filepath.Join(root, "etc/netplan")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	for n, f := range preview.After {
		if e = private(filepath.Join(dir, n), f.Data); e != nil {
			return e
		}
	}
	if e = sysDo("netplan", "generate", "--root-dir", root); e != nil {
		return e
	}
	if f, ok := preview.After[nettxn.Managed]; ok {
		p, e := decode(f)
		if e != nil {
			return e
		}
		if _, e = sysRun(p.rules(), "nft", "--check", "-f", "-"); e != nil {
			return e
		}
		if p.Proxy != nil {
			text, e := p.daeConfig()
			if e != nil {
				return e
			}
			path := filepath.Join(root, "check.dae")
			if e = private(path, []byte(text)); e != nil {
				return e
			}
			bin := resolveDAEExecutable()
			if bin == "" {
				return errors.New("optional component 'dae' is not installed")
			}
			if sysDo(bin, "validate", "-c", path) != nil {
				return errors.New("dae rejected private configuration")
			}
		} else if p.CustomDAE != "" {
			bin := resolveDAEExecutable()
			if bin == "" {
				return errors.New("optional component 'dae' is not installed")
			}
			if p.CustomDAE != customDAEFile || sysDo(bin, "validate", "-c", customDAEFile) != nil {
				return errors.New("dae rejected custom configuration")
			}
		}
		if p.Config.WAN.Mode == "pppoe" {
			if e = pppoeBinaryCheck(); e != nil {
				return e
			}
		}
		if dhcp6cNeeded(p) {
			if e = dhcpcdBinaryCheck(); e != nil {
				return e
			}
		}
		if !p.LinkOnly {
			_, e = sysRun(addonDNS(p.dns()), "dnsmasq", "--test", "--conf-file=-")
			return e
		}
	}
	return nil
}

func webChange(q request) (any, error) {
	current, _, e := webPlanFn()
	if e != nil {
		return nil, e
	}
	c := q.Plan.Config
	if c.LAN.AddressCIDR != current.Config.LAN.AddressCIDR || c.WAN.Interface != current.Config.WAN.Interface || q.Plan.LinkOnly {
		return nil, errors.New("management address and roles require the console")
	}
	allowed := false
	for _, s := range c.LAN.Management {
		if s.Protocol == "tcp" && (s.Port == webPort || s.Port == webHTTPSPort || s.Port == webHTTPPort) {
			allowed = true
		}
	}
	if !allowed {
		return nil, errors.New("cannot remove current management listener")
	}
	if current.CustomDAE != "" && q.Plan.Proxy != nil {
		return nil, errors.New("cannot replace custom DAE from web UI")
	}
	hasInlineSecret := q.PPPoEPassword != "" && c.WAN.Mode == "pppoe"
	if hasInlineSecret {
		if err := validatePPPoEPassword(q.PPPoEPassword); err != nil {
			return nil, err
		}
	}
	if q.Action == "preview" {
		useNoSecret := hasInlineSecret && !hasPPPoESecret()
		var v Preview
		if useNoSecret {
			v, e = webPrepareNoSecretFn(q.Plan)
		} else {
			v, e = webPrepareFn(q.Plan)
		}
		if e != nil {
			return nil, e
		}
		disable := (current.Proxy != nil || current.CustomDAE != "") && q.Plan.Proxy == nil && q.Plan.CustomDAE == ""
		if useNoSecret {
			if e = webCheckNoSecretFn(v); e != nil {
				return nil, e
			}
		} else {
			r := runtime{preview: &v}
			if e = webCheckFn(r, v.After); e != nil {
				return nil, e
			}
		}
		return map[string]any{"digest": v.Digest, "before": current, "after": q.Plan, "disable_proxy": disable}, nil
	}
	var restoreSecret func()
	if hasInlineSecret {
		snap, err := snapshotPPPoESecret()
		if err != nil {
			return nil, err
		}
		if err := savePPPoESecret(q.PPPoEPassword); err != nil {
			return nil, err
		}
		restoreSecret = func() {
			_ = restorePPPoESecret(snap)
		}
	}
	v, e := webPrepareFn(q.Plan)
	if e != nil {
		if restoreSecret != nil {
			restoreSecret()
		}
		return nil, e
	}
	r := runtime{preview: &v}
	disable := (current.Proxy != nil || current.CustomDAE != "") && q.Plan.Proxy == nil && q.Plan.CustomDAE == ""
	if q.Digest != v.Digest || q.Disable != disable {
		if restoreSecret != nil {
			restoreSecret()
		}
		return nil, errors.New("preview expired or missing confirmation")
	}
	if err := webWriteManagedStateFn(c.WAN.Interface, c.WAN.Mode); err != nil {
		if restoreSecret != nil {
			restoreSecret()
		}
		return nil, err
	}
	id, e := store.Begin(v.Before, v.After, v.Source, time.Now().Add(120*time.Second), r)
	if e != nil {
		if restoreSecret != nil {
			restoreSecret()
		}
		syncManagedMarkerAfterTxn()
	}
	return map[string]string{"token": id}, e
}
func api(q request) (any, error) {
	switch q.Action {
	case "status":
		p, _, e := webPlanFn()
		if e != nil {
			return nil, e
		}
		var (
			links         string
			ports         []portInfo
			routesLive    string
			routes6Live   string
			ipv6Neighbors []ipv6NeighborEntry
			pfCounters    map[string][2]uint64
			liveRate      netstate.LiveRate
			ctSummary     map[string]any
		)
		lanDev := ""
		if len(p.Config.LAN.Interfaces) > 0 {
			lanDev = p.lan()
		}
		if tel, ok := readLiveTelemetry(p); ok {
			snap := tel.Snapshot
			links = netstate.FormatBriefLinks(snap.Links)
			ports = portInfosFromLinks(p, snap.Links)
			routesLive = netstate.FormatIPv4Routes(snap.Routes)
			routes6Live = readRoutes6Live(&snap)
			ipv6Neighbors = ipv6NeighborsFromNetstate(&snap, lanDev)
			pfCounters = snap.PortForwardCounters
			if pfCounters == nil {
				pfCounters = map[string][2]uint64{}
			}
			liveRate = tel.LiveRate
			ctSummary = map[string]any{
				"available": snap.Conntrack.Available,
				"count":     snap.Conntrack.Count,
				"max":       snap.Conntrack.Max,
			}
		} else {
			links, e = run("", "ip", "-br", "address")
			if e != nil {
				return nil, e
			}
			ports = collectPortInfos(p)
			routesLive, _ = run("", "ip", "-4", "route", "show")
			routes6Live = readRoutes6Live(nil)
			ipv6Neighbors = readIPv6Neighbors(lanDev)
			pfRaw, _ := run("", "nft", "list", "chain", "inet", "lrk", "prerouting_nat")
			pfCounters = parsePreroutingCounters(pfRaw)
			liveRate = netstate.LiveRate{WanIf: p.wanL3(), LanIf: lanDev}
			ctSummary = map[string]any{"available": false, "count": 0, "max": 0}
		}
		var fault string
		if err := (runtime{}).Verify(); err != nil {
			fault = err.Error()
		}
		inv := newServiceProbe(runWithOutput).inventory(p, true, timersDropInDir)
		result := map[string]any{
			"plan":           p,
			"links":          links,
			"ports":          ports,
			"routes_live":    routesLive,
			"routes6_live":   routes6Live,
			"ipv6_neighbors": ipv6Neighbors,
			"ipv6":           readIPv6Status(p),
			"pf_counters":    pfCounters,
			"live_rate":      liveRate,
			"conntrack":      ctSummary,
			"daemon":         currentDaemonStatus(),
			"forwarding":     strings.TrimSpace(webTextFile("/proc/sys/net/ipv4/ip_forward")) == "1",
			"forwarding6":    strings.TrimSpace(webTextFile("/proc/sys/net/ipv6/conf/all/forwarding")) == "1",
			"dns":            inv.DNSActive,
			"dae":            inv.DAEActive,
			"error":          fault,
			"system":         readSystemInfo(),
			"addons":         inv.Addons,
			"components":     inv.Components,
			"tailscale":      readTailscaleStatus(p),
			"pppoe":          readPPPoEStatus(p),
			"ssh_audit":      auditSSH(),
			"web_auth":       map[string]bool{"legacy_token_active": len(strings.TrimSpace(webTextFile(webdir+"/token"))) >= 40},
			"leases":         parseLeases(webTextFile(leaseFile), p.Config.LAN.StaticLeases),
			"tls_cert":       readWebCertStatus(webCertPath),
			"version":        VersionInfo(),
		}
		if pend, pendErr := store.PendingInfo(); pendErr == nil && pend.Active {
			remSecs := int64(math.Ceil(time.Until(pend.Deadline).Seconds()))
			if remSecs < 0 {
				remSecs = 0
			}
			result["pending"] = map[string]any{
				"active":            true,
				"token":             pend.ID,
				"deadline_unix":     pend.Deadline.Unix(),
				"remaining_seconds": remSecs,
				"stopped":           pend.Stopped,
			}
		} else {
			result["pending"] = nil
		}
		inv.addToStatus(result)
		return result, nil
	case "tailscale_op":
		return handleTailscaleOp(q)
	case "addon_op":
		return handleAddonOp(q)
	case "pppoe_op":
		return handlePPPoEOp(q)
	case "ssh_op":
		return handleSSHOp(q)
	case "dae_status":
		return daeStatusPayload()
	case "traffic":
		return trafficPayload()
	case "dae_op":
		return handleDAEOp(q)
	case "dae_sources":
		return daeSourcesPayload()
	case "dae_source_op":
		return handleDAESourceOp(q)
	case "mitm_status":
		return mitmStatusPayload()
	case "mitm_op":
		return handleMITMOp(q)
	case "diag":
		return handleDiag(q)
	case "preview", "apply":
		return webChange(q)
	case "confirm":
		err := store.Confirm(q.Token, runtime{})
		syncManagedMarkerAfterTxn()
		return "ok", err
	case "logs":
		return run("", "journalctl", "--no-pager", "-o", "cat", "-n", "35", "-u", "linux-router-kit-guard", "-u", "linux-router-kit", "-u", "linux-router-kit-lease", "-u", "linux-router-kit-online")
	case "dhcp6c_logs":
		return map[string]any{"logs": webReadLogs(dhcp6cService, 120)}, nil
	case "service_logs":
		p, _, e := webPlan()
		if e != nil {
			return nil, e
		}
		unit := strings.TrimSpace(q.ServiceUnit)
		inv := newServiceProbe(runWithOutput).inventory(p, true, timersDropInDir)
		if !slices.ContainsFunc(inv.Services, func(st ServiceStatus) bool { return st.Unit == unit }) {
			return nil, fmt.Errorf("unit %q is not in the router-kit service inventory", unit)
		}
		raw, err := runWithOutput("", "journalctl", "--no-pager", "-o", "short-iso", "-n", "60", "-u", unit)
		if err != nil && raw == "" {
			return map[string]any{"unit": unit, "logs": err.Error()}, nil
		}
		return map[string]any{"unit": unit, "logs": redactSecrets(raw)}, nil
	case "rules":
		return run("", "nft", "list", "table", "inet", "lrk")
	case "capture":
		p, _, e := webPlan()
		if e != nil {
			return nil, e
		}
		// Only packet headers for LAN ICMP. No user-controlled capture expression.
		return run("", "timeout", "--preserve-status", "-s", "INT", "4", "tcpdump", "-p", "-n", "-q", "-s", "64", "-i", p.lan(), "-c", "12", "icmp")
	case "pcap_capture":
		return handlePCAPCapture(q)
	case "config_meta":
		return handleConfigMeta()
	case "config_dae_overview":
		return handleConfigDAEOverview()
	case "config_rules_page":
		return handleConfigRulesPage(q)
	case "config_preview":
		return handleConfigPreview(q)
	case "config_export_redacted":
		return handleConfigExportRedacted()
	case "config_dae_mutate":
		return handleConfigDAEMutate(q)
	case "config_mitm_mutate":
		return handleConfigMITMMutate(q)
	}
	return nil, errors.New("unsupported operation")
}
func handleSSHOp(q request) (any, error) {
	switch q.SSHAction {
	case "", "status":
		return auditSSH(), nil
	case "pubkey_only":
		if err := hardenSSH(true); err != nil {
			return nil, err
		}
		return auditSSH(), nil
	case "allow_password":
		if err := allowSSHPassword(); err != nil {
			return nil, err
		}
		return auditSSH(), nil
	default:
		return nil, errors.New("unsupported SSH operation")
	}
}

func handler(token, addr string) http.Handler {
	return handlerWithAuth(&webAuth{static: token}, addr)
}

func handlerWithAuth(auth *webAuth, addrs ...string) http.Handler {
	allowed := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		if a != "" {
			allowed[a] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", webCSP)
		if !allowed[r.Host] {
			http.Error(w, "invalid host", 403)
			return
		}
		if serveWebAsset(w, r) {
			return
		}
		if r.URL.Path != "/api" || r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			http.NotFound(w, r)
			return
		}
		expectedScheme := "http"
		if r.TLS != nil {
			expectedScheme = "https"
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != expectedScheme+"://"+r.Host {
			http.Error(w, "invalid origin", 403)
			return
		}
		data, e := router.Decode[request](http.MaxBytesReader(w, r.Body, 262144))
		if e != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		if data.Action == "auth_mode" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]bool{"default_login": auth.isDefault()})
			return
		}
		if data.Action == "login" {
			sid, mustChange, err := auth.loginFrom(data.Username, data.Password, r.RemoteAddr)
			if err != nil {
				var rl rateLimitError
				if errors.As(err, &rl) {
					secs := int(rl.retryAfter.Round(time.Second).Seconds())
					if secs < 1 {
						secs = 1
					}
					w.Header().Set("Retry-After", strconv.Itoa(secs))
					http.Error(w, err.Error(), http.StatusTooManyRequests)
					return
				}
				http.Error(w, err.Error(), 401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"session": sid, "must_change": mustChange})
			return
		}
		ok, mustChange := auth.check(r.Header.Get("Authorization"))
		if !ok {
			http.Error(w, "unauthorized", 401)
			return
		}
		if data.Action == "logout" {
			auth.logout(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode("ok")
			return
		}
		if data.Action == "change_password" {
			if err := auth.changePassword(r.Header.Get("Authorization"), data.CurrentPassword, data.NewPassword); err != nil {
				code := 400
				if err.Error() == "unauthorized" {
					code = 401
				}
				http.Error(w, err.Error(), code)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode("ok")
			return
		}
		if mustChange {
			http.Error(w, "must change default password first", 403)
			return
		}
		if data.Action == "apply" {
			w.Header().Set("Connection", "close")
		}
		result, e := api(data)
		if e != nil {
			var revConflict *configdb.RevisionConflictError
			if errors.As(e, &revConflict) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             revConflict.Error(),
					"conflict":          true,
					"expected_revision": revConflict.Expected,
					"current_revision":  revConflict.Actual,
				})
				return
			}
			http.Error(w, e.Error(), 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	})
}
func loadWebTLSConfig() (*tls.Config, error) {
	cert, e := tls.LoadX509KeyPair(webdir+"/lan.crt", webdir+"/lan.key")
	if e != nil {
		return nil, e
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, nil
}

func webAllowedHosts(ip string) []string {
	return []string{
		net.JoinHostPort(ip, strconv.Itoa(webPort)),
		ip,
		net.JoinHostPort(ip, strconv.Itoa(webHTTPPort)),
		net.JoinHostPort(ip, strconv.Itoa(webHTTPSPort)),
	}
}

func startAuxWebServer(addr string, tlsCfg *tls.Config, h http.Handler) *http.Server {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "router-kit web: optional listener %s skipped: %v\n", addr, err)
		return nil
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadTimeout: 8 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192, TLSConfig: tlsCfg}
	go func() {
		var serveErr error
		if tlsCfg != nil {
			serveErr = srv.Serve(tls.NewListener(ln, tlsCfg))
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "router-kit web: listener %s stopped: %v\n", addr, serveErr)
		}
	}()
	return srv
}

func serve() error {
	p, ip, e := webPlan()
	if e != nil {
		return e
	}
	if e = checkGuard(p); e != nil {
		return e
	}
	samplerCtx, cancelSampler := context.WithCancel(context.Background())
	defer func() {
		cancelSampler()
		setWebSampler(nil)
	}()
	startWebSampler(samplerCtx)

	tlsCfg, e := loadWebTLSConfig()
	if e != nil {
		return e
	}
	addr8443 := net.JoinHostPort(ip, strconv.Itoa(webPort))
	addr443 := net.JoinHostPort(ip, strconv.Itoa(webHTTPSPort))
	addr80 := net.JoinHostPort(ip, strconv.Itoa(webHTTPPort))
	auth := &webAuth{credFile: webCredFile, tokFile: webdir + "/token"}
	h := handlerWithAuth(auth, webAllowedHosts(ip)...)
	for _, aux := range []*http.Server{
		startAuxWebServer(addr80, nil, h),
		startAuxWebServer(addr443, tlsCfg, h),
	} {
		if aux != nil {
			defer func(s *http.Server) {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = s.Shutdown(ctx)
				cancel()
			}(aux)
		}
	}
	srv := &http.Server{Addr: addr8443, Handler: h, ReadTimeout: 8 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192, TLSConfig: tlsCfg}
	return srv.ListenAndServeTLS("", "")
}
