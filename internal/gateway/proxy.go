package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const daeService = "linux-router-kit-dae.service"
const daeBin = "/usr/lib/linux-router-kit/dae"
const daePath = "/run/linux-router-kit.dae"
const daeEnvPath = "/run/linux-router-kit-dae.env"
const customDAEFile = "/etc/dae/config.dae"
const nodeFile = "/etc/linux-router-kit/node.url"

// Policy contains no credentials. Unknown destinations and unknown names
// share the protected default. An ordinary route can opt into direct fallback.
type Policy struct {
	Direct        []string `json:"direct"`
	Ordinary      []string `json:"ordinary"`
	Forced        []string `json:"forced"`
	AllowFallback bool     `json:"allow_fallback"`
	DirectDNS     string   `json:"direct_dns"`
	ProtectedDNS  string   `json:"protected_dns"`
	DirectDomains []string `json:"direct_domains"`
}

var domain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (q Policy) validate() error {
	seen := map[string]bool{}
	for _, list := range [][]string{q.Direct, q.Ordinary, q.Forced} {
		for _, s := range list {
			a, e := netip.ParseAddr(s)
			if e != nil || !a.Is4() || !a.IsGlobalUnicast() || seen[s] {
				return fmt.Errorf("invalid or duplicate policy address %q", s)
			}
			seen[s] = true
		}
	}
	if !contains(q.Direct, q.DirectDNS) || !contains(q.Forced, q.ProtectedDNS) {
		return errors.New("DNS destinations must belong to direct and forced respectively")
	}
	for _, s := range q.DirectDomains {
		if len(s) > 253 || !domain.MatchString(s) {
			return errors.New("invalid direct DNS domain")
		}
	}
	return nil
}
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
func (q Policy) allowed() string {
	list := append([]string{}, q.Direct...)
	if q.AllowFallback {
		list = append(list, q.Ordinary...)
	}
	return strings.Join(list, ", ")
}
func (q Policy) dns() string {
	// If dae is down, dnsmasq must not send a protected question to WAN DNS.
	s := "no-resolv\nserver=127.0.0.1#15353\n"
	for _, name := range q.DirectDomains {
		s += "server=/" + name + "/" + q.DirectDNS + "\n"
	}
	return s
}
func (q Policy) config(lan, ip, node string) string {
	return q.configWithMITM(lan, ip, node, nil)
}

func (q Policy) configWithMITM(lan, ip, node string, exp *daeExportJSON) string {
	var dns strings.Builder
	if exp != nil {
		for _, line := range exp.DNSRoutingLines {
			fmt.Fprintf(&dns, "   %s\n", line)
		}
	}
	for _, d := range q.DirectDomains {
		fmt.Fprintf(&dns, "   qname(suffix:%s) -> plain\n", d)
	}
	mitmNode := ""
	proxyFilter := ""
	mitmGroup := ""
	mitmRouting := ""
	if exp != nil && len(exp.RoutingLines) > 0 {
		mitmNode = fmt.Sprintf("\n %s: '%s'", exp.NodeName, exp.NodeURL)
		proxyFilter = fmt.Sprintf("\n  filter: !name(%s)", exp.NodeName)
		mitmGroup = fmt.Sprintf("\n %s {\n  filter: name(%s)\n  policy: fixed(0)\n }", exp.NodeName, exp.NodeName)
		var r strings.Builder
		for _, line := range exp.RoutingLines {
			fmt.Fprintf(&r, " %s\n", line)
		}
		mitmRouting = r.String()
	}
	return fmt.Sprintf(`global {
 lan_interface: %s
 auto_config_kernel_parameter: false
 disable_waiting_network: true
 dial_mode: ip
 log_level: warn
 tcp_check_url: 'http://check.invalid:8080,%s'
 udp_check_dns: 'check.invalid:53,%s'
}
node {
 '%s'%s
}
dns {
 bind: 'tcp+udp://127.0.0.1:15353'
 upstream {
  localdns: 'tcp+udp://127.0.0.1:5354'
  plain: 'udp://%s:53'
  safe: 'udp://%s:53'
 }
 routing {
  request {
   qname(suffix: home.arpa, suffix: local) -> localdns
%s   fallback: safe
  }
 }
}
group {
 proxy {%s
  policy: fixed(0)
 }%s
}
routing {
 dip(127.0.0.1) -> direct
%s dip(%s,%s) -> direct
 fallback: proxy
}
`, lan, q.ProtectedDNS, q.ProtectedDNS, node, mitmNode, q.DirectDNS, q.ProtectedDNS, dns.String(), proxyFilter, mitmGroup, mitmRouting, ip, strings.Join(q.Direct, ","))
}
func (p Plan) daeConfig() (string, error) {
	i, e := os.Lstat(nodeFile)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Sys().(*syscall.Stat_t).Uid != 0 {
		return "", errors.New("need root-owned 0600 node.url")
	}
	s := textFile(nodeFile)
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "socks5" || u.Hostname() == "" || u.Port() == "" || strings.ContainsAny(s, "'\r\n\\") || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return "", errors.New("expected a single SOCKS5 node URL")
	}
	a, e := netip.ParseAddr(u.Hostname())
	if e != nil || !a.Is4() || !a.IsGlobalUnicast() {
		return "", errors.New("node requires a literal IPv4 address")
	}
	if port, e := strconv.ParseUint(u.Port(), 10, 16); e != nil || port == 0 {
		return "", errors.New("invalid node port")
	}
	exp, _ := activeMITMExportForDAE(defaultMITMPaths())
	return p.Proxy.configWithMITM(p.lan(), netip.MustParsePrefix(p.Config.LAN.AddressCIDR).Addr().String(), s, exp), nil
}

type daeSysctl struct {
	key   string
	value string
}

var (
	daeResolveExecutable = resolveDAEExecutable
	daeMkdirAll          = os.MkdirAll
	daeWritePrivate      = private
	daeReadFile          = func(p string) (string, error) {
		raw, err := os.ReadFile(p)
		return string(raw), err
	}
	daeConfigFile  = daePath
	daeBuildConfig = func(p Plan) (string, error) { return p.daeConfig() }
	daeRun         = run
	daeDo          = do
	daeEnvFile     = daeEnvPath
	daeKernelFile  = kernelFile
)

func (p Plan) daeSysctls() []daeSysctl {
	dev := p.lan()
	disableIPv6 := "1"
	if p.Config.LANIPv6Active() {
		disableIPv6 = "0"
	}
	return []daeSysctl{
		{key: "net.ipv6.conf." + dev + ".disable_ipv6", value: disableIPv6},
		{key: "net.ipv6.conf." + dev + ".forwarding", value: "1"},
		{key: "net.ipv4.conf." + dev + ".send_redirects", value: "0"},
		{key: "net.ipv4.conf.all.send_redirects", value: "0"},
	}
}

func (p Plan) daeMatchesRunning(wantConfig, wantEnv string, sysctls []daeSysctl) bool {
	if !daeIsActive() {
		return false
	}
	envRaw, err := daeReadFile(daeEnvFile)
	if err != nil || envRaw != wantEnv {
		return false
	}
	if p.CustomDAE == "" {
		cfgRaw, err := daeReadFile(daeConfigFile)
		if err != nil || cfgRaw != wantConfig {
			return false
		}
	}
	for _, kv := range sysctls {
		value, err := daeRun("", "sysctl", "-n", kv.key)
		if err != nil || strings.TrimSpace(value) != kv.value {
			return false
		}
	}
	return true
}

func (p Plan) configureDAE() error {
	bin := daeResolveExecutable()
	if bin == "" {
		return errors.New("optional component 'dae' is not installed")
	}
	target := daeConfigFile
	var text string
	if p.CustomDAE != "" {
		if p.CustomDAE != customDAEFile {
			return errors.New("unsupported custom dae path")
		}
		if err := daeMkdirAll("/var/lib/dae", 0700); err != nil {
			return err
		}
		if daeDo(bin, "validate", "-c", customDAEFile) != nil {
			return errors.New("dae rejected custom configuration")
		}
		target = customDAEFile
	} else {
		var e error
		text, e = daeBuildConfig(p)
		if e != nil {
			return e
		}
	}
	wantEnv := "DAE_CONFIG=" + target + "\n"
	sysctls := p.daeSysctls()
	if p.daeMatchesRunning(text, wantEnv, sysctls) {
		return nil
	}
	if p.CustomDAE == "" {
		if e := daeWritePrivate(daeConfigFile, []byte(text)); e != nil {
			return e
		}
	}
	if e := daeWritePrivate(daeEnvFile, []byte(wantEnv)); e != nil {
		return e
	}
	// The kernel interface flag is required by dae even with IPv6 disabled.
	if _, err := os.Stat(daeKernelFile); os.IsNotExist(err) {
		var old []string
		for _, kv := range sysctls {
			value, err := daeRun("", "sysctl", "-n", kv.key)
			if err != nil {
				return err
			}
			old = append(old, kv.key+"="+value)
		}
		data, _ := json.Marshal(old)
		if err := daeWritePrivate(daeKernelFile, data); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for _, kv := range sysctls {
		if err := daeDo("sysctl", "-q", "-w", kv.key+"="+kv.value); err != nil {
			return err
		}
	}
	return daeDo("systemctl", "restart", daeService)
}

type proxyFallbackResult struct {
	Mode             string
	KeepProtection   bool
	FallbackOrdinary bool
	RestartDAE       bool
	Reason           string
}

// proxyFallbackDecision classifies how core keeps persistent constraints intact
// when DAE or the proxy node is unavailable. Opaque CustomDAE configs and forced
// traffic are never silently relaxed to direct egress or plain WAN DNS.
func proxyFallbackDecision(p Plan, daeActive, nodeReachable bool) proxyFallbackResult {
	if p.CustomDAE != "" {
		if !daeActive {
			return proxyFallbackResult{
				Mode:           "restricted",
				KeepProtection: true,
				Reason:         "custom_dae inactive; keeping port-53 drop and restricted DNS until restored or explicitly disabled",
			}
		}
		return proxyFallbackResult{Mode: "healthy", KeepProtection: true}
	}
	if p.Proxy == nil {
		return proxyFallbackResult{Mode: "none"}
	}
	if !daeActive {
		if p.Proxy.AllowFallback && len(p.Proxy.Ordinary) > 0 {
			return proxyFallbackResult{
				Mode:           "degraded-ordinary-only",
				KeepProtection: true,
				Reason:         "dae inactive; forced traffic and protected DNS stay blocked while authorized ordinary routes remain allowed",
			}
		}
		return proxyFallbackResult{
			Mode:           "restricted",
			KeepProtection: true,
			Reason:         "dae inactive; keeping forced proxy protection and restricted DNS",
		}
	}
	if p.Proxy.AllowFallback && len(p.Proxy.Ordinary) > 0 && !nodeReachable {
		return proxyFallbackResult{
			Mode:             "fallback-ordinary",
			KeepProtection:   true,
			FallbackOrdinary: true,
			RestartDAE:       true,
			Reason:           "proxy node unreachable; falling back authorized ordinary destinations to direct",
		}
	}
	return proxyFallbackResult{Mode: "healthy", KeepProtection: true}
}

var daeIsActive = func() bool { return sysActive(daeService) }

func (p Plan) fallback() error {
	if p.Proxy == nil || !p.Proxy.AllowFallback || len(p.Proxy.Ordinary) == 0 {
		return nil
	}
	if !daeIsActive() {
		return nil
	}
	node, e := url.Parse(textFile(nodeFile))
	if e != nil {
		return errors.New("node URL invalid")
	}
	conn, e := net.DialTimeout("tcp4", node.Host, 2*time.Second)
	reachable := e == nil
	if reachable {
		conn.Close()
	}
	dec := proxyFallbackDecision(p, true, reachable)
	next := *p.Proxy
	if dec.FallbackOrdinary {
		next.Direct = append(append([]string{}, next.Direct...), next.Ordinary...)
	}
	p.Proxy = &next
	text, e := p.daeConfig()
	if e != nil {
		return e
	}
	if textFile(daePath) == strings.TrimSpace(text) {
		return nil
	}
	if e = private(daePath, []byte(text)); e != nil {
		return e
	}
	return do("systemctl", "restart", daeService)
}

const kernelFile = "/run/linux-router-kit-kernel.json"

func restoreKernel() error {
	data, e := os.ReadFile(kernelFile)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var old []string
	if e = json.Unmarshal(data, &old); e != nil {
		return e
	}
	for i := len(old) - 1; i >= 0; i-- {
		if e = do("sysctl", "-q", "-w", old[i]); e != nil {
			return e
		}
	}
	return os.Rename(kernelFile, kernelFile+".restored")
}
