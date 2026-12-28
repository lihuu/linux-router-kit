package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	daeLegacySubScriptMsg   = "检测到旧版订阅脚本（subscription-sources.env），请在命令行脚本中维护以免误覆盖"
	daeLegacyRulesScriptMsg = "检测到旧版规则构建脚本（apply-routing-rules.sh），请在脚本或规则源文件中维护以免误覆盖"
	daeMissingConfigMsg     = "尚未生成 /etc/dae/config.dae（请先运行 sudo router-kit init）"
	maxDAERoutingBodyBytes  = 64 << 10
)

type daeSourceEntry struct {
	Kind         string `json:"kind"` // "subscription" | "node"
	Name         string `json:"name"`
	Scheme       string `json:"scheme"`
	Host         string `json:"host"`
	MaskedURL    string `json:"masked_url"`
	InProxyGroup bool   `json:"in_proxy_group"`
}

type daeSourcesResponse struct {
	ConfigPath            string           `json:"config_path"`
	Editable              bool             `json:"editable"`
	ReadOnlyReason        string           `json:"read_only_reason,omitempty"`
	LegacySubScript       bool             `json:"legacy_sub_script"`
	LegacyRulesScript     bool             `json:"legacy_rules_script"`
	DAEInstalled          bool             `json:"dae_installed"`
	DAEActive             bool             `json:"dae_active"`
	RoutingMode           string           `json:"routing_mode,omitempty"`
	RoutingBody           string           `json:"routing_body,omitempty"`
	RoutingEditable       bool             `json:"routing_editable"`
	RoutingReadOnlyReason string           `json:"routing_read_only_reason,omitempty"`
	RulesProfile          *DAERulesProfile `json:"rules_profile,omitempty"`
	RulesProfilePath      string           `json:"rules_profile_path,omitempty"`
	Entries               []daeSourceEntry `json:"entries"`
	Message               string           `json:"message,omitempty"`
}

const (
	daeStarterDirectDNSBlock = `dns {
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
}`
	daeStarterSmartDNSBlock = `dns {
  bind: 'tcp+udp://127.0.0.1:15353'
  upstream {
    localdns: 'tcp+udp://127.0.0.1:5354'
    cn: 'udp://223.5.5.5:53'
    foreign: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      qname(suffix: home.arpa, suffix: local) -> localdns
      qname(geosite:cn) -> cn
      fallback: foreign
    }
  }
}`
	daeStarterDirectRoutingBlock = `routing {
  dip(127.0.0.1) -> direct
  dip(geoip:private) -> direct
  fallback: direct
}`
	daeStarterSmartRoutingBlock = `routing {
  dip(127.0.0.1) -> direct
  dip(geoip:private) -> direct
  dip(geoip:cn) -> direct
  domain(geosite:cn) -> direct
  fallback: proxy
}`
)

var (
	daeSourceNamePattern      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`)
	daeSourceSecretURIPattern = regexp.MustCompile(`(?i)\b(?:vless|vmess|ssr?|trojan|hysteria2?|hy2|tuic|socks5h?|https?|anytls|juicity)://\S+`)
	daeProxyRefPattern        = regexp.MustCompile(`\b(subtag|name)\s*\(([^)]*)\)`)
	daeSingleFilterPattern    = regexp.MustCompile(`^filter\s*:\s*(subtag|name)\s*\(\s*([^(),]+?)\s*\)$`)

	allowedDAENodeSchemes = map[string]bool{
		"vless":     true,
		"vmess":     true,
		"ss":        true,
		"ssr":       true,
		"trojan":    true,
		"hysteria":  true,
		"hysteria2": true,
		"hy2":       true,
		"tuic":      true,
		"socks5":    true,
		"http":      true,
		"https":     true,
		"anytls":    true,
		"juicity":   true,
	}

	daeSourcesConfigPath  = func() string { return customDAEFile }
	daeSourcesResolveBin  = resolveDAEExecutable
	daeSourcesValidate    = defaultDAESourcesValidate
	daeSourcesReload      = defaultDAESourcesReload
	daeSourcesIsActive    = func() bool { return active(daeService) }
	daeSourcesLegacyCheck = func() bool {
		return filesExist("/etc/dae/update-subscriptions.sh", "/etc/dae/subscription-sources.env")
	}
	daeSourcesLegacyRulesCheck = func() bool {
		return filesExist("/etc/dae/tools/apply-routing-rules.sh", "/etc/dae/rules-src/remote-rule-sources.conf")
	}
	daeSourcesChown = func(path string) {
		chownSystemGroup(path, "dae")
	}
)

func defaultDAESourcesValidate(bin, cfgPath string) (string, error) {
	return runTimeout(25*time.Second, "", bin, "validate", "-c", cfgPath)
}

func defaultDAESourcesReload() (string, error) {
	return runTimeout(25*time.Second, "", "systemctl", "reload", daeService)
}

func redactDAESourceSecrets(s, rawURL string) string {
	if rawURL != "" {
		s = strings.ReplaceAll(s, rawURL, "<redacted-uri>")
	}
	s = daeSourceSecretURIPattern.ReplaceAllString(s, "<redacted-uri>")
	return redactSecrets(s)
}

func maskDAESourceURL(raw string) (scheme, host, masked string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "***"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "", "", "***"
	}
	scheme = strings.ToLower(u.Scheme)
	// Base64-encoded vmess/ssr/legacy-ss payloads embed credentials and server info inside u.Host.
	if u.Opaque != "" || ((scheme == "vmess" || scheme == "ssr" || scheme == "ss") && u.User == nil) {
		return scheme, "", scheme + "://***"
	}
	hostname := u.Hostname()
	port := u.Port()
	if hostname == "" || strings.ContainsAny(hostname, "=+/ \t\r\n") {
		return scheme, "", scheme + "://***"
	}
	if port != "" {
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	} else {
		host = hostname
	}
	hasTail := (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != ""
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	if u.User != nil {
		b.WriteString("***@")
	}
	b.WriteString(host)
	if hasTail {
		b.WriteString("/***")
	}
	return scheme, host, b.String()
}

func stripDAEComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func parseDAENamedEntry(line string) (name, rawURL string, ok bool) {
	cleaned := strings.TrimSpace(stripDAEComment(line))
	if cleaned == "" {
		return "", "", false
	}
	colon := strings.IndexByte(cleaned, ':')
	if colon <= 0 {
		return "", "", false
	}
	name = strings.TrimSpace(cleaned[:colon])
	if !daeSourceNamePattern.MatchString(name) {
		return "", "", false
	}
	rhs := strings.TrimSpace(cleaned[colon+1:])
	if len(rhs) < 2 {
		return "", "", false
	}
	quote := rhs[0]
	if quote != '\'' && quote != '"' {
		return "", "", false
	}
	end := -1
	escaped := false
	for i := 1; i < len(rhs); i++ {
		ch := rhs[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == quote {
			end = i
			break
		}
	}
	if end != len(rhs)-1 {
		return "", "", false
	}
	return name, rhs[1:end], true
}

func findTopDAEBlock(blocks []daeBlockSpan, name string) *daeBlockSpan {
	for i := range blocks {
		if blocks[i].depth == 0 && blocks[i].name == name {
			return &blocks[i]
		}
	}
	return nil
}

func findDAEGroupProxyBlock(blocks []daeBlockSpan) *daeBlockSpan {
	grp := findTopDAEBlock(blocks, "group")
	if grp == nil {
		return nil
	}
	for i := range blocks {
		b := blocks[i]
		if b.depth == 1 && b.name == "proxy" && b.openBrace > grp.openBrace && b.closeBrace < grp.closeBrace {
			return &blocks[i]
		}
	}
	return nil
}

func parseProxyGroupRefs(proxyInner string) (subTags, nodeNames map[string]bool) {
	subTags = map[string]bool{}
	nodeNames = map[string]bool{}
	for _, line := range strings.Split(proxyInner, "\n") {
		cleaned := strings.TrimSpace(stripDAEComment(line))
		if cleaned == "" {
			continue
		}
		colon := strings.IndexByte(cleaned, ':')
		if colon <= 0 {
			continue
		}
		if strings.TrimSpace(cleaned[:colon]) != "filter" {
			continue
		}
		expr := cleaned[colon+1:]
		matches := daeProxyRefPattern.FindAllStringSubmatchIndex(expr, -1)
		for _, m := range matches {
			// Skip negated references like `!name(foo)` or `! subtag(bar)`.
			before := strings.TrimRight(expr[:m[0]], " \t")
			if strings.HasSuffix(before, "!") {
				continue
			}
			fn := expr[m[2]:m[3]]
			args := expr[m[4]:m[5]]
			for _, arg := range strings.Split(args, ",") {
				a := strings.TrimSpace(arg)
				if len(a) >= 2 && ((a[0] == '\'' && a[len(a)-1] == '\'') || (a[0] == '"' && a[len(a)-1] == '"')) {
					a = strings.TrimSpace(a[1 : len(a)-1])
				}
				if a == "" {
					continue
				}
				if fn == "subtag" {
					subTags[a] = true
				} else if fn == "name" {
					nodeNames[a] = true
				}
			}
		}
	}
	return subTags, nodeNames
}

func parseDAESources(src string) []daeSourceEntry {
	entries := []daeSourceEntry{}
	blocks := scanDAEBlocks(src)

	var subTags, nodeNames map[string]bool
	if proxyBlk := findDAEGroupProxyBlock(blocks); proxyBlk != nil {
		subTags, nodeNames = parseProxyGroupRefs(src[proxyBlk.openBrace+1 : proxyBlk.closeBrace])
	}

	collect := func(kind string, refs map[string]bool) {
		for _, b := range blocks {
			if b.depth != 0 || b.name != kind {
				continue
			}
			inner := src[b.openBrace+1 : b.closeBrace]
			for _, line := range strings.Split(inner, "\n") {
				name, rawURL, ok := parseDAENamedEntry(line)
				if !ok {
					continue
				}
				scheme, host, masked := maskDAESourceURL(rawURL)
				entries = append(entries, daeSourceEntry{
					Kind:         kind,
					Name:         name,
					Scheme:       scheme,
					Host:         host,
					MaskedURL:    masked,
					InProxyGroup: refs[name],
				})
			}
		}
	}

	collect("subscription", subTags)
	collect("node", nodeNames)
	return entries
}

func daeSourcesPayload() (any, error) {
	return buildDAESourcesResponse("")
}

func buildDAESourcesResponse(message string) (*daeSourcesResponse, error) {
	if resp, handled, err := buildDAESourcesResponseFromSQLite(message); handled {
		return resp, err
	}
	cfgPath := daeSourcesConfigPath()
	legacy := daeSourcesLegacyCheck()
	legacyRules := daeSourcesLegacyRulesCheck()
	installed := daeSourcesResolveBin() != ""
	isActive := daeSourcesIsActive()

	resp := &daeSourcesResponse{
		ConfigPath:        cfgPath,
		Editable:          true,
		LegacySubScript:   legacy,
		LegacyRulesScript: legacyRules,
		DAEInstalled:      installed,
		DAEActive:         isActive,
		RoutingEditable:   true,
		Entries:           []daeSourceEntry{},
		Message:           message,
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			resp.Editable = false
			resp.ReadOnlyReason = daeMissingConfigMsg
			resp.RoutingEditable = false
			resp.RoutingReadOnlyReason = daeMissingConfigMsg
			return resp, nil
		}
		return nil, errors.New("无法读取 DAE 配置文件")
	}

	text := string(raw)
	resp.Entries = parseDAESources(text)
	resp.RoutingMode = detectDAERoutingMode(text)
	resp.RoutingBody = extractDAERoutingBody(text)
	resp.RulesProfilePath = daeRulesJSONPath
	if prof, ok := loadDAERulesProfile(); ok {
		resp.RulesProfile = prof
	} else {
		resp.RulesProfile = deriveDAERulesProfileFromRoutingBody(resp.RoutingBody)
	}
	if legacy {
		resp.Editable = false
		resp.ReadOnlyReason = daeLegacySubScriptMsg
	}
	if legacyRules {
		resp.RoutingEditable = false
		resp.RoutingReadOnlyReason = daeLegacyRulesScriptMsg
	}
	return resp, nil
}

func detectDAERoutingMode(src string) string {
	blk := findTopDAEBlock(scanDAEBlocks(src), "routing")
	if blk == nil {
		return "custom"
	}
	inner := src[blk.openBrace+1 : blk.closeBrace]
	hasFallbackDirect := false
	hasFallbackProxy := false
	hasGeoCN := false
	hasCustomProxy := false
	for _, raw := range strings.Split(inner, "\n") {
		line := strings.TrimSpace(stripDAEComment(strings.TrimSuffix(raw, "\r")))
		if line == "" {
			continue
		}
		switch line {
		case "fallback: direct":
			hasFallbackDirect = true
		case "fallback: proxy":
			hasFallbackProxy = true
		case "dip(geoip:cn) -> direct", "domain(geosite:cn) -> direct":
			hasGeoCN = true
		default:
			if strings.Contains(line, "-> proxy") || strings.Contains(line, "geoip:cn") || strings.Contains(line, "geosite:cn") {
				hasCustomProxy = true
			}
		}
	}
	switch {
	case hasFallbackDirect && !hasGeoCN && !hasCustomProxy && !hasFallbackProxy:
		return "direct_skeleton"
	case hasFallbackProxy && hasGeoCN && !hasFallbackDirect:
		return "smart_split"
	default:
		return "custom"
	}
}

func daeBlockStart(src string, blk *daeBlockSpan) int {
	if idx := strings.LastIndexByte(src[:blk.openBrace], '\n'); idx >= 0 {
		return idx + 1
	}
	return 0
}

func syncStarterRoutingAndDNS(src string, hasSources bool) (string, string) {
	mode := detectDAERoutingMode(src)
	if hasSources && mode == "direct_skeleton" {
		if blk := findTopDAEBlock(scanDAEBlocks(src), "dns"); blk != nil {
			start := daeBlockStart(src, blk)
			if strings.TrimSpace(src[start:blk.closeBrace+1]) == daeStarterDirectDNSBlock {
				src = src[:start] + daeStarterSmartDNSBlock + src[blk.closeBrace+1:]
			}
		}
		if blk := findTopDAEBlock(scanDAEBlocks(src), "routing"); blk != nil {
			start := daeBlockStart(src, blk)
			if strings.TrimSpace(src[start:blk.closeBrace+1]) == daeStarterDirectRoutingBlock {
				src = src[:start] + daeStarterSmartRoutingBlock + src[blk.closeBrace+1:]
				return src, "已自动切换为智能分流（国内直连 · 海外代理）"
			}
		}
	}
	if !hasSources && mode == "smart_split" {
		if blk := findTopDAEBlock(scanDAEBlocks(src), "dns"); blk != nil {
			start := daeBlockStart(src, blk)
			if strings.TrimSpace(src[start:blk.closeBrace+1]) == daeStarterSmartDNSBlock {
				src = src[:start] + daeStarterDirectDNSBlock + src[blk.closeBrace+1:]
			}
		}
		if blk := findTopDAEBlock(scanDAEBlocks(src), "routing"); blk != nil {
			start := daeBlockStart(src, blk)
			if strings.TrimSpace(src[start:blk.closeBrace+1]) == daeStarterSmartRoutingBlock {
				src = src[:start] + daeStarterDirectRoutingBlock + src[blk.closeBrace+1:]
				return src, "已无节点，已自动回退为纯净直连模式"
			}
		}
	}
	return src, ""
}

func validateDAESourceKindAndName(kind, name string) (string, string, error) {
	kind = strings.TrimSpace(kind)
	name = strings.TrimSpace(name)
	if kind != "subscription" && kind != "node" {
		return "", "", errors.New("无效的类型，仅支持 subscription 或 node")
	}
	if !daeSourceNamePattern.MatchString(name) {
		return "", "", errors.New("名称不合法（需匹配字母/数字/下划线开头，可含短横线，最长 64 字符）")
	}
	return kind, name, nil
}

func validateDAESourceURL(kind, rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", errors.New("URL 不能为空")
	}
	if strings.ContainsAny(rawURL, "'\r\n\\\x00") {
		return "", errors.New("URL 包含非法字符（不允许单引号、反斜杠或换行符）")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" {
		return "", errors.New("URL 格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if kind == "subscription" {
		if scheme != "http" && scheme != "https" {
			return "", errors.New("订阅链接仅支持 http:// 或 https://")
		}
		if u.Hostname() == "" {
			return "", errors.New("订阅链接缺少有效主机名")
		}
		return rawURL, nil
	}
	if !allowedDAENodeSchemes[scheme] {
		return "", fmt.Errorf("不支持的节点协议: %s", scheme)
	}
	return rawURL, nil
}

func lineIndent(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

func leadingIndentBeforePos(src string, pos int) int {
	lineStart := strings.LastIndex(src[:pos], "\n") + 1
	for i := lineStart; i < pos; i++ {
		if src[i] != ' ' && src[i] != '\t' {
			return pos
		}
	}
	return lineStart
}

func insertLineBeforeCloseBrace(src string, closeBrace int, line string) string {
	insertAt := leadingIndentBeforePos(src, closeBrace)
	prefix := src[:insertAt]
	suffix := src[insertAt:]
	if len(prefix) > 0 && prefix[len(prefix)-1] != '\n' {
		return prefix + "\n" + line + "\n" + suffix
	}
	return prefix + line + "\n" + suffix
}

func upsertDAESourceInConfig(src, kind, name, rawURL string) string {
	blocks := scanDAEBlocks(src)
	entryLine := fmt.Sprintf("  %s: '%s'", name, rawURL)

	if blk := findTopDAEBlock(blocks, kind); blk != nil {
		bodyStart := blk.openBrace + 1
		bodyEnd := blk.closeBrace
		inner := src[bodyStart:bodyEnd]
		offset := 0
		replaced := false
		for offset < len(inner) {
			nl := strings.IndexByte(inner[offset:], '\n')
			var lineEnd int
			var lineContent string
			if nl < 0 {
				lineEnd = len(inner)
				lineContent = inner[offset:]
			} else {
				lineEnd = offset + nl
				lineContent = inner[offset:lineEnd]
			}
			rawLine := strings.TrimSuffix(lineContent, "\r")
			if parsedName, _, ok := parseDAENamedEntry(rawLine); ok && parsedName == name {
				indent := lineIndent(rawLine)
				if indent == "" {
					indent = "  "
				}
				replacement := fmt.Sprintf("%s%s: '%s'", indent, name, rawURL)
				if strings.HasSuffix(lineContent, "\r") {
					replacement += "\r"
				}
				absStart := bodyStart + offset
				absEnd := bodyStart + lineEnd
				src = src[:absStart] + replacement + src[absEnd:]
				replaced = true
				break
			}
			if nl < 0 {
				break
			}
			offset = lineEnd + 1
		}
		if !replaced {
			src = insertLineBeforeCloseBrace(src, blk.closeBrace, entryLine)
		}
	} else {
		newBlock := fmt.Sprintf("%s {\n%s\n}\n\n", kind, entryLine)
		if grp := findTopDAEBlock(blocks, "group"); grp != nil {
			lineStart := strings.LastIndex(src[:grp.openBrace], "\n") + 1
			src = src[:lineStart] + newBlock + src[lineStart:]
		} else {
			if len(src) > 0 && !strings.HasSuffix(src, "\n") {
				src += "\n"
			}
			if len(src) > 0 && !strings.HasSuffix(src, "\n\n") {
				src += "\n"
			}
			src += strings.TrimSuffix(newBlock, "\n")
		}
	}

	// Re-scan to synchronize group.proxy filter line cleanly.
	blocks = scanDAEBlocks(src)
	if proxyBlk := findDAEGroupProxyBlock(blocks); proxyBlk != nil {
		inner := src[proxyBlk.openBrace+1 : proxyBlk.closeBrace]
		subTags, nodeNames := parseProxyGroupRefs(inner)
		alreadyIn := (kind == "subscription" && subTags[name]) || (kind == "node" && nodeNames[name])
		if !alreadyIn {
			filterFn := "subtag"
			if kind == "node" {
				filterFn = "name"
			}
			filterLine := fmt.Sprintf("    filter: %s(%s)", filterFn, name)
			// Prefer inserting right before `policy:` when present (matches starter config layout).
			bodyStart := proxyBlk.openBrace + 1
			offset := 0
			inserted := false
			for offset < len(inner) {
				nl := strings.IndexByte(inner[offset:], '\n')
				var lineEnd int
				var lineContent string
				if nl < 0 {
					lineEnd = len(inner)
					lineContent = inner[offset:]
				} else {
					lineEnd = offset + nl
					lineContent = inner[offset:lineEnd]
				}
				rawLine := strings.TrimSuffix(lineContent, "\r")
				trimmed := strings.TrimSpace(stripDAEComment(rawLine))
				if strings.HasPrefix(trimmed, "policy:") {
					indent := lineIndent(rawLine)
					if indent == "" {
						indent = "    "
					}
					ins := fmt.Sprintf("%sfilter: %s(%s)\n", indent, filterFn, name)
					absStart := bodyStart + offset
					src = src[:absStart] + ins + src[absStart:]
					inserted = true
					break
				}
				if nl < 0 {
					break
				}
				offset = lineEnd + 1
			}
			if !inserted {
				src = insertLineBeforeCloseBrace(src, proxyBlk.closeBrace, filterLine)
			}
		}
	}

	return src
}

func isSingleDAESourceFilterLine(line, kind, name string) bool {
	cleaned := strings.TrimSpace(stripDAEComment(line))
	m := daeSingleFilterPattern.FindStringSubmatch(cleaned)
	if m == nil {
		return false
	}
	wantFn := "subtag"
	if kind == "node" {
		wantFn = "name"
	}
	if m[1] != wantFn {
		return false
	}
	arg := strings.TrimSpace(m[2])
	if len(arg) >= 2 && ((arg[0] == '\'' && arg[len(arg)-1] == '\'') || (arg[0] == '"' && arg[len(arg)-1] == '"')) {
		arg = strings.TrimSpace(arg[1 : len(arg)-1])
	}
	return arg == name
}

func deleteDAESourceFromConfig(src, kind, name string) (string, error) {
	blocks := scanDAEBlocks(src)
	blk := findTopDAEBlock(blocks, kind)
	if blk == nil {
		return "", fmt.Errorf("未找到 %s: %s", kind, name)
	}

	bodyStart := blk.openBrace + 1
	bodyEnd := blk.closeBrace
	inner := src[bodyStart:bodyEnd]
	offset := 0
	found := false
	for offset < len(inner) {
		nl := strings.IndexByte(inner[offset:], '\n')
		var lineEnd, nextOffset int
		var lineContent string
		if nl < 0 {
			lineEnd = len(inner)
			nextOffset = len(inner)
			lineContent = inner[offset:]
		} else {
			lineEnd = offset + nl
			nextOffset = lineEnd + 1
			lineContent = inner[offset:lineEnd]
		}
		rawLine := strings.TrimSuffix(lineContent, "\r")
		if parsedName, _, ok := parseDAENamedEntry(rawLine); ok && parsedName == name {
			absStart := bodyStart + offset
			absEnd := bodyStart + nextOffset
			if nl < 0 {
				// Entry was on the same line as closing brace (rare inline block).
				absEnd = bodyStart + lineEnd
			}
			src = src[:absStart] + src[absEnd:]
			found = true
			break
		}
		if nl < 0 {
			break
		}
		offset = nextOffset
	}
	if !found {
		return "", fmt.Errorf("未找到 %s: %s", kind, name)
	}

	// Remove any matching single-ref filter line from group.proxy.
	for {
		blocks = scanDAEBlocks(src)
		proxyBlk := findDAEGroupProxyBlock(blocks)
		if proxyBlk == nil {
			break
		}
		pStart := proxyBlk.openBrace + 1
		pEnd := proxyBlk.closeBrace
		pInner := src[pStart:pEnd]
		pOff := 0
		removed := false
		for pOff < len(pInner) {
			nl := strings.IndexByte(pInner[pOff:], '\n')
			var lineEnd, nextOffset int
			var lineContent string
			if nl < 0 {
				lineEnd = len(pInner)
				nextOffset = len(pInner)
				lineContent = pInner[pOff:]
			} else {
				lineEnd = pOff + nl
				nextOffset = lineEnd + 1
				lineContent = pInner[pOff:lineEnd]
			}
			rawLine := strings.TrimSuffix(lineContent, "\r")
			if isSingleDAESourceFilterLine(rawLine, kind, name) {
				absStart := pStart + pOff
				absEnd := pStart + nextOffset
				if nl < 0 {
					absEnd = pStart + lineEnd
				}
				src = src[:absStart] + src[absEnd:]
				removed = true
				break
			}
			if nl < 0 {
				break
			}
			pOff = nextOffset
		}
		if !removed {
			break
		}
	}

	return src, nil
}

func writeDAESourceTempFile(dir string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, ".lrk-dae-src-*.dae")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Chmod(0640); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}

func restoreDAESourceFile(cfgPath string, orig []byte) error {
	tmpName, err := writeDAESourceTempFile(filepath.Dir(cfgPath), orig)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpName, cfgPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	daeSourcesChown(cfgPath)
	return nil
}

func applyDAESourceConfig(cfgPath string, orig []byte, candidate, rawURL string) (bool, error) {
	tmpName, err := writeDAESourceTempFile(filepath.Dir(cfgPath), []byte(candidate))
	if err != nil {
		return false, fmt.Errorf("写入临时配置失败: %s", redactDAESourceSecrets(err.Error(), rawURL))
	}

	if bin := daeSourcesResolveBin(); bin != "" {
		if out, err := daeSourcesValidate(bin, tmpName); err != nil {
			_ = os.Remove(tmpName)
			detail := strings.TrimSpace(out + " " + err.Error())
			return false, fmt.Errorf("DAE 配置校验失败（未修改原配置）: %s", redactDAESourceSecrets(detail, rawURL))
		}
	}

	if err := os.Rename(tmpName, cfgPath); err != nil {
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("原子替换配置失败: %s", redactDAESourceSecrets(err.Error(), rawURL))
	}
	daeSourcesChown(cfgPath)

	if daeSourcesIsActive() {
		if out, err := daeSourcesReload(); err != nil {
			detail := strings.TrimSpace(out + " " + err.Error())
			if rbErr := restoreDAESourceFile(cfgPath, orig); rbErr != nil {
				return false, fmt.Errorf("DAE 热重载失败且回滚失败: %s", redactDAESourceSecrets(detail+" / "+rbErr.Error(), rawURL))
			}
			return false, fmt.Errorf("DAE 热重载失败（已自动回滚原配置）: %s", redactDAESourceSecrets(detail, rawURL))
		}
		return true, nil
	}
	return false, nil
}

func extractDAERoutingBody(src string) string {
	blk := findTopDAEBlock(scanDAEBlocks(src), "routing")
	if blk == nil {
		return ""
	}
	inner := strings.ReplaceAll(src[blk.openBrace+1:blk.closeBrace], "\r\n", "\n")
	lines := strings.Split(inner, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	// Strip a uniform leading indent (e.g. 2 spaces) so the textarea reads cleanly.
	minIndent := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		n := len(lineIndent(l))
		if minIndent == -1 || n < minIndent {
			minIndent = n
		}
	}
	if minIndent > 0 {
		for i, l := range lines {
			if len(l) >= minIndent && strings.TrimSpace(l[:minIndent]) == "" {
				lines[i] = l[minIndent:]
			}
		}
	}
	return redactDAESourceSecrets(strings.Join(lines, "\n"), "")
}

func validateDAERoutingBody(raw string) (string, error) {
	if len(raw) > maxDAERoutingBodyBytes {
		return "", errors.New("分流规则内容过长（上限 64 KB）")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("分流规则包含非法空字符")
	}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	// Verify brace balance outside quotes and # comments.
	depth := 0
	for _, line := range lines {
		clean := stripDAEComment(line)
		inSingle, inDouble, escaped := false, false, false
		for i := 0; i < len(clean); i++ {
			ch := clean[i]
			if escaped {
				escaped = false
				continue
			}
			if (inSingle || inDouble) && ch == '\\' {
				escaped = true
				continue
			}
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
				continue
			}
			if ch == '"' && !inSingle {
				inDouble = !inDouble
				continue
			}
			if inSingle || inDouble {
				continue
			}
			if ch == '{' {
				depth++
			} else if ch == '}' {
				depth--
				if depth < 0 {
					return "", errors.New("分流规则花括号不匹配（多余的 }）")
				}
			}
		}
		if inSingle || inDouble {
			return "", errors.New("分流规则引号未闭合")
		}
	}
	if depth != 0 {
		return "", errors.New("分流规则花括号未闭合")
	}
	var formatted []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			formatted = append(formatted, "")
		} else {
			formatted = append(formatted, "  "+strings.TrimRight(l, " \t"))
		}
	}
	if len(formatted) == 0 {
		return "routing {\n}", nil
	}
	return "routing {\n" + strings.Join(formatted, "\n") + "\n}", nil
}

func replaceDAERoutingBlock(src, body string) (string, error) {
	newBlock, err := validateDAERoutingBody(body)
	if err != nil {
		return "", err
	}
	if blk := findTopDAEBlock(scanDAEBlocks(src), "routing"); blk != nil {
		start := daeBlockStart(src, blk)
		return src[:start] + newBlock + src[blk.closeBrace+1:], nil
	}
	if src != "" && !strings.HasSuffix(src, "\n") {
		src += "\n"
	}
	if src != "" && !strings.HasSuffix(src, "\n\n") {
		src += "\n"
	}
	return src + newBlock + "\n", nil
}

func handleDAESourceOp(q request) (any, error) {
	if res, handled, err := handleDAESourceOpSQLite(q); handled {
		return res, err
	}
	op := strings.TrimSpace(q.DAESourceOp)
	cfgPath := daeSourcesConfigPath()
	origBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New(daeMissingConfigMsg)
		}
		return nil, errors.New("无法读取 DAE 配置文件")
	}

	if op == "save_routing" {
		if daeSourcesLegacyRulesCheck() {
			return nil, errors.New(daeLegacyRulesScriptMsg)
		}
		next, err := replaceDAERoutingBlock(string(origBytes), q.DAERoutingBody)
		if err != nil {
			return nil, err
		}
		if next == string(origBytes) {
			return buildDAESourcesResponse("分流规则无变化")
		}
		reloaded, err := applyDAESourceConfig(cfgPath, origBytes, next, "")
		if err != nil {
			return nil, err
		}
		if reloaded {
			return buildDAESourcesResponse("分流规则已保存并通过校验，DAE 已完成热重载")
		}
		return buildDAESourcesResponse("分流规则已保存并通过校验（DAE 服务未运行，启动后生效）")
	}

	if op == "save_rules_profile" {
		if daeSourcesLegacyRulesCheck() {
			return nil, errors.New(daeLegacyRulesScriptMsg)
		}
		if q.DAERulesProfile == nil {
			return nil, errors.New("缺少规则配置 dae_rules_profile")
		}
		norm, err := normalizeDAERulesProfile(*q.DAERulesProfile)
		if err != nil {
			return nil, err
		}
		fetched := map[string]string{}
		var fetchWarns []string
		for _, rs := range norm.RuleSets {
			u, _, perr := parseDAERuleSetLine(rs)
			if perr != nil || u == "" {
				continue
			}
			body, ferr := daeRuleSetFetcherFn(u)
			if ferr != nil {
				_, _, masked := maskDAESourceURL(u)
				fetchWarns = append(fetchWarns, fmt.Sprintf("拉取规则集失败（%s）: %s", masked, redactDAESourceSecrets(ferr.Error(), u)))
				continue
			}
			fetched[u] = body
		}
		compiledBody, ruleCount, compileWarns, err := compileDAERulesProfile(norm, fetched)
		if err != nil {
			return nil, err
		}
		next, err := replaceDAERoutingBlock(string(origBytes), compiledBody)
		if err != nil {
			return nil, err
		}
		reloaded, err := applyDAESourceConfig(cfgPath, origBytes, next, "")
		if err != nil {
			return nil, err
		}
		if err := saveDAERulesProfileFile(norm); err != nil {
			return nil, fmt.Errorf("DAE 已生效，但写入 %s 失败: %v", daeRulesJSONPath, err)
		}
		msg := fmt.Sprintf("已编译保存 %d 条规则并通过校验", ruleCount)
		if reloaded {
			msg += "，DAE 已完成热重载"
		} else {
			msg += "（DAE 服务未运行，启动后生效）"
		}
		allWarns := append(fetchWarns, compileWarns...)
		if len(allWarns) > 0 {
			msg += "；提示：" + strings.Join(allWarns, "；")
		}
		return buildDAESourcesResponse(msg)
	}

	if daeSourcesLegacyCheck() {
		return nil, errors.New(daeLegacySubScriptMsg)
	}

	switch op {
	case "add":
		kind, name, err := validateDAESourceKindAndName(q.DAESourceKind, q.DAESourceName)
		if err != nil {
			return nil, err
		}
		rawURL, err := validateDAESourceURL(kind, q.DAESourceURL)
		if err != nil {
			return nil, err
		}
		next := upsertDAESourceInConfig(string(origBytes), kind, name, rawURL)
		next, modeNote := syncStarterRoutingAndDNS(next, true)
		if next == string(origBytes) {
			return buildDAESourcesResponse("配置无变化")
		}
		reloaded, err := applyDAESourceConfig(cfgPath, origBytes, next, rawURL)
		if err != nil {
			return nil, err
		}
		msg := "已保存并通过校验，DAE 已完成热重载"
		if !reloaded {
			msg = "已保存并通过校验（DAE 服务未运行，启动后生效）"
		}
		if modeNote != "" {
			msg += "；" + modeNote
		}
		return buildDAESourcesResponse(msg)

	case "delete":
		kind, name, err := validateDAESourceKindAndName(q.DAESourceKind, q.DAESourceName)
		if err != nil {
			return nil, err
		}
		next, err := deleteDAESourceFromConfig(string(origBytes), kind, name)
		if err != nil {
			return nil, err
		}
		next, modeNote := syncStarterRoutingAndDNS(next, len(parseDAESources(next)) > 0)
		reloaded, err := applyDAESourceConfig(cfgPath, origBytes, next, "")
		if err != nil {
			return nil, err
		}
		msg := "已删除并通过校验，DAE 已完成热重载"
		if !reloaded {
			msg = "已删除并通过校验（DAE 服务未运行，启动后生效）"
		}
		if modeNote != "" {
			msg += "；" + modeNote
		}
		return buildDAESourcesResponse(msg)

	default:
		return nil, errors.New("unsupported DAE source operation")
	}
}
