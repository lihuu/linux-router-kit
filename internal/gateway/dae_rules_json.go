package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DAERulesProfile is the flat, UI-friendly JSON source of truth for DAE routing rules.
// Each item in Rules is "<rule>,<outbound>" and each item in RuleSets is "<url>,<outbound>".
type DAERulesProfile struct {
	Rules    []string `json:"rules"`
	RuleSets []string `json:"rule_sets"`
	Fallback string   `json:"fallback"`
}

const (
	maxDAERuleEntries     = 2000
	maxDAERuleSetEntries  = 64
	maxDAERuleSetBytes    = 4 << 20
	daeRuleSetFetchTimout = 10 * time.Second
)

var (
	daeRulesJSONPath    = "/etc/linux-router-kit/dae-rules.json"
	daeRuleOutboundRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	daeRuleSetFetcherFn = defaultFetchDAERuleSet
)

func defaultFetchDAERuleSet(rawURL string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), daeRuleSetFetchTimout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "linux-router-kit/dae-rules")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDAERuleSetBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxDAERuleSetBytes {
		return "", errors.New("规则集体积超过上限（4 MB）")
	}
	return string(body), nil
}

func validateDAEOutbound(outbound string) (string, error) {
	o := strings.TrimSpace(outbound)
	if !daeRuleOutboundRe.MatchString(o) {
		return "", fmt.Errorf("非法出口名称: %q", outbound)
	}
	return o, nil
}

// splitLastComma splits "<left>,<right>" on the last comma so rules that contain
// internal commas (e.g. "DOMAIN-SUFFIX,openai.com,proxy") stay intact.
func splitLastComma(raw string) (left, right string, ok bool) {
	idx := strings.LastIndexByte(raw, ',')
	if idx <= 0 || idx >= len(raw)-1 {
		return "", "", false
	}
	return strings.TrimSpace(raw[:idx]), strings.TrimSpace(raw[idx+1:]), true
}

func sanitizeDAERuleExpr(s string) error {
	if strings.ContainsAny(s, "\r\n\x00{}") {
		return fmt.Errorf("规则包含非法字符: %q", s)
	}
	return nil
}

// convertRuleExprToDAE converts one Quantumult X / Clash-style rule expression
// (without the trailing outbound) into a DAE routing matcher.
// Returns ("", false) when the rule type is intentionally skipped (e.g. USER-AGENT).
func convertRuleExprToDAE(expr string) (string, bool) {
	e := strings.TrimSpace(expr)
	if e == "" {
		return "", false
	}
	// Drop trailing Quantumult X/Clash options like ",no-resolve" or ",force-remote-dns".
	parts := strings.Split(e, ",")
	if len(parts) >= 2 {
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		if val == "" {
			return "", false
		}
		switch kind {
		case "DOMAIN-SUFFIX", "HOST-SUFFIX":
			return fmt.Sprintf("domain(suffix: %s)", val), true
		case "DOMAIN", "DOMAIN-FULL", "HOST":
			return fmt.Sprintf("domain(full: %s)", val), true
		case "DOMAIN-KEYWORD", "HOST-KEYWORD":
			return fmt.Sprintf("domain(keyword: %s)", val), true
		case "DOMAIN-WILDCARD", "HOST-WILDCARD":
			return fmt.Sprintf("domain(wildcard: %s)", val), true
		case "GEOSITE":
			return fmt.Sprintf("domain(geosite: %s)", val), true
		case "GEOIP":
			return fmt.Sprintf("dip(geoip: %s)", val), true
		case "IP-CIDR", "IP-CIDR6", "IP6-CIDR":
			return fmt.Sprintf("dip(%s)", val), true
		case "SRC-IP-CIDR", "SRC-IP-CIDR6":
			return fmt.Sprintf("sip(%s)", val), true
		case "DST-PORT":
			return fmt.Sprintf("dport(%s)", val), true
		case "SRC-PORT":
			return fmt.Sprintf("sport(%s)", val), true
		case "L4PROTO":
			return fmt.Sprintf("l4proto(%s)", strings.ToLower(val)), true
		case "PROCESS-NAME":
			return fmt.Sprintf("pname(%s)", val), true
		case "USER-AGENT", "URL-REGEX":
			return "", false
		}
	}
	return e, true
}

func stripTrailingRuleOptions(line string) string {
	for {
		expr, tail, ok := splitLastComma(line)
		if !ok {
			return line
		}
		switch strings.ToLower(tail) {
		case "no-resolve", "force-remote-dns", "pre-matching":
			line = expr
		default:
			return line
		}
	}
}

func compileSingleDAERule(raw string) (string, error) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	if err := sanitizeDAERuleExpr(line); err != nil {
		return "", err
	}
	// Native DAE passthrough if already formatted as "<matcher> -> <outbound>".
	if strings.Contains(line, "->") {
		return line, nil
	}
	line = stripTrailingRuleOptions(line)
	expr, outRaw, ok := splitLastComma(line)
	if !ok {
		return "", fmt.Errorf("规则格式无效（需为 规则,出口）: %q", line)
	}
	out, err := validateDAEOutbound(outRaw)
	if err != nil {
		return "", err
	}
	matcher, keep := convertRuleExprToDAE(expr)
	if !keep {
		return "", nil
	}
	return fmt.Sprintf("%s -> %s", matcher, out), nil
}

func parseDAERuleSetLine(raw string) (rawURL, outbound string, err error) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", nil
	}
	if err := sanitizeDAERuleExpr(line); err != nil {
		return "", "", err
	}
	uStr, outRaw, ok := splitLastComma(line)
	if !ok {
		return "", "", fmt.Errorf("规则集格式无效（需为 https://...,出口）: %q", line)
	}
	u, err := url.Parse(uStr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", "", fmt.Errorf("规则集 URL 无效（仅支持 http:// 或 https://）: %q", redactDAESourceSecrets(uStr, uStr))
	}
	out, err := validateDAEOutbound(outRaw)
	if err != nil {
		return "", "", err
	}
	return uStr, out, nil
}

func compileRuleSetBody(body, outbound string) (lines []string, skipped int) {
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if sanitizeDAERuleExpr(line) != nil {
			skipped++
			continue
		}
		// Strip trailing inline comment.
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		// Strip trailing policy/options only for QX/Clash typed lines (e.g. "HOST-SUFFIX,a.com,Proxy").
		parts := strings.Split(line, ",")
		if len(parts) >= 2 {
			typed := strings.ToUpper(strings.TrimSpace(parts[0]))
			switch typed {
			case "DOMAIN-SUFFIX", "HOST-SUFFIX", "DOMAIN", "DOMAIN-FULL", "HOST",
				"DOMAIN-KEYWORD", "HOST-KEYWORD", "DOMAIN-WILDCARD", "HOST-WILDCARD",
				"GEOSITE", "GEOIP", "IP-CIDR", "IP-CIDR6", "IP6-CIDR",
				"SRC-IP-CIDR", "SRC-IP-CIDR6", "DST-PORT", "SRC-PORT", "L4PROTO", "PROCESS-NAME":
				matcher, keep := convertRuleExprToDAE(strings.TrimSpace(parts[0]) + "," + strings.TrimSpace(parts[1]))
				if keep {
					lines = append(lines, fmt.Sprintf("%s -> %s", matcher, outbound))
				} else {
					skipped++
				}
				continue
			case "USER-AGENT", "URL-REGEX":
				skipped++
				continue
			}
		}
		// Plain domain list fallback (e.g. ".openai.com" or "openai.com").
		if !strings.ContainsAny(line, " \t,") {
			clean := strings.TrimPrefix(line, "+.")
			clean = strings.TrimPrefix(clean, ".")
			if clean != "" {
				lines = append(lines, fmt.Sprintf("domain(suffix: %s) -> %s", clean, outbound))
				continue
			}
		}
		skipped++
	}
	return lines, skipped
}

func normalizeDAERulesProfile(p DAERulesProfile) (DAERulesProfile, error) {
	if len(p.Rules) > maxDAERuleEntries {
		return DAERulesProfile{}, fmt.Errorf("规则条数超出上限（%d）", maxDAERuleEntries)
	}
	if len(p.RuleSets) > maxDAERuleSetEntries {
		return DAERulesProfile{}, fmt.Errorf("规则集数量超出上限（%d）", maxDAERuleSetEntries)
	}
	out := DAERulesProfile{
		Rules:    []string{},
		RuleSets: []string{},
		Fallback: strings.TrimSpace(p.Fallback),
	}
	if out.Fallback == "" {
		out.Fallback = "direct"
	}
	fb, err := validateDAEOutbound(out.Fallback)
	if err != nil {
		return DAERulesProfile{}, err
	}
	out.Fallback = fb
	for _, r := range p.Rules {
		s := strings.TrimSpace(r)
		if s == "" {
			continue
		}
		if _, err := compileSingleDAERule(s); err != nil {
			return DAERulesProfile{}, err
		}
		out.Rules = append(out.Rules, s)
	}
	for _, rs := range p.RuleSets {
		s := strings.TrimSpace(rs)
		if s == "" {
			continue
		}
		u, o, err := parseDAERuleSetLine(s)
		if err != nil {
			return DAERulesProfile{}, err
		}
		if u == "" {
			continue
		}
		out.RuleSets = append(out.RuleSets, u+","+o)
	}
	return out, nil
}

// compileDAERulesProfile compiles a validated flat profile into the inner body of a DAE `routing { ... }` block.
func compileDAERulesProfile(p DAERulesProfile, fetched map[string]string) (body string, ruleCount int, warnings []string, err error) {
	norm, err := normalizeDAERulesProfile(p)
	if err != nil {
		return "", 0, nil, err
	}
	var lines []string
	for _, r := range norm.Rules {
		compiled, err := compileSingleDAERule(r)
		if err != nil {
			return "", 0, nil, err
		}
		if compiled == "" {
			continue
		}
		lines = append(lines, compiled)
		ruleCount++
	}
	for _, rs := range norm.RuleSets {
		rawURL, outbound, err := parseDAERuleSetLine(rs)
		if err != nil {
			return "", 0, nil, err
		}
		if rawURL == "" {
			continue
		}
		_, _, masked := maskDAESourceURL(rawURL)
		content, ok := fetched[rawURL]
		if !ok {
			warnings = append(warnings, fmt.Sprintf("规则集未拉取（已跳过）: %s", masked))
			lines = append(lines, fmt.Sprintf("# rule-set skipped (not fetched): %s -> %s", masked, outbound))
			continue
		}
		rsLines, _ := compileRuleSetBody(content, outbound)
		if len(rsLines) > 0 {
			lines = append(lines, fmt.Sprintf("# rule-set: %s -> %s (%d)", masked, outbound, len(rsLines)))
			lines = append(lines, rsLines...)
			ruleCount += len(rsLines)
		} else {
			warnings = append(warnings, fmt.Sprintf("规则集无可用规则: %s", masked))
		}
	}
	lines = append(lines, fmt.Sprintf("fallback: %s", norm.Fallback))
	return strings.Join(lines, "\n"), ruleCount, warnings, nil
}

func loadDAERulesProfile() (*DAERulesProfile, bool) {
	raw, err := os.ReadFile(daeRulesJSONPath)
	if err != nil {
		return nil, false
	}
	var p DAERulesProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, false
	}
	norm, err := normalizeDAERulesProfile(p)
	if err != nil {
		return nil, false
	}
	return &norm, true
}

func saveDAERulesProfileFile(p DAERulesProfile) error {
	if err := os.MkdirAll(filepath.Dir(daeRulesJSONPath), 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmpName, err := writeDAESourceTempFile(filepath.Dir(daeRulesJSONPath), data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpName, daeRulesJSONPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	daeSourcesChown(daeRulesJSONPath)
	return nil
}

// deriveDAERulesProfileFromRoutingBody creates a clean initial flat profile from an
// existing DAE `routing { ... }` block so the Web UI opens populated on first use.
func deriveDAERulesProfileFromRoutingBody(body string) *DAERulesProfile {
	p := &DAERulesProfile{
		Rules:    []string{},
		RuleSets: []string{},
		Fallback: "direct",
	}
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(stripDAEComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "fallback:") {
			fb := strings.TrimSpace(strings.TrimPrefix(line, "fallback:"))
			if fb != "" {
				p.Fallback = fb
			}
			continue
		}
		p.Rules = append(p.Rules, daeMatcherLineToFlat(line))
	}
	return p
}

func daeMatcherLineToFlat(line string) string {
	left, right, ok := strings.Cut(line, "->")
	if !ok {
		return line
	}
	l := strings.TrimSpace(left)
	r := strings.TrimSpace(right)
	// Skip compound expressions (keep verbatim).
	if strings.Contains(l, "&&") || strings.Contains(l, "||") {
		return line
	}
	switch {
	case strings.HasPrefix(l, "domain(suffix:") && strings.HasSuffix(l, ")"):
		return "DOMAIN-SUFFIX," + strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "domain(suffix:"), ")")) + "," + r
	case strings.HasPrefix(l, "domain(full:") && strings.HasSuffix(l, ")"):
		return "DOMAIN," + strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "domain(full:"), ")")) + "," + r
	case strings.HasPrefix(l, "domain(keyword:") && strings.HasSuffix(l, ")"):
		return "DOMAIN-KEYWORD," + strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "domain(keyword:"), ")")) + "," + r
	case strings.HasPrefix(l, "domain(geosite:") && strings.HasSuffix(l, ")"):
		return "GEOSITE," + strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "domain(geosite:"), ")")) + "," + r
	case strings.HasPrefix(l, "dip(geoip:") && strings.HasSuffix(l, ")"):
		return "GEOIP," + strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "dip(geoip:"), ")")) + "," + r
	case strings.HasPrefix(l, "dip(") && strings.HasSuffix(l, ")") && !strings.Contains(l, ","):
		return "IP-CIDR," + strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "dip("), ")")) + "," + r
	default:
		return line
	}
}
