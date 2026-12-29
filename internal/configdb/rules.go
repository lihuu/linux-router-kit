package configdb

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

const (
	RuleKindDomain         = "domain"
	RuleKindDomainSuffix   = "domain_suffix"
	RuleKindDomainKeyword  = "domain_keyword"
	RuleKindDomainWildcard = "domain_wildcard"
	RuleKindGeosite        = "geosite"
	RuleKindGeoIP          = "geoip"
	RuleKindIPCIDR         = "ip_cidr"
	RuleKindSrcIPCIDR      = "src_ip_cidr"
	RuleKindDstPort        = "dst_port"
	RuleKindSrcPort        = "src_port"
	RuleKindL4Proto        = "l4proto"
	RuleKindProcessName    = "process_name"
	RuleKindNative         = "native"
)

// ParseStatus classifies one parsed rule line without silently downgrading errors.
type ParseStatus string

const (
	ParseStatusOK          ParseStatus = "ok"
	ParseStatusComment     ParseStatus = "comment"
	ParseStatusSkipped     ParseStatus = "skipped"
	ParseStatusUnsupported ParseStatus = "unsupported"
)

// RuleParseResult captures the outcome of parsing one rule line.
type RuleParseResult struct {
	Status ParseStatus
	Rule   DAERule
	Reason string
}

var (
	outboundNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	knownOptions   = map[string]bool{
		"no-resolve":       true,
		"force-remote-dns": true,
		"pre-matching":     true,
	}
	builtinOutbounds = map[string]bool{
		"direct":      true,
		"proxy":       true,
		"block":       true,
		"must_direct": true,
		"must_rules":  true,
	}
)

// IsBuiltinOutbound reports whether name is a built-in DAE outbound action/group.
func IsBuiltinOutbound(name string) bool {
	return builtinOutbounds[strings.TrimSpace(name)]
}

// ValidateOutboundName validates an outbound identifier.
func ValidateOutboundName(name string) (string, error) {
	o := strings.TrimSpace(name)
	if !outboundNameRe.MatchString(o) {
		return "", fmt.Errorf("invalid outbound name %q", name)
	}
	return o, nil
}

// ValidateRuleKind checks that kind is one of the canonical structured rule kinds.
func ValidateRuleKind(kind string) error {
	switch kind {
	case RuleKindDomain, RuleKindDomainSuffix, RuleKindDomainKeyword, RuleKindDomainWildcard,
		RuleKindGeosite, RuleKindGeoIP, RuleKindIPCIDR, RuleKindSrcIPCIDR,
		RuleKindDstPort, RuleKindSrcPort, RuleKindL4Proto, RuleKindProcessName, RuleKindNative:
		return nil
	default:
		return fmt.Errorf("unsupported rule kind %q", kind)
	}
}

func hasForbiddenRuleChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00{}")
}

// ParseDAERuleLine parses either Quantumult X/Clash syntax or native DAE syntax
// into a structured DAERule. Unsupported syntax is explicitly reported and never
// coerced to direct.
func ParseDAERuleLine(raw string) RuleParseResult {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
		return RuleParseResult{Status: ParseStatusComment}
	}
	if hasForbiddenRuleChars(line) {
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: "contains forbidden characters"}
	}
	if strings.Contains(line, "->") {
		left, right, ok := strings.Cut(line, "->")
		if !ok {
			return RuleParseResult{Status: ParseStatusUnsupported, Reason: "malformed native DAE rule"}
		}
		expr := strings.TrimSpace(left)
		out, err := ValidateOutboundName(right)
		if err != nil || expr == "" {
			return RuleParseResult{Status: ParseStatusUnsupported, Reason: "invalid native DAE matcher or outbound"}
		}
		if rule, ok := parseSimpleNativeMatcher(expr, out); ok {
			return RuleParseResult{Status: ParseStatusOK, Rule: rule}
		}
		return RuleParseResult{
			Status: ParseStatusOK,
			Rule: DAERule{
				Enabled:  true,
				Kind:     RuleKindNative,
				Value:    expr,
				RawExpr:  expr,
				Outbound: out,
			},
		}
	}

	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: "expected KIND,VALUE,OUTBOUND or native DAE rule"}
	}
	kindToken := strings.ToUpper(strings.TrimSpace(parts[0]))
	switch kindToken {
	case "USER-AGENT", "URL-REGEX":
		return RuleParseResult{Status: ParseStatusSkipped, Reason: "intentionally unsupported HTTP matcher " + kindToken}
	case "AND", "OR", "NOT", "RULE-SET", "FINAL", "MATCH", "DEST-PORT":
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: "unsupported compound or meta rule type " + kindToken}
	}

	canonKind, ok := mapRuleKindToken(kindToken)
	if !ok {
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: "unknown rule type " + kindToken}
	}
	if len(parts) < 3 {
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: "missing outbound in " + kindToken}
	}
	val := strings.TrimSpace(parts[1])
	if val == "" {
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: "empty rule value"}
	}
	if canonKind == RuleKindL4Proto {
		val = strings.ToLower(val)
	}

	// Trailing options after outbound: e.g. IP-CIDR,1.2.3.0/24,direct,no-resolve
	outRaw := strings.TrimSpace(parts[2])
	var opts []string
	for _, opt := range parts[3:] {
		o := strings.ToLower(strings.TrimSpace(opt))
		if o == "" {
			continue
		}
		if !knownOptions[o] {
			return RuleParseResult{Status: ParseStatusUnsupported, Reason: "unknown rule option " + o}
		}
		opts = append(opts, o)
	}
	out, err := ValidateOutboundName(outRaw)
	if err != nil {
		return RuleParseResult{Status: ParseStatusUnsupported, Reason: err.Error()}
	}
	return RuleParseResult{
		Status: ParseStatusOK,
		Rule: DAERule{
			Enabled:  true,
			Kind:     canonKind,
			Value:    val,
			Outbound: out,
			Options:  opts,
		},
	}
}

// ParseRulesetBody parses a downloaded rule-set text into entries inheriting the
// ruleset's default outbound (never coercing unsupported lines to direct).
func ParseRulesetBody(body string) (entries []DAERulesetEntry, skipped int, unsupported []string) {
	pos := 0
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		if hasForbiddenRuleChars(line) {
			skipped++
			unsupported = append(unsupported, raw)
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) >= 2 {
			kindToken := strings.ToUpper(strings.TrimSpace(parts[0]))
			if kindToken == "USER-AGENT" || kindToken == "URL-REGEX" {
				skipped++
				continue
			}
			if canonKind, ok := mapRuleKindToken(kindToken); ok {
				val := strings.TrimSpace(parts[1])
				if val == "" {
					skipped++
					continue
				}
				if canonKind == RuleKindL4Proto {
					val = strings.ToLower(val)
				}
				pos += 10
				entries = append(entries, DAERulesetEntry{
					Position: pos,
					Kind:     canonKind,
					Value:    val,
				})
				continue
			}
			skipped++
			unsupported = append(unsupported, line)
			continue
		}
		if !strings.ContainsAny(line, " \t,") {
			clean := strings.TrimPrefix(strings.TrimPrefix(line, "+."), ".")
			if clean != "" {
				pos += 10
				entries = append(entries, DAERulesetEntry{
					Position: pos,
					Kind:     RuleKindDomainSuffix,
					Value:    clean,
				})
				continue
			}
		}
		skipped++
		unsupported = append(unsupported, line)
	}
	return entries, skipped, unsupported
}

func mapRuleKindToken(token string) (string, bool) {
	switch token {
	case "DOMAIN-SUFFIX", "HOST-SUFFIX":
		return RuleKindDomainSuffix, true
	case "DOMAIN", "DOMAIN-FULL", "HOST":
		return RuleKindDomain, true
	case "DOMAIN-KEYWORD", "HOST-KEYWORD":
		return RuleKindDomainKeyword, true
	case "DOMAIN-WILDCARD", "HOST-WILDCARD":
		return RuleKindDomainWildcard, true
	case "GEOSITE":
		return RuleKindGeosite, true
	case "GEOIP":
		return RuleKindGeoIP, true
	case "IP-CIDR", "IP-CIDR6", "IP6-CIDR":
		return RuleKindIPCIDR, true
	case "SRC-IP-CIDR", "SRC-IP-CIDR6":
		return RuleKindSrcIPCIDR, true
	case "DST-PORT":
		return RuleKindDstPort, true
	case "SRC-PORT":
		return RuleKindSrcPort, true
	case "L4PROTO":
		return RuleKindL4Proto, true
	case "PROCESS-NAME":
		return RuleKindProcessName, true
	default:
		return "", false
	}
}

func parseSimpleNativeMatcher(expr, out string) (DAERule, bool) {
	if strings.Contains(expr, "&&") || strings.Contains(expr, "||") || strings.Contains(expr, "!") {
		return DAERule{}, false
	}
	makeRule := func(kind, val string) (DAERule, bool) {
		val = strings.TrimSpace(val)
		if val == "" || strings.Contains(val, ",") {
			return DAERule{}, false
		}
		return DAERule{Enabled: true, Kind: kind, Value: val, Outbound: out}, true
	}
	switch {
	case strings.HasPrefix(expr, "domain(suffix:") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindDomainSuffix, strings.TrimSuffix(strings.TrimPrefix(expr, "domain(suffix:"), ")"))
	case strings.HasPrefix(expr, "domain(full:") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindDomain, strings.TrimSuffix(strings.TrimPrefix(expr, "domain(full:"), ")"))
	case strings.HasPrefix(expr, "domain(keyword:") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindDomainKeyword, strings.TrimSuffix(strings.TrimPrefix(expr, "domain(keyword:"), ")"))
	case strings.HasPrefix(expr, "domain(wildcard:") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindDomainWildcard, strings.TrimSuffix(strings.TrimPrefix(expr, "domain(wildcard:"), ")"))
	case strings.HasPrefix(expr, "domain(geosite:") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindGeosite, strings.TrimSuffix(strings.TrimPrefix(expr, "domain(geosite:"), ")"))
	case strings.HasPrefix(expr, "dip(geoip:") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindGeoIP, strings.TrimSuffix(strings.TrimPrefix(expr, "dip(geoip:"), ")"))
	case strings.HasPrefix(expr, "dip(") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindIPCIDR, strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "dip("), ")")), `"'`))
	case strings.HasPrefix(expr, "sip(") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindSrcIPCIDR, strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "sip("), ")")), `"'`))
	case strings.HasPrefix(expr, "dport(") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindDstPort, strings.TrimSuffix(strings.TrimPrefix(expr, "dport("), ")"))
	case strings.HasPrefix(expr, "sport(") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindSrcPort, strings.TrimSuffix(strings.TrimPrefix(expr, "sport("), ")"))
	case strings.HasPrefix(expr, "l4proto(") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindL4Proto, strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(expr, "l4proto("), ")")))
	case strings.HasPrefix(expr, "pname(") && strings.HasSuffix(expr, ")"):
		return makeRule(RuleKindProcessName, strings.TrimSuffix(strings.TrimPrefix(expr, "pname("), ")"))
	default:
		return DAERule{}, false
	}
}

// RenderDAERule renders a structured DAERule into canonical DAE syntax.
func RenderDAERule(r DAERule) string {
	return RenderDAEMatcher(r.Kind, r.Value, r.RawExpr) + " -> " + r.Outbound
}

// RenderDAEMatcher renders just the matcher portion of a DAE rule.
func RenderDAEMatcher(kind, value, rawExpr string) string {
	switch kind {
	case RuleKindDomain:
		return "domain(full: " + value + ")"
	case RuleKindDomainSuffix:
		return "domain(suffix: " + value + ")"
	case RuleKindDomainKeyword:
		return "domain(keyword: " + value + ")"
	case RuleKindDomainWildcard:
		return "domain(regexp: '" + wildcardToDAERegexp(value) + "')"
	case RuleKindGeosite:
		return "domain(geosite: " + value + ")"
	case RuleKindGeoIP:
		return "dip(geoip: " + value + ")"
	case RuleKindIPCIDR:
		return "dip(" + quoteDAEIPv6Token(value) + ")"
	case RuleKindSrcIPCIDR:
		return "sip(" + quoteDAEIPv6Token(value) + ")"
	case RuleKindDstPort:
		return "dport(" + value + ")"
	case RuleKindSrcPort:
		return "sport(" + value + ")"
	case RuleKindL4Proto:
		return "l4proto(" + strings.ToLower(value) + ")"
	case RuleKindProcessName:
		return "pname(" + value + ")"
	case RuleKindNative:
		if rawExpr != "" {
			return rawExpr
		}
		return value
	default:
		return value
	}
}

func quoteDAEIPv6Token(v string) string {
	s := strings.TrimSpace(v)
	if strings.Contains(s, ":") && !strings.HasPrefix(s, "'") && !strings.HasPrefix(s, `"`) {
		return "'" + s + "'"
	}
	return s
}

func wildcardToDAERegexp(pattern string) string {
	quoted := regexp.QuoteMeta(strings.TrimSpace(pattern))
	quoted = strings.ReplaceAll(quoted, `\*`, `.*`)
	quoted = strings.ReplaceAll(quoted, `\?`, `.`)
	return "^" + quoted + "$"
}

// DetectRuleShadows checks ordered enabled rules for overlapping earlier rules
// that shadow later rules, without ever mutating or reordering the user's list.
func DetectRuleShadows(rules []DAERule) []RuleShadowWarning {
	var warnings []RuleShadowWarning
	type seenRule struct {
		rule DAERule
		val  string
	}
	var prior []seenRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		curVal := strings.ToLower(strings.TrimSpace(r.Value))
		for _, p := range prior {
			reason := ""
			if p.rule.Kind == r.Kind && p.val == curVal {
				reason = "exact duplicate matcher earlier in rule list"
			} else if p.rule.Kind == RuleKindDomainSuffix && (r.Kind == RuleKindDomain || r.Kind == RuleKindDomainSuffix) {
				if curVal == p.val || strings.HasSuffix(curVal, "."+p.val) {
					reason = fmt.Sprintf("earlier suffix %q shadows %s %q", p.rule.Value, r.Kind, r.Value)
				}
			} else if p.rule.Kind == RuleKindDomainKeyword && (r.Kind == RuleKindDomain || r.Kind == RuleKindDomainSuffix || r.Kind == RuleKindDomainKeyword) {
				if p.val != "" && strings.Contains(curVal, p.val) {
					reason = fmt.Sprintf("earlier keyword %q shadows %s %q", p.rule.Value, r.Kind, r.Value)
				}
			}
			if reason != "" {
				warnings = append(warnings, RuleShadowWarning{
					EarlierID:       p.rule.ID,
					EarlierPosition: p.rule.Position,
					EarlierKind:     p.rule.Kind,
					EarlierValue:    p.rule.Value,
					ShadowedID:      r.ID,
					ShadowedPos:     r.Position,
					ShadowedKind:    r.Kind,
					ShadowedValue:   r.Value,
					Reason:          reason,
				})
				break
			}
		}
		prior = append(prior, seenRule{rule: r, val: curVal})
	}
	return warnings
}

// MaskURL strips credentials, paths, query parameters, and fragments from URLs/node URIs.
func MaskURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "***"
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Opaque != "" || ((scheme == "vmess" || scheme == "ssr" || scheme == "ss") && u.User == nil) {
		return scheme + "://***"
	}
	hostname := u.Hostname()
	port := u.Port()
	if hostname == "" || strings.ContainsAny(hostname, "=+/ \t\r\n") {
		return scheme + "://***"
	}
	host := hostname
	if port != "" {
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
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
	return b.String()
}
