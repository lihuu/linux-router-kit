package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
)

// ImportDAEOptions configures importing an existing single-file or multi-file
// /etc/dae/config.dae (+ optional remote-rule-sources.conf) into SQLite.
type ImportDAEOptions struct {
	Root              string // defaults to "/"
	ConfigPath        string // defaults to /etc/dae/config.dae (relative to Root)
	RemoteSourcesPath string // defaults to /etc/dae/rules-src/remote-rule-sources.conf if present
	Apply             bool   // false = dry-run only (no DB writes); true = write into router.db & switch to sqlite_managed
}

// ImportDAEReport summarizes a dry-run or applied DAE reverse-import (strictly redacted).
type ImportDAEReport struct {
	ConfigPath        string   `json:"config_path"`
	RemoteSourcesPath string   `json:"remote_sources_path,omitempty"`
	Applied           bool     `json:"applied"`
	ActiveMode        string   `json:"active_mode"`
	Revision          int64    `json:"revision,omitempty"`
	BackupPath        string   `json:"backup_path,omitempty"`
	IncludedFiles     []string `json:"included_files"`
	Subscriptions     int      `json:"subscriptions"`
	Nodes             int      `json:"nodes"`
	Groups            int      `json:"groups"`
	DNSUpstreams      int      `json:"dns_upstreams"`
	DNSRules          int      `json:"dns_rules"`
	FakeIPEnabled     bool     `json:"fakeip_enabled"`
	Rulesets          int      `json:"rulesets"`
	ManualRules       int      `json:"manual_rules"`
	FallbackOutbound  string   `json:"fallback_outbound"`
	GeneratedBytes    int      `json:"generated_bytes"`
	DAEValidateOK     bool     `json:"dae_validate_ok"`
	DAEValidateOutput string   `json:"dae_validate_output,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

// ImportExternalDAE parses an existing /etc/dae/config.dae (including `include`
// files and optional `remote-rule-sources.conf`) into normalized SQLite models,
// verifies unidirectional generation + optional `dae validate`, and when Apply=true
// writes them into router.db and activates `sqlite_managed`.
func ImportExternalDAE(ctx context.Context, opts ImportDAEOptions, hooks ValidatorHooks) (ImportDAEReport, error) {
	root := opts.Root
	if root == "" {
		root = "/"
	}
	cfgRel := opts.ConfigPath
	if cfgRel == "" {
		cfgRel = "/etc/dae/config.dae"
	}
	cfgPath := cfgRel
	if root != "/" && !strings.HasPrefix(cfgPath, root) {
		cfgPath = rootJoin(root, cfgRel)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return ImportDAEReport{}, fmt.Errorf("read %s: %w", cfgPath, err)
	}

	baseDir := filepath.Dir(cfgPath)
	rsPath := opts.RemoteSourcesPath
	if rsPath == "" {
		cand := filepath.Join(baseDir, "rules-src", "remote-rule-sources.conf")
		if _, serr := os.Stat(cand); serr == nil {
			rsPath = cand
		}
	} else if root != "/" && !strings.HasPrefix(rsPath, root) {
		rsPath = rootJoin(root, rsPath)
	}

	type daeFile struct {
		rel  string
		text string
	}
	files := []daeFile{{rel: filepath.Base(cfgPath), text: string(raw)}}
	var includedNames []string
	for _, inc := range parseIncludeLines(string(raw)) {
		clean := filepath.Clean(inc)
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(baseDir, clean))
		if rerr != nil {
			continue
		}
		includedNames = append(includedNames, clean)
		files = append(files, daeFile{rel: clean, text: string(b)})
	}

	var warnings []string

	// 1. Parse global {}
	daeCfg := configdb.DAEConfig{
		Mode:                      "managed_custom",
		LANInterface:              "br-lan",
		DialMode:                  "domain",
		LogLevel:                  "info",
		AutoConfigKernelParameter: false,
		DisableWaitingNetwork:     true,
		FallbackOutbound:          "proxy",
	}
	for _, f := range files {
		if body, ok := extractTopBlockBody(f.text, "global"); ok {
			parseGlobalBlock(body, &daeCfg)
		}
	}

	// 2. Parse dns {}
	dnsCfg := configdb.DNSConfig{
		BindAddr:         "tcp+udp://127.0.0.1:15353",
		FallbackUpstream: "cn",
		HomeDNSEnabled:   true,
	}
	var dnsRules []configdb.DNSRule
	for _, f := range files {
		if body, ok := extractTopBlockBody(f.text, "dns"); ok {
			parseDNSBlock(body, &dnsCfg, &dnsRules)
		}
	}

	// 3. Parse subscription {} and node {} across all files
	var subs []configdb.DAESubscription
	seenSub := map[string]bool{}
	var nodes []configdb.DAENode
	seenNode := map[string]bool{}
	unnamedNodeIdx := 0
	for _, f := range files {
		if body, ok := extractTopBlockBody(f.text, "subscription"); ok {
			for _, ln := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
				name, val, ok := parseKVQuoted(ln)
				if !ok || seenSub[name] {
					continue
				}
				seenSub[name] = true
				// dae rejects absolute file:/// subscription URLs at runtime and resolves
				// relative file:// paths against the directory containing config.dae.
				// Preserve relative paths as-is (runtime rebuild stages them from /etc/dae),
				// and normalize any absolute file:/// path inside baseDir back to relative.
				if strings.HasPrefix(val, "file:///") {
					absSub := filepath.Clean(strings.TrimPrefix(val, "file://"))
					if relSub, rerr := filepath.Rel(baseDir, absSub); rerr == nil && relSub != "." && relSub != ".." && !strings.HasPrefix(relSub, ".."+string(filepath.Separator)) {
						val = "file://" + filepath.ToSlash(relSub)
						warnings = append(warnings, fmt.Sprintf("normalized absolute subscription %q path to relative %s", name, val))
					}
				}
				subs = append(subs, configdb.DAESubscription{
					ID:        int64(len(subs) + 1),
					Name:      name,
					URL:       val,
					MaskedURL: configdb.MaskURL(val),
					Enabled:   true,
					Position:  (len(subs) + 1) * 10,
				})
			}
		}
		if body, ok := extractTopBlockBody(f.text, "node"); ok {
			for _, ln := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
				clean := strings.TrimSpace(stripHashComment(ln))
				if clean == "" {
					continue
				}
				if name, val, ok := parseKVQuoted(clean); ok {
					if name == "mitm_local" || seenNode[name] {
						continue
					}
					seenNode[name] = true
					nodes = append(nodes, configdb.DAENode{
						ID:        int64(len(nodes) + 1),
						Name:      name,
						URI:       val,
						MaskedURI: configdb.MaskURL(val),
						Enabled:   true,
						Position:  (len(nodes) + 1) * 10,
					})
				} else if (strings.HasPrefix(clean, "'") && strings.HasSuffix(clean, "'")) ||
					(strings.HasPrefix(clean, `"`) && strings.HasSuffix(clean, `"`)) {
					uri := clean[1 : len(clean)-1]
					unnamedNodeIdx++
					name := fmt.Sprintf("node_%d", unnamedNodeIdx)
					for seenNode[name] {
						unnamedNodeIdx++
						name = fmt.Sprintf("node_%d", unnamedNodeIdx)
					}
					seenNode[name] = true
					nodes = append(nodes, configdb.DAENode{
						ID:        int64(len(nodes) + 1),
						Name:      name,
						URI:       uri,
						MaskedURI: configdb.MaskURL(uri),
						Enabled:   true,
						Position:  (len(nodes) + 1) * 10,
					})
				}
			}
		}
	}

	subIDByName := map[string]int64{}
	for _, s := range subs {
		subIDByName[s.Name] = s.ID
	}
	nodeIDByName := map[string]int64{}
	for _, n := range nodes {
		nodeIDByName[n.Name] = n.ID
	}

	// 4. Parse group {} across all files
	var groups []configdb.DAEGroup
	seenGroup := map[string]bool{}
	for _, f := range files {
		if body, ok := extractTopBlockBody(f.text, "group"); ok {
			for _, ng := range parseNamedSubBlocks(body) {
				if ng.name == "mitm_local" || seenGroup[ng.name] {
					continue
				}
				seenGroup[ng.name] = true
				g := configdb.DAEGroup{
					ID:       int64(len(groups) + 1),
					Name:     ng.name,
					Policy:   "min_moving_avg",
					Position: (len(groups) + 1) * 10,
				}
				parseGroupBody(ng.body, &g, subIDByName, nodeIDByName)
				groups = append(groups, g)
			}
		}
	}
	if len(groups) == 0 {
		groups = append(groups, configdb.DAEGroup{
			ID:       1,
			Name:     "proxy",
			Policy:   "min_moving_avg",
			Position: 10,
		})
		seenGroup["proxy"] = true
	}

	// 5. Parse remote-rule-sources.conf if present
	var rulesets []configdb.DAERuleset
	generatedStageFiles := map[string]bool{}
	if rsPath != "" {
		if rsRaw, rerr := os.ReadFile(rsPath); rerr == nil {
			parsedRS, stageFiles, rsWarns := parseRemoteRuleSourcesConf(string(rsRaw), seenGroup)
			rulesets = parsedRS
			generatedStageFiles = stageFiles
			warnings = append(warnings, rsWarns...)
		} else {
			warnings = append(warnings, fmt.Sprintf("could not read remote sources %s: %v", rsPath, rerr))
		}
	}

	// 6. Parse manual routing {} across non-generated files
	var manualRules []configdb.DAERule
	for _, f := range files {
		base := filepath.Base(f.rel)
		if generatedStageFiles[base] {
			continue
		}
		body, ok := extractTopBlockBody(f.text, "routing")
		if !ok {
			continue
		}
		stagePos := routingStagePosition(base)
		stmts := splitLogicalStatements(body)
		for idx, stmt := range stmts {
			if strings.HasPrefix(stmt, "fallback:") {
				fb := strings.TrimSpace(strings.TrimPrefix(stmt, "fallback:"))
				if fb == "reject" && !seenGroup["reject"] {
					fb = "block"
				}
				if fb != "" {
					daeCfg.FallbackOutbound = fb
				}
				continue
			}
			lhs, rhs, ok := strings.Cut(stmt, "->")
			if !ok {
				continue
			}
			lhs = strings.TrimSpace(lhs)
			rhs = strings.TrimSpace(rhs)
			if lhs == "" || rhs == "" || rhs == "mitm_local" {
				continue
			}
			if rhs == "reject" && !seenGroup["reject"] {
				rhs = "block"
				warnings = append(warnings, fmt.Sprintf("mapped routing outbound 'reject' -> 'block' in %s", f.rel))
			}
			// Try structured parse first; fall back to lossless raw_expr for compound/multi-arg rules.
			var r configdb.DAERule
			pr := configdb.ParseDAERuleLine(lhs + " -> " + rhs)
			if pr.Status == configdb.ParseStatusOK {
				r = pr.Rule
			} else {
				r = configdb.DAERule{
					Enabled:  true,
					Kind:     "raw",
					Value:    lhs,
					RawExpr:  lhs,
					Outbound: rhs,
				}
			}
			r.Enabled = true
			r.Position = stagePos + idx
			r.Comment = f.rel
			manualRules = append(manualRules, r)
		}
	}

	// 7. Build candidate snapshot & validate unidirectional generation + dae validate
	livePath := liveDBPath(root)
	var baseSnap configdb.Snapshot
	hasLiveDB := false
	if _, serr := os.Stat(livePath); serr == nil {
		stRO, oerr := configdb.Open(livePath, configdb.OpenOptions{ReadOnly: true})
		if oerr != nil {
			return ImportDAEReport{}, oerr
		}
		s, rerr := stRO.ReadSnapshot(ctx)
		_ = stRO.Close()
		if rerr != nil {
			return ImportDAEReport{}, rerr
		}
		baseSnap = s
		hasLiveDB = true
	}

	candSnap := baseSnap
	candSnap.DAE = daeCfg
	candSnap.DNS = dnsCfg
	candSnap.DNSRules = dnsRules
	candSnap.DAESubscriptions = subs
	candSnap.DAENodes = nodes
	candSnap.DAEGroups = groups
	candSnap.DAERulesets = rulesets
	candSnap.DAERules = manualRules
	if candSnap.DAERulesetEntries == nil {
		candSnap.DAERulesetEntries = map[int64][]configdb.DAERulesetEntry{}
	}

	daeArt, gerr := configgen.GenerateDAE(candSnap, nil, "", configgen.DefaultRuntimeDir)
	if gerr != nil {
		return ImportDAEReport{}, fmt.Errorf("candidate DAE generation failed: %w", gerr)
	}

	rep := ImportDAEReport{
		ConfigPath:        cfgPath,
		RemoteSourcesPath: rsPath,
		Applied:           false,
		ActiveMode:        baseSnap.Meta.ActiveMode,
		IncludedFiles:     includedNames,
		Subscriptions:     len(subs),
		Nodes:             len(nodes),
		Groups:            len(groups),
		DNSUpstreams:      len(dnsCfg.Upstreams),
		DNSRules:          len(dnsRules),
		FakeIPEnabled:     dnsCfg.FakeIPEnabled,
		Rulesets:          len(rulesets),
		ManualRules:       len(manualRules),
		FallbackOutbound:  daeCfg.FallbackOutbound,
		GeneratedBytes:    len(daeArt.ConfigText),
		Warnings:          warnings,
	}

	if hooks.ValidateDAE != nil && daeArt.ConfigText != "" {
		tmpFile, terr := os.CreateTemp("", ".lrk-imp-dae-*.dae")
		if terr != nil {
			return rep, terr
		}
		tmpPath := tmpFile.Name()
		_, werr := tmpFile.Write([]byte(daeArt.ConfigText))
		_ = tmpFile.Chmod(0640)
		_ = tmpFile.Close()
		if werr != nil {
			_ = os.Remove(tmpPath)
			return rep, werr
		}
		verr := hooks.ValidateDAE(tmpPath)
		_ = os.Remove(tmpPath)
		if verr != nil {
			rep.DAEValidateOK = false
			rep.DAEValidateOutput = verr.Error()
			return rep, fmt.Errorf("candidate dae validate failed: %w", verr)
		}
		rep.DAEValidateOK = true
	}

	if !opts.Apply {
		return rep, nil
	}

	if !hasLiveDB {
		return rep, errors.New("router.db does not exist yet; run `router-kit migrate prepare && import && verify && activate` first")
	}

	st, err := configdb.Open(livePath, configdb.OpenOptions{})
	if err != nil {
		return rep, err
	}
	defer st.Close()

	backupPath := filepath.Join(filepath.Dir(livePath), "backups", "router.db.pre-import-dae."+time.Now().UTC().Format("20060102T150405Z"))
	if berr := st.Backup(ctx, backupPath); berr != nil {
		return rep, fmt.Errorf("backup router.db before import-dae: %w", berr)
	}
	rep.BackupPath = backupPath

	curSnap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return rep, err
	}
	curSnap.DAE = daeCfg
	curSnap.DNS = dnsCfg
	curSnap.DNSRules = dnsRules
	curSnap.DAESubscriptions = subs
	curSnap.DAENodes = nodes
	curSnap.DAEGroups = groups
	curSnap.DAERulesets = rulesets
	curSnap.DAERules = manualRules

	newRev, err := st.ApplyFullSnapshot(ctx, curSnap.Meta.CurrentRevision, "migrate-import-dae", "import external /etc/dae config into sqlite_managed", curSnap)
	if err != nil {
		return rep, err
	}
	if err := st.SetActiveMode(ctx, "sqlite_managed"); err != nil {
		return rep, err
	}
	if err := st.IntegrityCheck(ctx); err != nil {
		return rep, err
	}
	if err := st.ForeignKeyCheck(ctx); err != nil {
		return rep, err
	}
	rep.Applied = true
	rep.ActiveMode = "sqlite_managed"
	rep.Revision = newRev
	return rep, nil
}

func parseIncludeLines(src string) []string {
	body, ok := extractTopBlockBody(src, "include")
	if !ok {
		return nil
	}
	var out []string
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(stripHashComment(raw))
		line = strings.Trim(line, `"'`)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func stripHashComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func parseKVQuoted(line string) (string, string, bool) {
	clean := strings.TrimSpace(stripHashComment(line))
	k, v, ok := strings.Cut(clean, ":")
	if !ok {
		return "", "", false
	}
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if k == "" || len(v) < 2 {
		return "", "", false
	}
	if (v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"') {
		return k, v[1 : len(v)-1], true
	}
	return "", "", false
}

func parseGlobalBlock(body string, cfg *configdb.DAEConfig) {
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		clean := strings.TrimSpace(stripHashComment(raw))
		if clean == "" {
			continue
		}
		k, v, ok := strings.Cut(clean, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		vRaw := strings.TrimSpace(v)
		vUnq := strings.Trim(vRaw, `"'`)
		switch k {
		case "lan_interface":
			cfg.LANInterface = vUnq
		case "dial_mode":
			cfg.DialMode = vUnq
		case "log_level":
			cfg.LogLevel = vUnq
		case "auto_config_kernel_parameter":
			cfg.AutoConfigKernelParameter = strings.EqualFold(vUnq, "true")
		case "disable_waiting_network":
			cfg.DisableWaitingNetwork = strings.EqualFold(vUnq, "true")
		default:
			cfg.ExtraGlobalLines = append(cfg.ExtraGlobalLines, k+": "+vRaw)
		}
	}
}

type namedBlock struct {
	name string
	body string
}

func parseNamedSubBlocks(src string) []namedBlock {
	var out []namedBlock
	inSingle, inDouble, inComment := false, false, false
	depth := 0
	var curName string
	var openIdx int
	lineStart := 0
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				lineStart = i + 1
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '#':
			inComment = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\n':
			lineStart = i + 1
		case '{':
			if depth == 0 {
				prefix := strings.TrimSpace(src[lineStart:i])
				fields := strings.Fields(prefix)
				if len(fields) > 0 {
					curName = fields[len(fields)-1]
				} else {
					curName = ""
				}
				openIdx = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && curName != "" {
					out = append(out, namedBlock{name: curName, body: src[openIdx+1 : i]})
					curName = ""
				}
			}
		}
	}
	return out
}

func parseDNSBlock(body string, cfg *configdb.DNSConfig, rules *[]configdb.DNSRule) {
	// First handle direct top-level key: value lines outside sub-blocks.
	depth := 0
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		clean := strings.TrimSpace(stripHashComment(raw))
		if clean == "" {
			continue
		}
		opens := strings.Count(clean, "{")
		closes := strings.Count(clean, "}")
		if depth == 0 && opens == 0 && closes == 0 {
			if k, v, ok := strings.Cut(clean, ":"); ok {
				k = strings.TrimSpace(k)
				vRaw := strings.TrimSpace(v)
				vUnq := strings.Trim(vRaw, `"'`)
				if k == "bind" {
					cfg.BindAddr = vUnq
				} else {
					cfg.ExtraOptions = append(cfg.ExtraOptions, k+": "+vRaw)
				}
			}
		}
		depth += opens - closes
		if depth < 0 {
			depth = 0
		}
	}

	for _, sb := range parseNamedSubBlocks(body) {
		switch sb.name {
		case "upstream":
			for _, ln := range strings.Split(strings.ReplaceAll(sb.body, "\r\n", "\n"), "\n") {
				if k, v, ok := parseKVQuoted(ln); ok {
					cfg.Upstreams = append(cfg.Upstreams, configdb.DNSUpstream{Name: k, URL: v})
				}
			}
		case "fixed_domain_ttl":
			if cfg.FixedDomainTTL == nil {
				cfg.FixedDomainTTL = map[string]int{}
			}
			for _, ln := range strings.Split(strings.ReplaceAll(sb.body, "\r\n", "\n"), "\n") {
				clean := strings.TrimSpace(stripHashComment(ln))
				if k, v, ok := strings.Cut(clean, ":"); ok {
					k = strings.TrimSpace(k)
					if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && k != "" {
						cfg.FixedDomainTTL[k] = n
					}
				}
			}
		case "fakeip":
			for _, ln := range strings.Split(strings.ReplaceAll(sb.body, "\r\n", "\n"), "\n") {
				clean := strings.TrimSpace(stripHashComment(ln))
				if k, v, ok := strings.Cut(clean, ":"); ok {
					k = strings.TrimSpace(k)
					vUnq := strings.Trim(strings.TrimSpace(v), `"'`)
					switch k {
					case "enabled":
						cfg.FakeIPEnabled = strings.EqualFold(vUnq, "true")
					case "inet4_range":
						cfg.FakeIPInet4Range = vUnq
					case "ttl":
						if n, err := strconv.Atoi(vUnq); err == nil {
							cfg.FakeIPTTL = n
						}
					case "store":
						cfg.FakeIPStore = vUnq
					case "direct_upstream":
						cfg.FakeIPDirectUpstream = vUnq
					}
				}
			}
		case "routing":
			for _, rb := range parseNamedSubBlocks(sb.body) {
				if rb.name != "request" {
					continue
				}
				for _, stmt := range splitLogicalStatements(rb.body) {
					if strings.HasPrefix(stmt, "fallback:") {
						cfg.FallbackUpstream = strings.TrimSpace(strings.TrimPrefix(stmt, "fallback:"))
						continue
					}
					lhs, rhs, ok := strings.Cut(stmt, "->")
					if !ok {
						continue
					}
					lhs = strings.TrimSpace(lhs)
					rhs = strings.TrimSpace(rhs)
					if lhs == "" || rhs == "" {
						continue
					}
					*rules = append(*rules, configdb.DNSRule{
						Position: (len(*rules) + 1) * 10,
						Enabled:  true,
						Kind:     "native",
						Value:    lhs,
						Target:   rhs,
					})
				}
			}
		}
	}
}

func parseGroupBody(body string, g *configdb.DAEGroup, subIDByName, nodeIDByName map[string]int64) {
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		clean := strings.TrimSpace(stripHashComment(raw))
		if clean == "" {
			continue
		}
		k, v, ok := strings.Cut(clean, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "policy":
			g.Policy = v
		case "filter":
			if inner, ok := matchSimpleSingleFunc(v, "subtag"); ok {
				if id, exists := subIDByName[inner]; exists {
					g.Members = append(g.Members, configdb.DAEGroupMember{
						MemberKind:     "subscription",
						SubscriptionID: id,
						Position:       (len(g.Members) + 1) * 10,
					})
					continue
				}
			}
			if inner, ok := matchSimpleSingleFunc(v, "name"); ok {
				if id, exists := nodeIDByName[inner]; exists {
					g.Members = append(g.Members, configdb.DAEGroupMember{
						MemberKind: "node",
						NodeID:     id,
						Position:   (len(g.Members) + 1) * 10,
					})
					continue
				}
			}
			g.ExtraFilters = append(g.ExtraFilters, v)
		default:
			g.ExtraOptions = append(g.ExtraOptions, k+": "+v)
		}
	}
}

func matchSimpleSingleFunc(expr, fn string) (string, bool) {
	if !strings.HasPrefix(expr, fn+"(") || !strings.HasSuffix(expr, ")") {
		return "", false
	}
	inner := strings.TrimSpace(expr[len(fn)+1 : len(expr)-1])
	if inner == "" || strings.ContainsAny(inner, "(),:&|!") {
		return "", false
	}
	return strings.Trim(inner, `"'`), true
}

func parseRemoteRuleSourcesConf(raw string, validGroups map[string]bool) ([]configdb.DAERuleset, map[string]bool, []string) {
	var out []configdb.DAERuleset
	var warnings []string
	stageFiles := map[string]bool{}
	stageBase := map[string]int{
		"download": 300,
		"isp":      400,
		"reject":   500,
		"direct":   600,
		"proxy":    800,
	}
	stageFileName := map[string]string{
		"download": "20-download.dae",
		"isp":      "30-isp.dae",
		"reject":   "40-reject.dae",
		"direct":   "50-direct.dae",
		"proxy":    "60-proxy.dae",
	}
	stageCount := map[string]int{}
	inSection := false
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		clean := strings.TrimSpace(stripHashComment(ln))
		if clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
			inSection = strings.EqualFold(strings.TrimSpace(clean[1:len(clean)-1]), "filter_remote")
			continue
		}
		if !inSection {
			continue
		}
		parts := strings.Split(clean, ",")
		if len(parts) < 2 {
			continue
		}
		srcURL := strings.TrimSpace(parts[0])
		if srcURL == "" {
			continue
		}
		name, policy, proto, stage := "", "proxy", "", ""
		enabled := true
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if !ok {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			switch k {
			case "tag", "name":
				name = v
			case "policy", "outbound":
				policy = v
			case "proto":
				proto = strings.ToLower(v)
			case "stage":
				stage = strings.ToLower(v)
			case "enabled":
				enabled = strings.EqualFold(v, "true")
			}
		}
		if name == "" {
			name = fmt.Sprintf("ruleset_%d", len(out)+1)
		}
		if policy == "reject" && !validGroups["reject"] {
			policy = "block"
			warnings = append(warnings, fmt.Sprintf("mapped ruleset %q policy 'reject' -> 'block'", name))
		}
		basePos, ok := stageBase[stage]
		if !ok {
			basePos = 900
		}
		if fn, ok := stageFileName[stage]; ok {
			stageFiles[fn] = true
		}
		pos := basePos + stageCount[stage]*5
		stageCount[stage]++
		out = append(out, configdb.DAERuleset{
			Position:        pos,
			Name:            name,
			SourceURL:       srcURL,
			MaskedSourceURL: configdb.MaskURL(srcURL),
			DefaultOutbound: policy,
			Proto:           proto,
			Enabled:         enabled,
		})
	}
	return out, stageFiles, warnings
}

func routingStagePosition(base string) int {
	switch {
	case strings.HasPrefix(base, "00-"):
		return 100
	case strings.HasPrefix(base, "10-"):
		return 200
	case strings.HasPrefix(base, "20-"):
		return 300
	case strings.HasPrefix(base, "30-"):
		return 400
	case strings.HasPrefix(base, "40-"):
		return 500
	case strings.HasPrefix(base, "50-"):
		return 600
	case strings.HasPrefix(base, "55-"):
		return 700
	case strings.HasPrefix(base, "60-"):
		return 800
	default:
		return 250
	}
}

// splitLogicalStatements collapses multi-line parenthesized DAE expressions
// (such as `domain(\n  suffix: a,\n  suffix: b\n) -> direct`) into single lines.
func splitLogicalStatements(body string) []string {
	var out []string
	var buf strings.Builder
	parenDepth := 0
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		clean := strings.TrimSpace(stripHashComment(raw))
		if clean == "" {
			continue
		}
		if buf.Len() > 0 {
			buf.WriteByte(' ')
		}
		buf.WriteString(clean)
		parenDepth += strings.Count(clean, "(") - strings.Count(clean, ")")
		if parenDepth <= 0 {
			parenDepth = 0
			stmt := strings.TrimSpace(buf.String())
			if stmt != "" {
				out = append(out, stmt)
			}
			buf.Reset()
		}
	}
	if rem := strings.TrimSpace(buf.String()); rem != "" {
		out = append(out, rem)
	}
	return out
}
