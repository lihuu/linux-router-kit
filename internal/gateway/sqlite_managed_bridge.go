package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
)

func configDBModeReadOnly() (string, *configdb.Snapshot, bool) {
	st, err := openConfigDBReadOnly()
	if err != nil {
		return "", nil, false
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return "", nil, false
	}
	return snap.Meta.ActiveMode, &snap, true
}

// buildDAESourcesResponseFromSQLite serves dae_sources directly from SQLite in
// sqlite_managed and external_dae modes, retiring reverse-parsing of config.dae
// and dae-rules.json for managed installations.
func buildDAESourcesResponseFromSQLite(message string) (*daeSourcesResponse, bool, error) {
	mode, snap, ok := configDBModeReadOnly()
	if !ok || (mode != "sqlite_managed" && mode != "external_dae") {
		return nil, false, nil
	}
	installed := daeSourcesResolveBin() != ""
	isActive := daeSourcesIsActive()

	if mode == "external_dae" || snap.DAE.Mode == "external" {
		reason := "当前由外部自定义 DAE 配置与脚本维护，此处仅提供只读展示，不会覆盖现有配置"
		if snap.DAE.ExternalReason != "" {
			reason = snap.DAE.ExternalReason
		}
		cfgPath := snap.DAE.CustomPath
		if cfgPath == "" {
			cfgPath = daeSourcesConfigPath()
		}
		resp := &daeSourcesResponse{
			ConfigPath:            cfgPath,
			Editable:              false,
			ReadOnlyReason:        reason,
			LegacySubScript:       daeSourcesLegacyCheck(),
			LegacyRulesScript:     daeSourcesLegacyRulesCheck(),
			DAEInstalled:          installed,
			DAEActive:             isActive,
			RoutingMode:           "external",
			RoutingEditable:       false,
			RoutingReadOnlyReason: reason,
			Entries:               []daeSourceEntry{},
			Message:               message,
		}
		populateExternalDAEReadOnlyView(resp, cfgPath)
		return resp, true, nil
	}

	entries := make([]daeSourceEntry, 0, len(snap.DAESubscriptions)+len(snap.DAENodes))
	inProxySub := map[int64]bool{}
	inProxyNode := map[int64]bool{}
	for _, g := range snap.DAEGroups {
		if g.Name == "proxy" {
			for _, m := range g.Members {
				if m.MemberKind == "subscription" {
					inProxySub[m.SubscriptionID] = true
				} else if m.MemberKind == "node" {
					inProxyNode[m.NodeID] = true
				}
			}
		}
	}
	for _, s := range snap.DAESubscriptions {
		scheme, host, masked := maskDAESourceURL(s.URL)
		entries = append(entries, daeSourceEntry{
			Kind:         "subscription",
			Name:         s.Name,
			Scheme:       scheme,
			Host:         host,
			MaskedURL:    masked,
			InProxyGroup: inProxySub[s.ID],
		})
	}
	for _, n := range snap.DAENodes {
		scheme, host, masked := maskDAESourceURL(n.URI)
		entries = append(entries, daeSourceEntry{
			Kind:         "node",
			Name:         n.Name,
			Scheme:       scheme,
			Host:         host,
			MaskedURL:    masked,
			InProxyGroup: inProxyNode[n.ID],
		})
	}

	prof := &DAERulesProfile{
		Rules:    make([]string, 0, len(snap.DAERules)),
		RuleSets: make([]string, 0, len(snap.DAERulesets)),
		Fallback: snap.DAE.FallbackOutbound,
	}
	var renderedLines []string
	for _, r := range snap.DAERules {
		if !r.Enabled {
			continue
		}
		line := configdb.RenderDAERule(r)
		renderedLines = append(renderedLines, line)
		prof.Rules = append(prof.Rules, daeMatcherLineToFlat(line))
	}
	for _, rs := range snap.DAERulesets {
		if !rs.Enabled {
			continue
		}
		prof.RuleSets = append(prof.RuleSets, rs.MaskedSourceURL+","+rs.DefaultOutbound)
	}
	renderedLines = append(renderedLines, "fallback: "+snap.DAE.FallbackOutbound)

	return &daeSourcesResponse{
		ConfigPath:      filepath.Join(runtimeArtifactsDir, "config.dae"),
		Editable:        true,
		DAEInstalled:    installed,
		DAEActive:       isActive,
		RoutingMode:     "sqlite_managed",
		RoutingBody:     strings.Join(renderedLines, "\n"),
		RoutingEditable: true,
		RulesProfile:    prof,
		Entries:         entries,
		Message:         message,
	}, true, nil
}

// handleDAESourceOpSQLite routes legacy dae_source_op mutations through SQLite
// and unidirectional rebuild when active_mode is sqlite_managed or external_dae.
func handleDAESourceOpSQLite(q request) (any, bool, error) {
	mode, snap, ok := configDBModeReadOnly()
	if !ok || (mode != "sqlite_managed" && mode != "external_dae") {
		return nil, false, nil
	}
	if mode == "external_dae" || snap.DAE.Mode == "external" {
		return nil, true, errors.New("外部原生 DAE 模式下禁止直接修改配置，请先显式导入或切换模式")
	}
	if err := rejectIfPendingTxn(); err != nil {
		return nil, true, err
	}

	op := strings.TrimSpace(q.DAESourceOp)
	if op == "save_routing" {
		return nil, true, errors.New("SQLite 托管模式已禁用全文直接覆盖 routing，请使用结构化规则或批量导入")
	}

	st, err := openConfigDBReadWrite()
	if err != nil {
		return nil, true, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	curSnap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return nil, true, err
	}
	rev := curSnap.Meta.CurrentRevision

	switch op {
	case "save_rules_profile":
		if q.DAERulesProfile == nil {
			return nil, true, errors.New("缺少规则配置 dae_rules_profile")
		}
		var parsed []configdb.DAERule
		for _, raw := range q.DAERulesProfile.Rules {
			res := configdb.ParseDAERuleLine(raw)
			switch res.Status {
			case configdb.ParseStatusComment, configdb.ParseStatusSkipped:
				continue
			case configdb.ParseStatusUnsupported:
				return nil, true, fmt.Errorf("无法解析规则 %q: %s", raw, res.Reason)
			case configdb.ParseStatusOK:
				res.Rule.Position = (len(parsed) + 1) * 10
				parsed = append(parsed, res.Rule)
			}
		}
		fb := strings.TrimSpace(q.DAERulesProfile.Fallback)
		if fb == "" {
			fb = "direct"
		}
		if _, err := configdb.ValidateOutboundName(fb); err != nil {
			return nil, true, err
		}
		// Validate candidate generation BEFORE persisting or touching runtime!
		candidate := curSnap
		candidate.DAERules = parsed
		candidate.DAE.FallbackOutbound = fb
		if _, err := configgen.GenerateDAE(candidate, nil, "", runtimeArtifactsDir); err != nil {
			return nil, true, err
		}

		if _, err := st.ReplaceDAERulesAndFallback(ctx, rev, "web", parsed, true, fb); err != nil {
			return nil, true, err
		}
		if err := rebuildRuntimeArtifacts(ctx); err != nil {
			return nil, true, err
		}
		if err := reloadActiveDAEIfManaged(); err != nil {
			return nil, true, err
		}
		resp, _, err := buildDAESourcesResponseFromSQLite(fmt.Sprintf("已通过 SQLite 单向生成更新 %d 条规则（MITM 派生规则保持独立不丢失）", len(parsed)))
		return resp, true, err

	case "add":
		kind, name, err := validateDAESourceKindAndName(q.DAESourceKind, q.DAESourceName)
		if err != nil {
			return nil, true, err
		}
		rawURL, err := validateDAESourceURL(kind, q.DAESourceURL)
		if err != nil {
			return nil, true, err
		}
		pos := (len(curSnap.DAESubscriptions) + 1) * 10
		if kind == "node" {
			pos = (len(curSnap.DAENodes) + 1) * 10
		}
		if _, _, err := st.UpsertDAESourceAndBindGroup(ctx, rev, "web", kind, name, rawURL, true, pos, "proxy"); err != nil {
			return nil, true, err
		}
		if err := rebuildRuntimeArtifacts(ctx); err != nil {
			return nil, true, err
		}
		if err := reloadActiveDAEIfManaged(); err != nil {
			return nil, true, err
		}
		resp, _, err := buildDAESourcesResponseFromSQLite("已写入 SQLite 并单向重建 DAE 运行配置")
		return resp, true, err

	case "delete":
		kind, name, err := validateDAESourceKindAndName(q.DAESourceKind, q.DAESourceName)
		if err != nil {
			return nil, true, err
		}
		if kind == "subscription" {
			_, err = st.DeleteDAESubscription(ctx, rev, "web", name)
		} else {
			_, err = st.DeleteDAENode(ctx, rev, "web", name)
		}
		if err != nil {
			return nil, true, err
		}
		if err := rebuildRuntimeArtifacts(ctx); err != nil {
			return nil, true, err
		}
		if err := reloadActiveDAEIfManaged(); err != nil {
			return nil, true, err
		}
		resp, _, err := buildDAESourcesResponseFromSQLite("已从 SQLite 删除来源并单向重建 DAE 运行配置")
		return resp, true, err

	default:
		return nil, true, errors.New("unsupported DAE source operation")
	}
}

func reloadActiveDAEIfManaged() error {
	cfgPath := filepath.Join(runtimeArtifactsDir, "config.dae")
	if !filesExist(cfgPath) {
		return nil
	}
	if bin := daeSourcesResolveBin(); bin != "" {
		if out, err := daeSourcesValidate(bin, cfgPath); err != nil {
			return fmt.Errorf("DAE 配置校验失败: %s", strings.TrimSpace(out+" "+err.Error()))
		}
	}
	if daeSourcesIsActive() {
		if out, err := daeSourcesReload(); err != nil {
			return fmt.Errorf("DAE 热重载失败: %s", strings.TrimSpace(out+" "+err.Error()))
		}
	}
	return nil
}

func syncDAEMITMSQLite(enable bool) (daeSyncStatus, bool, error) {
	mode, _, ok := configDBModeReadOnly()
	if !ok || (mode != "sqlite_managed" && mode != "external_dae") {
		return daeSyncStatus{}, false, nil
	}
	if mode == "external_dae" {
		return daeSyncStatus{
			Mode:    "external",
			Synced:  false,
			Message: "DAE 处于外部模式，不会向外部配置文件注入 MITM 规则",
		}, true, nil
	}
	if err := rejectIfPendingTxn(); err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	st, err := openConfigDBReadWrite()
	if err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	snap.MITM.ServiceEnabled = enable
	snap.MITM.DAEHTTPSRedirect = enable
	snap.MITM.DAEDNSIntercept = enable
	if _, err := st.SaveMITMConfig(ctx, snap.Meta.CurrentRevision, "mitm-sync", snap.MITM); err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	if err := rebuildRuntimeArtifacts(ctx); err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	if err := reloadActiveDAEIfManaged(); err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	snapAfter, err := st.ReadSnapshot(ctx)
	if err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	daeArt, err := configgen.GenerateDAE(snapAfter, nil, "", runtimeArtifactsDir)
	if err != nil {
		return daeSyncStatus{Mode: "sqlite_managed"}, true, err
	}
	synced := enable && (daeArt.MITMRoutingCnt > 0 || daeArt.MITMDNSCnt > 0)
	return daeSyncStatus{
		Mode:         "sqlite_managed",
		Synced:       synced,
		AppliedRules: daeArt.MITMRoutingCnt + daeArt.MITMDNSCnt,
		Message:      fmt.Sprintf("SQLite 单向生成完成（%d 条 MITM 分流 + %d 条 DNS 拦截，无文本注入）", daeArt.MITMRoutingCnt, daeArt.MITMDNSCnt),
	}, true, nil
}

func inspectDAESyncStatusSQLite() (daeSyncStatus, bool) {
	mode, snap, ok := configDBModeReadOnly()
	if !ok || (mode != "sqlite_managed" && mode != "external_dae") {
		return daeSyncStatus{}, false
	}
	if mode == "external_dae" || snap.DAE.Mode == "external" {
		return daeSyncStatus{
			Mode:    "external",
			Synced:  false,
			Message: "外部原生 DAE 模式（不自动注入 MITM 规则）",
		}, true
	}
	daeArt, err := configgen.GenerateDAE(*snap, nil, "", runtimeArtifactsDir)
	if err != nil {
		return daeSyncStatus{Mode: "sqlite_managed", Synced: false, Message: err.Error()}, true
	}
	synced := snap.MITM.ServiceEnabled && (daeArt.MITMRoutingCnt > 0 || daeArt.MITMDNSCnt > 0)
	return daeSyncStatus{
		Mode:         "sqlite_managed",
		Synced:       synced,
		AppliedRules: daeArt.MITMRoutingCnt + daeArt.MITMDNSCnt,
		Message:      fmt.Sprintf("SQLite 单向生成状态：HTTPS 引流=%t(%d) · DNS 拦截=%t(%d)", snap.MITM.DAEHTTPSRedirect, daeArt.MITMRoutingCnt, snap.MITM.DAEDNSIntercept, daeArt.MITMDNSCnt),
	}, true
}

// populateExternalDAEReadOnlyView reads cfgPath and its top-level `include { ... }`
// files strictly read-only so external_dae installations display masked subscriptions,
// nodes, and routing rules in the UI without ever modifying external files.
func populateExternalDAEReadOnlyView(resp *daeSourcesResponse, cfgPath string) {
	if resp == nil || cfgPath == "" {
		return
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return
	}
	baseDir := filepath.Dir(cfgPath)
	type extFile struct {
		label string
		text  string
	}
	files := []extFile{{label: filepath.Base(cfgPath), text: string(raw)}}
	for _, rel := range parseDAEIncludePaths(string(raw)) {
		cleanRel := filepath.Clean(rel)
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
			continue
		}
		full := filepath.Join(baseDir, cleanRel)
		b, rerr := os.ReadFile(full)
		if rerr != nil {
			continue
		}
		files = append(files, extFile{label: cleanRel, text: string(b)})
	}

	// Collect proxy group references across all included files first.
	subTags := map[string]bool{}
	nodeNames := map[string]bool{}
	for _, f := range files {
		blocks := scanDAEBlocks(f.text)
		if proxyBlk := findDAEGroupProxyBlock(blocks); proxyBlk != nil {
			st, nn := parseProxyGroupRefs(f.text[proxyBlk.openBrace+1 : proxyBlk.closeBrace])
			for k := range st {
				subTags[k] = true
			}
			for k := range nn {
				nodeNames[k] = true
			}
		}
	}

	seenEntry := map[string]bool{}
	var entries []daeSourceEntry
	for _, f := range files {
		for _, e := range parseDAESources(f.text) {
			key := e.Kind + ":" + e.Name
			if seenEntry[key] {
				continue
			}
			seenEntry[key] = true
			if e.Kind == "subscription" && subTags[e.Name] {
				e.InProxyGroup = true
			} else if e.Kind == "node" && nodeNames[e.Name] {
				e.InProxyGroup = true
			}
			entries = append(entries, e)
		}
	}
	if len(entries) > 0 {
		resp.Entries = entries
	}

	const perFilePreviewLimit = 8 << 10
	const largeFileMaxLines = 25
	var bodyParts []string
	var manualParts []string
	totalLen := 0
	for _, f := range files {
		body := extractDAERoutingBody(f.text)
		if strings.TrimSpace(body) == "" {
			continue
		}
		isGeneratedRulesetFile := strings.Contains(body, "BEGIN generated filter_remote rules")
		var section string
		if len(body) > perFilePreviewLimit {
			lines := strings.Split(body, "\n")
			var kept []string
			for _, ln := range lines {
				if strings.TrimSpace(ln) == "" {
					continue
				}
				kept = append(kept, ln)
				if len(kept) >= largeFileMaxLines {
					break
				}
			}
			omitted := len(lines) - len(kept)
			if omitted < 0 {
				omitted = 0
			}
			section = fmt.Sprintf("# === %s（共 %d 行，大文件仅预览前 %d 行）===\n%s\n# ...（省略其余 %d 行）",
				f.label, len(lines), len(kept), strings.Join(kept, "\n"), omitted)
		} else {
			section = fmt.Sprintf("# === %s ===\n%s", f.label, body)
		}
		if !isGeneratedRulesetFile {
			manualParts = append(manualParts, body)
		}
		if totalLen+len(section)+2 > maxDAERoutingBodyBytes {
			bodyParts = append(bodyParts, fmt.Sprintf("# === %s（已达展示上限，略）===", f.label))
			break
		}
		bodyParts = append(bodyParts, section)
		totalLen += len(section) + 2
	}
	if len(bodyParts) > 0 {
		resp.RoutingBody = strings.Join(bodyParts, "\n\n")
		if len(manualParts) > 0 {
			resp.RulesProfile = deriveDAERulesProfileFromRoutingBody(strings.Join(manualParts, "\n"))
		} else {
			resp.RulesProfile = deriveDAERulesProfileFromRoutingBody(resp.RoutingBody)
		}
	}
}

func parseDAEIncludePaths(src string) []string {
	blk := findTopDAEBlock(scanDAEBlocks(src), "include")
	if blk == nil {
		return nil
	}
	var out []string
	inner := src[blk.openBrace+1 : blk.closeBrace]
	for _, raw := range strings.Split(inner, "\n") {
		line := strings.TrimSpace(stripDAEComment(strings.TrimSuffix(raw, "\r")))
		if line == "" {
			continue
		}
		line = strings.Trim(line, `"'`)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
