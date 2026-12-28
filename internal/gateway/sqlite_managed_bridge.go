package gateway

import (
	"context"
	"errors"
	"fmt"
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
		reason := "当前处于外部原生 DAE 模式，仅提供只读诊断与显式导入，不会改写外部配置"
		if snap.DAE.ExternalReason != "" {
			reason = snap.DAE.ExternalReason
		}
		return &daeSourcesResponse{
			ConfigPath:            snap.DAE.CustomPath,
			Editable:              false,
			ReadOnlyReason:        reason,
			DAEInstalled:          installed,
			DAEActive:             isActive,
			RoutingMode:           "external",
			RoutingEditable:       false,
			RoutingReadOnlyReason: reason,
			Entries:               []daeSourceEntry{},
			Message:               message,
		}, true, nil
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

		rev, err = st.ReplaceDAERules(ctx, rev, "web", parsed)
		if err != nil {
			return nil, true, err
		}
		curSnap.DAE.FallbackOutbound = fb
		if _, err := st.SaveDAEConfig(ctx, rev, "web", curSnap.DAE); err != nil {
			return nil, true, err
		}
		if err := rebuildRuntimeArtifacts(ctx); err != nil {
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
		var newID int64
		if kind == "subscription" {
			newID, rev, err = st.UpsertDAESubscription(ctx, rev, "web", configdb.DAESubscription{
				Name: name, URL: rawURL, Enabled: true, Position: (len(curSnap.DAESubscriptions) + 1) * 10,
			})
		} else {
			newID, rev, err = st.UpsertDAENode(ctx, rev, "web", configdb.DAENode{
				Name: name, URI: rawURL, Enabled: true, Position: (len(curSnap.DAENodes) + 1) * 10,
			})
		}
		if err != nil {
			return nil, true, err
		}
		// Ensure proxy group includes the newly added source by stable ID.
		proxyGrp := configdb.DAEGroup{Name: "proxy", Policy: "min_moving_avg", Position: 10}
		for _, g := range curSnap.DAEGroups {
			if g.Name == "proxy" {
				proxyGrp = g
				break
			}
		}
		already := false
		for _, m := range proxyGrp.Members {
			if (kind == "subscription" && m.MemberKind == "subscription" && m.SubscriptionID == newID) ||
				(kind == "node" && m.MemberKind == "node" && m.NodeID == newID) {
				already = true
				break
			}
		}
		if !already {
			m := configdb.DAEGroupMember{MemberKind: kind, Position: (len(proxyGrp.Members) + 1) * 10}
			if kind == "subscription" {
				m.SubscriptionID = newID
			} else {
				m.NodeID = newID
			}
			proxyGrp.Members = append(proxyGrp.Members, m)
			if _, _, err := st.UpsertDAEGroup(ctx, rev, "web", proxyGrp); err != nil {
				return nil, true, err
			}
		}
		if err := rebuildRuntimeArtifacts(ctx); err != nil {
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
		resp, _, err := buildDAESourcesResponseFromSQLite("已从 SQLite 删除来源并单向重建 DAE 运行配置")
		return resp, true, err

	default:
		return nil, true, errors.New("unsupported DAE source operation")
	}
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
