package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
	"linux-router-kit/internal/router"
)

var mitmScriptPathRefRe = regexp.MustCompile(`(?i)script-path\s*=\s*([^\s,]+)`)

var (
	configDBPath        = configdb.DefaultDBPath
	runtimeArtifactsDir = configgen.DefaultRuntimeDir
)

type configRuleCursorReq struct {
	Position int   `json:"position"`
	ID       int64 `json:"id"`
}

type configDAEMutateReq struct {
	Op              string                     `json:"op"` // import_rules_text | replace_rules | set_fallback | upsert_source | delete_source | raw_routing_overwrite
	BaseRevision    int64                      `json:"base_revision"`
	RulesText       string                     `json:"rules_text,omitempty"`
	ReplaceAll      bool                       `json:"replace_all,omitempty"`
	Fallback        string                     `json:"fallback,omitempty"`
	SourceKind      string                     `json:"source_kind,omitempty"`
	SourceName      string                     `json:"source_name,omitempty"`
	SourceURLPatch  *configdb.SecretFieldPatch `json:"source_url_patch,omitempty"`
	SourceEnabled   *bool                      `json:"source_enabled,omitempty"`
	RawRoutingBody  string                     `json:"raw_routing_body,omitempty"`
}

type configMITMMutateReq struct {
	Op               string               `json:"op"` // save_config | upsert_module | delete_module | upsert_script | delete_script
	BaseRevision     int64                `json:"base_revision"`
	Config           *configdb.MITMConfig `json:"config,omitempty"`
	ModuleFilename   string               `json:"module_filename,omitempty"`
	ModuleContent    string               `json:"module_content,omitempty"`
	ModuleEnabled    *bool                `json:"module_enabled,omitempty"`
	ModuleID         int64                `json:"module_id,omitempty"`
	ScriptFilename   string               `json:"script_filename,omitempty"`
	ScriptContent    string               `json:"script_content,omitempty"`
	ScriptIDs        []int64              `json:"script_ids,omitempty"`
}

func openConfigDBReadOnly() (*configdb.Store, error) {
	if _, err := os.Stat(configDBPath); err != nil {
		return nil, err
	}
	return configdb.Open(configDBPath, configdb.OpenOptions{ReadOnly: true})
}

func openConfigDBReadWrite() (*configdb.Store, error) {
	return configdb.Open(configDBPath, configdb.OpenOptions{})
}

func configDBActiveManaged() bool {
	st, err := openConfigDBReadOnly()
	if err != nil {
		return false
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	meta, err := st.Meta(ctx)
	return err == nil && meta.ActiveMode == "sqlite_managed"
}

func handleConfigMeta() (any, error) {
	st, err := openConfigDBReadOnly()
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{
				"db_present":       false,
				"db_path":          configDBPath,
				"active_mode":      "legacy",
				"current_revision": 0,
				"apply_states":     map[string]any{},
				"evidence_note":    "SQLite 配置库尚未初始化，当前运行于旧版文件模式；服务 active 不等价于流量已生效。",
			}, nil
		}
		return nil, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"db_present":       true,
		"db_path":          configDBPath,
		"schema_version":   snap.SchemaVersion,
		"active_mode":      snap.Meta.ActiveMode,
		"current_revision": snap.Meta.CurrentRevision,
		"updated_at":       snap.Meta.UpdatedAt,
		"dae_mode":         snap.DAE.Mode,
		"mitm_intents": map[string]bool{
			"service_enabled":    snap.MITM.ServiceEnabled,
			"dae_https_redirect": snap.MITM.DAEHTTPSRedirect,
			"dae_dns_intercept":  snap.MITM.DAEDNSIntercept,
		},
		"apply_states":     snap.ApplyStates,
		"activation_stage": snap.Activation.Stage,
		"evidence_note":    "状态标签仅反映控制面记录，实际流量去向需结合加载路径与流量诊断核对。",
	}, nil
}

func handleConfigRulesPage(q request) (any, error) {
	st, err := openConfigDBReadOnly()
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{
				"db_present": false,
				"items":      []configdb.DAERule{},
				"total":      0,
				"has_more":   false,
				"shadows":    []configdb.RuleShadowWarning{},
			}, nil
		}
		return nil, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rq := configdb.RuleQuery{
		Limit:       q.ConfigPageLimit,
		EnabledOnly: q.ConfigEnabledOnly,
		Kind:        strings.TrimSpace(q.ConfigRuleKind),
		Outbound:    strings.TrimSpace(q.ConfigRuleOutbound),
		Search:      strings.TrimSpace(q.ConfigRuleSearch),
	}
	if q.ConfigRuleCursor != nil {
		rq.After = &configdb.RuleCursor{
			Position: q.ConfigRuleCursor.Position,
			ID:       q.ConfigRuleCursor.ID,
		}
	}
	page, err := st.ListDAERulesPage(ctx, rq)
	if err != nil {
		return nil, err
	}
	meta, err := st.Meta(ctx)
	if err != nil {
		return nil, err
	}
	shadows := configdb.DetectRuleShadows(page.Items)
	if shadows == nil {
		shadows = []configdb.RuleShadowWarning{}
	}
	return map[string]any{
		"db_present":       true,
		"current_revision": meta.CurrentRevision,
		"active_mode":      meta.ActiveMode,
		"items":            page.Items,
		"total":            page.Total,
		"has_more":         page.HasMore,
		"next_cursor":      page.NextCursor,
		"shadows":          shadows,
	}, nil
}

// handleConfigPreview generates Core, MITM, and DAE candidate artifacts from a
// single consistent read-only Snapshot with ZERO host or DB side effects.
func handleConfigPreview(q request) (any, error) {
	st, err := openConfigDBReadOnly()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	out := map[string]any{
		"revision":    snap.Meta.CurrentRevision,
		"active_mode": snap.Meta.ActiveMode,
		"redacted":    true,
	}

	if snap.Network.Configured {
		core, err := configgen.GenerateCore(snap, router.Inventory{}, snap.DNS.HomeDNSEnabled, true)
		if err != nil {
			out["core_error"] = err.Error()
		} else {
			out["core"] = core
		}
	}

	mitmArt, mitmErr := configgen.GenerateMITM(snap, runtimeArtifactsDir)
	if mitmErr != nil {
		out["mitm_error"] = mitmErr.Error()
	} else {
		// Redact module/script bodies in preview response; expose TOML, file digests, and descriptor.
		fileSummaries := make([]map[string]any, 0, len(mitmArt.Files))
		for _, f := range mitmArt.Files {
			fileSummaries = append(fileSummaries, map[string]any{
				"path":   f.Path,
				"mode":   fmt.Sprintf("%04o", f.Mode),
				"sha256": f.SHA256,
				"bytes":  len(f.Content),
			})
		}
		out["mitm"] = map[string]any{
			"enabled":     mitmArt.Enabled,
			"modules_dir": mitmArt.ModulesDir,
			"toml":        mitmArt.TOML,
			"files":       fileSummaries,
			"descriptor":  mitmArt.Descriptor,
		}
	}

	var descPtr *configgen.MITMDescriptor
	if mitmErr == nil {
		d := mitmArt.Descriptor
		descPtr = &d
	}
	builtinNode := ""
	if snap.DAE.Mode == "builtin" {
		builtinNode = "socks5://198.51.100.1:1080" // redacted placeholder for side-effect-free preview
	}
	daeArt, daeErr := configgen.GenerateDAE(snap, descPtr, builtinNode, runtimeArtifactsDir)
	if daeErr != nil {
		out["dae_error"] = daeErr.Error()
	} else {
		daeArt.ConfigText = redactDAESourceSecrets(daeArt.ConfigText, "")
		out["dae"] = daeArt
	}

	return out, nil
}

func handleConfigExportRedacted() (any, error) {
	st, err := openConfigDBReadOnly()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return st.ExportRedacted(ctx)
}

func handleConfigDAEMutate(q request) (any, error) {
	if err := rejectIfPendingTxn(); err != nil {
		return nil, err
	}
	if q.ConfigDAEMutate == nil {
		return nil, errors.New("missing config_dae_mutate payload")
	}
	m := q.ConfigDAEMutate
	st, err := openConfigDBReadWrite()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if snap.Meta.ActiveMode == "external_dae" || snap.DAE.Mode == "external" {
		return nil, errors.New("外部原生 DAE 模式下禁止通过结构化 API 修改配置，请先显式导入或切换模式")
	}
	if m.Op == "raw_routing_overwrite" && snap.Meta.ActiveMode == "sqlite_managed" {
		return nil, errors.New("托管模式下禁止全文直接覆盖 routing，请使用结构化规则或批量文本导入")
	}

	switch m.Op {
	case "import_rules_text":
		var parsed []configdb.DAERule
		var skipped []string
		var unsupported []string
		for idx, line := range strings.Split(strings.ReplaceAll(m.RulesText, "\r\n", "\n"), "\n") {
			res := configdb.ParseDAERuleLine(line)
			switch res.Status {
			case configdb.ParseStatusComment:
				continue
			case configdb.ParseStatusSkipped:
				skipped = append(skipped, fmt.Sprintf("line %d: %s", idx+1, res.Reason))
			case configdb.ParseStatusUnsupported:
				unsupported = append(unsupported, fmt.Sprintf("line %d: %s (%s)", idx+1, strings.TrimSpace(line), res.Reason))
			case configdb.ParseStatusOK:
				res.Rule.Position = (len(parsed) + 1) * 10
				parsed = append(parsed, res.Rule)
			}
		}
		if len(unsupported) > 0 {
			return nil, fmt.Errorf("存在无法无损解析的规则（已拒绝导入，不会转为 direct）: %s", strings.Join(unsupported, "; "))
		}
		newRev, err := st.ReplaceDAERulesAndFallback(ctx, m.BaseRevision, "web", parsed, m.ReplaceAll, strings.TrimSpace(m.Fallback))
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"revision":       newRev,
			"imported_count": len(parsed),
			"skipped":        skipped,
		}, nil

	case "set_fallback":
		snap, err := st.ReadSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		snap.DAE.FallbackOutbound = strings.TrimSpace(m.Fallback)
		newRev, err := st.SaveDAEConfig(ctx, m.BaseRevision, "web", snap.DAE)
		if err != nil {
			return nil, err
		}
		return map[string]any{"revision": newRev, "fallback": snap.DAE.FallbackOutbound}, nil

	case "upsert_source":
		kind, name, err := validateDAESourceKindAndName(m.SourceKind, m.SourceName)
		if err != nil {
			return nil, err
		}
		snap, err := st.ReadSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		en := true
		if m.SourceEnabled != nil {
			en = *m.SourceEnabled
		}
		patch := configdb.SecretFieldPatch{Mode: configdb.SecretUnchanged}
		if m.SourceURLPatch != nil {
			patch = *m.SourceURLPatch
		}
		if kind == "subscription" {
			cur := ""
			pos := (len(snap.DAESubscriptions) + 1) * 10
			for _, s := range snap.DAESubscriptions {
				if s.Name == name {
					cur = s.URL
					pos = s.Position
					break
				}
			}
			nextURL, err := configdb.ApplySecretPatch(cur, patch)
			if err != nil {
				return nil, err
			}
			if nextURL != "" {
				if _, err := validateDAESourceURL(kind, nextURL); err != nil {
					return nil, err
				}
			}
			id, newRev, err := st.UpsertDAESubscription(ctx, m.BaseRevision, "web", configdb.DAESubscription{
				Name: name, URL: nextURL, Enabled: en, Position: pos,
			})
			if err != nil {
				return nil, err
			}
			return map[string]any{"id": id, "revision": newRev, "masked_url": configdb.MaskURL(nextURL)}, nil
		}
		cur := ""
		pos := (len(snap.DAENodes) + 1) * 10
		for _, n := range snap.DAENodes {
			if n.Name == name {
				cur = n.URI
				pos = n.Position
				break
			}
		}
		nextURI, err := configdb.ApplySecretPatch(cur, patch)
		if err != nil {
			return nil, err
		}
		if nextURI != "" {
			if _, err := validateDAESourceURL(kind, nextURI); err != nil {
				return nil, err
			}
		}
		id, newRev, err := st.UpsertDAENode(ctx, m.BaseRevision, "web", configdb.DAENode{
			Name: name, URI: nextURI, Enabled: en, Position: pos,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "revision": newRev, "masked_uri": configdb.MaskURL(nextURI)}, nil

	case "delete_source":
		kind, name, err := validateDAESourceKindAndName(m.SourceKind, m.SourceName)
		if err != nil {
			return nil, err
		}
		var newRev int64
		if kind == "subscription" {
			newRev, err = st.DeleteDAESubscription(ctx, m.BaseRevision, "web", name)
		} else {
			newRev, err = st.DeleteDAENode(ctx, m.BaseRevision, "web", name)
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"revision": newRev, "deleted": name}, nil

	default:
		return nil, fmt.Errorf("unsupported config_dae_mutate op %q", m.Op)
	}
}

func handleConfigMITMMutate(q request) (any, error) {
	if err := rejectIfPendingTxn(); err != nil {
		return nil, err
	}
	if q.ConfigMITMMutate == nil {
		return nil, errors.New("missing config_mitm_mutate payload")
	}
	m := q.ConfigMITMMutate
	st, err := openConfigDBReadWrite()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	switch m.Op {
	case "save_config":
		if m.Config == nil {
			return nil, errors.New("missing config")
		}
		// Validate candidate MITM config before persisting!
		snap, err := st.ReadSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		snap.MITM = *m.Config
		if _, err := configgen.GenerateMITM(snap, runtimeArtifactsDir); err != nil {
			return nil, err
		}
		newRev, err := st.SaveMITMConfig(ctx, m.BaseRevision, "web", *m.Config)
		if err != nil {
			return nil, err
		}
		return map[string]any{"revision": newRev, "config": *m.Config}, nil

	case "upsert_script":
		rel, err := validateMITMModuleName(m.ScriptFilename)
		if err != nil || !strings.HasPrefix(rel, "scripts/") {
			return nil, errors.New("invalid MITM script filename")
		}
		id, newRev, err := st.UpsertMITMScript(ctx, m.BaseRevision, "web", configdb.MITMScript{
			Filename: rel, Content: m.ScriptContent,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "revision": newRev, "filename": rel}, nil

	case "delete_script":
		newRev, err := st.DeleteMITMScript(ctx, m.BaseRevision, "web", m.ScriptFilename)
		if err != nil {
			return nil, err
		}
		return map[string]any{"revision": newRev, "deleted": m.ScriptFilename}, nil

	case "upsert_module":
		rel, err := validateMITMModuleName(m.ModuleFilename)
		if err != nil || strings.HasPrefix(rel, "scripts/") {
			return nil, errors.New("invalid MITM module filename")
		}
		en := true
		if m.ModuleEnabled != nil {
			en = *m.ModuleEnabled
		}
		snap, err := st.ReadSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		scriptIDByPath := map[string]int64{}
		for _, sc := range snap.MITMScripts {
			scriptIDByPath[sc.Filename] = sc.ID
		}
		resolvedIDs := append([]int64(nil), m.ScriptIDs...)
		for _, match := range mitmScriptPathRefRe.FindAllStringSubmatch(m.ModuleContent, -1) {
			if len(match) == 2 {
				sp := strings.Trim(strings.TrimSpace(match[1]), `"'`)
				if strings.HasPrefix(sp, "scripts/") {
					sid, ok := scriptIDByPath[sp]
					if !ok {
						return nil, fmt.Errorf("module %q references missing script %q; upload the script first", rel, sp)
					}
					if !slices.Contains(resolvedIDs, sid) {
						resolvedIDs = append(resolvedIDs, sid)
					}
				}
			}
		}
		mod := configdb.MITMModule{
			Filename: rel, Position: 10, Enabled: en, Content: m.ModuleContent, ScriptIDs: resolvedIDs,
		}
		// Validate candidate MITM snapshot before persisting.
		updated := false
		for i := range snap.MITMModules {
			if snap.MITMModules[i].Filename == rel {
				snap.MITMModules[i] = mod
				updated = true
				break
			}
		}
		if !updated {
			snap.MITMModules = append(snap.MITMModules, mod)
		}
		if _, err := configgen.GenerateMITM(snap, runtimeArtifactsDir); err != nil {
			return nil, err
		}
		id, newRev, err := st.UpsertMITMModule(ctx, m.BaseRevision, "web", mod, resolvedIDs)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "revision": newRev, "filename": rel, "script_ids": resolvedIDs}, nil

	case "delete_module":
		newRev, err := st.DeleteMITMModule(ctx, m.BaseRevision, "web", m.ModuleID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"revision": newRev, "deleted_id": m.ModuleID}, nil

	default:
		return nil, fmt.Errorf("unsupported config_mitm_mutate op %q", m.Op)
	}
}
