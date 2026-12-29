package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	mitmBlockNodeStart        = "# BEGIN LRK-MITM NODE"
	mitmBlockNodeEnd          = "# END LRK-MITM NODE"
	mitmBlockGroupStart       = "# BEGIN LRK-MITM GROUP"
	mitmBlockGroupEnd         = "# END LRK-MITM GROUP"
	mitmBlockGroupFilterStart = "# BEGIN LRK-MITM GROUP-FILTER"
	mitmBlockGroupFilterEnd   = "# END LRK-MITM GROUP-FILTER"
	mitmBlockDNSStart         = "# BEGIN LRK-MITM DNS"
	mitmBlockDNSEnd           = "# END LRK-MITM DNS"
	mitmBlockRoutingStart     = "# BEGIN LRK-MITM ROUTING"
	mitmBlockRoutingEnd       = "# END LRK-MITM ROUTING"
)

type daeExportJSON struct {
	NodeName         string   `json:"node_name"`
	NodeURL          string   `json:"node_url"`
	AllowedClients   []string `json:"allowed_clients"`
	DNSRoutingLines  []string `json:"dns_routing_lines"`
	RoutingLines     []string `json:"routing_lines"`
	MITMExactDomains []string `json:"mitm_exact_domains"`
	SkippedWildcards []string `json:"skipped_wildcards"`
	HasLANClients    bool     `json:"has_lan_clients"`
}

type daeSyncStatus struct {
	Mode         string `json:"mode"`
	Synced       bool   `json:"synced"`
	AppliedRules int    `json:"applied_rules"`
	Message      string `json:"message"`
}

func exportMITMDAEJSON(p mitmPaths, bin string, cfg mitmConfig) (*daeExportJSON, error) {
	if bin == "" {
		return nil, errors.New("optional component 'lrk-mitm' is not installed")
	}
	args := []string{"export-dae", "--format", "json", "--listen", cfg.Listen}
	if len(listMITMModules(p)) > 0 {
		args = append(args, "--module", p.modulesDir)
	}
	for _, ip := range cfg.AllowedClients {
		args = append(args, "--allow-ip", ip)
	}
	for _, dom := range cfg.AllowedDomains {
		args = append(args, "--allow-domain", dom)
	}
	if cfg.AllowWildcardMITM {
		args = append(args, "--allow-wildcard")
	}
	out, err := runTimeout(15*time.Second, "", bin, args...)
	if err != nil {
		return nil, err
	}
	var parsed daeExportJSON
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return nil, fmt.Errorf("failed to parse export-dae JSON: %w", err)
	}
	return &parsed, nil
}

func activeMITMExportForDAE(p mitmPaths) (*daeExportJSON, error) {
	if !unitInstalled(mitmService) || !active(mitmService) {
		return nil, nil
	}
	bin := resolveMITMExecutable()
	if bin == "" {
		return nil, nil
	}
	cfg := loadMITMConfig(p)
	return exportMITMDAEJSON(p, bin, cfg)
}

func syncDAEMITM(enable bool) (daeSyncStatus, error) {
	return syncDAEMITMWithPaths(defaultMITMPaths(), customDAEFile, enable)
}

func syncDAEMITMWithPaths(p mitmPaths, customPath string, enable bool) (daeSyncStatus, error) {
	if st, handled, err := syncDAEMITMSQLite(enable); handled {
		return st, err
	}
	return syncLegacyDAEMITM(p, customPath, enable)
}

// Called only by component actions that already hold the network lock.
func syncDAEMITMUnderGuard(enable bool) (daeSyncStatus, error) {
	if st, handled, err := syncDAEMITMSQLiteGuarded(enable, func(fn func() error) error { return fn() }); handled {
		return st, err
	}
	return syncLegacyDAEMITM(defaultMITMPaths(), customDAEFile, enable)
}

func syncLegacyDAEMITM(p mitmPaths, customPath string, enable bool) (daeSyncStatus, error) {
	daeBin := resolveDAEExecutable()
	if daeBin == "" || !unitInstalled(daeService) {
		return daeSyncStatus{
			Mode:    "none",
			Synced:  false,
			Message: "DAE 未安装，lrk-mitm 可通过显式代理端口运行",
		}, nil
	}

	plan, _, err := webPlan()
	if err != nil {
		// Fall back to direct customDAEFile inspection when called before webPlan/bootstrap settles.
		if !filesExist(customPath) {
			return daeSyncStatus{
				Mode:    "none",
				Synced:  false,
				Message: "路由器主配置未初始化，暂未联动 DAE",
			}, nil
		}
		plan = Plan{CustomDAE: customPath}
	}

	var exp *daeExportJSON
	if enable {
		bin := resolveMITMExecutable()
		if bin == "" {
			return daeSyncStatus{Mode: "none"}, errors.New("optional component 'lrk-mitm' is not installed")
		}
		cfg := loadMITMConfig(p)
		exp, err = exportMITMDAEJSON(p, bin, cfg)
		if err != nil {
			return daeSyncStatus{Mode: "none"}, err
		}
	}

	if plan.CustomDAE == "" {
		if plan.Proxy == nil {
			return daeSyncStatus{
				Mode:    "none",
				Synced:  false,
				Message: "当前未启用 DAE 策略或 custom_dae，无需联动",
			}, nil
		}
		if err := plan.configureDAE(); err != nil {
			return daeSyncStatus{Mode: "builtin"}, err
		}
		if !enable || exp == nil || (len(exp.RoutingLines) == 0 && len(exp.DNSRoutingLines) == 0) {
			return daeSyncStatus{
				Mode:    "builtin",
				Synced:  false,
				Message: builtinSyncMsg(enable, exp),
			}, nil
		}
		return daeSyncStatus{
			Mode:         "builtin",
			Synced:       true,
			AppliedRules: len(exp.RoutingLines) + len(exp.DNSRoutingLines),
			Message:      fmt.Sprintf("已自动同步至内建 DAE（%d 条分流 + %d 条 DNS 拦截）", len(exp.RoutingLines), len(exp.DNSRoutingLines)),
		}, nil
	}

	if plan.CustomDAE != customPath {
		return daeSyncStatus{Mode: "custom_dae"}, errors.New("unsupported custom dae path")
	}

	origFiles, patchedFiles, err := planCustomDAEBundlePatch(customPath, exp)
	if err != nil {
		return daeSyncStatus{Mode: "custom_dae"}, err
	}

	if len(patchedFiles) > 0 {
		for path, pf := range patchedFiles {
			if err := writeFilePreserveMeta(path, pf.data, pf.meta); err != nil {
				restoreFiles(origFiles)
				return daeSyncStatus{Mode: "custom_dae"}, err
			}
		}
		if out, err := runTimeout(25*time.Second, "", daeBin, "validate", "-c", customPath); err != nil {
			restoreFiles(origFiles)
			return daeSyncStatus{Mode: "custom_dae"}, fmt.Errorf("DAE 校验失败（已自动回滚）: %s", strings.TrimSpace(out+" "+err.Error()))
		}
		if active(daeService) {
			if _, err := runTimeout(25*time.Second, "", "systemctl", "reload", daeService); err != nil {
				if _, restartErr := runTimeout(25*time.Second, "", "systemctl", "restart", daeService); restartErr != nil {
					restoreFiles(origFiles)
					_, _ = runTimeout(25*time.Second, "", "systemctl", "restart", daeService)
					return daeSyncStatus{Mode: "custom_dae"}, fmt.Errorf("DAE 重载失败（已回滚）: %v", restartErr)
				}
			}
		}
	}

	if !enable || exp == nil || (len(exp.RoutingLines) == 0 && len(exp.DNSRoutingLines) == 0) {
		return daeSyncStatus{
			Mode:    "custom_dae",
			Synced:  false,
			Message: builtinSyncMsg(enable, exp),
		}, nil
	}

	return daeSyncStatus{
		Mode:         "custom_dae",
		Synced:       true,
		AppliedRules: len(exp.RoutingLines) + len(exp.DNSRoutingLines),
		Message:      fmt.Sprintf("已自动同步至 %s 并完成热重载（%d 条分流 + %d 条 DNS 拦截）", customPath, len(exp.RoutingLines), len(exp.DNSRoutingLines)),
	}, nil
}

func builtinSyncMsg(enable bool, exp *daeExportJSON) string {
	if !enable {
		return "已从 DAE 移除 MITM 引流规则，所有流量直连/走原有代理"
	}
	if exp == nil || (len(exp.MITMExactDomains) == 0 && len(exp.DNSRoutingLines) == 0) {
		return "服务已启用，但尚无模块规则或精确域名，暂未注入 DAE 规则"
	}
	if !exp.HasLANClients && len(exp.DNSRoutingLines) == 0 {
		return "服务已启用，但白名单中仅有回环地址；请添加至少 1 个局域网设备 IP 才可自动引流"
	}
	return "未注入 DAE 分流规则"
}

func inspectDAESyncStatus(p mitmPaths, cfg mitmConfig) daeSyncStatus {
	if st, handled := inspectDAESyncStatusSQLite(); handled {
		return st
	}
	daeBin := resolveDAEExecutable()
	if daeBin == "" || !unitInstalled(daeService) {
		return daeSyncStatus{Mode: "none", Synced: false, Message: "DAE 未安装"}
	}
	plan, _, err := webPlan()
	if err != nil {
		return daeSyncStatus{Mode: "none", Synced: false, Message: "主配置未就绪"}
	}
	if plan.CustomDAE == "" {
		raw, _ := os.ReadFile(daePath)
		synced := strings.Contains(string(raw), "mitm_local")
		return daeSyncStatus{
			Mode:    "builtin",
			Synced:  synced,
			Message: map[bool]string{true: "内建 DAE 已注入 MITM 联动规则", false: "内建 DAE 未启用 MITM 引流"}[synced],
		}
	}
	bundlePaths := collectCustomDAEFiles(plan.CustomDAE)
	synced := false
	for _, fp := range bundlePaths {
		if raw, err := os.ReadFile(fp); err == nil {
			s := string(raw)
			if strings.Contains(s, mitmBlockRoutingStart) || strings.Contains(s, mitmBlockDNSStart) {
				synced = true
				break
			}
		}
	}
	if len(bundlePaths) == 0 {
		return daeSyncStatus{Mode: "custom_dae", Synced: false, Message: "无法读取 " + plan.CustomDAE}
	}
	if synced {
		return daeSyncStatus{
			Mode:    "custom_dae",
			Synced:  true,
			Message: fmt.Sprintf("已在 %s 联动配置自动注入 MITM 规则（停用时自动摘除）", plan.CustomDAE),
		}
	}
	return daeSyncStatus{
		Mode:    "custom_dae",
		Synced:  false,
		Message: fmt.Sprintf("%s 未注入 MITM 规则（启用服务时自动注入）", plan.CustomDAE),
	}
}

type daeFileMeta struct {
	mode os.FileMode
	uid  int
	gid  int
}

type daePatchedFile struct {
	data []byte
	meta daeFileMeta
}

func readFileMeta(path string) (daeFileMeta, error) {
	info, err := os.Stat(path)
	if err != nil {
		return daeFileMeta{}, err
	}
	meta := daeFileMeta{mode: info.Mode().Perm(), uid: -1, gid: -1}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.uid = int(st.Uid)
		meta.gid = int(st.Gid)
	}
	return meta, nil
}

func restoreFiles(orig map[string]daePatchedFile) {
	for path, pf := range orig {
		_ = writeFilePreserveMeta(path, pf.data, pf.meta)
	}
}

func writeFilePreserveMeta(path string, data []byte, meta daeFileMeta) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".lrk-dae-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(meta.mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if meta.uid >= 0 && meta.gid >= 0 {
		_ = tmp.Chown(meta.uid, meta.gid)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

type daeBlockSpan struct {
	name       string
	openBrace  int // index of '{'
	closeBrace int // index of matching '}'
	depth      int // depth before '{'
}

func scanDAEBlocks(src string) []daeBlockSpan {
	var blocks []daeBlockSpan
	type stackItem struct {
		name      string
		openBrace int
		depth     int
	}
	var stack []stackItem

	inSingle := false
	inDouble := false
	inComment := false
	escaped := false

	lineStart := 0
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if ch == '\n' {
			inComment = false
			lineStart = i + 1
			continue
		}
		if inComment {
			continue
		}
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
		if ch == '#' {
			inComment = true
			continue
		}
		if ch == '{' {
			header := strings.TrimSpace(src[lineStart:i])
			// Take last token before '{' (handles e.g. `group {` or `proxy {`).
			fields := strings.Fields(header)
			name := ""
			if len(fields) > 0 {
				name = fields[len(fields)-1]
			}
			stack = append(stack, stackItem{
				name:      name,
				openBrace: i,
				depth:     len(stack),
			})
		} else if ch == '}' {
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				blocks = append(blocks, daeBlockSpan{
					name:       top.name,
					openBrace:  top.openBrace,
					closeBrace: i,
					depth:      top.depth,
				})
			}
		}
	}
	return blocks
}

func findMarkerLine(src, marker string, from int) int {
	pos := from
	for {
		idx := strings.Index(src[pos:], marker)
		if idx < 0 {
			return -1
		}
		abs := pos + idx
		after := abs + len(marker)
		atLineStart := abs == 0 || src[abs-1] == '\n' || src[abs-1] == ' ' || src[abs-1] == '\t'
		atLineEnd := after == len(src) || src[after] == '\n' || src[after] == '\r'
		if atLineStart && atLineEnd {
			return abs
		}
		pos = after
	}
}

func stripManagedBlock(src, startMarker, endMarker string) string {
	for {
		sIdx := findMarkerLine(src, startMarker, 0)
		if sIdx < 0 {
			break
		}
		eIdx := findMarkerLine(src, endMarker, sIdx+len(startMarker))
		if eIdx < 0 {
			break
		}
		// Include leading spaces on the startMarker line and trailing newline after endMarker.
		lineBegin := strings.LastIndex(src[:sIdx], "\n")
		if lineBegin < 0 {
			lineBegin = 0
		} else {
			lineBegin++ // keep the '\n' before the block
		}
		blockEnd := eIdx + len(endMarker)
		if blockEnd < len(src) && src[blockEnd] == '\r' {
			blockEnd++
		}
		if blockEnd < len(src) && src[blockEnd] == '\n' {
			blockEnd++
		}
		src = src[:lineBegin] + src[blockEnd:]
	}
	return src
}

func stripAllMITMBlocks(src string) string {
	pairs := [][2]string{
		{mitmBlockGroupFilterStart, mitmBlockGroupFilterEnd},
		{mitmBlockNodeStart, mitmBlockNodeEnd},
		{mitmBlockGroupStart, mitmBlockGroupEnd},
		{mitmBlockDNSStart, mitmBlockDNSEnd},
		{mitmBlockRoutingStart, mitmBlockRoutingEnd},
	}
	for _, p := range pairs {
		src = stripManagedBlock(src, p[0], p[1])
	}
	return src
}

type daeInsertion struct {
	pos  int
	text string
}

func collectCustomDAEFiles(mainPath string) []string {
	raw, err := os.ReadFile(mainPath)
	if err != nil {
		return nil
	}
	return resolveDAEIncludeFiles(mainPath, string(raw))
}

func resolveDAEIncludeFiles(mainPath, mainText string) []string {
	baseDir := filepath.Clean(filepath.Dir(mainPath))
	files := []string{mainPath}
	seen := map[string]bool{filepath.Clean(mainPath): true}
	blocks := scanDAEBlocks(mainText)
	for _, b := range blocks {
		if b.depth != 0 || b.name != "include" {
			continue
		}
		inner := mainText[b.openBrace+1 : b.closeBrace]
		for _, line := range strings.Split(inner, "\n") {
			entry := strings.TrimSpace(stripTOMLComment(line))
			entry = strings.Trim(entry, `"'`)
			if entry == "" {
				continue
			}
			var target string
			if filepath.IsAbs(entry) {
				target = filepath.Clean(entry)
			} else {
				target = filepath.Clean(filepath.Join(baseDir, entry))
			}
			if target != baseDir && !strings.HasPrefix(target, baseDir+string(filepath.Separator)) {
				continue
			}
			if !seen[target] {
				seen[target] = true
				files = append(files, target)
			}
		}
	}
	return files
}

func planCustomDAEBundlePatch(mainPath string, exp *daeExportJSON) (map[string]daePatchedFile, map[string]daePatchedFile, error) {
	mainBytes, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read %s: %w", mainPath, err)
	}
	paths := resolveDAEIncludeFiles(mainPath, string(mainBytes))
	origMap := map[string]daePatchedFile{}
	textMap := map[string]string{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		meta, err := readFileMeta(p)
		if err != nil {
			return nil, nil, err
		}
		origMap[p] = daePatchedFile{data: raw, meta: meta}
		textMap[p] = stripAllMITMBlocks(string(raw))
	}

	if exp != nil && (len(exp.RoutingLines) > 0 || len(exp.DNSRoutingLines) > 0) {
		if err := injectMITMIntoDAEBundle(paths, textMap, exp); err != nil {
			return nil, nil, err
		}
	}

	changed := map[string]daePatchedFile{}
	rollbackOrig := map[string]daePatchedFile{}
	for _, p := range paths {
		orig, ok := origMap[p]
		if !ok {
			continue
		}
		next := textMap[p]
		if next != string(orig.data) {
			rollbackOrig[p] = orig
			changed[p] = daePatchedFile{data: []byte(next), meta: orig.meta}
		}
	}
	return rollbackOrig, changed, nil
}

func patchCustomDAEConfig(src string, exp *daeExportJSON) (string, error) {
	clean := stripAllMITMBlocks(src)
	if exp == nil || (len(exp.RoutingLines) == 0 && len(exp.DNSRoutingLines) == 0) {
		return clean, nil
	}
	textMap := map[string]string{"config.dae": clean}
	if err := injectMITMIntoDAEBundle([]string{"config.dae"}, textMap, exp); err != nil {
		return "", err
	}
	return textMap["config.dae"], nil
}

func injectMITMIntoDAEBundle(paths []string, textMap map[string]string, exp *daeExportJSON) error {
	blocksMap := map[string][]daeBlockSpan{}
	for _, p := range paths {
		if txt, ok := textMap[p]; ok {
			blocksMap[p] = scanDAEBlocks(txt)
		}
	}

	findTopAcross := func(name string) (string, *daeBlockSpan) {
		for _, p := range paths {
			blks := blocksMap[p]
			for i := range blks {
				if blks[i].depth == 0 && blks[i].name == name {
					return p, &blks[i]
				}
			}
		}
		return "", nil
	}

	insertsByFile := map[string][]daeInsertion{}
	addInsert := func(path string, pos int, text string) {
		insertsByFile[path] = append(insertsByFile[path], daeInsertion{pos: pos, text: text})
	}

	if len(exp.RoutingLines) > 0 {
		nodePath, nodeBlk := findTopAcross("node")
		groupPath, groupBlk := findTopAcross("group")
		routingPath, routingBlk := findTopAcross("routing")
		if nodeBlk == nil || groupBlk == nil || routingBlk == nil {
			return errors.New("DAE 配置文件缺少必需的 node { } / group { } / routing { } 顶层块，无法自动联动")
		}

		nodeBody := fmt.Sprintf("  %s\n  %s: '%s'\n  %s\n",
			mitmBlockNodeStart, exp.NodeName, exp.NodeURL, mitmBlockNodeEnd)
		addInsert(nodePath, nodeBlk.closeBrace, nodeBody)

		// Protect any existing user group inside `group { ... }` that uses neither `filter:` nor `primary:`.
		groupText := textMap[groupPath]
		for _, b := range blocksMap[groupPath] {
			if b.depth == 1 && b.openBrace > groupBlk.openBrace && b.closeBrace < groupBlk.closeBrace {
				inner := groupText[b.openBrace+1 : b.closeBrace]
				if !hasDAEDirective(inner, "filter:") && !hasDAEDirective(inner, "primary:") {
					fText := fmt.Sprintf("\n    %s\n    filter: !name(%s)\n    %s",
						mitmBlockGroupFilterStart, exp.NodeName, mitmBlockGroupFilterEnd)
					addInsert(groupPath, b.openBrace+1, fText)
				}
			}
		}

		groupBody := fmt.Sprintf("  %s\n  %s {\n    filter: name(%s)\n    policy: fixed(0)\n  }\n  %s\n",
			mitmBlockGroupStart, exp.NodeName, exp.NodeName, mitmBlockGroupEnd)
		addInsert(groupPath, groupBlk.closeBrace, groupBody)

		var rLines strings.Builder
		rLines.WriteString("\n  " + mitmBlockRoutingStart + "\n")
		for _, line := range exp.RoutingLines {
			rLines.WriteString("  " + line + "\n")
		}
		rLines.WriteString("  " + mitmBlockRoutingEnd)
		addInsert(routingPath, routingBlk.openBrace+1, rLines.String())
	}

	if len(exp.DNSRoutingLines) > 0 {
		dnsPath, dnsBlk := findTopAcross("dns")
		if dnsBlk == nil {
			return errors.New("DAE 配置文件缺少 dns { } 块，无法写入 DNS 去广告拦截规则")
		}
		var dnsRoutingBlk *daeBlockSpan
		for i := range blocksMap[dnsPath] {
			b := blocksMap[dnsPath][i]
			if b.depth == 1 && b.name == "routing" && b.openBrace > dnsBlk.openBrace && b.closeBrace < dnsBlk.closeBrace {
				dnsRoutingBlk = &blocksMap[dnsPath][i]
				break
			}
		}
		var reqBlk *daeBlockSpan
		if dnsRoutingBlk != nil {
			for i := range blocksMap[dnsPath] {
				b := blocksMap[dnsPath][i]
				if b.depth == 2 && b.name == "request" && b.openBrace > dnsRoutingBlk.openBrace && b.closeBrace < dnsRoutingBlk.closeBrace {
					reqBlk = &blocksMap[dnsPath][i]
					break
				}
			}
		}
		if reqBlk == nil {
			return errors.New("DAE 配置文件缺少 dns.routing.request { } 块，无法写入 DNS 去广告拦截规则")
		}
		var dLines strings.Builder
		dLines.WriteString("\n    " + mitmBlockDNSStart + "\n")
		for _, line := range exp.DNSRoutingLines {
			dLines.WriteString("    " + line + "\n")
		}
		dLines.WriteString("    " + mitmBlockDNSEnd)
		addInsert(dnsPath, reqBlk.openBrace+1, dLines.String())
	}

	for path, inserts := range insertsByFile {
		for i := 0; i < len(inserts); i++ {
			for j := i + 1; j < len(inserts); j++ {
				if inserts[j].pos > inserts[i].pos {
					inserts[i], inserts[j] = inserts[j], inserts[i]
				}
			}
		}
		out := textMap[path]
		for _, ins := range inserts {
			out = out[:ins.pos] + ins.text + out[ins.pos:]
		}
		textMap[path] = out
	}
	return nil
}

func hasDAEDirective(body, directive string) bool {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(stripTOMLComment(line))
		if strings.HasPrefix(trimmed, directive) {
			return true
		}
	}
	return false
}
