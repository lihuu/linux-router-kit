package gateway

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"linux-router-kit/internal/migrate"
	"linux-router-kit/internal/router"
)

type initOpts struct {
	Components           string
	ComponentsSet        bool
	DAESubURL            string
	DAENodeURL           string
	DAEConfigPath        string
	DAERepo              string
	DAEFromFile          string
	DAEAssetsDir         string
	MITMClients          string
	MITMDemo             bool
	MITMDemoSet          bool
	SkipBootstrap        bool
	WAN                  string
	LAN                  string
	LANCIDR              string
	WANMode              string
	Yes                  bool
	ConfirmWANDisconnect bool
	DryRun               bool
}

type initComponentChoice struct {
	Key         string
	Label       string
	Description string
	Selected    bool
	Installed   bool
}

type initPlan struct {
	SelectDAE       bool
	SelectMITM      bool
	SelectTailscale bool
	SelectXray      bool

	DAEKeepExisting bool
	DAESubURL       string
	DAENodeURL      string
	DAEImportPath   string
	DAERepo         string
	DAEFromFile     string
	DAEAssetsDir    string

	MITMClients []string
	MITMInitCA  bool
	MITMDemo    bool

	TailscaleMgmt bool
	RunBootstrap  bool
	AlreadyOwned  bool
}

func parseInitFlags(args []string) (initOpts, bool, error) {
	var opts initOpts
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&opts.Components, "components", "", "comma-separated optional components to install (dae,lrk-mitm,tailscale,xray)")
	f.StringVar(&opts.DAESubURL, "dae-sub", "", "starter DAE subscription URL")
	f.StringVar(&opts.DAENodeURL, "dae-node", "", "starter DAE single node URL")
	f.StringVar(&opts.DAEConfigPath, "dae-config", "", "import existing local .dae config to /etc/dae/config.dae")
	f.StringVar(&opts.DAERepo, "dae-repo", "", "GitHub release repo OWNER/REPO for dae (default: daeuniverse/dae)")
	f.StringVar(&opts.DAEFromFile, "dae-from-file", "", "install custom dae binary from local path")
	f.StringVar(&opts.DAEAssetsDir, "dae-assets-dir", "", "directory containing geoip.dat and geosite.dat")
	f.StringVar(&opts.MITMClients, "mitm-clients", "", "comma-separated LAN client IPs/CIDRs for lrk-mitm")
	f.BoolVar(&opts.MITMDemo, "mitm-demo", true, "import demo-adblock.sgmodule when enabling lrk-mitm")
	f.BoolVar(&opts.SkipBootstrap, "skip-bootstrap", false, "only install/configure components without running bootstrap")
	f.StringVar(&opts.WAN, "wan", "", "pass --wan to bootstrap")
	f.StringVar(&opts.LAN, "lan", "", "pass --lan to bootstrap")
	f.StringVar(&opts.LANCIDR, "lan-cidr", "", "pass --lan-cidr to bootstrap")
	f.StringVar(&opts.WANMode, "wan-mode", "dhcp", "pass --wan-mode to bootstrap (dhcp|static|pppoe)")
	f.BoolVar(&opts.Yes, "yes", false, "non-interactive mode")
	f.BoolVar(&opts.ConfirmWANDisconnect, "confirm-wan-disconnect", false, "pass --confirm-wan-disconnect to bootstrap")
	f.BoolVar(&opts.DryRun, "dry-run", false, "preview init plan without making changes")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, true, nil
		}
		return opts, false, err
	}
	if f.NArg() != 0 {
		return opts, false, fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	f.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "components":
			opts.ComponentsSet = true
		case "mitm-demo":
			opts.MITMDemoSet = true
		}
	})
	return opts, false, nil
}

func runInitCommand(args []string, out io.Writer) error {
	opts, help, err := parseInitFlags(args)
	if err != nil {
		return err
	}
	if help {
		fmt.Fprintln(out, "Usage: router-kit init [--components dae,lrk-mitm,tailscale,xray] [--dae-repo OWNER/REPO | --dae-from-file PATH] [--dae-sub URL | --dae-node URL | --dae-config FILE] [--mitm-clients IP,CIDR] [--skip-bootstrap] [--wan IFACE] [--lan IF1,IF2] [--yes] [--dry-run]")
		return nil
	}

	curPlan, owned, _ := live()
	statuses := collectComponentStatuses(curPlan)
	installedMap := map[string]bool{}
	enabledMap := map[string]bool{}
	for _, st := range statuses {
		installedMap[st.Name] = st.Installed
		enabledMap[st.Name] = st.Enabled || st.Active
	}
	inv, _ := router.Discover(context.Background())

	var plan initPlan
	if opts.Yes || opts.ComponentsSet {
		plan, err = buildInitPlanFromOpts(opts, installedMap, owned)
		if err != nil {
			return err
		}
	} else if isInteractiveTTY(os.Stdin, os.Stdout) {
		plan, err = promptInitTUI(out, opts, inv, installedMap, enabledMap, owned)
		if err != nil {
			return err
		}
	} else {
		plan, err = promptInitInteractive(os.Stdin, out, opts, inv, installedMap, owned)
		if err != nil {
			return err
		}
	}

	printInitPlanSummary(out, plan)
	if opts.DryRun {
		if plan.SelectDAE && !plan.DAEKeepExisting && plan.DAEImportPath == "" {
			if cfgTxt, err := renderStarterDAEConfig("br-lan", plan.DAESubURL, plan.DAENodeURL); err == nil {
				fmt.Fprintln(out, "\n--- Starter /etc/dae/config.dae preview ---")
				fmt.Fprintln(out, redactSecrets(cfgTxt))
			}
		}
		return nil
	}

	return executeInitPlan(plan, opts, out)
}

func buildInitPlanFromOpts(opts initOpts, installed map[string]bool, owned bool) (initPlan, error) {
	if _, _, err := parseDAEReleaseRepo(opts.DAERepo); err != nil {
		return initPlan{}, err
	}
	plan := initPlan{
		AlreadyOwned: owned,
		DAERepo:      strings.TrimSpace(opts.DAERepo),
		DAEFromFile:  opts.DAEFromFile,
		DAEAssetsDir: opts.DAEAssetsDir,
		MITMInitCA:   true,
		MITMDemo:     opts.MITMDemo,
		RunBootstrap: !owned && !opts.SkipBootstrap,
	}

	if opts.ComponentsSet {
		for _, raw := range strings.Split(opts.Components, ",") {
			tok := strings.TrimSpace(raw)
			if tok == "" || strings.EqualFold(tok, "none") {
				continue
			}
			canon, err := canonicalComponentName(tok)
			if err != nil {
				return plan, err
			}
			switch canon {
			case "dae":
				plan.SelectDAE = true
			case "lrk-mitm":
				plan.SelectMITM = true
			case "tailscale":
				plan.SelectTailscale = true
			case "xray":
				plan.SelectXray = true
			}
		}
	} else {
		// Default non-interactive selection: DAE (plus any explicit MITM/Tailscale hints).
		plan.SelectDAE = true
		if strings.TrimSpace(opts.MITMClients) != "" {
			plan.SelectMITM = true
		}
		if installed["tailscale"] {
			plan.SelectTailscale = true
		}
	}

	if opts.DAEConfigPath != "" {
		if _, err := os.Stat(opts.DAEConfigPath); err != nil {
			return plan, fmt.Errorf("--dae-config %s: %w", opts.DAEConfigPath, err)
		}
		plan.DAEImportPath = opts.DAEConfigPath
	} else if filesExist(customDAEFile) && opts.DAESubURL == "" && opts.DAENodeURL == "" {
		plan.DAEKeepExisting = true
	}
	if _, err := validateDAESingleQuotedToken("dae-sub", opts.DAESubURL); err != nil {
		return plan, err
	}
	if _, err := validateDAESingleQuotedToken("dae-node", opts.DAENodeURL); err != nil {
		return plan, err
	}
	if opts.DAESubURL != "" && opts.DAENodeURL != "" {
		return plan, errors.New("specify either --dae-sub or --dae-node, not both")
	}
	plan.DAESubURL = strings.TrimSpace(opts.DAESubURL)
	plan.DAENodeURL = strings.TrimSpace(opts.DAENodeURL)

	clients, err := parseMITMClientList(opts.MITMClients)
	if err != nil {
		return plan, err
	}
	plan.MITMClients = clients
	if plan.SelectTailscale {
		plan.TailscaleMgmt = true
	}
	return plan, nil
}

func parseMITMClientList(raw string) ([]string, error) {
	out := []string{"127.0.0.1/32"}
	seen := map[string]bool{"127.0.0.1/32": true}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		var norm string
		if pfx, err := netip.ParsePrefix(tok); err == nil {
			norm = pfx.Masked().String()
		} else if addr, err := netip.ParseAddr(tok); err == nil {
			norm = netip.PrefixFrom(addr, addr.BitLen()).String()
		} else {
			return nil, fmt.Errorf("invalid MITM client IP/CIDR %q", tok)
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func promptInitInteractive(in io.Reader, out io.Writer, opts initOpts, inv router.Inventory, installed map[string]bool, owned bool) (initPlan, error) {
	br := bufio.NewReader(in)
	readLine := func(prompt string) (string, error) {
		fmt.Fprint(out, prompt)
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if errors.Is(err, io.EOF) && line == "" {
			return "", errors.New("input aborted")
		}
		return strings.TrimSpace(line), nil
	}
	askYesNo := func(prompt string, def bool) (bool, error) {
		suffix := " [Y/n]: "
		if !def {
			suffix = " [y/N]: "
		}
		for {
			ans, err := readLine(prompt + suffix)
			if err != nil {
				return false, err
			}
			if ans == "" {
				return def, nil
			}
			switch strings.ToLower(ans) {
			case "y", "yes":
				return true, nil
			case "n", "no":
				return false, nil
			}
			fmt.Fprintln(out, "请输入 y 或 n。")
		}
	}

	fmt.Fprintln(out, "=== Linux Router Kit 交互式初始化向导 (router-kit init) ===")
	fmt.Fprintf(out, "核心底座 [必选]: nftables + dnsmasq + pppd + Web 管理台 (:8443)\n")
	if len(inv.Interfaces) > 0 {
		var names []string
		for _, nic := range inv.Interfaces {
			if nic.Kind == "ether" {
				names = append(names, nic.Name)
			}
		}
		if len(names) > 0 {
			fmt.Fprintf(out, "探测到物理网口: %s\n", strings.Join(names, ", "))
		}
	}
	if owned {
		fmt.Fprintln(out, "提示: 检测到当前路由器已完成接管，本次 init 将只安装/更新所选组件，不重复接管网口。")
	}

	choices := []initComponentChoice{
		{Key: "dae", Label: "dae", Description: "eBPF 透明分流 / DNS 去广告（推荐）", Selected: true, Installed: installed["dae"]},
		{Key: "lrk-mitm", Label: "lrk-mitm", Description: "MITM 改写去广告（联动 DAE）", Selected: false, Installed: installed["lrk-mitm"]},
		{Key: "tailscale", Label: "tailscale", Description: "异地组网与防火墙联动", Selected: installed["tailscale"], Installed: installed["tailscale"]},
		{Key: "xray", Label: "xray", Description: "本地出站代理核心", Selected: installed["xray"], Installed: installed["xray"]},
	}

	for {
		fmt.Fprintln(out, "\n请选择需要安装/启用的可选增强组件（输入编号切换勾选，直接回车确认）:")
		for i, c := range choices {
			mark := " "
			if c.Selected {
				mark = "x"
			}
			stateTag := "未安装"
			if c.Installed {
				stateTag = "已安装"
			}
			fmt.Fprintf(out, "  [%d] [%s] %-10s (%s) - %s\n", i+1, mark, c.Label, stateTag, c.Description)
		}
		ans, err := readLine("操作 [1-4 或逗号分隔如 2,3 / all / none / q 退出 / 回车继续]: ")
		if err != nil {
			return initPlan{}, err
		}
		if ans == "" {
			break
		}
		low := strings.ToLower(ans)
		if low == "q" || low == "quit" {
			return initPlan{}, errors.New("cancelled by user")
		}
		if low == "all" {
			for i := range choices {
				choices[i].Selected = true
			}
			continue
		}
		if low == "none" {
			for i := range choices {
				choices[i].Selected = false
			}
			continue
		}
		for _, tok := range strings.FieldsFunc(ans, func(r rune) bool { return r == ',' || r == ' ' }) {
			idx, err := strconv.Atoi(tok)
			if err != nil || idx < 1 || idx > len(choices) {
				fmt.Fprintf(out, "无效选项 %q，请输入 1-%d。\n", tok, len(choices))
				continue
			}
			choices[idx-1].Selected = !choices[idx-1].Selected
		}
	}

	plan := initPlan{
		SelectDAE:       choices[0].Selected,
		SelectMITM:      choices[1].Selected,
		SelectTailscale: choices[2].Selected,
		SelectXray:      choices[3].Selected,
		DAEFromFile:     opts.DAEFromFile,
		DAEAssetsDir:    opts.DAEAssetsDir,
		AlreadyOwned:    owned,
	}

	if plan.SelectDAE {
		if filesExist(customDAEFile) && opts.DAESubURL == "" && opts.DAENodeURL == "" && opts.DAEConfigPath == "" {
			keep, err := askYesNo(fmt.Sprintf("检测到已有 %s，是否保留现网配置？", customDAEFile), true)
			if err != nil {
				return initPlan{}, err
			}
			plan.DAEKeepExisting = keep
		}
		if !plan.DAEKeepExisting {
			if opts.DAEConfigPath != "" {
				plan.DAEImportPath = opts.DAEConfigPath
			} else if opts.DAESubURL != "" || opts.DAENodeURL != "" {
				plan.DAESubURL = opts.DAESubURL
				plan.DAENodeURL = opts.DAENodeURL
			} else {
				fmt.Fprintln(out, "\nDAE 初始配置方式:")
				fmt.Fprintln(out, "  [1] 生成纯净直连 + DNS 去广告骨架（无需节点，稍后可再加）")
				fmt.Fprintln(out, "  [2] 填入机场订阅链接（自动生成国外分流 + 国内直连配置）")
				fmt.Fprintln(out, "  [3] 填入单个代理节点链接（如 socks5:// / vless:// / ss://）")
				fmt.Fprintln(out, "  [4] 导入本地已有的 .dae 配置文件路径")
				mode, err := readLine("选择 [1-4，默认 1]: ")
				if err != nil {
					return initPlan{}, err
				}
				switch mode {
				case "", "1":
				case "2":
					for {
						sub, err := readLine("请输入订阅 URL: ")
						if err != nil {
							return initPlan{}, err
						}
						if _, err := validateDAESingleQuotedToken("subscription URL", sub); err != nil {
							fmt.Fprintf(out, "输入无效: %v\n", err)
							continue
						}
						plan.DAESubURL = sub
						break
					}
				case "3":
					for {
						node, err := readLine("请输入节点 URL: ")
						if err != nil {
							return initPlan{}, err
						}
						if _, err := validateDAESingleQuotedToken("node URL", node); err != nil {
							fmt.Fprintf(out, "输入无效: %v\n", err)
							continue
						}
						plan.DAENodeURL = node
						break
					}
				case "4":
					for {
						p, err := readLine("请输入本地 .dae 配置文件路径: ")
						if err != nil {
							return initPlan{}, err
						}
						if _, err := os.Stat(p); err != nil {
							fmt.Fprintf(out, "读取失败: %v\n", err)
							continue
						}
						plan.DAEImportPath = p
						break
					}
				default:
					return initPlan{}, fmt.Errorf("无效的 DAE 配置方式 %q", mode)
				}
			}
		}
	}

	if plan.SelectMITM {
		if opts.MITMClients != "" {
			clients, err := parseMITMClientList(opts.MITMClients)
			if err != nil {
				return initPlan{}, err
			}
			plan.MITMClients = clients
		} else {
			for {
				rawClients, err := readLine("\n请输入允许经过 MITM 解密的局域网设备 IP/CIDR（如 192.168.2.10 或 192.168.2.0/24，留空则仅放行本机回环）: ")
				if err != nil {
					return initPlan{}, err
				}
				clients, err := parseMITMClientList(rawClients)
				if err != nil {
					fmt.Fprintf(out, "格式错误: %v\n", err)
					continue
				}
				plan.MITMClients = clients
				break
			}
		}
		initCA, err := askYesNo("是否立即初始化本地 Root CA (0600 私钥) 并导入演示规则 demo-adblock.sgmodule？", true)
		if err != nil {
			return initPlan{}, err
		}
		plan.MITMInitCA = initCA
		plan.MITMDemo = initCA
	}

	if plan.SelectTailscale {
		tsMgmt, err := askYesNo("\n是否在接管后放行 Tailscale 管理访问并联动防火墙？", true)
		if err != nil {
			return initPlan{}, err
		}
		plan.TailscaleMgmt = tsMgmt
	}

	if !owned && !opts.SkipBootstrap {
		runBS, err := askYesNo("\n组件安装完成后，是否立即运行 `router-kit bootstrap` 接管网口与防火墙？", true)
		if err != nil {
			return initPlan{}, err
		}
		plan.RunBootstrap = runBS
	}

	if !opts.DryRun {
		ok, err := askYesNo("\n确认按上述选择执行安装与初始化？", true)
		if err != nil {
			return initPlan{}, err
		}
		if !ok {
			return initPlan{}, errors.New("cancelled by user")
		}
	}
	return plan, nil
}

func printInitPlanSummary(out io.Writer, plan initPlan) {
	fmt.Fprintln(out, "\n--- Init 执行计划 ---")
	var selected []string
	if plan.SelectDAE {
		selected = append(selected, "dae")
	}
	if plan.SelectMITM {
		selected = append(selected, "lrk-mitm")
	}
	if plan.SelectTailscale {
		selected = append(selected, "tailscale")
	}
	if plan.SelectXray {
		selected = append(selected, "xray")
	}
	if len(selected) == 0 {
		selected = []string{"(仅纯净核心路由，不额外安装增强组件)"}
	}
	fmt.Fprintf(out, "已选组件: %s\n", strings.Join(selected, ", "))
	if plan.SelectDAE {
		switch {
		case plan.DAEFromFile != "":
			fmt.Fprintf(out, "DAE 来源: 本地文件 %s\n", plan.DAEFromFile)
		case plan.DAERepo != "":
			fmt.Fprintf(out, "DAE 来源: GitHub Release %s\n", plan.DAERepo)
		default:
			fmt.Fprintln(out, "DAE 来源: GitHub Release daeuniverse/dae（上游原版）")
		}
		switch {
		case plan.DAEKeepExisting:
			fmt.Fprintf(out, "DAE 配置: 保留现有 %s\n", customDAEFile)
		case plan.DAEImportPath != "":
			fmt.Fprintf(out, "DAE 配置: 导入 %s -> %s\n", plan.DAEImportPath, customDAEFile)
		case plan.DAESubURL != "":
			fmt.Fprintln(out, "DAE 配置: 生成订阅分流配置 (subscription)")
		case plan.DAENodeURL != "":
			fmt.Fprintln(out, "DAE 配置: 生成单节点分流配置 (node)")
		default:
			fmt.Fprintln(out, "DAE 配置: 生成纯净直连 + DNS 拦截骨架")
		}
	}
	if plan.SelectMITM {
		fmt.Fprintf(out, "MITM 设备白名单: %s (初始化 CA=%t, 导入样例=%t)\n", strings.Join(plan.MITMClients, ", "), plan.MITMInitCA, plan.MITMDemo)
	}
	if plan.AlreadyOwned {
		fmt.Fprintln(out, "网络接管: 路由器已接管，跳过 bootstrap")
	} else if plan.RunBootstrap {
		fmt.Fprintln(out, "网络接管: 安装完成后自动衔接 router-kit bootstrap")
	} else {
		fmt.Fprintln(out, "网络接管: 暂不执行 bootstrap（安装完成后输出下一步命令）")
	}
}

func executeInitPlan(plan initPlan, opts initOpts, out io.Writer) error {
	if plan.SelectDAE {
		if plan.DAEImportPath != "" {
			if err := ensureSystemUser("dae"); err != nil {
				return err
			}
			raw, err := os.ReadFile(plan.DAEImportPath)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(customDAEFile), 0750); err != nil {
				return err
			}
			if err := private(customDAEFile, raw); err != nil {
				return err
			}
			chownSystemGroup(filepath.Dir(customDAEFile), "dae")
			chownSystemGroup(customDAEFile, "dae")
		} else if !plan.DAEKeepExisting && (plan.DAESubURL != "" || plan.DAENodeURL != "" || !filesExist(customDAEFile)) {
			if err := writeStarterDAEConfig(customDAEFile, "br-lan", plan.DAESubURL, plan.DAENodeURL); err != nil {
				return err
			}
		}
		if err := installComponent("dae", componentActionOpts{
			Repo:      plan.DAERepo,
			FromFile:  plan.DAEFromFile,
			AssetsDir: plan.DAEAssetsDir,
			SubURL:    plan.DAESubURL,
			NodeURL:   plan.DAENodeURL,
		}, out); err != nil {
			return err
		}
	}

	if plan.SelectTailscale {
		if err := installComponent("tailscale", componentActionOpts{}, out); err != nil {
			return err
		}
	}

	if plan.SelectXray {
		if err := installComponent("xray", componentActionOpts{}, out); err != nil {
			return err
		}
	}

	if plan.SelectMITM {
		if err := installComponent("lrk-mitm", componentActionOpts{}, out); err != nil {
			return err
		}
		p := defaultMITMPaths()
		cfg := loadMITMConfig(p)
		if len(plan.MITMClients) > 0 {
			cfg.AllowedClients = plan.MITMClients
		}
		if _, err := saveMITMConfig(p, cfg); err != nil {
			return err
		}
		if plan.MITMInitCA {
			if bin := resolveMITMExecutable(); bin != "" {
				if ready, _ := readMITMCAInfo(p, bin); !ready {
					if _, err := runTimeout(15*time.Second, "", bin, "ca", "init", "--ca-dir", p.caDir); err != nil {
						return err
					}
					chownLRKMITM(p.caDir)
					chownLRKMITM(filepath.Join(p.caDir, "ca.crt"))
					chownLRKMITM(filepath.Join(p.caDir, "ca.key"))
				}
			}
		}
		if plan.MITMDemo && len(listMITMModules(p)) == 0 {
			if err := importMITMExample(p); err != nil {
				return err
			}
		}
	}

	if plan.AlreadyOwned {
		if plan.SelectDAE {
			if err := enableComponent("dae", out); err != nil {
				return err
			}
		}
		if plan.SelectMITM {
			if err := enableComponent("lrk-mitm", out); err != nil {
				return err
			}
		}
		if plan.SelectTailscale && plan.TailscaleMgmt {
			if err := enableComponent("tailscale", out); err != nil {
				return err
			}
		}
		fmt.Fprintln(out, "Init complete (existing router configuration preserved).")
		return nil
	}

	if !plan.RunBootstrap {
		cmdParts := []string{"sudo", "router-kit", "bootstrap"}
		if plan.SelectDAE {
			cmdParts = append(cmdParts, "--dae")
		}
		if plan.SelectTailscale && plan.TailscaleMgmt {
			cmdParts = append(cmdParts, "--tailscale")
		}
		fmt.Fprintf(out, "\n组件初始化已完成！下一步请运行:\n  %s\n", strings.Join(cmdParts, " "))
		return nil
	}

	var bsArgs []string
	if opts.WAN != "" {
		bsArgs = append(bsArgs, "--wan", opts.WAN)
	}
	if opts.LAN != "" {
		bsArgs = append(bsArgs, "--lan", opts.LAN)
	}
	if opts.LANCIDR != "" {
		bsArgs = append(bsArgs, "--lan-cidr", opts.LANCIDR)
	}
	if opts.WANMode != "" && opts.WANMode != "dhcp" {
		bsArgs = append(bsArgs, "--wan-mode", opts.WANMode)
	}
	if plan.SelectDAE {
		bsArgs = append(bsArgs, "--dae")
	}
	if plan.SelectTailscale && plan.TailscaleMgmt {
		bsArgs = append(bsArgs, "--tailscale")
	}
	if opts.Yes {
		bsArgs = append(bsArgs, "--yes")
	}
	if opts.ConfirmWANDisconnect {
		bsArgs = append(bsArgs, "--confirm-wan-disconnect")
	}

	if err := runBootstrap(bsArgs, out); err != nil {
		return err
	}

	if plan.SelectMITM {
		if err := enableComponent("lrk-mitm", out); err != nil {
			return err
		}
	}

	// Fresh installations automatically initialize and activate SQLite (`sqlite_managed`)
	// when no legacy DAE shell scripts are present, so all DAE/MITM/Core edits flow
	// unidirectionally from router.db right from day one.
	if !filesExist(configDBPath) && !daeSourcesLegacyCheck() && !daeSourcesLegacyRulesCheck() {
		initCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		migOpts := migrate.InspectOptions{Root: "/"}
		if prep, perr := migrate.Prepare(initCtx, migOpts, migrate.NoopTimerController{}); perr == nil {
			if _, ierr := migrate.Import(initCtx, migOpts); ierr == nil {
				if _, verr := migrate.Verify(initCtx, migOpts, migrate.ValidatorHooks{}); verr == nil {
					if _, aerr := migrate.Activate(initCtx, "/", prep.BackupDir, nil); aerr == nil {
						_ = rebuildRuntimeArtifacts(initCtx)
						fmt.Fprintln(out, "SQLite 配置库已自动初始化并启用（sqlite_managed 单向生成模式）。")
					}
				}
			}
		}
	}
	return nil
}
