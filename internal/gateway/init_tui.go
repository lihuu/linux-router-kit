package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"linux-router-kit/internal/router"
)

func isInteractiveTTY(in, out *os.File) bool {
	if in == nil || out == nil {
		return false
	}
	return term.IsTerminal(int(in.Fd())) && term.IsTerminal(int(out.Fd()))
}

func lrkInitTheme() *huh.Theme {
	t := huh.ThemeCharm()
	cobalt := lipgloss.Color("#2563EB")
	cobaltLight := lipgloss.Color("#60A5FA")
	muted := lipgloss.Color("#94A3B8")
	green := lipgloss.Color("#10B981")

	t.Focused.Title = t.Focused.Title.Foreground(cobaltLight).Bold(true)
	t.Focused.Base = t.Focused.Base.BorderForeground(cobalt)
	t.Focused.SelectSelector = t.Focused.SelectSelector.Foreground(cobaltLight).SetString("❯ ")
	t.Focused.MultiSelectSelector = t.Focused.MultiSelectSelector.Foreground(cobaltLight).SetString("❯ ")
	t.Focused.SelectedPrefix = lipgloss.NewStyle().Foreground(green).SetString("◉ ")
	t.Focused.UnselectedPrefix = lipgloss.NewStyle().Foreground(muted).SetString("○ ")
	t.Focused.SelectedOption = t.Focused.SelectedOption.Foreground(lipgloss.Color("#F8FAFC")).Bold(true)
	t.Focused.FocusedButton = t.Focused.FocusedButton.Background(cobalt).Foreground(lipgloss.Color("#FFFFFF")).Bold(true)
	t.Focused.Next = t.Focused.FocusedButton
	return t
}

func runInitForm(form *huh.Form) error {
	err := form.WithTheme(lrkInitTheme()).WithShowHelp(true).WithShowErrors(true).Run()
	if errors.Is(err, huh.ErrUserAborted) {
		return errors.New("cancelled by user")
	}
	return err
}

func initComponentTag(installed, enabled bool) string {
	switch {
	case enabled:
		return "运行中"
	case installed:
		return "已安装"
	default:
		return "未安装"
	}
}

func initBanner(inv router.Inventory, owned bool) string {
	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#60A5FA"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#94A3B8"))
	boxStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#2563EB")).
		Padding(0, 2).
		MarginBottom(1)

	var lines []string
	lines = append(lines, titleStyle.Render("Linux Router Kit · 初始化向导"))
	lines = append(lines, dimStyle.Render("核心底座 [必选]: nftables + dnsmasq + pppd + Web 控制台 (:8443)"))
	var eths []string
	for _, nic := range inv.Interfaces {
		if nic.Kind == "ether" {
			eths = append(eths, nic.Name)
		}
	}
	if len(eths) > 0 {
		lines = append(lines, dimStyle.Render("探测到物理网口: "+strings.Join(eths, ", ")))
	}
	if owned {
		lines = append(lines, lipgloss.NewStyle().Foreground(lipgloss.Color("#F59E0B")).Render("提示: 路由器已接管，本次仅安装/更新所选组件"))
	}
	return boxStyle.Render(strings.Join(lines, "\n"))
}

func promptInitTUI(out io.Writer, opts initOpts, inv router.Inventory, installed, enabled map[string]bool, owned bool) (initPlan, error) {
	fmt.Fprintln(out, initBanner(inv, owned))

	// Step 1: Optional component multi-select.
	// Default DAE on; only auto-check optional bundled addons if already enabled.
	selected := []string{"dae"}
	for _, key := range []string{"lrk-mitm", "tailscale", "xray"} {
		if enabled[key] {
			selected = append(selected, key)
		}
	}

	compOptions := []huh.Option[string]{
		huh.NewOption(fmt.Sprintf("dae       [%s] eBPF 透明分流 / DNS 去广告（推荐）", initComponentTag(installed["dae"], enabled["dae"])), "dae").
			Selected(containsString(selected, "dae")),
		huh.NewOption(fmt.Sprintf("lrk-mitm  [%s] MITM 改写去广告（联动 DAE）", initComponentTag(installed["lrk-mitm"], enabled["lrk-mitm"])), "lrk-mitm").
			Selected(containsString(selected, "lrk-mitm")),
		huh.NewOption(fmt.Sprintf("tailscale [%s] 异地组网与防火墙联动", initComponentTag(installed["tailscale"], enabled["tailscale"])), "tailscale").
			Selected(containsString(selected, "tailscale")),
		huh.NewOption(fmt.Sprintf("xray      [%s] 本地出站代理核心", initComponentTag(installed["xray"], enabled["xray"])), "xray").
			Selected(containsString(selected, "xray")),
	}

	compForm := huh.NewForm(
		huh.NewGroup(
			huh.NewMultiSelect[string]().
				Title("选择要安装 / 启用的可选组件").
				Description("↑/↓ 移动  •  Space/x 勾选  •  Ctrl+A 全选  •  Enter 下一步  •  Ctrl+C 退出").
				Options(compOptions...).
				Filterable(false).
				Value(&selected),
		),
	)
	if err := runInitForm(compForm); err != nil {
		return initPlan{}, err
	}

	plan := initPlan{
		SelectDAE:       containsString(selected, "dae"),
		SelectMITM:      containsString(selected, "lrk-mitm"),
		SelectTailscale: containsString(selected, "tailscale"),
		SelectXray:      containsString(selected, "xray"),
		DAEFromFile:     opts.DAEFromFile,
		DAERepo:         strings.TrimSpace(opts.DAERepo),
		DAEAssetsDir:    opts.DAEAssetsDir,
		AlreadyOwned:    owned,
	}

	// Step 2: DAE binary source (when not already installed or overridden by flags) & initial config.
	if plan.SelectDAE {
		if !installed["dae"] && plan.DAEFromFile == "" && plan.DAERepo == "" {
			source := "upstream"
			err := runInitForm(huh.NewForm(huh.NewGroup(
				huh.NewSelect[string]().
					Title("选择 DAE 安装来源 / 版本").
					Description("↑/↓ 选择  •  Enter 确认").
					Options(
						huh.NewOption("上游原版（daeuniverse/dae · 默认推荐）", "upstream"),
						huh.NewOption("魔改版（lihuu/dae · 网关增强分支）", "fork"),
						huh.NewOption("自定义 GitHub 仓库（owner/repo）", "custom"),
						huh.NewOption("本地二进制文件（离线 / --from-file）", "file"),
					).
					Value(&source),
			)))
			if err != nil {
				return initPlan{}, err
			}
			switch source {
			case "upstream":
				plan.DAERepo = "daeuniverse/dae"
			case "fork":
				plan.DAERepo = "lihuu/dae"
			case "custom":
				var repo string
				err := runInitForm(huh.NewForm(huh.NewGroup(
					huh.NewInput().
						Title("请输入 GitHub 仓库（OWNER/REPO）").
						Placeholder("owner/dae").
						Value(&repo).
						Validate(func(s string) error {
							if strings.TrimSpace(s) == "" {
								return errors.New("仓库不能为空")
							}
							_, _, err := parseDAEReleaseRepo(s)
							return err
						}),
				)))
				if err != nil {
					return initPlan{}, err
				}
				plan.DAERepo = strings.TrimSpace(repo)
			case "file":
				var binPath string
				err := runInitForm(huh.NewForm(huh.NewGroup(
					huh.NewInput().
						Title("请输入本地 dae 二进制文件路径").
						Placeholder("/path/to/dae").
						Value(&binPath).
						Validate(func(s string) error {
							s = strings.TrimSpace(s)
							if s == "" {
								return errors.New("路径不能为空")
							}
							st, err := os.Stat(s)
							if err != nil {
								return fmt.Errorf("无法读取: %v", err)
							}
							if st.IsDir() {
								return errors.New("不能是目录")
							}
							return nil
						}),
				)))
				if err != nil {
					return initPlan{}, err
				}
				plan.DAEFromFile = strings.TrimSpace(binPath)
			}
		}
		if filesExist(customDAEFile) && opts.DAESubURL == "" && opts.DAENodeURL == "" && opts.DAEConfigPath == "" {
			keep := true
			err := runInitForm(huh.NewForm(huh.NewGroup(
				huh.NewConfirm().
					Title(fmt.Sprintf("检测到已有 %s，是否保留现网配置？", customDAEFile)).
					Affirmative("保留现有配置").
					Negative("重新生成").
					Value(&keep),
			)))
			if err != nil {
				return initPlan{}, err
			}
			plan.DAEKeepExisting = keep
		}
		if !plan.DAEKeepExisting {
			switch {
			case opts.DAEConfigPath != "":
				plan.DAEImportPath = opts.DAEConfigPath
			case opts.DAESubURL != "" || opts.DAENodeURL != "":
				plan.DAESubURL = opts.DAESubURL
				plan.DAENodeURL = opts.DAENodeURL
			default:
				mode := "skeleton"
				err := runInitForm(huh.NewForm(huh.NewGroup(
					huh.NewSelect[string]().
						Title("DAE 初始配置方式").
						Description("↑/↓ 选择  •  Enter 确认").
						Options(
							huh.NewOption("生成纯净直连 + DNS 去广告骨架（推荐先用）", "skeleton"),
							huh.NewOption("填入订阅链接（自动生成国外分流 + 国内直连）", "sub"),
							huh.NewOption("填入单节点链接（socks5:// / vless:// / ss://）", "node"),
							huh.NewOption("导入本地已有的 .dae 配置文件", "file"),
						).
						Value(&mode),
				)))
				if err != nil {
					return initPlan{}, err
				}
				switch mode {
				case "sub":
					var sub string
					err := runInitForm(huh.NewForm(huh.NewGroup(
						huh.NewInput().
							Title("请输入订阅 URL").
							Placeholder("https://example.com/sub?...").
							Value(&sub).
							Validate(func(s string) error {
								s = strings.TrimSpace(s)
								if s == "" {
									return errors.New("订阅 URL 不能为空")
								}
								_, err := validateDAESingleQuotedToken("subscription URL", s)
								return err
							}),
					)))
					if err != nil {
						return initPlan{}, err
					}
					plan.DAESubURL = strings.TrimSpace(sub)
				case "node":
					var node string
					err := runInitForm(huh.NewForm(huh.NewGroup(
						huh.NewInput().
							Title("请输入单节点 URL").
							Placeholder("socks5://host:port 或 vless://...").
							Value(&node).
							Validate(func(s string) error {
								s = strings.TrimSpace(s)
								if s == "" {
									return errors.New("节点 URL 不能为空")
								}
								_, err := validateDAESingleQuotedToken("node URL", s)
								return err
							}),
					)))
					if err != nil {
						return initPlan{}, err
					}
					plan.DAENodeURL = strings.TrimSpace(node)
				case "file":
					var path string
					err := runInitForm(huh.NewForm(huh.NewGroup(
						huh.NewInput().
							Title("请输入本地 .dae 配置文件路径").
							Placeholder("/path/to/config.dae").
							Value(&path).
							Validate(func(s string) error {
								s = strings.TrimSpace(s)
								if s == "" {
									return errors.New("路径不能为空")
								}
								if _, err := os.Stat(s); err != nil {
									return fmt.Errorf("无法读取: %v", err)
								}
								return nil
							}),
					)))
					if err != nil {
						return initPlan{}, err
					}
					plan.DAEImportPath = strings.TrimSpace(path)
				}
			}
		}
	}

	// Step 3: lrk-mitm options.
	if plan.SelectMITM {
		if opts.MITMClients != "" {
			clients, err := parseMITMClientList(opts.MITMClients)
			if err != nil {
				return initPlan{}, err
			}
			plan.MITMClients = clients
		} else {
			var rawClients string
			err := runInitForm(huh.NewForm(huh.NewGroup(
				huh.NewInput().
					Title("允许 MITM 解密的 LAN 设备 IP / CIDR").
					Description("多个用逗号分隔；留空则仅放行本机回环").
					Placeholder("192.168.2.10,192.168.2.0/24").
					Value(&rawClients).
					Validate(func(s string) error {
						_, err := parseMITMClientList(s)
						return err
					}),
			)))
			if err != nil {
				return initPlan{}, err
			}
			clients, err := parseMITMClientList(rawClients)
			if err != nil {
				return initPlan{}, err
			}
			plan.MITMClients = clients
		}

		initCA := true
		err := runInitForm(huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("立即初始化本地 Root CA (0600) 并导入演示规则 demo-adblock.sgmodule？").
				Affirmative("是，立即初始化").
				Negative("稍后再说").
				Value(&initCA),
		)))
		if err != nil {
			return initPlan{}, err
		}
		plan.MITMInitCA = initCA
		plan.MITMDemo = initCA
	}

	// Step 4: Tailscale management toggle.
	if plan.SelectTailscale {
		tsMgmt := true
		err := runInitForm(huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("放行 Tailscale 管理访问并联动防火墙？").
				Affirmative("是，联动放行").
				Negative("否，手动管理").
				Value(&tsMgmt),
		)))
		if err != nil {
			return initPlan{}, err
		}
		plan.TailscaleMgmt = tsMgmt
	}

	// Step 5: Bootstrap confirmation.
	if !owned && !opts.SkipBootstrap {
		runBS := true
		err := runInitForm(huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("组件安装完成后，立即运行 bootstrap 接管网口与防火墙？").
				Description("接管带 120 秒自动回滚保护；若只想先体验组件安装可选择否").
				Affirmative("立即接管").
				Negative("暂不接管").
				Value(&runBS),
		)))
		if err != nil {
			return initPlan{}, err
		}
		plan.RunBootstrap = runBS
	}

	// Step 6: Summary card + final confirm.
	if !opts.DryRun {
		var summary bytes.Buffer
		printInitPlanSummary(&summary, plan)
		box := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#475569")).
			Padding(0, 2).
			MarginBottom(1).
			Render(strings.TrimSpace(summary.String()))
		fmt.Fprintln(out, box)

		confirm := true
		err := runInitForm(huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("确认按以上计划开始执行？").
				Affirmative("确认执行").
				Negative("取消").
				Value(&confirm),
		)))
		if err != nil {
			return initPlan{}, err
		}
		if !confirm {
			return initPlan{}, errors.New("cancelled by user")
		}
	}

	return plan, nil
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
