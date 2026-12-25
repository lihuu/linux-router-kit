package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

var (
	componentStat     = os.Stat
	componentLookPath = exec.LookPath
)

var daeBinaryCandidates = []string{
	"/usr/lib/linux-router-kit/dae",
	"/usr/local/bin/dae",
	"/usr/bin/dae",
}

var xrayBinaryCandidates = []string{
	"/usr/lib/linux-router-kit/xray",
	"/usr/local/bin/xray",
	"/usr/bin/xray",
}

var daeAssetDirCandidates = []string{
	"/usr/local/share/dae",
	"/usr/share/linux-router-kit/dae",
	"/usr/share/dae",
}

func resolveDirWithFile(candidates []string, filename, fallback string) string {
	for _, dir := range candidates {
		if st, err := componentStat(dir + "/" + filename); err == nil && !st.IsDir() {
			return dir
		}
	}
	return fallback
}

func resolveDAEAssetDir() string {
	return resolveDirWithFile(daeAssetDirCandidates, "geoip.dat", "/usr/share/linux-router-kit/dae")
}

func resolveBinary(candidates []string, fallbackName string) string {
	for _, p := range candidates {
		if st, err := componentStat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if fallbackName != "" {
		if p, err := componentLookPath(fallbackName); err == nil && p != "" {
			return p
		}
	}
	return ""
}

func resolveDAEExecutable() string {
	return resolveBinary(daeBinaryCandidates, "dae")
}

func resolveXrayExecutable() string {
	return resolveBinary(xrayBinaryCandidates, "xray")
}

// ComponentStatus describes one optional (non-core) component managed or integrated by linux-router-kit.
// Core router functionality must work completely without any optional component installed.
type ComponentStatus struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	Installed   bool   `json:"installed"`
	Binary      string `json:"binary,omitempty"`
	UnitPresent bool   `json:"unit_present"`
	Enabled     bool   `json:"enabled"`
	Active      bool   `json:"active"`
	Detail      string `json:"detail,omitempty"`
}

func unitInstalled(unit string) bool {
	return do("systemctl", "cat", unit) == nil
}

func collectComponentStatuses(p Plan) []ComponentStatus {
	return newServiceProbe(runWithOutput).components(p)
}

func (s *serviceProbe) components(p Plan) []ComponentStatus {
	s.load(daeService, tailscaleUnit, xrayService, homeDNSService, mitmService)
	daePath := resolveDAEExecutable()
	daeState := s.unit(daeService)
	daeUnit := daeState.present()
	daeDetail := "未安装（基础路由独立运行）"
	if daePath != "" {
		switch {
		case p.CustomDAE != "":
			daeDetail = "custom_dae: " + p.CustomDAE
		case p.Proxy != nil:
			daeDetail = "policy proxy"
		default:
			daeDetail = "已安装（未启用）"
		}
	}

	tsState := s.unit(tailscaleUnit)
	tsUnit := tsState.present()
	tsBin := resolveBinary([]string{"/usr/bin/tailscale", "/usr/local/bin/tailscale"}, "tailscale")
	tsDetail := "未安装"
	if tsUnit || tsBin != "" {
		if p.Config.Tailscale != nil && p.Config.Tailscale.Enabled {
			tsDetail = "已接入防火墙联动"
		} else {
			tsDetail = "已安装（未启用）"
		}
	}

	xrayPath := resolveXrayExecutable()
	xrayState := s.unit(xrayService)
	xrayUnit := xrayState.present()
	xrayDetail := "未安装"
	if xrayPath != "" {
		xrayDetail = "可选代理核心"
	}

	homeDNSState := s.unit(homeDNSService)
	homeDNSUnit := homeDNSState.present()
	homeDNSBin := resolveBinary([]string{"/usr/sbin/dnsmasq", "/usr/bin/dnsmasq"}, "dnsmasq")
	homeDNSDetail := "未配置"
	if homeDNSUnit && homeDNSBin != "" {
		homeDNSDetail = "复用系统 dnsmasq（home.arpa）"
	}

	mitmPath := resolveMITMExecutable()
	mitmState := s.unit(mitmService)
	mitmUnit := mitmState.present()
	mitmDetail := "未安装"
	if mitmPath != "" {
		if mitmUnit && mitmState.active() {
			mitmDetail = "按需 MITM 去广告（运行中）"
		} else {
			mitmDetail = "已安装（按需启停）"
		}
	}

	return []ComponentStatus{
		{
			Name:        "dae",
			Role:        "optional-proxy",
			Installed:   daePath != "",
			Binary:      daePath,
			UnitPresent: daeUnit,
			Enabled:     daeUnit && daeState.enabled(),
			Active:      daeUnit && daeState.active(),
			Detail:      daeDetail,
		},
		{
			Name:        "tailscale",
			Role:        "optional-vpn",
			Installed:   tsUnit || tsBin != "",
			Binary:      tsBin,
			UnitPresent: tsUnit,
			Enabled:     tsUnit && tsState.enabled(),
			Active:      tsUnit && tsState.active(),
			Detail:      tsDetail,
		},
		{
			Name:        "xray",
			Role:        "optional-proxy",
			Installed:   xrayPath != "",
			Binary:      xrayPath,
			UnitPresent: xrayUnit,
			Enabled:     xrayUnit && xrayState.enabled(),
			Active:      xrayUnit && xrayState.active(),
			Detail:      xrayDetail,
		},
		{
			Name:        "home-dns",
			Role:        "optional-dns",
			Installed:   homeDNSUnit && homeDNSBin != "",
			Binary:      homeDNSBin,
			UnitPresent: homeDNSUnit,
			Enabled:     homeDNSUnit && homeDNSState.enabled(),
			Active:      homeDNSUnit && homeDNSState.active(),
			Detail:      homeDNSDetail,
		},
		{
			Name:        "lrk-mitm",
			Role:        "optional-mitm",
			Installed:   mitmPath != "",
			Binary:      mitmPath,
			UnitPresent: mitmUnit,
			Enabled:     mitmUnit && mitmState.enabled(),
			Active:      mitmUnit && mitmState.active(),
			Detail:      mitmDetail,
		},
	}
}

const componentsUsage = "usage: router-kit components status [--json] | install <dae|lrk-mitm|tailscale|xray> [--repo OWNER/REPO] [--from-file PATH] [--assets-dir DIR] [--version TAG] [--sub-url URL] [--node-url URL] | enable <name> | disable <name> | remove <name> [--purge]"

func componentsCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New(componentsUsage)
	}
	switch args[1] {
	case "status":
		asJSON := false
		for _, a := range args[2:] {
			if a == "--json" || a == "-json" {
				asJSON = true
			} else {
				return errors.New(componentsUsage)
			}
		}
		p, _, _ := live()
		list := collectComponentStatuses(p)
		if asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(list)
		}
		for _, c := range list {
			fmt.Fprintf(out, "%-10s installed=%-5t enabled=%-5t active=%-5t bin=%-32s %s\n",
				c.Name, c.Installed, c.Enabled, c.Active, c.Binary, c.Detail)
		}
		return nil
	case "install":
		if len(args) < 3 {
			return errors.New(componentsUsage)
		}
		opts, err := parseComponentActionFlags(args[3:])
		if err != nil {
			return err
		}
		return installComponent(args[2], opts, out)
	case "enable":
		if len(args) != 3 {
			return errors.New(componentsUsage)
		}
		return enableComponent(args[2], out)
	case "disable":
		if len(args) != 3 {
			return errors.New(componentsUsage)
		}
		return disableComponent(args[2], out)
	case "remove":
		if len(args) < 3 {
			return errors.New(componentsUsage)
		}
		opts, err := parseComponentActionFlags(args[3:])
		if err != nil {
			return err
		}
		return removeComponent(args[2], opts.Purge, out)
	default:
		return errors.New(componentsUsage)
	}
}
