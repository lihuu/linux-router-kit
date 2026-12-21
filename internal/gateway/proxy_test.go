package gateway

import (
	"linux-router-kit/internal/router"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProtected(t *testing.T) {
	q := Policy{Direct: []string{"192.0.2.1"}, Forced: []string{"192.0.2.3"}, Ordinary: []string{"192.0.2.4"}, DirectDNS: "192.0.2.1", ProtectedDNS: "192.0.2.3", DirectDomains: []string{"lrk.test"}}
	p := Plan{Config: router.Config{WAN: router.WAN{Interface: "eth0"}, LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "10.77.0.1/24"}}, Proxy: &q}
	if e := q.validate(); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(q.allowed(), "192.0.2.4") || !strings.Contains(p.rules(), "ip daddr !=") || strings.Contains(p.dns(), "resolv-file=") {
		t.Fatal(p.rules())
	}
	q.AllowFallback = true
	if strings.Contains(q.allowed(), "192.0.2.3") || !strings.Contains(q.allowed(), "192.0.2.4") {
		t.Fatal(q.allowed())
	}
	q.DirectDomains = []string{"foo\nserver=1"}
	if q.validate() == nil {
		t.Fatal("malformed suffix")
	}
}

func TestVerifyProxyState(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		p := Plan{}
		if enabled {
			p.Proxy = &Policy{}
		}
		for _, running := range []bool{false, true} {
			if (p.verifyProxy(running) == nil) != (enabled == running) {
				t.Fatalf("enabled=%v running=%v", enabled, running)
			}
		}
	}
}

func TestDAESysctlsSingleStackAndDualStack(t *testing.T) {
	base := Plan{
		CustomDAE: customDAEFile,
		Config: router.Config{
			WAN: router.WAN{Interface: "enp1s0", Mode: "dhcp"},
			LAN: router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}, AddressCIDR: "192.168.2.1/24"},
		},
	}

	wantSingle := []daeSysctl{
		{key: "net.ipv6.conf.br-lan.disable_ipv6", value: "1"},
		{key: "net.ipv6.conf.br-lan.forwarding", value: "1"},
		{key: "net.ipv4.conf.br-lan.send_redirects", value: "0"},
		{key: "net.ipv4.conf.all.send_redirects", value: "0"},
	}
	if got := base.daeSysctls(); !slices.Equal(got, wantSingle) {
		t.Fatalf("single-stack daeSysctls got %+v, want %+v", got, wantSingle)
	}

	// Router-only IPv6 (LAN IPv6 disabled) keeps disable_ipv6=1 on LAN.
	routerOnly := base
	routerOnly.Config.IPv6 = &router.IPv6Config{
		Enabled: true,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "disabled"},
	}
	if got := routerOnly.daeSysctls(); !slices.Equal(got, wantSingle) {
		t.Fatalf("router-only daeSysctls got %+v, want %+v", got, wantSingle)
	}

	// Full dual-stack enables IPv6 on LAN (disable_ipv6=0) while keeping forwarding=1 and send_redirects=0.
	dualStack := base
	dualStack.Config.IPv6 = &router.IPv6Config{
		Enabled: true,
		WAN:     router.IPv6WAN{Mode: "auto"},
		LAN:     router.IPv6LAN{Mode: "slaac"},
	}
	wantDual := []daeSysctl{
		{key: "net.ipv6.conf.br-lan.disable_ipv6", value: "0"},
		{key: "net.ipv6.conf.br-lan.forwarding", value: "1"},
		{key: "net.ipv4.conf.br-lan.send_redirects", value: "0"},
		{key: "net.ipv4.conf.all.send_redirects", value: "0"},
	}
	if got := dualStack.daeSysctls(); !slices.Equal(got, wantDual) {
		t.Fatalf("dual-stack daeSysctls got %+v, want %+v", got, wantDual)
	}
}

func TestConfigureDAEDualStackSysctlExecution(t *testing.T) {
	origResolve := daeResolveExecutable
	origMkdir := daeMkdirAll
	origWrite := daeWritePrivate
	origRun := daeRun
	origDo := daeDo
	origEnv := daeEnvFile
	origKernel := daeKernelFile
	t.Cleanup(func() {
		daeResolveExecutable = origResolve
		daeMkdirAll = origMkdir
		daeWritePrivate = origWrite
		daeRun = origRun
		daeDo = origDo
		daeEnvFile = origEnv
		daeKernelFile = origKernel
	})

	for _, tc := range []struct {
		name            string
		ipv6            *router.IPv6Config
		wantDisableIPv6 string
	}{
		{
			name:            "single-stack",
			ipv6:            nil,
			wantDisableIPv6: "net.ipv6.conf.br-lan.disable_ipv6=1",
		},
		{
			name: "dual-stack",
			ipv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "slaac"},
			},
			wantDisableIPv6: "net.ipv6.conf.br-lan.disable_ipv6=0",
		},
		{
			name: "router-only",
			ipv6: &router.IPv6Config{
				Enabled: true,
				WAN:     router.IPv6WAN{Mode: "auto"},
				LAN:     router.IPv6LAN{Mode: "disabled"},
			},
			wantDisableIPv6: "net.ipv6.conf.br-lan.disable_ipv6=1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			daeEnvFile = filepath.Join(tmp, "dae.env")
			daeKernelFile = filepath.Join(tmp, "kernel.json")
			daeResolveExecutable = func() string { return "/usr/bin/dae" }
			daeMkdirAll = func(string, os.FileMode) error { return nil }
			daeWritePrivate = private
			daeRun = func(_ string, name string, args ...string) (string, error) {
				if name == "sysctl" && len(args) == 2 && args[0] == "-n" {
					return "0", nil
				}
				return "", nil
			}
			var cmds []string
			daeDo = func(name string, args ...string) error {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				return nil
			}

			p := Plan{
				CustomDAE: customDAEFile,
				Config: router.Config{
					WAN:  router.WAN{Interface: "enp1s0", Mode: "dhcp"},
					LAN:  router.LAN{Interfaces: []string{"enp2s0", "enp3s0"}, AddressCIDR: "192.168.2.1/24"},
					IPv6: tc.ipv6,
				},
			}
			if err := p.configureDAE(); err != nil {
				t.Fatalf("configureDAE failed: %v", err)
			}

			for _, want := range []string{
				"/usr/bin/dae validate -c " + customDAEFile,
				"sysctl -q -w " + tc.wantDisableIPv6,
				"sysctl -q -w net.ipv6.conf.br-lan.forwarding=1",
				"sysctl -q -w net.ipv4.conf.br-lan.send_redirects=0",
				"sysctl -q -w net.ipv4.conf.all.send_redirects=0",
				"systemctl restart " + daeService,
			} {
				if !slices.Contains(cmds, want) {
					t.Fatalf("missing command %q in %v", want, cmds)
				}
			}
			if got := textFile(daeEnvFile); got != "DAE_CONFIG="+customDAEFile {
				t.Fatalf("unexpected dae env file content: %q", got)
			}
			if _, err := os.Stat(daeKernelFile); err != nil {
				t.Fatalf("expected kernel backup file to be written: %v", err)
			}
		})
	}
}
