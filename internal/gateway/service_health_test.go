package gateway

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestClassifyComponentHealthAndBackoff(t *testing.T) {
	if got := classifyComponentHealth(false, true, false, true, false, false); got.State != "process-down" || got.Cause != "local" || !got.ShouldRestart {
		t.Fatalf("unexpected process-down diagnosis: %+v", got)
	}
	if got := classifyComponentHealth(true, true, false, true, true, false); got.State != "local-fault" || got.Cause != "local" || !got.ShouldRestart {
		t.Fatalf("unexpected local-fault diagnosis: %+v", got)
	}
	if got := classifyComponentHealth(true, true, true, true, true, false); got.State != "upstream-down" || got.Cause != "upstream" || got.ShouldRestart {
		t.Fatalf("healthy process must not restart on upstream outage: %+v", got)
	}
	if got := classifyComponentHealth(true, false, false, true, false, false); got.State != "unknown" || got.ShouldRestart {
		t.Fatalf("missing probe must stay unknown: %+v", got)
	}
	if got := classifyComponentHealth(true, true, true, true, true, true); got.State != "healthy" || got.ShouldRestart {
		t.Fatalf("unexpected healthy diagnosis: %+v", got)
	}
	if retryBackoff(0) != 5*time.Second || retryBackoff(2) != 45*time.Second || retryBackoff(99) != 5*time.Minute {
		t.Fatalf("unexpected retry backoff curve: 0=%v 2=%v 99=%v", retryBackoff(0), retryBackoff(2), retryBackoff(99))
	}
}

func TestServicesCommandJSONLogsRedactionAndAllowlist(t *testing.T) {
	origStore := store
	origRun := servicesRun
	origDir := timersDropInDir
	origStat := componentStat
	origLook := componentLookPath
	t.Cleanup(func() {
		store = origStore
		servicesRun = origRun
		timersDropInDir = origDir
		componentStat = origStat
		componentLookPath = origLook
	})

	dir := t.TempDir()
	store = nettxn.Store{Netplan: filepath.Join(dir, "netplan"), State: filepath.Join(dir, "state")}
	if err := os.MkdirAll(store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}
	timersDropInDir = filepath.Join(dir, "timers")
	componentStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	componentLookPath = func(string) (string, error) { return "", os.ErrNotExist }

	showMock := testSystemctlShow(func(unit string) (string, error) {
		switch unit {
		case dnsService:
			return "LoadState=loaded\nActiveState=active\nUnitFileState=static\nResult=success\nExecMainStatus=0", nil
		case daeService:
			return "LoadState=loaded\nActiveState=failed\nUnitFileState=static\nResult=exit-code\nExecMainStatus=1", nil
		default:
			return "LoadState=not-found\nActiveState=inactive", nil
		}
	})
	servicesRun = func(input, name string, args ...string) (string, error) {
		if name == "journalctl" {
			return "2026-12-25T06:00:00Z router dae: failed sub https://example.com/sub?token=secret Authorization: Bearer supersecret", nil
		}
		return showMock(input, name, args...)
	}

	var buf bytes.Buffer
	if err := servicesCommand([]string{"services", "status", "--json"}, &buf); err != nil {
		t.Fatalf("services status --json failed: %v", err)
	}
	var payload struct {
		Services []ServiceStatus `json:"services"`
	}
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	foundDAE := false
	for _, st := range payload.Services {
		if st.Unit == daeService {
			foundDAE = true
			if st.LastResult != "exit-code" || st.LastExitCode != "1" || st.Impact == "" {
				t.Fatalf("missing diagnostic metadata on DAE status: %+v", st)
			}
		}
	}
	if !foundDAE {
		t.Fatal("missing dae entry in services JSON")
	}

	// Logs for an inventory unit are redacted.
	buf.Reset()
	if err := servicesCommand([]string{"services", "logs", daeService}, &buf); err != nil {
		t.Fatalf("services logs failed: %v", err)
	}
	logs := buf.String()
	if strings.Contains(logs, "supersecret") || strings.Contains(logs, "token=secret") || !strings.Contains(logs, "<redacted-uri>") || !strings.Contains(logs, "Bearer <redacted>") {
		t.Fatalf("logs were not properly redacted: %s", logs)
	}

	// Arbitrary host unit outside inventory is rejected.
	if err := servicesCommand([]string{"services", "logs", "sshd.service"}, &buf); err == nil {
		t.Fatal("expected arbitrary unit logs request to be rejected")
	}

	// Verify degraded mode/reason populated on inventory when DAE is down under CustomDAE.
	p := Plan{Config: router.Config{WAN: router.WAN{Mode: "dhcp"}}, CustomDAE: customDAEFile}
	inv := newServiceProbe(servicesRun).inventory(p, true, timersDropInDir)
	for _, st := range inv.Services {
		if st.Unit == daeService && (st.DegradedMode != "restricted" || st.Reason == "") {
			t.Fatalf("expected restricted degraded mode & reason for CustomDAE down, got %+v", st)
		}
	}
}

func startTestUDPServer(t *testing.T, handler func(pc net.PacketConn, addr net.Addr, pkt []byte)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		var buf [512]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if handler != nil {
				handler(pc, addr, append([]byte(nil), buf[:n]...))
			}
		}
	}()
	return pc.LocalAddr().String()
}

func startTestTCPServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestProtocolHealthProbesAndBaseDNS(t *testing.T) {
	// Real DNS reply (matching TXID + QR=1) succeeds.
	goodDNS := startTestUDPServer(t, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		if len(pkt) < 12 {
			return
		}
		resp := make([]byte, 12)
		resp[0], resp[1] = pkt[0], pkt[1]
		resp[2], resp[3] = 0x81, 0x80 // QR=1, RD=1, RA=1
		_, _ = pc.WriteTo(resp, addr)
	})
	if err := probeDNSUDP(goodDNS, 300*time.Millisecond); err != nil {
		t.Fatalf("expected valid DNS reply to pass probe, got %v", err)
	}

	// Non-DNS reply (QR=0) fails.
	qrZeroDNS := startTestUDPServer(t, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		resp := make([]byte, 12)
		resp[0], resp[1] = pkt[0], pkt[1]
		resp[2] = 0x01 // QR=0
		_, _ = pc.WriteTo(resp, addr)
	})
	if err := probeDNSUDP(qrZeroDNS, 200*time.Millisecond); err == nil {
		t.Fatal("expected DNS reply without QR bit to fail probe")
	}

	// Wrong TXID fails.
	badTXIDDNS := startTestUDPServer(t, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		resp := make([]byte, 12)
		resp[0], resp[1] = pkt[0]^0xff, pkt[1]^0xff
		resp[2] = 0x81
		_, _ = pc.WriteTo(resp, addr)
	})
	if err := probeDNSUDP(badTXIDDNS, 200*time.Millisecond); err == nil {
		t.Fatal("expected DNS reply with mismatched TXID to fail probe")
	}

	// Silent UDP listener times out.
	silentDNS := startTestUDPServer(t, nil)
	if err := probeDNSUDP(silentDNS, 100*time.Millisecond); err == nil {
		t.Fatal("expected silent UDP listener to fail DNS probe")
	}

	// Real SOCKS5 greeting reply succeeds.
	goodSOCKS := startTestTCPServer(t, func(conn net.Conn) {
		var buf [3]byte
		if _, err := conn.Read(buf[:]); err == nil {
			_, _ = conn.Write([]byte{0x05, 0x00})
		}
	})
	if err := probeSOCKS5Greeting(goodSOCKS, 300*time.Millisecond); err != nil {
		t.Fatalf("expected valid SOCKS5 greeting to pass probe, got %v", err)
	}

	// TCP open returning garbage fails.
	garbageTCP := startTestTCPServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("NO"))
	})
	if err := probeSOCKS5Greeting(garbageTCP, 200*time.Millisecond); err == nil {
		t.Fatal("expected garbage TCP reply to fail SOCKS5 probe")
	}

	// defaultBaseDNSEndpoint derives LAN IP:53 (never 127.0.0.1:53).
	origLive := sysLive
	origBaseDNS := healthBaseDNSEndpoint
	origMITM := healthMITMListen
	origHealthFile := healthStateFile
	origNow := healthNow
	origDNSProbe := healthProbeDNS
	origSOCKSProbe := healthProbeSOCKS5
	t.Cleanup(func() {
		sysLive = origLive
		healthBaseDNSEndpoint = origBaseDNS
		healthMITMListen = origMITM
		healthStateFile = origHealthFile
		healthNow = origNow
		healthProbeDNS = origDNSProbe
		healthProbeSOCKS5 = origSOCKSProbe
		daemonHealthMu.Lock()
		daemonHealthCache = map[string]HealthDiagnosis{}
		daemonHealthBackoff = map[string]healthBackoffState{}
		daemonHealthMu.Unlock()
	})

	sysLive = func() (Plan, bool, error) {
		return Plan{Config: router.Config{LAN: router.LAN{AddressCIDR: "192.168.50.1/24"}}}, true, nil
	}
	if ep := defaultBaseDNSEndpoint(); ep != "192.168.50.1:53" {
		t.Fatalf("expected LAN endpoint 192.168.50.1:53, got %q", ep)
	}

	healthStateFile = filepath.Join(t.TempDir(), "health.json")
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	healthNow = func() time.Time { return now }
	healthMITMListen = func() string { return garbageTCP }

	// Active dnsService with LAN endpoint uses real DNS probe -> healthy;
	// active mitmService speaking garbage -> local-fault.
	healthBaseDNSEndpoint = func() string { return goodDNS }
	inv := serviceInventory{
		Services: []ServiceStatus{
			{Unit: dnsService, ObservedState: "active", DesiredState: "enabled"},
			{Unit: mitmService, ObservedState: "active", DesiredState: "enabled"},
		},
	}
	runHealthProbePass(inv, now)
	if h, ok := lookupDaemonHealth(dnsService); !ok || h.State != "healthy" || h.Endpoint != goodDNS {
		t.Fatalf("expected healthy base dnsmasq probe, got %+v ok=%t", h, ok)
	}
	if h, ok := lookupDaemonHealth(mitmService); !ok || h.State != "local-fault" || !h.ShouldRestart {
		t.Fatalf("expected local-fault for garbage TCP SOCKS5 listener, got %+v ok=%t", h, ok)
	}

	// Active dnsService with no LAN endpoint stays unknown (never probes 127.0.0.1:53).
	healthBaseDNSEndpoint = func() string { return "" }
	runHealthProbePass(serviceInventory{
		Services: []ServiceStatus{
			{Unit: dnsService, ObservedState: "active", DesiredState: "enabled"},
		},
	}, now)
	if h, ok := lookupDaemonHealth(dnsService); !ok || h.State != "unknown" || h.ShouldRestart || h.Endpoint != "" {
		t.Fatalf("expected unknown health when base dnsmasq endpoint unavailable, got %+v ok=%t", h, ok)
	}
}
