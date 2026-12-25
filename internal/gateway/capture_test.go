package gateway

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"linux-router-kit/internal/router"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testPCAPPlan(wanMode string, lanIfaces ...string) Plan {
	if len(lanIfaces) == 0 {
		lanIfaces = []string{"eth1"}
	}
	return Plan{
		Config: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: wanMode},
			LAN: router.LAN{Interfaces: lanIfaces, AddressCIDR: "192.168.2.1/24"},
		},
	}
}

func TestPCAPBuildParams(t *testing.T) {
	// Defaults
	got, err := buildPCAPCaptureParams(request{})
	if err != nil {
		t.Fatalf("unexpected error for defaults: %v", err)
	}
	if got.ifaceRole != "lan" || got.proto != "all" || got.port != 0 || got.duration != 5 || got.count != 200 || len(got.filterArgs) != 0 {
		t.Fatalf("unexpected defaults: %+v", got)
	}

	validCases := []struct {
		name       string
		req        request
		wantIface  string
		wantProto  string
		wantDur    int
		wantCount  int
		wantFilter []string
	}{
		{"wan_all_port", request{CaptureIface: "wan", CaptureProto: "all", CapturePort: 443, CaptureDuration: 1, CaptureCount: 1}, "wan", "all", 1, 1, []string{"port", "443"}},
		{"wan_phys_icmp", request{CaptureIface: "wan_phys", CaptureProto: "icmp", CaptureDuration: 15, CaptureCount: 2000}, "wan_phys", "icmp", 15, 2000, []string{"icmp"}},
		{"lan_icmp6", request{CaptureIface: "LAN", CaptureProto: "ICMP6"}, "lan", "icmp6", 5, 200, []string{"icmp6"}},
		{"tcp_no_port", request{CaptureProto: "tcp"}, "lan", "tcp", 5, 200, []string{"tcp"}},
		{"tcp_port", request{CaptureProto: "tcp", CapturePort: 8080}, "lan", "tcp", 5, 200, []string{"tcp", "port", "8080"}},
		{"udp_no_port", request{CaptureProto: "udp"}, "lan", "udp", 5, 200, []string{"udp"}},
		{"udp_port", request{CaptureProto: "udp", CapturePort: 51820}, "lan", "udp", 5, 200, []string{"udp", "port", "51820"}},
		{"dns_default", request{CaptureProto: "dns"}, "lan", "dns", 5, 200, []string{"port", "53"}},
		{"dns_port_53", request{CaptureProto: "dns", CapturePort: 53}, "lan", "dns", 5, 200, []string{"port", "53"}},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := buildPCAPCaptureParams(tc.req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p.ifaceRole != tc.wantIface || p.proto != tc.wantProto || p.duration != tc.wantDur || p.count != tc.wantCount {
				t.Fatalf("got %+v, want iface=%s proto=%s dur=%d count=%d", p, tc.wantIface, tc.wantProto, tc.wantDur, tc.wantCount)
			}
			if !reflect.DeepEqual(p.filterArgs, tc.wantFilter) {
				t.Fatalf("got filter %v, want %v", p.filterArgs, tc.wantFilter)
			}
		})
	}

	invalidCases := []struct {
		name string
		req  request
	}{
		{"bad_iface", request{CaptureIface: "eth0;id"}},
		{"bad_iface_lo", request{CaptureIface: "lo"}},
		{"bad_proto", request{CaptureProto: "tcp or port 22"}},
		{"icmp_with_port", request{CaptureProto: "icmp", CapturePort: 80}},
		{"icmp6_with_port", request{CaptureProto: "icmp6", CapturePort: 443}},
		{"dns_custom_port", request{CaptureProto: "dns", CapturePort: 5353}},
		{"duration_negative", request{CaptureDuration: -1}},
		{"duration_too_high", request{CaptureDuration: 16}},
		{"count_negative", request{CaptureCount: -1}},
		{"count_too_high", request{CaptureCount: 2001}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildPCAPCaptureParams(tc.req); err == nil {
				t.Fatalf("expected error for %+v", tc.req)
			}
		})
	}
}

func TestPCAPResolveIface(t *testing.T) {
	pppoeBridge := testPCAPPlan("pppoe", "eth1", "eth2")
	cases := []struct {
		plan Plan
		role string
		want string
	}{
		{pppoeBridge, "lan", router.Bridge},
		{pppoeBridge, "wan", pppoeInterface},
		{pppoeBridge, "wan_phys", "eth0"},
		{testPCAPPlan("dhcp", "eth1"), "lan", "eth1"},
		{testPCAPPlan("dhcp", "eth1"), "wan", "eth0"},
	}
	for _, tc := range cases {
		got, err := resolvePCAPIface(tc.plan, tc.role)
		if err != nil {
			t.Fatalf("resolvePCAPIface(%s): %v", tc.role, err)
		}
		if got != tc.want {
			t.Fatalf("resolvePCAPIface(%s) = %q, want %q", tc.role, got, tc.want)
		}
	}

	emptyLAN := Plan{Config: router.Config{WAN: router.WAN{Interface: "eth0", Mode: "dhcp"}}}
	if _, err := resolvePCAPIface(emptyLAN, "lan"); err == nil {
		t.Fatal("expected error for empty LAN interface")
	}
}

func TestPCAPCaptureRoundTrip(t *testing.T) {
	origPlan, origRun := pcapCapturePlan, pcapCaptureRun
	t.Cleanup(func() {
		pcapCapturePlan, pcapCaptureRun = origPlan, origRun
	})

	pcapCapturePlan = func() (Plan, string, error) {
		return testPCAPPlan("pppoe", "eth1", "eth2"), "192.168.2.1", nil
	}

	fakePCAP := []byte{0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	var gotTimeout time.Duration
	var gotName string
	var gotArgs []string
	var tmpPath string

	pcapCaptureRun = func(timeout time.Duration, input, name string, args ...string) (string, error) {
		gotTimeout = timeout
		gotName = name
		gotArgs = append([]string(nil), args...)
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-w" {
				tmpPath = args[i+1]
				break
			}
		}
		if tmpPath == "" {
			t.Fatal("missing -w tmpPath argument")
		}
		if err := os.WriteFile(tmpPath, fakePCAP, 0600); err != nil {
			return "", err
		}
		return "", nil
	}

	raw, err := api(request{
		Action:          "pcap_capture",
		CaptureIface:    "wan",
		CaptureProto:    "tcp",
		CapturePort:     443,
		CaptureDuration: 7,
		CaptureCount:    120,
	})
	if err != nil {
		t.Fatalf("handlePCAPCapture failed: %v", err)
	}

	if gotTimeout != 12*time.Second {
		t.Fatalf("timeout = %v, want 12s", gotTimeout)
	}
	wantPrefix := []string{
		"--preserve-status", "-s", "INT", "7",
		"tcpdump", "-p", "-n", "-s", "0", "-U",
		"-i", pppoeInterface, "-c", "120", "-w", tmpPath,
		"tcp", "port", "443",
	}
	if gotName != "timeout" || !reflect.DeepEqual(gotArgs, wantPrefix) {
		t.Fatalf("command = %s %v, want timeout %v", gotName, gotArgs, wantPrefix)
	}

	res, ok := raw.(pcapCaptureResponse)
	if !ok {
		t.Fatalf("unexpected response type %T", raw)
	}
	if res.Iface != pppoeInterface || res.Filter != "tcp port 443" || res.Size != len(fakePCAP) {
		t.Fatalf("unexpected response metadata: %+v", res)
	}
	if !strings.HasPrefix(res.Filename, "lrk-wan-tcp-443-") || !strings.HasSuffix(res.Filename, ".pcap") {
		t.Fatalf("unexpected filename: %q", res.Filename)
	}
	decoded, err := base64.StdEncoding.DecodeString(res.DataB64)
	if err != nil || !reflect.DeepEqual(decoded, fakePCAP) {
		t.Fatalf("decoded payload mismatch: err=%v len=%d", err, len(decoded))
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s to be removed, stat err=%v", tmpPath, err)
	}
}

func TestPCAPCaptureOversizedAndErrorCleanup(t *testing.T) {
	origPlan, origRun := pcapCapturePlan, pcapCaptureRun
	t.Cleanup(func() {
		pcapCapturePlan, pcapCaptureRun = origPlan, origRun
	})

	pcapCapturePlan = func() (Plan, string, error) {
		return testPCAPPlan("dhcp", "eth1"), "192.168.2.1", nil
	}

	t.Run("oversized", func(t *testing.T) {
		var tmpPath string
		pcapCaptureRun = func(_ time.Duration, _, _ string, args ...string) (string, error) {
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "-w" {
					tmpPath = args[i+1]
				}
			}
			f, err := os.Create(tmpPath)
			if err != nil {
				return "", err
			}
			if err := f.Truncate(maxPCAPBytes + 1); err != nil {
				_ = f.Close()
				return "", err
			}
			return "", f.Close()
		}
		_, err := handlePCAPCapture(request{CaptureIface: "lan", CaptureProto: "all"})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected oversized error, got %v", err)
		}
		if _, statErr := os.Stat(tmpPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected temp file cleanup, stat err=%v", statErr)
		}
	})

	t.Run("runner_error_redacted", func(t *testing.T) {
		var tmpPath string
		pcapCaptureRun = func(_ time.Duration, _, _ string, args ...string) (string, error) {
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "-w" {
					tmpPath = args[i+1]
				}
			}
			return "", errors.New("tcpdump failed with Bearer secret-token-123")
		}
		_, err := handlePCAPCapture(request{CaptureIface: "lan", CaptureProto: "icmp"})
		if err == nil || strings.Contains(err.Error(), "secret-token-123") {
			t.Fatalf("expected redacted error, got %v", err)
		}
		if _, statErr := os.Stat(tmpPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected temp file cleanup, stat err=%v", statErr)
		}
	})
}

func TestWebPCAPCapture(t *testing.T) {
	origPlan, origRun := pcapCapturePlan, pcapCaptureRun
	t.Cleanup(func() {
		pcapCapturePlan, pcapCaptureRun = origPlan, origRun
	})

	pcapCapturePlan = func() (Plan, string, error) {
		return testPCAPPlan("dhcp", "eth1"), "192.168.2.1", nil
	}
	payload := []byte("pcap-bytes")
	pcapCaptureRun = func(_ time.Duration, _, _ string, args ...string) (string, error) {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-w" {
				return "", os.WriteFile(args[i+1], payload, 0600)
			}
		}
		return "", errors.New("missing -w")
	}

	token := strings.Repeat("b", 43)
	h := handler(token, "192.168.2.1:8443")

	doPost := func(auth, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://192.168.2.1:8443/api", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		h.ServeHTTP(w, r)
		return w
	}

	if w := doPost("", `{"action":"pcap_capture"}`); w.Code != 401 {
		t.Fatalf("unauthenticated status = %d, want 401", w.Code)
	}
	if w := doPost(token, `{"action":"pcap_capture","capture_proto":"icmp","capture_port":80}`); w.Code != 409 {
		t.Fatalf("invalid params status = %d, want 409", w.Code)
	}
	w := doPost(token, `{"action":"pcap_capture","capture_iface":"lan","capture_proto":"dns","capture_duration":3,"capture_count":50}`)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp pcapCaptureResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if resp.Iface != "eth1" || resp.Filter != "port 53" || resp.Size != len(payload) {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if decoded, err := base64.StdEncoding.DecodeString(resp.DataB64); err != nil || string(decoded) != string(payload) {
		t.Fatalf("decoded mismatch: err=%v data=%q", err, decoded)
	}
}
