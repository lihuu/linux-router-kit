package gateway

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPCAPDuration = 5
	maxPCAPDuration     = 15
	defaultPCAPCount    = 200
	maxPCAPCount        = 2000
	maxPCAPBytes        = 4 << 20 // 4 MiB
)

var (
	pcapCapturePlan = func() (Plan, string, error) { return webPlanFn() }
	pcapCaptureRun  = runTimeout
)

type pcapCaptureParams struct {
	ifaceRole  string
	proto      string
	port       uint16
	duration   int
	count      int
	filterArgs []string
}

type pcapCaptureResponse struct {
	Filename string `json:"filename"`
	Iface    string `json:"iface"`
	Filter   string `json:"filter"`
	Size     int    `json:"size"`
	DataB64  string `json:"data_b64"`
}

func buildPCAPCaptureParams(q request) (pcapCaptureParams, error) {
	ifaceRole := strings.ToLower(strings.TrimSpace(q.CaptureIface))
	if ifaceRole == "" {
		ifaceRole = "lan"
	}
	switch ifaceRole {
	case "lan", "wan", "wan_phys":
	default:
		return pcapCaptureParams{}, fmt.Errorf("invalid capture interface %q", q.CaptureIface)
	}

	proto := strings.ToLower(strings.TrimSpace(q.CaptureProto))
	if proto == "" {
		proto = "all"
	}

	var filterArgs []string
	switch proto {
	case "all":
		if q.CapturePort != 0 {
			filterArgs = []string{"port", strconv.Itoa(int(q.CapturePort))}
		}
	case "icmp":
		if q.CapturePort != 0 {
			return pcapCaptureParams{}, errors.New("port filter is not supported for icmp")
		}
		filterArgs = []string{"icmp"}
	case "icmp6":
		if q.CapturePort != 0 {
			return pcapCaptureParams{}, errors.New("port filter is not supported for icmp6")
		}
		filterArgs = []string{"icmp6"}
	case "tcp":
		if q.CapturePort != 0 {
			filterArgs = []string{"tcp", "port", strconv.Itoa(int(q.CapturePort))}
		} else {
			filterArgs = []string{"tcp"}
		}
	case "udp":
		if q.CapturePort != 0 {
			filterArgs = []string{"udp", "port", strconv.Itoa(int(q.CapturePort))}
		} else {
			filterArgs = []string{"udp"}
		}
	case "dns":
		if q.CapturePort != 0 && q.CapturePort != 53 {
			return pcapCaptureParams{}, errors.New("custom port filter is not supported for dns")
		}
		filterArgs = []string{"port", "53"}
	default:
		return pcapCaptureParams{}, fmt.Errorf("invalid capture protocol %q", q.CaptureProto)
	}

	duration := q.CaptureDuration
	if duration == 0 {
		duration = defaultPCAPDuration
	}
	if duration < 1 || duration > maxPCAPDuration {
		return pcapCaptureParams{}, fmt.Errorf("capture duration must be between 1 and %d seconds", maxPCAPDuration)
	}

	count := q.CaptureCount
	if count == 0 {
		count = defaultPCAPCount
	}
	if count < 1 || count > maxPCAPCount {
		return pcapCaptureParams{}, fmt.Errorf("capture packet count must be between 1 and %d", maxPCAPCount)
	}

	return pcapCaptureParams{
		ifaceRole:  ifaceRole,
		proto:      proto,
		port:       q.CapturePort,
		duration:   duration,
		count:      count,
		filterArgs: filterArgs,
	}, nil
}

func resolvePCAPIface(p Plan, role string) (string, error) {
	var iface string
	switch role {
	case "lan":
		if len(p.Config.LAN.Interfaces) == 0 {
			return "", errors.New("LAN interface is not configured")
		}
		iface = p.lan()
	case "wan":
		iface = p.wanL3()
	case "wan_phys":
		iface = p.wanPhysical()
	default:
		return "", fmt.Errorf("invalid capture interface %q", role)
	}
	iface = strings.TrimSpace(iface)
	if iface == "" || strings.HasPrefix(iface, "-") {
		return "", fmt.Errorf("resolved interface %q for %s is invalid", iface, role)
	}
	return iface, nil
}

func buildPCAPFilename(params pcapCaptureParams, now time.Time) string {
	tag := params.proto
	if params.port != 0 && params.proto != "dns" {
		tag = fmt.Sprintf("%s-%d", params.proto, params.port)
	}
	return fmt.Sprintf("lrk-%s-%s-%s.pcap", params.ifaceRole, tag, now.UTC().Format("20060102-150405"))
}

func handlePCAPCapture(q request) (any, error) {
	params, err := buildPCAPCaptureParams(q)
	if err != nil {
		return nil, err
	}

	p, _, err := pcapCapturePlan()
	if err != nil {
		return nil, err
	}

	iface, err := resolvePCAPIface(p, params.ifaceRole)
	if err != nil {
		return nil, err
	}

	tmpFile, err := os.CreateTemp("", "lrk-capture-*.pcap")
	if err != nil {
		return nil, fmt.Errorf("create temp capture file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("close temp capture file: %w", err)
	}
	defer os.Remove(tmpPath)

	args := []string{
		"--preserve-status",
		"-s", "INT",
		strconv.Itoa(params.duration),
		"tcpdump",
		"-p", "-n", "-s", "0", "-U",
		"-i", iface,
		"-c", strconv.Itoa(params.count),
		"-w", tmpPath,
	}
	args = append(args, params.filterArgs...)

	if _, err := pcapCaptureRun(time.Duration(params.duration+5)*time.Second, "", "timeout", args...); err != nil {
		return nil, fmt.Errorf("pcap capture failed: %s", redactSecrets(err.Error()))
	}

	info, err := os.Stat(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("stat capture file: %w", err)
	}
	if info.Size() > maxPCAPBytes {
		return nil, fmt.Errorf("capture file exceeds %d bytes limit (got %d bytes); shorten duration, reduce packet count, or apply a stricter filter", maxPCAPBytes, info.Size())
	}

	f, err := os.Open(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("open capture file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxPCAPBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read capture file: %w", err)
	}
	if len(data) > maxPCAPBytes {
		return nil, fmt.Errorf("capture file exceeds %d bytes limit; shorten duration, reduce packet count, or apply a stricter filter", maxPCAPBytes)
	}

	return pcapCaptureResponse{
		Filename: buildPCAPFilename(params, time.Now()),
		Iface:    iface,
		Filter:   strings.Join(params.filterArgs, " "),
		Size:     len(data),
		DataB64:  base64.StdEncoding.EncodeToString(data),
	}, nil
}
