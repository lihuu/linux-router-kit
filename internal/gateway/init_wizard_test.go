package gateway

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"linux-router-kit/internal/router"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStarterDAEConfigVariantsAndValidation(t *testing.T) {
	directCfg, err := renderStarterDAEConfig("br-lan", "", "")
	if err != nil {
		t.Fatalf("direct starter failed: %v", err)
	}
	if !strings.Contains(directCfg, "fallback: direct") || strings.Contains(directCfg, "subscription {") {
		t.Fatalf("unexpected direct starter config:\n%s", directCfg)
	}

	subCfg, err := renderStarterDAEConfig("br-lan", "https://example.invalid/sub?token=abc", "")
	if err != nil {
		t.Fatalf("sub starter failed: %v", err)
	}
	if !strings.Contains(subCfg, "main_sub: 'https://example.invalid/sub?token=abc'") || !strings.Contains(subCfg, "filter: subtag(main_sub)") {
		t.Fatalf("unexpected sub starter config:\n%s", subCfg)
	}

	nodeCfg, err := renderStarterDAEConfig("br-lan", "", "socks5://10.0.0.2:1080")
	if err != nil {
		t.Fatalf("node starter failed: %v", err)
	}
	if !strings.Contains(nodeCfg, "main_node: 'socks5://10.0.0.2:1080'") || !strings.Contains(nodeCfg, "filter: name(main_node)") {
		t.Fatalf("unexpected node starter config:\n%s", nodeCfg)
	}

	if _, err := renderStarterDAEConfig("br-lan", "https://bad'quote", ""); err == nil {
		t.Fatal("expected rejection of single quote in subscription URL")
	}
	if _, err := renderStarterDAEConfig("br-lan", "https://a", "socks5://b"); err == nil {
		t.Fatal("expected rejection when both sub and node provided")
	}
}

func TestExtractSingleBinaryFromZipAndDigestVerify(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// Path traversal entry must be ignored.
	wBad, _ := zw.Create("../evil/dae")
	_, _ = wBad.Write([]byte("bad"))
	wGood, _ := zw.Create("dae-linux-x86_64")
	payload := []byte("#!/bin/sh\necho dae\n")
	_, _ = wGood.Write(payload)
	_ = zw.Close()

	sum := sha256.Sum256(buf.Bytes())
	dgst := "SHA2-256= " + hex.EncodeToString(sum[:]) + "\n"
	if err := verifyDigestFile(buf.Bytes(), dgst); err != nil {
		t.Fatalf("verifyDigestFile failed: %v", err)
	}
	if err := verifyDigestFile(buf.Bytes(), "SHA2-256= 0000\n"); err == nil {
		t.Fatal("expected checksum mismatch error")
	}

	dst := filepath.Join(t.TempDir(), "dae")
	err := extractSingleBinaryFromZip(buf.Bytes(), dst, func(name string) bool {
		base := filepath.Base(name)
		return base == "dae" || strings.HasPrefix(base, "dae-linux-")
	})
	if err != nil {
		t.Fatalf("extractSingleBinaryFromZip failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("unexpected extracted payload: %v %q", err, got)
	}
}

func TestBuildInitPlanFromOpts(t *testing.T) {
	opts, help, err := parseInitFlags([]string{
		"--components", "dae,lrk-mitm",
		"--dae-sub", "https://example.invalid/sub",
		"--mitm-clients", "192.168.2.10,192.168.2.0/24",
		"--skip-bootstrap",
		"--yes",
	})
	if err != nil || help {
		t.Fatalf("parseInitFlags failed: %v help=%v", err, help)
	}
	plan, err := buildInitPlanFromOpts(opts, map[string]bool{}, false)
	if err != nil {
		t.Fatalf("buildInitPlanFromOpts failed: %v", err)
	}
	if !plan.SelectDAE || !plan.SelectMITM || plan.SelectTailscale || plan.SelectXray {
		t.Fatalf("unexpected component selection: %+v", plan)
	}
	if plan.RunBootstrap {
		t.Fatal("expected RunBootstrap=false with --skip-bootstrap")
	}
	if len(plan.MITMClients) != 3 || plan.MITMClients[0] != "127.0.0.1/32" || plan.MITMClients[1] != "192.168.2.10/32" {
		t.Fatalf("unexpected MITM clients: %+v", plan.MITMClients)
	}

	if _, err := parseMITMClientList("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid MITM client IP")
	}
}

func TestPromptInitInteractiveToggleAndConfigure(t *testing.T) {
	// Simulated user interaction:
	// 1. "2" -> toggle lrk-mitm ON
	// 2. ""  -> confirm component selection (dae + lrk-mitm)
	// 3. "2" -> choose subscription URL for DAE
	// 4. "https://example.invalid/my-sub" -> subscription URL
	// 5. "192.168.2.10" -> MITM client IP
	// 6. "y" -> init CA & demo module
	// 7. "n" -> do not run bootstrap right now
	input := strings.Join([]string{
		"2",
		"",
		"2",
		"https://example.invalid/my-sub",
		"192.168.2.10",
		"y",
		"n",
	}, "\n") + "\n"

	var out bytes.Buffer
	inv := router.Inventory{
		Interfaces: []router.Interface{
			{Name: "enp1s0", Kind: "ether"},
			{Name: "enp2s0", Kind: "ether"},
		},
	}
	opts := initOpts{DryRun: true}
	plan, err := promptInitInteractive(strings.NewReader(input), &out, opts, inv, map[string]bool{}, false)
	if err != nil {
		t.Fatalf("promptInitInteractive failed: %v\noutput:\n%s", err, out.String())
	}
	if !plan.SelectDAE || !plan.SelectMITM || plan.SelectTailscale || plan.SelectXray {
		t.Fatalf("unexpected selections: %+v", plan)
	}
	if plan.DAESubURL != "https://example.invalid/my-sub" {
		t.Fatalf("unexpected DAE sub URL: %q", plan.DAESubURL)
	}
	if len(plan.MITMClients) != 2 || plan.MITMClients[1] != "192.168.2.10/32" {
		t.Fatalf("unexpected MITM clients: %+v", plan.MITMClients)
	}
	if !plan.MITMInitCA || !plan.MITMDemo || plan.RunBootstrap {
		t.Fatalf("unexpected post-flags: %+v", plan)
	}
	if !strings.Contains(out.String(), "enp1s0, enp2s0") {
		t.Fatalf("expected detected interfaces in prompt output:\n%s", out.String())
	}
}

func TestInitTUITagsAndBanner(t *testing.T) {
	if got := initComponentTag(false, false); got != "未安装" {
		t.Fatalf("unexpected tag: %q", got)
	}
	if got := initComponentTag(true, false); got != "已安装" {
		t.Fatalf("unexpected tag: %q", got)
	}
	if got := initComponentTag(true, true); got != "运行中" {
		t.Fatalf("unexpected tag: %q", got)
	}
	inv := router.Inventory{
		Interfaces: []router.Interface{{Name: "eth0", Kind: "ether"}, {Name: "eth1", Kind: "ether"}},
	}
	banner := initBanner(inv, false)
	if !strings.Contains(banner, "eth0, eth1") || !strings.Contains(banner, "初始化向导") {
		t.Fatalf("unexpected banner:\n%s", banner)
	}
	if isInteractiveTTY(nil, nil) {
		t.Fatal("expected nil files not to be TTY")
	}
}

func TestParseDAEReleaseRepoAndFlag(t *testing.T) {
	owner, repo, err := parseDAEReleaseRepo("")
	if err != nil || owner != "daeuniverse" || repo != "dae" {
		t.Fatalf("expected default upstream repo, got %q/%q err=%v", owner, repo, err)
	}
	owner, repo, err = parseDAEReleaseRepo("lihuu/dae")
	if err != nil || owner != "lihuu" || repo != "dae" {
		t.Fatalf("unexpected repo parse: %q/%q err=%v", owner, repo, err)
	}
	for _, bad := range []string{"bad", "a/b/c", "../dae", "owner/"} {
		if _, _, err := parseDAEReleaseRepo(bad); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
	opts, _, err := parseInitFlags([]string{"--dae-repo", "lihuu/dae", "--yes"})
	if err != nil {
		t.Fatalf("parseInitFlags failed: %v", err)
	}
	plan, err := buildInitPlanFromOpts(opts, map[string]bool{}, false)
	if err != nil || plan.DAERepo != "lihuu/dae" {
		t.Fatalf("unexpected DAERepo: %q err=%v", plan.DAERepo, err)
	}
	if tag, err := parseGitHubReleaseRedirectTag("https://github.com/lihuu/dae/releases/tag/v2.2.0-gateway.1"); err != nil || tag != "v2.2.0-gateway.1" {
		t.Fatalf("unexpected redirect tag: %q err=%v", tag, err)
	}
	if _, err := parseGitHubReleaseRedirectTag("https://github.com/lihuu/dae/releases"); err == nil {
		t.Fatal("expected rejection for redirect without tag")
	}
}
