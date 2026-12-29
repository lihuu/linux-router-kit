package migrate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/configgen"
)

func TestImportExternalDAE_DryRunAndApplyMultiFile(t *testing.T) {
	root := t.TempDir()
	daeDir := filepath.Join(root, "etc/dae")
	for _, sub := range []string{"nodes.d", "rules.d", "rules-src"} {
		if err := os.MkdirAll(filepath.Join(daeDir, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(daeDir, "config.dae"), []byte(`
global {
    lan_interface: br-lan
    dial_mode: domain
    log_level: info
    auto_config_kernel_parameter: false
    disable_waiting_network: true
    bootstrap_resolver: '127.0.0.1:5355'
    so_mark_from_dae: 0
}
include {
    dns.dae
    nodes.d/sub.dae
    nodes.d/groups.dae
    rules.d/00-infra.dae
    rules.d/10-custom.dae
    rules.d/20-download.dae
    rules.d/40-reject.dae
    rules.d/55-cn-and-ports.dae
    rules.d/99-fallback.dae
}
`), 0640); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(daeDir, "dns.dae"), []byte(`
dns {
    bind: 'tcp+udp://127.0.0.1:15353'
    ipversion_prefer: 4
    optimistic_cache: true
    fixed_domain_ttl {
        c1.example.test: 60
    }
    fakeip {
        enabled: true
        inet4_range: 198.18.0.0/15
        ttl: 60
        store: /var/lib/dae/fakeip.db
        direct_upstream: cn
    }
    upstream {
        localdns: 'tcp+udp://127.0.0.1:5354'
        cn: 'https://223.5.5.5:443/dns-query'
        foreign: 'https://8.8.8.8:443/dns-query'
    }
    routing {
        request {
            qtype(AAAA) -> reject
            qname(
                suffix: google.com,
                suffix: youtube.com
            ) -> fakeip
            fallback: cn
        }
    }
}
`), 0640); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(daeDir, "nodes.d/sub.dae"), []byte(`
subscription {
    main_sub: 'https://sub.example.test/api?token=SYNTHETIC_SUB_SECRET'
    jms_sub: 'file://persist.d/jms_sub.sub'
}
node {
    isp_chain: 'socks5://127.0.0.1:10808'
}
`), 0640); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(daeDir, "nodes.d/groups.dae"), []byte(`
group {
    proxy {
        filter: subtag(main_sub)
        policy: min_moving_avg
    }
    proxy_isp {
        primary: name(isp_chain)
        fallback: name(isp_chain)
        policy: failover
        recovery_probe_initial: 15s
        check_interval: 30s
    }
}
`), 0640); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/00-infra.dae"), []byte(`
routing {
    dip(127.0.0.1) -> direct
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/10-custom.dae"), []byte(`
routing {
    domain(full: android.clients.google.com) && l4proto(tcp) -> proxy_isp
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	// Generated files that must be skipped when remote-rule-sources.conf covers their stages
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/20-download.dae"), []byte("routing { domain(suffix: gen-dl.test) -> proxy }\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/40-reject.dae"), []byte("routing { domain(suffix: gen-ad.test) -> reject }\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/55-cn-and-ports.dae"), []byte(`
routing {
    domain(
        suffix: a.cn,
        suffix: b.cn
    ) -> direct
}
`), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daeDir, "rules.d/99-fallback.dae"), []byte("routing { fallback: proxy }\n"), 0640); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(daeDir, "rules-src/remote-rule-sources.conf"), []byte(`
[filter_remote]
https://rules.example.test/play-cdn.list, tag=play-cdn, policy=proxy, proto=tcp, stage=download, enabled=true
https://rules.example.test/adblock.list, tag=adblock, policy=reject, stage=reject, enabled=true
`), 0640); err != nil {
		t.Fatal(err)
	}

	// Pre-create live router.db in external_dae mode (like production li-router-ts).
	liveDB := filepath.Join(root, "var/lib/linux-router-kit/router.db")
	st, err := configdb.Open(liveDB, configdb.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveMode(context.Background(), "external_dae"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	var validatedCfg string
	hooks := ValidatorHooks{
		ValidateDAE: func(cfgPath string) error {
			if !strings.HasSuffix(cfgPath, ".dae") {
				t.Fatalf("validator temp file must end with .dae: %s", cfgPath)
			}
			b, rerr := os.ReadFile(cfgPath)
			if rerr != nil {
				return rerr
			}
			validatedCfg = string(b)
			return nil
		},
	}

	ctx := context.Background()

	// 1. Dry-run: validates generated config without modifying router.db
	dryRep, err := ImportExternalDAE(ctx, ImportDAEOptions{Root: root, Apply: false}, hooks)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if dryRep.Applied || !dryRep.DAEValidateOK || dryRep.Subscriptions != 2 || dryRep.Nodes != 1 || dryRep.Groups != 2 || dryRep.Rulesets != 2 || dryRep.ManualRules != 3 || !dryRep.FakeIPEnabled || dryRep.FallbackOutbound != "proxy" {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if !strings.Contains(validatedCfg, "bootstrap_resolver: '127.0.0.1:5355'") || !strings.Contains(validatedCfg, "inet4_range: 198.18.0.0/15") || !strings.Contains(validatedCfg, "android.clients.google.com") || !strings.Contains(validatedCfg, "primary: name(isp_chain)") || !strings.Contains(validatedCfg, "recovery_probe_initial: 15s") || !strings.Contains(validatedCfg, "jms_sub: 'file://persist.d/jms_sub.sub'") {
		t.Fatalf("generated DAE config missing expected imported fields:\n%s", validatedCfg)
	}
	if strings.Contains(validatedCfg, "file:///") {
		t.Fatalf("import-dae must NEVER emit absolute file:/// subscription URLs:\n%s", validatedCfg)
	}
	// Verify DB is still external_dae after dry-run
	stCheck, _ := configdb.Open(liveDB, configdb.OpenOptions{ReadOnly: true})
	metaAfterDry, _ := stCheck.Meta(ctx)
	_ = stCheck.Close()
	if metaAfterDry.ActiveMode != "external_dae" {
		t.Fatalf("dry-run mutated active_mode: %s", metaAfterDry.ActiveMode)
	}

	// 2. Apply: writes into router.db, switches to sqlite_managed, preserves stage ordering + proto=tcp
	appRep, err := ImportExternalDAE(ctx, ImportDAEOptions{Root: root, Apply: true}, hooks)
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if !appRep.Applied || appRep.ActiveMode != "sqlite_managed" || appRep.BackupPath == "" {
		t.Fatalf("unexpected apply report: %+v", appRep)
	}
	if _, err := os.Stat(appRep.BackupPath); err != nil {
		t.Fatalf("expected backup file at %s: %v", appRep.BackupPath, err)
	}

	stLive, err := configdb.Open(liveDB, configdb.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer stLive.Close()
	snap, err := stLive.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Meta.ActiveMode != "sqlite_managed" || snap.DAE.Mode != "managed_custom" {
		t.Fatalf("unexpected mode after apply: meta=%s dae=%s", snap.Meta.ActiveMode, snap.DAE.Mode)
	}
	// Stage entries for both rulesets and verify interleaved ordering & l4proto(tcp) in GenerateDAE!
	for _, rs := range snap.DAERulesets {
		val := "play.example.test"
		if rs.Name == "adblock" {
			val = "ad.example.test"
		}
		gen, err := stLive.StageRulesetGeneration(ctx, rs.ID, "sha-test", []configdb.DAERulesetEntry{
			{Position: 10, Kind: "domain_suffix", Value: val},
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := stLive.ActivateRulesetGeneration(ctx, snap.Meta.CurrentRevision, "test", rs.ID, gen)
		if err != nil {
			t.Fatal(err)
		}
		snap.Meta.CurrentRevision = rev
	}
	snapFinal, err := stLive.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	art, err := configgen.GenerateDAE(snapFinal, nil, "", "/run/linux-router-kit")
	if err != nil {
		t.Fatalf("GenerateDAE after apply: %v", err)
	}
	idxCustom := strings.Index(art.ConfigText, "android.clients.google.com")
	idxPlay := strings.Index(art.ConfigText, "domain(suffix: play.example.test) && l4proto(tcp) -> proxy")
	idxAd := strings.Index(art.ConfigText, "domain(suffix: ad.example.test) -> block")
	idxCN := strings.Index(art.ConfigText, "a.cn")
	if idxCustom < 0 || idxPlay < 0 || idxAd < 0 || idxCN < 0 || !(idxCustom < idxPlay && idxPlay < idxAd && idxAd < idxCN) {
		t.Fatalf("stage ordering / proto=tcp broken:\ncustom=%d play=%d ad=%d cn=%d\n%s", idxCustom, idxPlay, idxAd, idxCN, art.ConfigText)
	}
}
