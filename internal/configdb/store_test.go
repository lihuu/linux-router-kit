package configdb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"linux-router-kit/internal/router"
)

func openTestDB(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	dbPath := filepath.Join(dir, "router.db")
	st, err := Open(dbPath, OpenOptions{})
	if err != nil {
		t.Fatalf("Open(%s): %v", dbPath, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath
}

func TestOpenPermissionsForeignKeysAndSchemaDowngrade(t *testing.T) {
	st, dbPath := openTestDB(t)
	ctx := context.Background()

	dirInfo, err := os.Stat(filepath.Dir(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("dir mode = %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0600 {
		t.Fatalf("db file mode = %o, want 0600", fileInfo.Mode().Perm())
	}

	// Verify PRAGMA foreign_keys=1 holds across multiple concurrent connections.
	st.db.SetMaxOpenConns(4)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := st.db.Conn(ctx)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			var fk int
			if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
				errs <- err
				return
			}
			if fk != 1 {
				errs <- errors.New("foreign_keys pragma not enabled on pooled connection")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}
	if err := st.ForeignKeyCheck(ctx); err != nil {
		t.Fatalf("ForeignKeyCheck: %v", err)
	}

	// Simulate newer schema version and verify Open refuses downgrade.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at, description) VALUES (?, '2026-12-28T00:00:00Z', 'future')`, CurrentSchemaVersion+1); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, err := Open(dbPath, OpenOptions{}); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("expected ErrSchemaTooNew when opening newer schema, got %v", err)
	}
}

func TestNetworkConfigFullFieldMappingAndNullSemantics(t *testing.T) {
	st, _ := openTestDB(t)
	ctx := context.Background()

	reqPDFalse := false
	orig := NetworkConfig{
		LinkOnly: false,
		Router: router.Config{
			WAN: router.WAN{
				Interface:   "eth0",
				Mode:        "static",
				AddressCIDR: "198.51.100.2/24",
				Gateway:     "198.51.100.1",
				DNS:         []string{"223.5.5.5", "1.1.1.1"},
			},
			LAN: router.LAN{
				Interfaces:          []string{"eth2", "eth1"}, // explicit bridge order!
				AddressCIDR:         "192.168.2.1/24",
				DHCPStart:           "192.168.2.50",
				DHCPEnd:             "192.168.2.200",
				Management:          []router.Service{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 8443}},
				TailscaleManagement: true,
				StaticLeases: []router.StaticLease{
					{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.2.10", Name: "host-a"},
					{MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.2.11", Name: ""},
				},
			},
			IPv6: &router.IPv6Config{
				Enabled: true,
				WAN: router.IPv6WAN{
					Mode:         "auto",
					RequestPD:    &reqPDFalse, // explicit false must survive round-trip!
					PDHintLength: 56,
					DNS:          []string{"2001:4860:4860::8888"},
				},
				LAN: router.IPv6LAN{
					Mode:         "slaac",
					StaticPrefix: "2001:db8:1::/64",
					ULAEnabled:   true,
					ULAPrefix:    "fd12:3456:789a::/64",
				},
			},
			Routes: []router.StaticRoute{
				{To: "10.10.0.0/16", Via: "192.168.2.2", Scope: "lan", Name: "lab"},
				{To: "203.0.113.0/24", Via: "198.51.100.1", Scope: "wan", Name: "isp"},
			},
			PortForwards: []router.PortForward{
				{Name: "web", Protocol: "tcp", ExternalPort: 8080, InternalIP: "192.168.2.10", InternalPort: 80, Disabled: false},
				{Name: "paused", Protocol: "both", ExternalPort: 9000, InternalIP: "192.168.2.11", InternalPort: 0, Disabled: true},
			},
			IPv6Rules: []router.IPv6FirewallRule{
				{Name: "pin1", Protocol: "tcp", MatchMode: "suffix", Target: "::1234:5678:9abc:def0", Port: 443, PortEnd: 445, Disabled: false},
				{Name: "pin2", Protocol: "udp", MatchMode: "address", Target: "2001:db8:1::10", Port: 51820, Disabled: true},
			},
			Tailscale: &router.TailscaleConfig{
				Enabled:         true,
				AllowWANDirect:  true,
				AdvertiseLAN:    true,
				AdvertiseRoutes: []string{"10.10.0.0/16"},
				ExitNode:        true,
			},
			ExpectedMAC: map[string]string{
				"eth0": "02:00:00:00:00:01",
				"eth2": "02:00:00:00:00:02",
				"eth1": "02:00:00:00:00:03",
			},
		},
		PPPoESecretRef: "/etc/linux-router-kit/pppoe.secret",
	}

	rev, err := st.SaveNetworkConfig(ctx, 1, "test", "save network", orig)
	if err != nil {
		t.Fatalf("SaveNetworkConfig: %v", err)
	}
	if rev != 2 {
		t.Fatalf("revision = %d, want 2", rev)
	}

	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	got := snap.Network
	if !slices.Equal(got.Router.LAN.Interfaces, []string{"eth2", "eth1"}) {
		t.Fatalf("LAN bridge order lost: %v", got.Router.LAN.Interfaces)
	}
	if got.Router.IPv6 == nil || got.Router.IPv6.WAN.RequestPD == nil || *got.Router.IPv6.WAN.RequestPD != false {
		t.Fatalf("explicit false RequestPD lost: %+v", got.Router.IPv6)
	}
	if got.Router.IPv6.WAN.PDHintLength != 56 || got.Router.IPv6.LAN.ULAPrefix != "fd12:3456:789a::/64" {
		t.Fatalf("IPv6 fields mismatch: %+v", got.Router.IPv6)
	}
	if len(got.Router.PortForwards) != 2 || !got.Router.PortForwards[1].Disabled || got.Router.PortForwards[1].InternalPort != 0 {
		t.Fatalf("PortForwards mismatch: %+v", got.Router.PortForwards)
	}
	if len(got.Router.IPv6Rules) != 2 || got.Router.IPv6Rules[0].PortEnd != 445 || !got.Router.IPv6Rules[1].Disabled {
		t.Fatalf("IPv6Rules mismatch: %+v", got.Router.IPv6Rules)
	}
	if got.Router.Tailscale == nil || !got.Router.Tailscale.ExitNode || !slices.Equal(got.Router.Tailscale.AdvertiseRoutes, []string{"10.10.0.0/16"}) {
		t.Fatalf("Tailscale mismatch: %+v", got.Router.Tailscale)
	}
	if got.Router.ExpectedMAC["eth2"] != "02:00:00:00:00:02" {
		t.Fatalf("ExpectedMAC mismatch: %+v", got.Router.ExpectedMAC)
	}

	// Optimistic lock conflict test: writing with stale revision 1 must return RevisionConflictError.
	_, err = st.SaveNetworkConfig(ctx, 1, "stale-writer", "stale write", orig)
	var conflict *RevisionConflictError
	if !errors.As(err, &conflict) || conflict.Expected != 1 || conflict.Actual != 2 {
		t.Fatalf("expected RevisionConflictError{1,2}, got %v", err)
	}
}

func TestDAERulesGroupStableRefPaginationShadowingAndRulesets(t *testing.T) {
	st, _ := openTestDB(t)
	ctx := context.Background()

	// Create subscription, node, and custom group.
	subID, rev, err := st.UpsertDAESubscription(ctx, 1, "test", DAESubscription{
		Name: "main_sub", URL: "https://sub.example.test/feed?token=SYNTHETIC_TOK", Enabled: true, Position: 10,
	})
	if err != nil {
		t.Fatalf("UpsertDAESubscription: %v", err)
	}
	nodeID, rev, err := st.UpsertDAENode(ctx, rev, "test", DAENode{
		Name: "hk_node", URI: "vless://SYNTHETIC_UUID@hk.example.test:443#hk", Enabled: true, Position: 10,
	})
	if err != nil {
		t.Fatalf("UpsertDAENode: %v", err)
	}
	grpID, rev, err := st.UpsertDAEGroup(ctx, rev, "test", DAEGroup{
		Name: "ai_group", Policy: "min_moving_avg", Position: 10,
		Members: []DAEGroupMember{
			{MemberKind: "subscription", SubscriptionID: subID, Position: 10},
			{MemberKind: "node", NodeID: nodeID, Position: 20},
		},
	})
	if err != nil {
		t.Fatalf("UpsertDAEGroup: %v", err)
	}

	// Insert rules referencing built-in outbounds and custom group (by stable ID).
	rules := []DAERule{
		{Position: 10, Enabled: true, Kind: RuleKindDomainSuffix, Value: "example.test", Outbound: "ai_group", OutboundGroupID: grpID},
		{Position: 20, Enabled: true, Kind: RuleKindDomain, Value: "ads.example.test", Outbound: "reject"},
		{Position: 30, Enabled: false, Kind: RuleKindDomainKeyword, Value: "disabled", Outbound: "direct"},
		{Position: 40, Enabled: true, Kind: RuleKindNative, Value: "sip(192.168.2.10) && dport(443)", RawExpr: "sip(192.168.2.10) && dport(443)", Outbound: "ai_group", OutboundGroupID: grpID},
	}
	rev, err = st.BulkInsertDAERules(ctx, rev, "test", rules)
	if err != nil {
		t.Fatalf("BulkInsertDAERules: %v", err)
	}

	// Rename custom group: rules bound by group ID must reflect new name with zero dangling refs.
	rev, err = st.RenameDAEGroup(ctx, rev, "test", grpID, "ai_pool")
	if err != nil {
		t.Fatalf("RenameDAEGroup: %v", err)
	}

	// Cursor pagination over all rules in exact (position, id) order.
	p1, err := st.ListDAERulesPage(ctx, RuleQuery{Limit: 2})
	if err != nil {
		t.Fatalf("ListDAERulesPage 1: %v", err)
	}
	if len(p1.Items) != 2 || !p1.HasMore {
		t.Fatalf("unexpected page 1: %+v", p1)
	}
	if p1.Items[0].Outbound != "ai_pool" {
		t.Fatalf("expected renamed group outbound ai_pool, got %q", p1.Items[0].Outbound)
	}
	p2, err := st.ListDAERulesPage(ctx, RuleQuery{Limit: 2, After: p1.NextCursor})
	if err != nil {
		t.Fatalf("ListDAERulesPage 2: %v", err)
	}
	if len(p2.Items) != 2 || p2.HasMore {
		t.Fatalf("unexpected page 2: %+v", p2)
	}
	if p2.Items[1].Outbound != "ai_pool" {
		t.Fatalf("expected renamed group outbound on native rule, got %q", p2.Items[1].Outbound)
	}

	// Shadowing detection: suffix example.test (pos 10) shadows exact ads.example.test (pos 20).
	allActive := []DAERule{}
	err = st.StreamActiveDAERules(ctx, func(r DAERule) error {
		allActive = append(allActive, r)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamActiveDAERules: %v", err)
	}
	if len(allActive) != 3 {
		t.Fatalf("expected 3 enabled rules, got %d", len(allActive))
	}
	shadows := DetectRuleShadows(allActive)
	if len(shadows) != 1 || shadows[0].ShadowedValue != "ads.example.test" {
		t.Fatalf("expected shadow warning for ads.example.test, got %+v", shadows)
	}

	// Ruleset staging & activation: empty/failed staging must preserve active generation.
	rsID, rev, err := st.UpsertDAERuleset(ctx, rev, "test", DAERuleset{
		Position: 10, Name: "ai_list", SourceURL: "https://rules.example.test/ai.list",
		DefaultOutbound: "ai_pool", DefaultGroupID: grpID, Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertDAERuleset: %v", err)
	}
	gen1, err := st.StageRulesetGeneration(ctx, rsID, "sha256-v1", []DAERulesetEntry{
		{Position: 10, Kind: RuleKindDomainSuffix, Value: "openai.com"},
		{Position: 20, Kind: RuleKindDomainSuffix, Value: "anthropic.com"},
	}, 0)
	if err != nil {
		t.Fatalf("StageRulesetGeneration v1: %v", err)
	}
	if rev, err = st.ActivateRulesetGeneration(ctx, rev, "test", rsID, gen1); err != nil {
		t.Fatalf("ActivateRulesetGeneration v1: %v", err)
	}
	// Attempting to activate an empty generation must fail and preserve gen1.
	gen2, err := st.StageRulesetGeneration(ctx, rsID, "sha256-empty", nil, 5)
	if err != nil {
		t.Fatalf("StageRulesetGeneration empty: %v", err)
	}
	if _, err := st.ActivateRulesetGeneration(ctx, rev, "test", rsID, gen2); err == nil {
		t.Fatal("expected empty generation activation to fail")
	}
	snap, err := st.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.DAERulesets) != 1 || snap.DAERulesets[0].ActiveGeneration != gen1 || len(snap.DAERulesetEntries[rsID]) != 2 {
		t.Fatalf("expected active generation %d preserved with 2 entries, got %+v", gen1, snap.DAERulesets)
	}
}

func TestMITMSharedScriptProtectionAndBackup(t *testing.T) {
	st, _ := openTestDB(t)
	ctx := context.Background()

	// Save MITM config with independent 3 intents.
	rev, err := st.SaveMITMConfig(ctx, 1, "test", MITMConfig{
		ServiceEnabled:    true,
		DAEHTTPSRedirect:  false,
		DAEDNSIntercept:   true,
		Listen:            "127.0.0.1:8888",
		InspectListen:     "127.0.0.1:8889",
		CADir:             "/var/lib/lrk-mitm/ca",
		StorePath:         "/var/lib/lrk-mitm/persistent_store.json",
		AllowedClients:    []string{"127.0.0.1/32", "192.168.2.10/32"},
		AllowedDomains:    []string{"api.example.test"},
		ExcludedDomains:   []string{"pay.example.test"},
		AllowWildcardMITM: false,
		MaxBodyBytes:      2 << 20,
		JSTimeoutMS:       100,
	})
	if err != nil {
		t.Fatalf("SaveMITMConfig: %v", err)
	}

	scriptID, rev, err := st.UpsertMITMScript(ctx, rev, "test", MITMScript{
		Filename: "scripts/shared.js", Content: "$done({});\n",
	})
	if err != nil {
		t.Fatalf("UpsertMITMScript: %v", err)
	}
	modAID, rev, err := st.UpsertMITMModule(ctx, rev, "test", MITMModule{
		Filename: "mod_a.sgmodule", Position: 10, Enabled: true,
		Content: "[Script]\na = type=http-response,pattern=^https://a$,script-path=scripts/shared.js\n",
	}, []int64{scriptID})
	if err != nil {
		t.Fatalf("UpsertMITMModule A: %v", err)
	}
	_, rev, err = st.UpsertMITMModule(ctx, rev, "test", MITMModule{
		Filename: "mod_b.plugin", Position: 20, Enabled: true,
		Content: "[Script]\nb = type=http-response,pattern=^https://b$,script-path=scripts/shared.js\n",
	}, []int64{scriptID})
	if err != nil {
		t.Fatalf("UpsertMITMModule B: %v", err)
	}

	// Deleting shared.js while referenced by modules must fail due to FK RESTRICT!
	if _, err := st.DeleteMITMScript(ctx, rev, "test", "scripts/shared.js"); err == nil {
		t.Fatal("expected deleting script referenced by modules to fail")
	}

	// Deleting mod_a leaves shared.js still referenced by mod_b.
	rev, err = st.DeleteMITMModule(ctx, rev, "test", modAID)
	if err != nil {
		t.Fatalf("DeleteMITMModule A: %v", err)
	}
	if _, err := st.DeleteMITMScript(ctx, rev, "test", "scripts/shared.js"); err == nil {
		t.Fatal("expected deleting script still referenced by mod_b to fail")
	}

	// Online consistent backup via VACUUM INTO.
	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := st.Backup(ctx, backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	bInfo, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if bInfo.Mode().Perm() != 0600 {
		t.Fatalf("backup mode = %o, want 0600", bInfo.Mode().Perm())
	}
	bst, err := Open(backupPath, OpenOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer bst.Close()
	bsnap, err := bst.ReadSnapshot(ctx)
	if err != nil {
		t.Fatalf("ReadSnapshot backup: %v", err)
	}
	if !bsnap.MITM.ServiceEnabled || bsnap.MITM.DAEHTTPSRedirect || !bsnap.MITM.DAEDNSIntercept {
		t.Fatalf("backup MITM intents mismatch: %+v", bsnap.MITM)
	}
	if len(bsnap.MITMModules) != 1 || len(bsnap.MITMScripts) != 1 {
		t.Fatalf("backup modules/scripts count mismatch: %d/%d", len(bsnap.MITMModules), len(bsnap.MITMScripts))
	}
}

func TestParseDAERuleSyntaxPreservesOptionsAndNeverDefaultsUnsupportedToDirect(t *testing.T) {
	cases := []struct {
		line       string
		wantStatus ParseStatus
		wantKind   string
		wantVal    string
		wantOut    string
		wantRender string
	}{
		{
			line:       "DOMAIN-SUFFIX,example.test,proxy",
			wantStatus: ParseStatusOK,
			wantKind:   RuleKindDomainSuffix,
			wantVal:    "example.test",
			wantOut:    "proxy",
			wantRender: "domain(suffix: example.test) -> proxy",
		},
		{
			line:       "DOMAIN,ads.example.test,reject",
			wantStatus: ParseStatusOK,
			wantKind:   RuleKindDomain,
			wantVal:    "ads.example.test",
			wantOut:    "reject",
			wantRender: "domain(full: ads.example.test) -> reject",
		},
		{
			line:       "IP-CIDR6,2001:db8::/32,direct,no-resolve",
			wantStatus: ParseStatusOK,
			wantKind:   RuleKindIPCIDR,
			wantVal:    "2001:db8::/32",
			wantOut:    "direct",
			wantRender: "dip('2001:db8::/32') -> direct",
		},
		{
			line:       "PROCESS-NAME,curl,proxy",
			wantStatus: ParseStatusOK,
			wantKind:   RuleKindProcessName,
			wantVal:    "curl",
			wantOut:    "proxy",
			wantRender: "pname(curl) -> proxy",
		},
		{
			line:       "USER-AGENT,MicroMessenger*,proxy",
			wantStatus: ParseStatusSkipped,
		},
		{
			line:       "AND,((DOMAIN,a.test),(DST-PORT,443)),proxy",
			wantStatus: ParseStatusUnsupported,
		},
		{
			line:       "sip(192.168.2.10) && dport(443) -> proxy",
			wantStatus: ParseStatusOK,
			wantKind:   RuleKindNative,
			wantVal:    "sip(192.168.2.10) && dport(443)",
			wantOut:    "proxy",
			wantRender: "sip(192.168.2.10) && dport(443) -> proxy",
		},
	}

	for _, tc := range cases {
		res := ParseDAERuleLine(tc.line)
		if res.Status != tc.wantStatus {
			t.Fatalf("ParseDAERuleLine(%q) status = %q, want %q (reason=%q)", tc.line, res.Status, tc.wantStatus, res.Reason)
		}
		if tc.wantStatus == ParseStatusOK {
			if res.Rule.Kind != tc.wantKind || res.Rule.Value != tc.wantVal || res.Rule.Outbound != tc.wantOut {
				t.Fatalf("ParseDAERuleLine(%q) = %+v", tc.line, res.Rule)
			}
			gotRender := RenderDAERule(res.Rule)
			if gotRender != tc.wantRender {
				t.Fatalf("RenderDAERule(%q) = %q, want %q", tc.line, gotRender, tc.wantRender)
			}
		}
		if tc.wantStatus == ParseStatusUnsupported && strings.EqualFold(res.Rule.Outbound, "direct") {
			t.Fatalf("unsupported rule %q must never be coerced to direct", tc.line)
		}
	}
}

func TestStreamActiveDAERulesUsesIndexAndRedactedExportMarksNonRestorable(t *testing.T) {
	st, _ := openTestDB(t)
	ctx := context.Background()

	// Verify EXPLAIN QUERY PLAN uses idx_dae_rules_ord with no TEMP B-TREE.
	rows, err := st.db.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT id, position, kind, value, outbound, COALESCE(outbound_group_id, 0), raw_expr FROM dae_rules WHERE enabled = 1 ORDER BY position, id`)
	if err != nil {
		t.Fatal(err)
	}
	var planLines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		planLines = append(planLines, detail)
	}
	rows.Close()
	plan := strings.Join(planLines, "\n")
	if !strings.Contains(plan, "idx_dae_rules_ord") || strings.Contains(plan, "TEMP B-TREE") {
		t.Fatalf("expected idx_dae_rules_ord without TEMP B-TREE, got:\n%s", plan)
	}

	// Verify redacted export strips secret tokens and marks RestorableBackup=false.
	_, rev, err := st.UpsertDAESubscription(ctx, 1, "test", DAESubscription{
		Name: "s1", URL: "https://sub.example.test/api?token=SYNTHETIC_EXPORT_SECRET", Enabled: true, Position: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = st.UpsertDAENode(ctx, rev, "test", DAENode{
		Name: "n1", URI: "vless://SYNTHETIC_NODE_SECRET@node.example.test:443#hk", Enabled: true, Position: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := st.ExportRedacted(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !exp.Redacted || exp.RestorableBackup {
		t.Fatalf("unexpected export flags: redacted=%v restorable=%v", exp.Redacted, exp.RestorableBackup)
	}
	if exp.Snapshot.DAESubscriptions[0].URL != "" || strings.Contains(exp.Snapshot.DAESubscriptions[0].MaskedURL, "SYNTHETIC_EXPORT_SECRET") {
		t.Fatalf("subscription secret leaked in redacted export: %+v", exp.Snapshot.DAESubscriptions[0])
	}
	if exp.Snapshot.DAENodes[0].URI != "" || strings.Contains(exp.Snapshot.DAENodes[0].MaskedURI, "SYNTHETIC_NODE_SECRET") {
		t.Fatalf("node secret leaked in redacted export: %+v", exp.Snapshot.DAENodes[0])
	}

	// Tri-state secret patch: unchanged vs clear vs replace.
	unchanged, err := ApplySecretPatch("old-secret", SecretFieldPatch{Mode: SecretUnchanged})
	if err != nil || unchanged != "old-secret" {
		t.Fatalf("unchanged failed: %q, %v", unchanged, err)
	}
	cleared, err := ApplySecretPatch("old-secret", SecretFieldPatch{Mode: SecretClear})
	if err != nil || cleared != "" {
		t.Fatalf("clear failed: %q, %v", cleared, err)
	}
	replaced, err := ApplySecretPatch("old-secret", SecretFieldPatch{Mode: SecretReplace, Value: "new-secret"})
	if err != nil || replaced != "new-secret" {
		t.Fatalf("replace failed: %q, %v", replaced, err)
	}
	if _, err := ApplySecretPatch("old-secret", SecretFieldPatch{Mode: SecretReplace, Value: ""}); err == nil {
		t.Fatal("expected replace with empty value to fail")
	}
}

func TestRenderDAEMatcher_QuotesIPv6CIDRs(t *testing.T) {
	if got := RenderDAEMatcher(RuleKindIPCIDR, "2403:300::/32", ""); got != "dip('2403:300::/32')" {
		t.Fatalf("IPv6 dip want quoted, got %q", got)
	}
	if got := RenderDAEMatcher(RuleKindSrcIPCIDR, "fe80::/10", ""); got != "sip('fe80::/10')" {
		t.Fatalf("IPv6 sip want quoted, got %q", got)
	}
	if got := RenderDAEMatcher(RuleKindIPCIDR, "1.2.3.0/24", ""); got != "dip(1.2.3.0/24)" {
		t.Fatalf("IPv4 dip want unquoted, got %q", got)
	}
	pr := ParseDAERuleLine("dip('2403:300::/32') -> proxy")
	if pr.Status != ParseStatusOK || pr.Rule.Kind != RuleKindIPCIDR || pr.Rule.Value != "2403:300::/32" {
		t.Fatalf("round-trip quoted IPv6 failed: %+v", pr)
	}
	if got := RenderDAEMatcher(RuleKindDomainWildcard, "a*.mzstatic.com", ""); got != "domain(regexp: '^a.*\\.mzstatic\\.com$')" {
		t.Fatalf("wildcard render want regexp, got %q", got)
	}
}
