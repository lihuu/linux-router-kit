// Package migrate implements read-only inspection, backup preparation,
// idempotent SQLite import, field-by-field verification, crash-safe activation,
// and rollback recovery for transitioning legacy file-based installations to router.db.
package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/router"
)

const (
	mitmBlockNodeStart        = "# BEGIN LRK-MITM NODE"
	mitmBlockNodeEnd          = "# END LRK-MITM NODE"
	mitmBlockGroupStart       = "# BEGIN LRK-MITM GROUP"
	mitmBlockGroupEnd         = "# END LRK-MITM GROUP"
	mitmBlockGroupFilterStart = "# BEGIN LRK-MITM GROUP-FILTER"
	mitmBlockGroupFilterEnd   = "# END LRK-MITM GROUP-FILTER"
	mitmBlockDNSStart         = "# BEGIN LRK-MITM DNS"
	mitmBlockDNSEnd           = "# END LRK-MITM DNS"
	mitmBlockRoutingStart     = "# BEGIN LRK-MITM ROUTING"
	mitmBlockRoutingEnd       = "# END LRK-MITM ROUTING"
)

// RuleChoice specifies explicit operator resolution when legacy dae-rules.json
// diverges from /etc/dae/config.dae routing.
type RuleChoice string

const (
	RuleChoiceNone         RuleChoice = ""
	RuleChoiceKeepExternal RuleChoice = "keep-external"
	RuleChoiceAdoptDAE     RuleChoice = "adopt-dae"
	RuleChoiceAdoptJSON    RuleChoice = "adopt-json"
)

// Issue captures a warning or blocking finding in a redacted inspection report.
type Issue struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // "blocking" | "warning" | "info"
	Source   string `json:"source"`
	Message  string `json:"message"`
}

// AccountingEntry enforces total == imported + derived_excluded + explicit_external + blocked.
type AccountingEntry struct {
	Category         string `json:"category"`
	Total            int    `json:"total"`
	Imported         int    `json:"imported"`
	DerivedExcluded  int    `json:"derived_excluded"`
	ExplicitExternal int    `json:"explicit_external"`
	Blocked          int    `json:"blocked"`
}

// Balanced reports whether the conservation invariant holds.
func (a AccountingEntry) Balanced() bool {
	return a.Total == a.Imported+a.DerivedExcluded+a.ExplicitExternal+a.Blocked
}

// SourceDigest records file presence/status and content hash without secrets.
type SourceDigest struct {
	Path   string `json:"path"`
	Status string `json:"status"` // present | missing | permission_error | corrupt | empty
	Mode   string `json:"mode,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// InspectOptions configures offline or live inspection.
type InspectOptions struct {
	Root       string
	RuleChoice RuleChoice
	Offline    bool
}

// LegacyPlan mirrors gateway.Plan JSON header format for offline parsing.
type LegacyPlan struct {
	Config    router.Config `json:"Config"`
	LinkOnly  bool          `json:"LinkOnly"`
	Proxy     *LegacyPolicy `json:"Proxy,omitempty"`
	CustomDAE string        `json:"custom_dae,omitempty"`
}

// LegacyPolicy mirrors gateway.Policy JSON structure.
type LegacyPolicy struct {
	Direct        []string `json:"direct"`
	Ordinary      []string `json:"ordinary"`
	Forced        []string `json:"forced"`
	AllowFallback bool     `json:"allow_fallback"`
	DirectDNS     string   `json:"direct_dns"`
	ProtectedDNS  string   `json:"protected_dns"`
	DirectDomains []string `json:"direct_domains"`
}

type legacyJournal struct {
	Original map[string]struct {
		Data []byte      `json:"Data"`
		Mode fs.FileMode `json:"Mode"`
	} `json:"Original"`
	Current map[string]struct {
		Data []byte      `json:"Data"`
		Mode fs.FileMode `json:"Mode"`
	} `json:"Current"`
	Pending *struct {
		ID       string    `json:"ID"`
		Deadline time.Time `json:"Deadline"`
		Stopped  bool      `json:"Stopped"`
	} `json:"Pending"`
}

type legacyRulesJSON struct {
	Rules    []string `json:"rules"`
	RuleSets []string `json:"rule_sets"`
	Fallback string   `json:"fallback"`
}

// InspectReport is the redacted, side-effect-free inspection output.
type InspectReport struct {
	Root            string            `json:"root"`
	Offline         bool              `json:"offline"`
	DetectedMode    string            `json:"detected_mode"` // fresh | router_only | builtin_proxy | managed_custom_dae | external_dae | blocked
	PendingTxn      bool              `json:"pending_txn"`
	ExistingDBState string            `json:"existing_db_state"` // absent | legacy | sqlite_managed | schema_too_new | corrupt
	InputDigest     string            `json:"input_digest"`
	Sources         []SourceDigest    `json:"sources"`
	Accounting      []AccountingEntry `json:"accounting"`
	Issues          []Issue           `json:"issues"`
	DeferredChecks  []string          `json:"deferred_checks,omitempty"`
	RuleChoiceUsed  RuleChoice        `json:"rule_choice_used,omitempty"`
	// Parsed internal candidate snapshot (never serialized verbatim to redacted reports!).
	Candidate *configdb.Snapshot `json:"-"`
}

// BlockingIssues returns all issues with severity == "blocking".
func (r InspectReport) BlockingIssues() []Issue {
	var out []Issue
	for _, iss := range r.Issues {
		if iss.Severity == "blocking" {
			out = append(out, iss)
		}
	}
	return out
}

func rootJoin(root, absRel string) string {
	rel := strings.TrimPrefix(absRel, "/")
	if root == "" || root == "/" {
		return "/" + rel
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func statReadSource(root, logicalPath string) (SourceDigest, []byte, error) {
	full := rootJoin(root, logicalPath)
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			return SourceDigest{Path: logicalPath, Status: "missing"}, nil, os.ErrNotExist
		}
		if os.IsPermission(err) {
			return SourceDigest{Path: logicalPath, Status: "permission_error"}, nil, err
		}
		return SourceDigest{Path: logicalPath, Status: "corrupt"}, nil, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		if os.IsPermission(err) {
			return SourceDigest{Path: logicalPath, Status: "permission_error"}, nil, err
		}
		return SourceDigest{Path: logicalPath, Status: "corrupt"}, nil, err
	}
	status := "present"
	if len(bytes.TrimSpace(data)) == 0 {
		status = "empty"
	}
	return SourceDigest{
		Path:   logicalPath,
		Status: status,
		Mode:   fmt.Sprintf("%04o", info.Mode().Perm()),
		Bytes:  int64(len(data)),
		SHA256: sha256Bytes(data),
	}, data, nil
}

// Inspect performs a strictly read-only inventory and conflict analysis of a
// legacy installation root. It never creates files, directories, or DBs, never
// executes scripts, and never touches the network.
func Inspect(ctx context.Context, opts InspectOptions) (InspectReport, error) {
	if opts.Root == "" {
		opts.Root = "/"
	}
	rep := InspectReport{
		Root:            opts.Root,
		Offline:         opts.Offline,
		DetectedMode:    "fresh",
		ExistingDBState: "absent",
		RuleChoiceUsed:  opts.RuleChoice,
	}
	addIssue := func(sev, code, src, msg string) {
		rep.Issues = append(rep.Issues, Issue{
			Code:     code,
			Severity: sev,
			Source:   src,
			Message:  msg,
		})
	}
	if opts.Offline {
		rep.DeferredChecks = append(rep.DeferredChecks, "live NIC expected_mac hardware verification deferred until online switchover")
	}

	// 1. Check existing SQLite DB state (read-only, refuse newer schema).
	dbFull := rootJoin(opts.Root, configdb.DefaultDBPath)
	if _, err := os.Stat(dbFull); err == nil {
		st, oerr := configdb.Open(dbFull, configdb.OpenOptions{ReadOnly: true})
		if oerr != nil {
			if errors.Is(oerr, configdb.ErrSchemaTooNew) {
				rep.ExistingDBState = "schema_too_new"
				addIssue("blocking", "db_schema_too_new", configdb.DefaultDBPath, oerr.Error())
			} else {
				rep.ExistingDBState = "corrupt"
				addIssue("blocking", "db_unreadable", configdb.DefaultDBPath, oerr.Error())
			}
		} else {
			meta, merr := st.Meta(ctx)
			_ = st.Close()
			if merr != nil {
				rep.ExistingDBState = "corrupt"
				addIssue("blocking", "db_meta_error", configdb.DefaultDBPath, merr.Error())
			} else {
				rep.ExistingDBState = meta.ActiveMode
				if meta.ActiveMode == "sqlite_managed" {
					addIssue("info", "db_already_managed", configdb.DefaultDBPath, fmt.Sprintf("already in sqlite_managed mode at revision %d", meta.CurrentRevision))
				}
			}
		}
	}

	snap := configdb.Snapshot{
		SchemaVersion:      configdb.CurrentSchemaVersion,
		Meta:               configdb.ConfigMeta{CurrentRevision: 1, ActiveMode: "legacy"},
		DNS:                configdb.DNSConfig{BindAddr: "tcp+udp://127.0.0.1:15353", FallbackUpstream: "cn"},
		DAE:                configdb.DAEConfig{Mode: "disabled", DialMode: "domain", LogLevel: "warn", AutoConfigKernelParameter: true, DisableWaitingNetwork: true, FallbackOutbound: "direct"},
		DAERulesetEntries:  map[int64][]configdb.DAERulesetEntry{},
		MITM:               defaultMITMConfigDB(),
		ComponentOwnership: map[string]configdb.ComponentOwnership{},
		ComponentConsumers: map[string][]string{},
		TrackedUnits:       []string{},
		ManagedAddons:      map[string]configdb.ManagedAddon{},
		CredentialRefs:     map[string]configdb.CredentialRef{},
		ApplyStates:        map[string]configdb.ApplyState{},
		Activation:         configdb.ActivationState{Stage: "idle", TimerStates: map[string]string{}},
	}

	// 2. Inspect Netplan + journal.json
	npDigest, npData, npErr := statReadSource(opts.Root, "/etc/netplan/90-linux-router-kit.yaml")
	rep.Sources = append(rep.Sources, npDigest)
	jDigest, jData, jErr := statReadSource(opts.Root, "/var/lib/linux-router-kit/journal.json")
	rep.Sources = append(rep.Sources, jDigest)

	var legacyPlan *LegacyPlan
	if npErr != nil && !os.IsNotExist(npErr) {
		addIssue("blocking", "netplan_read_error", npDigest.Path, npErr.Error())
	} else if npErr == nil {
		line, _, _ := bytes.Cut(npData, []byte("\n"))
		if !bytes.HasPrefix(line, []byte("# lrk ")) {
			addIssue("blocking", "netplan_missing_header", npDigest.Path, "managed netplan missing # lrk header")
		} else {
			var lp LegacyPlan
			if err := json.Unmarshal(line[6:], &lp); err != nil {
				addIssue("blocking", "netplan_corrupt_header", npDigest.Path, err.Error())
			} else {
				legacyPlan = &lp
				snap.Network = configdb.NetworkConfig{
					Configured: true,
					LinkOnly:   lp.LinkOnly,
					Router:     lp.Config,
				}
				if lp.Config.WAN.Mode == "pppoe" {
					snap.Network.PPPoESecretRef = "/etc/linux-router-kit/pppoe.secret"
				}
			}
		}
	}

	if jErr != nil && !os.IsNotExist(jErr) {
		addIssue("blocking", "journal_read_error", jDigest.Path, jErr.Error())
	} else if jErr == nil {
		var j legacyJournal
		if err := json.Unmarshal(jData, &j); err != nil {
			addIssue("blocking", "journal_corrupt", jDigest.Path, err.Error())
		} else {
			if j.Pending != nil {
				rep.PendingTxn = true
				addIssue("blocking", "pending_network_txn", jDigest.Path, fmt.Sprintf("active pending transaction %s blocks migration", j.Pending.ID))
			}
			if npErr == nil && j.Current != nil {
				if cur, ok := j.Current["90-linux-router-kit.yaml"]; ok {
					if !bytes.Equal(cur.Data, npData) {
						addIssue("blocking", "netplan_drift", npDigest.Path, "live 90-linux-router-kit.yaml differs from journal.Current")
					}
				}
			}
		}
	} else if npErr == nil {
		addIssue("blocking", "missing_journal", jDigest.Path, "managed netplan exists without journal.json")
	}

	// 3. Inspect credential references (never copy secrets into reports!).
	for _, cref := range []configdb.CredentialRef{
		{Key: "pppoe_secret", Path: "/etc/linux-router-kit/pppoe.secret", Kind: "pppoe_password", ExpectedMode: "0600"},
		{Key: "web_credentials", Path: "/etc/linux-router-kit/web/credentials.json", Kind: "web_auth", ExpectedMode: "0600"},
		{Key: "web_tls_key", Path: "/etc/linux-router-kit/web/lan.key", Kind: "tls_key", ExpectedMode: "0600"},
		{Key: "mitm_ca_key", Path: "/var/lib/lrk-mitm/ca/ca.key", Kind: "ca_key", ExpectedMode: "0600"},
		{Key: "dae_node_url", Path: "/etc/linux-router-kit/node.url", Kind: "proxy_node_uri", ExpectedMode: "0600"},
	} {
		sd, _, err := statReadSource(opts.Root, cref.Path)
		if err == nil {
			rep.Sources = append(rep.Sources, sd)
			snap.CredentialRefs[cref.Key] = cref
		}
	}
	// Draft PPPoE is noted as draft only (never promoted to active config).
	if sd, _, err := statReadSource(opts.Root, "/etc/linux-router-kit/pppoe.draft.json"); err == nil {
		rep.Sources = append(rep.Sources, sd)
		addIssue("info", "pppoe_draft_preserved", sd.Path, "pppoe.draft.json kept as draft only")
	}

	// 4. Inspect component ownership and consumers (strict JSON).
	ownDigest, ownData, ownErr := statReadSource(opts.Root, "/var/lib/linux-router-kit/component-ownership.json")
	if ownErr == nil {
		rep.Sources = append(rep.Sources, ownDigest)
		var raw map[string]configdb.ComponentOwnership
		if err := json.Unmarshal(ownData, &raw); err != nil {
			addIssue("blocking", "ownership_json_corrupt", ownDigest.Path, err.Error())
		} else {
			for k, v := range raw {
				v.Component = k
				snap.ComponentOwnership[k] = v
			}
		}
	} else if !os.IsNotExist(ownErr) {
		rep.Sources = append(rep.Sources, ownDigest)
		addIssue("blocking", "ownership_read_error", ownDigest.Path, ownErr.Error())
	}

	consDigest, consData, consErr := statReadSource(opts.Root, "/etc/linux-router-kit/component-consumers.json")
	if consErr == nil {
		rep.Sources = append(rep.Sources, consDigest)
		var raw map[string][]string
		if err := json.Unmarshal(consData, &raw); err != nil {
			addIssue("blocking", "consumers_json_corrupt", consDigest.Path, err.Error())
		} else {
			for u, list := range raw {
				snap.TrackedUnits = append(snap.TrackedUnits, u)
				if list == nil {
					list = []string{}
				}
				sort.Strings(list)
				snap.ComponentConsumers[u] = list
			}
			sort.Strings(snap.TrackedUnits)
		}
	} else if !os.IsNotExist(consErr) {
		rep.Sources = append(rep.Sources, consDigest)
		addIssue("blocking", "consumers_read_error", consDigest.Path, consErr.Error())
	}

	// 5. Inspect MITM strict TOML + modules + shared scripts.
	mitmAcc := inspectMITM(opts.Root, &rep, &snap, addIssue)
	rep.Accounting = append(rep.Accounting, mitmAcc...)

	// 6. Inspect DAE mode, config.dae, includes, legacy scripts, dae-rules.json, and conflicts.
	daeAcc := inspectDAE(opts.Root, legacyPlan, opts.RuleChoice, &rep, &snap, addIssue)
	rep.Accounting = append(rep.Accounting, daeAcc...)

	// Classify overall mode.
	if len(rep.BlockingIssues()) > 0 {
		rep.DetectedMode = "blocked"
	} else if legacyPlan == nil {
		rep.DetectedMode = "fresh"
	} else if snap.DAE.Mode == "builtin" {
		rep.DetectedMode = "builtin_proxy"
	} else if snap.DAE.Mode == "external" {
		rep.DetectedMode = "external_dae"
	} else if snap.DAE.Mode == "managed_custom" {
		rep.DetectedMode = "managed_custom_dae"
	} else {
		rep.DetectedMode = "router_only"
	}

	// Deterministic overall input digest over sorted source paths & hashes.
	sort.Slice(rep.Sources, func(i, j int) bool { return rep.Sources[i].Path < rep.Sources[j].Path })
	var dgBuf strings.Builder
	for _, s := range rep.Sources {
		fmt.Fprintf(&dgBuf, "%s:%s:%s\n", s.Path, s.Status, s.SHA256)
	}
	rep.InputDigest = sha256Bytes([]byte(dgBuf.String()))
	rep.Candidate = &snap

	return rep, nil
}

func defaultMITMConfigDB() configdb.MITMConfig {
	return configdb.MITMConfig{
		Listen:          "127.0.0.1:8888",
		InspectListen:   "127.0.0.1:8889",
		CADir:           "/var/lib/lrk-mitm/ca",
		StorePath:       "/var/lib/lrk-mitm/persistent_store.json",
		AllowedClients:  []string{"127.0.0.1/32"},
		AllowedDomains:  []string{},
		ExcludedDomains: []string{},
		MaxBodyBytes:    2 * 1024 * 1024,
		JSTimeoutMS:     100,
	}
}

func inspectMITM(root string, rep *InspectReport, snap *configdb.Snapshot, addIssue func(sev, code, src, msg string)) []AccountingEntry {
	tomlDigest, tomlData, tomlErr := statReadSource(root, "/etc/lrk-mitm/config.toml")
	modAcc := AccountingEntry{Category: "mitm_modules"}
	scrAcc := AccountingEntry{Category: "mitm_scripts"}

	if tomlErr == nil {
		rep.Sources = append(rep.Sources, tomlDigest)
		cfg, err := parseStrictMITMTOML(string(tomlData))
		if err != nil {
			addIssue("blocking", "mitm_toml_corrupt", tomlDigest.Path, err.Error())
		} else {
			snap.MITM = cfg
			// If MITM is listed in consumers or has config.toml, reflect service intent accurately.
			if len(snap.ComponentConsumers["linux-router-kit-mitm.service"]) > 0 {
				snap.MITM.ServiceEnabled = true
			}
		}
	} else if !os.IsNotExist(tomlErr) {
		rep.Sources = append(rep.Sources, tomlDigest)
		addIssue("blocking", "mitm_toml_read_error", tomlDigest.Path, tomlErr.Error())
	}

	// Read scripts first so modules can link by ID.
	scriptsDir := rootJoin(root, "/etc/lrk-mitm/modules/scripts")
	scriptIDByRel := map[string]int64{}
	var nextScriptID int64 = 1
	if entries, err := os.ReadDir(scriptsDir); err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			scrAcc.Total++
			rel := "scripts/" + e.Name()
			sd, data, rerr := statReadSource(root, "/etc/lrk-mitm/modules/"+rel)
			rep.Sources = append(rep.Sources, sd)
			if rerr != nil {
				scrAcc.Blocked++
				addIssue("blocking", "mitm_script_read_error", sd.Path, rerr.Error())
				continue
			}
			id := nextScriptID
			nextScriptID++
			scriptIDByRel[rel] = id
			snap.MITMScripts = append(snap.MITMScripts, configdb.MITMScript{
				ID:       id,
				Filename: rel,
				Content:  string(data),
				SHA256:   sd.SHA256,
			})
			scrAcc.Imported++
		}
	}

	// Read modules.
	modsDir := rootJoin(root, "/etc/lrk-mitm/modules")
	scriptRefRe := regexp.MustCompile(`(?i)script-path\s*=\s*([^\s,]+)`)
	var nextModID int64 = 1
	if entries, err := os.ReadDir(modsDir); err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			lower := strings.ToLower(e.Name())
			if !strings.HasSuffix(lower, ".sgmodule") && !strings.HasSuffix(lower, ".plugin") && !strings.HasSuffix(lower, ".conf") {
				continue
			}
			modAcc.Total++
			sd, data, rerr := statReadSource(root, "/etc/lrk-mitm/modules/"+e.Name())
			rep.Sources = append(rep.Sources, sd)
			if rerr != nil {
				modAcc.Blocked++
				addIssue("blocking", "mitm_module_read_error", sd.Path, rerr.Error())
				continue
			}
			content := string(data)
			var sids []int64
			for _, m := range scriptRefRe.FindAllStringSubmatch(content, -1) {
				if len(m) == 2 {
					sp := strings.Trim(strings.TrimSpace(m[1]), `"'`)
					if sid, ok := scriptIDByRel[sp]; ok && !slices.Contains(sids, sid) {
						sids = append(sids, sid)
					}
				}
			}
			snap.MITMModules = append(snap.MITMModules, configdb.MITMModule{
				ID:        nextModID,
				Filename:  e.Name(),
				Position:  int(nextModID) * 10,
				Enabled:   true,
				Content:   content,
				SHA256:    sd.SHA256,
				ScriptIDs: sids,
			})
			nextModID++
			modAcc.Imported++
		}
	}

	return []AccountingEntry{modAcc, scrAcc}
}

// parseStrictMITMTOML rejects malformed TOML lines, unterminated arrays, unknown
// keys, or invalid values instead of silently falling back to defaults.
func parseStrictMITMTOML(raw string) (configdb.MITMConfig, error) {
	cfg := defaultMITMConfigDB()
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := stripHashCommentOutsideQuotes(lines[i])
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return cfg, fmt.Errorf("line %d: malformed TOML entry %q", i+1, line)
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		for strings.HasPrefix(val, "[") && !strings.HasSuffix(val, "]") {
			if i+1 >= len(lines) {
				return cfg, fmt.Errorf("line %d: unterminated TOML array for %q", i+1, key)
			}
			i++
			next := stripHashCommentOutsideQuotes(lines[i])
			if next != "" {
				val += " " + next
			}
		}
		switch key {
		case "listen":
			s, err := unquoteTOMLStr(val)
			if err != nil {
				return cfg, fmt.Errorf("listen: %w", err)
			}
			if _, err := netip.ParseAddrPort(s); err != nil {
				return cfg, fmt.Errorf("invalid listen %q: %w", s, err)
			}
			cfg.Listen = s
		case "inspect_listen":
			s, err := unquoteTOMLStr(val)
			if err != nil {
				return cfg, fmt.Errorf("inspect_listen: %w", err)
			}
			ap, err := netip.ParseAddrPort(s)
			if err != nil || !ap.Addr().IsLoopback() {
				return cfg, fmt.Errorf("invalid loopback inspect_listen %q", s)
			}
			cfg.InspectListen = s
		case "capture_enabled":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return cfg, fmt.Errorf("capture_enabled: %w", err)
			}
			cfg.CaptureEnabled = b
		case "ca_dir":
			s, err := unquoteTOMLStr(val)
			if err != nil {
				return cfg, fmt.Errorf("ca_dir: %w", err)
			}
			cfg.CADir = s
		case "store_path":
			s, err := unquoteTOMLStr(val)
			if err != nil {
				return cfg, fmt.Errorf("store_path: %w", err)
			}
			cfg.StorePath = s
		case "allowed_clients":
			arr, err := parseStrictTOMLStrArray(val)
			if err != nil {
				return cfg, fmt.Errorf("allowed_clients: %w", err)
			}
			cfg.AllowedClients = arr
		case "allowed_domains":
			arr, err := parseStrictTOMLStrArray(val)
			if err != nil {
				return cfg, fmt.Errorf("allowed_domains: %w", err)
			}
			cfg.AllowedDomains = arr
		case "allow_wildcard_mitm":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return cfg, fmt.Errorf("allow_wildcard_mitm: %w", err)
			}
			cfg.AllowWildcardMITM = b
		case "max_body_bytes":
			n, err := strconv.Atoi(val)
			if err != nil || n < 65536 || n > 32*1024*1024 {
				return cfg, fmt.Errorf("invalid max_body_bytes %q", val)
			}
			cfg.MaxBodyBytes = n
		case "js_timeout_ms":
			n, err := strconv.Atoi(val)
			if err != nil || n < 10 || n > 5000 {
				return cfg, fmt.Errorf("invalid js_timeout_ms %q", val)
			}
			cfg.JSTimeoutMS = n
		case "modules":
			if _, err := parseStrictTOMLStrArray(val); err != nil {
				return cfg, fmt.Errorf("modules: %w", err)
			}
		default:
			return cfg, fmt.Errorf("line %d: unknown TOML key %q", i+1, key)
		}
	}
	return cfg, nil
}

func stripHashCommentOutsideQuotes(s string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inDouble {
			escaped = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '#' && !inDouble && !inSingle {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func unquoteTOMLStr(val string) (string, error) {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "'") && strings.HasSuffix(val, "'") && len(val) >= 2 {
		return val[1 : len(val)-1], nil
	}
	return strconv.Unquote(val)
}

func parseStrictTOMLStrArray(val string) ([]string, error) {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, errors.New("expected TOML array")
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return []string{}, nil
	}
	var out []string
	var cur strings.Builder
	var quote rune
	escaped := false
	for _, r := range inner {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote == '"' {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if quote == 0 && (r == '"' || r == '\'') {
			quote = r
			cur.WriteRune(r)
			continue
		}
		if quote != 0 && r == quote {
			quote = 0
			cur.WriteRune(r)
			continue
		}
		if r == ',' && quote == 0 {
			tok := strings.TrimSpace(cur.String())
			if tok != "" {
				s, err := unquoteTOMLStr(tok)
				if err != nil {
					return nil, err
				}
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if quote != 0 {
		return nil, errors.New("unterminated string in TOML array")
	}
	if tok := strings.TrimSpace(cur.String()); tok != "" {
		s, err := unquoteTOMLStr(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func inspectDAE(root string, lp *LegacyPlan, choice RuleChoice, rep *InspectReport, snap *configdb.Snapshot, addIssue func(sev, code, src, msg string)) []AccountingEntry {
	srcAcc := AccountingEntry{Category: "dae_sources"}
	ruleAcc := AccountingEntry{Category: "dae_rules"}

	if lp == nil {
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	// Builtin policy proxy mode
	if lp.Proxy != nil {
		snap.DAE.Mode = "builtin"
		snap.DAE.ProxyDirect = lp.Proxy.Direct
		snap.DAE.ProxyOrdinary = lp.Proxy.Ordinary
		snap.DAE.ProxyForced = lp.Proxy.Forced
		snap.DAE.ProxyAllowFallback = lp.Proxy.AllowFallback
		snap.DAE.NodeURLRef = "/etc/linux-router-kit/node.url"
		snap.DNS.DirectDNS = lp.Proxy.DirectDNS
		snap.DNS.ProtectedDNS = lp.Proxy.ProtectedDNS
		snap.DNS.DirectDomains = lp.Proxy.DirectDomains
		if sd, _, err := statReadSource(root, "/etc/linux-router-kit/node.url"); err != nil {
			addIssue("blocking", "builtin_missing_node_url", sd.Path, "builtin proxy requires /etc/linux-router-kit/node.url")
		}
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	if lp.CustomDAE == "" {
		snap.DAE.Mode = "disabled"
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	// Check external ownership first (never take over external DAE!).
	if own, ok := snap.ComponentOwnership["dae"]; ok && own.Ownership == "external" {
		snap.DAE.Mode = "external"
		snap.DAE.CustomPath = lp.CustomDAE
		snap.DAE.ExternalReason = "component-ownership.json marks dae as external"
		addIssue("info", "dae_external_ownership", lp.CustomDAE, "preserving external DAE mode per ownership manifest")
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	// Check legacy scripts (never execute or source them!).
	legacySubScripts := fileExistsAt(root, "/etc/dae/update-subscriptions.sh") || fileExistsAt(root, "/etc/dae/subscription-sources.env")
	legacyRuleScripts := fileExistsAt(root, "/etc/dae/tools/apply-routing-rules.sh") || fileExistsAt(root, "/etc/dae/rules-src/remote-rule-sources.conf")
	if legacySubScripts || legacyRuleScripts {
		snap.DAE.Mode = "external"
		snap.DAE.CustomPath = lp.CustomDAE
		snap.DAE.ExternalReason = "legacy shell subscription/rule scripts detected; preserved in external mode without executing scripts"
		if sd, _, err := statReadSource(root, "/etc/dae/subscription-sources.env"); err == nil {
			rep.Sources = append(rep.Sources, sd)
		}
		if sd, _, err := statReadSource(root, "/etc/dae/rules-src/remote-rule-sources.conf"); err == nil {
			rep.Sources = append(rep.Sources, sd)
		}
		addIssue("warning", "dae_legacy_scripts_external", lp.CustomDAE, snap.DAE.ExternalReason)
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	daeDigest, daeData, daeErr := statReadSource(root, lp.CustomDAE)
	rep.Sources = append(rep.Sources, daeDigest)
	if daeErr != nil {
		addIssue("blocking", "dae_config_unreadable", lp.CustomDAE, daeErr.Error())
		return []AccountingEntry{srcAcc, ruleAcc}
	}
	daeText := string(daeData)

	// Detect include { ... } -> keep external mode unless explicitly converted.
	if hasTopBlock(daeText, "include") {
		snap.DAE.Mode = "external"
		snap.DAE.CustomPath = lp.CustomDAE
		snap.DAE.ExternalReason = "config.dae uses include { ... }; preserved in external mode to avoid lossy rewrite"
		addIssue("warning", "dae_include_external", lp.CustomDAE, snap.DAE.ExternalReason)
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	// Verify MITM marker pair integrity! Truncated/unclosed markers MUST block!
	markerPairs := [][2]string{
		{mitmBlockNodeStart, mitmBlockNodeEnd},
		{mitmBlockGroupStart, mitmBlockGroupEnd},
		{mitmBlockGroupFilterStart, mitmBlockGroupFilterEnd},
		{mitmBlockDNSStart, mitmBlockDNSEnd},
		{mitmBlockRoutingStart, mitmBlockRoutingEnd},
	}
	hasMITMRouting := false
	hasMITMDNS := false
	for _, pair := range markerPairs {
		sCnt := strings.Count(daeText, pair[0])
		eCnt := strings.Count(daeText, pair[1])
		if sCnt != eCnt {
			addIssue("blocking", "mitm_marker_corrupt", lp.CustomDAE, fmt.Sprintf("unbalanced MITM marker pair %q (%d starts vs %d ends)", pair[0], sCnt, eCnt))
			return []AccountingEntry{srcAcc, ruleAcc}
		}
		if pair[0] == mitmBlockRoutingStart && sCnt > 0 {
			hasMITMRouting = true
		}
		if pair[0] == mitmBlockDNSStart && sCnt > 0 {
			hasMITMDNS = true
		}
	}
	if hasMITMRouting {
		snap.MITM.DAEHTTPSRedirect = true
	}
	if hasMITMDNS {
		snap.MITM.DAEDNSIntercept = true
	}
	// Strip ONLY verified MITM blocks from the in-memory copy for user config extraction.
	cleanDAE := stripVerifiedMITMBlocks(daeText)

	// Parse subscriptions, nodes, groups from cleanDAE.
	snap.DAE.Mode = "managed_custom"
	snap.DAE.CustomPath = lp.CustomDAE
	if len(lp.Config.LAN.Interfaces) > 1 {
		snap.DAE.LANInterface = router.Bridge
	} else if len(lp.Config.LAN.Interfaces) == 1 {
		snap.DAE.LANInterface = lp.Config.LAN.Interfaces[0]
	}

	subs, nodes := extractDAESources(cleanDAE)
	var nextSubID, nextNodeID int64 = 1, 1
	subIDByName := map[string]int64{}
	nodeIDByName := map[string]int64{}
	for _, s := range subs {
		srcAcc.Total++
		id := nextSubID
		nextSubID++
		subIDByName[s.Name] = id
		s.ID = id
		s.Position = int(id) * 10
		s.Enabled = true
		snap.DAESubscriptions = append(snap.DAESubscriptions, s)
		srcAcc.Imported++
	}
	for _, n := range nodes {
		srcAcc.Total++
		if n.Name == "mitm_local" {
			srcAcc.DerivedExcluded++
			continue
		}
		id := nextNodeID
		nextNodeID++
		nodeIDByName[n.Name] = id
		n.ID = id
		n.Position = int(id) * 10
		n.Enabled = true
		snap.DAENodes = append(snap.DAENodes, n)
		srcAcc.Imported++
	}
	// Default proxy group referencing all discovered subs/nodes.
	var members []configdb.DAEGroupMember
	pos := 0
	for _, s := range snap.DAESubscriptions {
		pos += 10
		members = append(members, configdb.DAEGroupMember{MemberKind: "subscription", SubscriptionID: s.ID, Position: pos})
	}
	for _, n := range snap.DAENodes {
		pos += 10
		members = append(members, configdb.DAEGroupMember{MemberKind: "node", NodeID: n.ID, Position: pos})
	}
	snap.DAEGroups = append(snap.DAEGroups, configdb.DAEGroup{
		ID: 1, Name: "proxy", Policy: "min_moving_avg", Position: 10, Members: members,
	})

	// Parse routing rules from cleanDAE (B).
	daeRules, daeFallback, daeUnsupported := extractDAERoutingRules(cleanDAE)
	for _, u := range daeUnsupported {
		addIssue("warning", "dae_rule_unsupported", lp.CustomDAE, u)
	}

	// Inspect dae-rules.json (A) if present.
	jsonDigest, jsonData, jsonErr := statReadSource(root, "/etc/linux-router-kit/dae-rules.json")
	if jsonErr == nil {
		rep.Sources = append(rep.Sources, jsonDigest)
		var prof legacyRulesJSON
		if err := json.Unmarshal(jsonData, &prof); err != nil {
			addIssue("blocking", "dae_rules_json_corrupt", jsonDigest.Path, err.Error())
			return []AccountingEntry{srcAcc, ruleAcc}
		}
		if len(prof.RuleSets) > 0 {
			addIssue("blocking", "ruleset_snapshot_missing", jsonDigest.Path, fmt.Sprintf("%d rule_sets configured without local verifiable snapshot; refusing network fetch during migration", len(prof.RuleSets)))
			return []AccountingEntry{srcAcc, ruleAcc}
		}
		var jsonRules []configdb.DAERule
		for _, line := range prof.Rules {
			res := configdb.ParseDAERuleLine(line)
			if res.Status == configdb.ParseStatusOK {
				res.Rule.Position = (len(jsonRules) + 1) * 10
				jsonRules = append(jsonRules, res.Rule)
			} else if res.Status == configdb.ParseStatusUnsupported {
				addIssue("blocking", "dae_rules_json_unsupported", jsonDigest.Path, fmt.Sprintf("%q: %s", line, res.Reason))
				return []AccountingEntry{srcAcc, ruleAcc}
			}
		}
		jsonFB := strings.TrimSpace(prof.Fallback)
		if jsonFB == "" {
			jsonFB = "direct"
		}

		// Compare canonical ordered rules & fallback between A (JSON) and B (config.dae),
		// AND detect orphaned MITM DNS marker without MITM routing marker!
		diverged := !rulesEquivalent(jsonRules, daeRules) || jsonFB != daeFallback
		orphanedMITMDNS := hasMITMDNS && !hasMITMRouting
		if diverged || orphanedMITMDNS {
			switch choice {
			case RuleChoiceKeepExternal:
				snap.DAE.Mode = "external"
				snap.DAE.ExternalReason = "operator chose keep-external for rule conflict"
				ruleAcc.Total = len(daeRules)
				ruleAcc.ExplicitExternal = len(daeRules)
				addIssue("info", "rule_conflict_resolved_external", lp.CustomDAE, "operator selected keep-external")
				return []AccountingEntry{srcAcc, ruleAcc}
			case RuleChoiceAdoptDAE:
				addIssue("info", "rule_conflict_resolved_dae", lp.CustomDAE, "operator selected adopt-dae")
			case RuleChoiceAdoptJSON:
				daeRules = jsonRules
				daeFallback = jsonFB
				addIssue("info", "rule_conflict_resolved_json", jsonDigest.Path, "operator selected adopt-json")
			default:
				reason := fmt.Sprintf("dae-rules.json (%d rules, fallback=%s) diverges from config.dae (%d rules, fallback=%s)",
					len(jsonRules), jsonFB, len(daeRules), daeFallback)
				if orphanedMITMDNS {
					reason += "; orphaned LRK-MITM DNS block detected without LRK-MITM ROUTING block"
				}
				ruleAcc.Total = len(daeRules)
				ruleAcc.Blocked = len(daeRules)
				addIssue("blocking", "dae_rules_conflict", lp.CustomDAE, reason+"; pass --rule-choice keep-external|adopt-dae|adopt-json")
				return []AccountingEntry{srcAcc, ruleAcc}
			}
		}
	} else if !os.IsNotExist(jsonErr) {
		rep.Sources = append(rep.Sources, jsonDigest)
		addIssue("blocking", "dae_rules_json_read_error", jsonDigest.Path, jsonErr.Error())
		return []AccountingEntry{srcAcc, ruleAcc}
	}

	snap.DAE.FallbackOutbound = daeFallback
	for i := range daeRules {
		daeRules[i].Position = (i + 1) * 10
		if daeRules[i].Outbound == "proxy" {
			daeRules[i].OutboundGroupID = 1
		}
		ruleAcc.Total++
		ruleAcc.Imported++
	}
	snap.DAERules = daeRules
	return []AccountingEntry{srcAcc, ruleAcc}
}

func fileExistsAt(root, logicalPath string) bool {
	_, err := os.Lstat(rootJoin(root, logicalPath))
	return err == nil
}

func rulesEquivalent(a, b []configdb.DAERule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if configdb.RenderDAERule(a[i]) != configdb.RenderDAERule(b[i]) {
			return false
		}
	}
	return true
}

func stripVerifiedMITMBlocks(src string) string {
	pairs := [][2]string{
		{mitmBlockGroupFilterStart, mitmBlockGroupFilterEnd},
		{mitmBlockNodeStart, mitmBlockNodeEnd},
		{mitmBlockGroupStart, mitmBlockGroupEnd},
		{mitmBlockDNSStart, mitmBlockDNSEnd},
		{mitmBlockRoutingStart, mitmBlockRoutingEnd},
	}
	for _, p := range pairs {
		for {
			s := strings.Index(src, p[0])
			if s < 0 {
				break
			}
			e := strings.Index(src[s:], p[1])
			if e < 0 {
				break
			}
			end := s + e + len(p[1])
			if end < len(src) && src[end] == '\n' {
				end++
			}
			src = src[:s] + src[end:]
		}
	}
	return src
}

type daeTopBlock struct {
	name       string
	openBrace  int
	closeBrace int
	depth      int
}

func scanDAEBlocks(src string) []daeTopBlock {
	var blocks []daeTopBlock
	type item struct {
		name      string
		openBrace int
		depth     int
	}
	var stack []item
	inSingle, inDouble, inComment, escaped := false, false, false, false
	lineStart := 0
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if ch == '\n' {
			inComment = false
			lineStart = i + 1
			continue
		}
		if inComment {
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if ch == '#' {
			inComment = true
			continue
		}
		if ch == '{' {
			header := strings.TrimSpace(src[lineStart:i])
			fields := strings.Fields(header)
			name := ""
			if len(fields) > 0 {
				name = fields[len(fields)-1]
			}
			stack = append(stack, item{name: name, openBrace: i, depth: len(stack)})
		} else if ch == '}' {
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				blocks = append(blocks, daeTopBlock{
					name:       top.name,
					openBrace:  top.openBrace,
					closeBrace: i,
					depth:      top.depth,
				})
			}
		}
	}
	return blocks
}

func hasTopBlock(src, name string) bool {
	for _, b := range scanDAEBlocks(src) {
		if b.depth == 0 && b.name == name {
			return true
		}
	}
	return false
}

func extractTopBlockBody(src, name string) (string, bool) {
	for _, b := range scanDAEBlocks(src) {
		if b.depth == 0 && b.name == name {
			return src[b.openBrace+1 : b.closeBrace], true
		}
	}
	return "", false
}

func extractDAESources(src string) ([]configdb.DAESubscription, []configdb.DAENode) {
	var subs []configdb.DAESubscription
	var nodes []configdb.DAENode
	entryRe := regexp.MustCompile(`^\s*([A-Za-z0-9_][A-Za-z0-9_-]{0,63})\s*:\s*['"]([^'"]+)['"]`)
	if body, ok := extractTopBlockBody(src, "subscription"); ok {
		for _, line := range strings.Split(body, "\n") {
			clean := stripHashCommentOutsideQuotes(line)
			if m := entryRe.FindStringSubmatch(clean); len(m) == 3 {
				subs = append(subs, configdb.DAESubscription{Name: m[1], URL: m[2], MaskedURL: configdb.MaskURL(m[2])})
			}
		}
	}
	if body, ok := extractTopBlockBody(src, "node"); ok {
		for _, line := range strings.Split(body, "\n") {
			clean := stripHashCommentOutsideQuotes(line)
			if m := entryRe.FindStringSubmatch(clean); len(m) == 3 {
				nodes = append(nodes, configdb.DAENode{Name: m[1], URI: m[2], MaskedURI: configdb.MaskURL(m[2])})
			}
		}
	}
	return subs, nodes
}

func extractDAERoutingRules(src string) ([]configdb.DAERule, string, []string) {
	body, ok := extractTopBlockBody(src, "routing")
	if !ok {
		return nil, "direct", nil
	}
	var rules []configdb.DAERule
	var unsupported []string
	fallback := "direct"
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line := stripHashCommentOutsideQuotes(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "fallback:") {
			fb := strings.TrimSpace(strings.TrimPrefix(line, "fallback:"))
			if fb != "" {
				fallback = fb
			}
			continue
		}
		res := configdb.ParseDAERuleLine(line)
		switch res.Status {
		case configdb.ParseStatusOK:
			rules = append(rules, res.Rule)
		case configdb.ParseStatusUnsupported:
			unsupported = append(unsupported, fmt.Sprintf("%q: %s", line, res.Reason))
		}
	}
	return rules, fallback, unsupported
}
