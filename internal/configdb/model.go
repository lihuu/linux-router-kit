package configdb

import (
	"errors"
	"fmt"

	"linux-router-kit/internal/router"
)

const (
	DefaultDBPath        = "/var/lib/linux-router-kit/router.db"
	CurrentSchemaVersion = 3
)

var (
	ErrSchemaTooNew = errors.New("configdb: database schema version is newer than supported")
	ErrNotFound     = errors.New("configdb: record not found")
	ErrAlreadyLive  = errors.New("configdb: database is already switched to active managed mode")
)

// RevisionConflictError is returned when a write carries a stale base_revision.
type RevisionConflictError struct {
	Expected int64 `json:"expected_revision"`
	Actual   int64 `json:"current_revision"`
}

func (e *RevisionConflictError) Error() string {
	return fmt.Sprintf("config revision conflict: expected %d, current is %d", e.Expected, e.Actual)
}

// OpenOptions configures how router.db is opened.
type OpenOptions struct {
	ReadOnly   bool
	SkipCreate bool
}

// ConfigMeta stores global business revision and ownership mode.
type ConfigMeta struct {
	CurrentRevision int64  `json:"current_revision"`
	ActiveMode      string `json:"active_mode"` // uninitialized | legacy | sqlite_managed | external_dae
	UpdatedAt       string `json:"updated_at"`
}

// ConfigRevision records an immutable revision audit entry.
type ConfigRevision struct {
	Revision       int64  `json:"revision"`
	ParentRevision int64  `json:"parent_revision"`
	Actor          string `json:"actor"`
	Summary        string `json:"summary"`
	ConfigDigest   string `json:"config_digest"`
	CreatedAt      string `json:"created_at"`
}

// ApplyState separates desired configuration revision from runtime apply status.
type ApplyState struct {
	Component       string `json:"component"`
	DesiredRevision int64  `json:"desired_revision"`
	AppliedRevision int64  `json:"applied_revision"`
	Status          string `json:"status"` // pending | applied | failed | rolled_back
	ArtifactPath    string `json:"artifact_path,omitempty"`
	ArtifactDigest  string `json:"artifact_digest,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	UpdatedAt       string `json:"updated_at,omitempty"`
}

// NetworkConfig maps router.Config plus LinkOnly and non-secret PPPoE reference.
type NetworkConfig struct {
	Configured     bool          `json:"configured"`
	LinkOnly       bool          `json:"link_only"`
	Router         router.Config `json:"router"`
	PPPoESecretRef string        `json:"pppoe_secret_ref,omitempty"`
}

// DNSUpstream represents one upstream resolver in DAE DNS config.
type DNSUpstream struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// DNSConfig holds core/DAE DNS routing intent.
type DNSConfig struct {
	BindAddr             string         `json:"bind_addr"`
	DirectDNS            string         `json:"direct_dns,omitempty"`
	ProtectedDNS         string         `json:"protected_dns,omitempty"`
	DirectDomains        []string       `json:"direct_domains"`
	Upstreams            []DNSUpstream  `json:"upstreams"`
	FallbackUpstream     string         `json:"fallback_upstream"`
	HomeDNSEnabled       bool           `json:"home_dns_enabled"`
	ExtraOptions         []string       `json:"extra_options,omitempty"`
	FakeIPEnabled        bool           `json:"fakeip_enabled,omitempty"`
	FakeIPInet4Range     string         `json:"fakeip_inet4_range,omitempty"`
	FakeIPTTL            int            `json:"fakeip_ttl,omitempty"`
	FakeIPStore          string         `json:"fakeip_store,omitempty"`
	FakeIPDirectUpstream string         `json:"fakeip_direct_upstream,omitempty"`
	FixedDomainTTL       map[string]int `json:"fixed_domain_ttl,omitempty"`
}

// DNSRule represents one ordered DNS routing rule.
type DNSRule struct {
	ID       int64  `json:"id"`
	Position int    `json:"position"`
	Enabled  bool   `json:"enabled"`
	Kind     string `json:"kind"` // qname_full | qname_suffix | qname_keyword | qname_geosite | native
	Value    string `json:"value"`
	Target   string `json:"target"`
}

// DAEConfig captures built-in policy, managed custom, external, or disabled DAE intent.
type DAEConfig struct {
	Mode                      string   `json:"mode"` // disabled | builtin | managed_custom | external
	CustomPath                string   `json:"custom_path,omitempty"`
	LANInterface              string   `json:"lan_interface,omitempty"`
	DialMode                  string   `json:"dial_mode"`
	LogLevel                  string   `json:"log_level"`
	AutoConfigKernelParameter bool     `json:"auto_config_kernel_parameter"`
	DisableWaitingNetwork     bool     `json:"disable_waiting_network"`
	FallbackOutbound          string   `json:"fallback_outbound"`
	ExtraGlobalLines          []string `json:"extra_global_lines,omitempty"`
	ProxyDirect               []string `json:"proxy_direct"`
	ProxyOrdinary             []string `json:"proxy_ordinary"`
	ProxyForced               []string `json:"proxy_forced"`
	ProxyAllowFallback        bool     `json:"proxy_allow_fallback"`
	NodeURLRef                string   `json:"node_url_ref,omitempty"`
	ExternalReason            string   `json:"external_reason,omitempty"`
}

// DAESubscription stores one named subscription source.
type DAESubscription struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url,omitempty"`
	MaskedURL string `json:"masked_url,omitempty"`
	Enabled   bool   `json:"enabled"`
	Position  int    `json:"position"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// DAENode stores one static proxy node URI.
type DAENode struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	URI       string `json:"uri,omitempty"`
	MaskedURI string `json:"masked_uri,omitempty"`
	Enabled   bool   `json:"enabled"`
	Position  int    `json:"position"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// DAEGroupMember links a group to a subscription or node by stable ID.
type DAEGroupMember struct {
	MemberKind     string `json:"member_kind"` // subscription | node
	SubscriptionID int64  `json:"subscription_id,omitempty"`
	NodeID         int64  `json:"node_id,omitempty"`
	Position       int    `json:"position"`
}

// DAEGroup defines a named DAE proxy group with stable ID and members.
type DAEGroup struct {
	ID           int64            `json:"id"`
	Name         string           `json:"name"`
	Policy       string           `json:"policy"`
	ExtraFilters []string         `json:"extra_filters"`
	ExtraOptions []string         `json:"extra_options,omitempty"`
	Position     int              `json:"position"`
	Members      []DAEGroupMember `json:"members"`
}

// DAERule represents one structured manual DAE routing rule.
type DAERule struct {
	ID              int64    `json:"id"`
	Position        int      `json:"position"`
	Enabled         bool     `json:"enabled"`
	Kind            string   `json:"kind"`
	Value           string   `json:"value"`
	Outbound        string   `json:"outbound"`
	OutboundGroupID int64    `json:"outbound_group_id,omitempty"`
	RawExpr         string   `json:"raw_expr,omitempty"`
	Options         []string `json:"options,omitempty"`
	Comment         string   `json:"comment,omitempty"`
}

// DAERuleset defines a remote or local rule set source and active generation.
type DAERuleset struct {
	ID               int64  `json:"id"`
	Position         int    `json:"position"`
	Name             string `json:"name"`
	SourceURL        string `json:"source_url,omitempty"`
	MaskedSourceURL  string `json:"masked_source_url,omitempty"`
	DefaultOutbound  string `json:"default_outbound"`
	DefaultGroupID   int64  `json:"default_group_id,omitempty"`
	Proto            string `json:"proto,omitempty"` // "" | "tcp" | "udp"
	Enabled          bool   `json:"enabled"`
	ActiveGeneration int64  `json:"active_generation"`
	EntryCount       int    `json:"entry_count,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	UpdatedAt        string `json:"updated_at,omitempty"`
}

// DAERulesetGeneration tracks one versioned download batch of a ruleset.
type DAERulesetGeneration struct {
	RulesetID    int64  `json:"ruleset_id"`
	Generation   int64  `json:"generation"`
	Status       string `json:"status"` // staging | active | failed | archived
	SourceDigest string `json:"source_digest"`
	EntryCount   int    `json:"entry_count"`
	SkippedCount int    `json:"skipped_count"`
	CreatedAt    string `json:"created_at"`
}

// DAERulesetEntry stores one expanded rule belonging to a specific ruleset generation.
type DAERulesetEntry struct {
	RulesetID        int64  `json:"ruleset_id"`
	Generation       int64  `json:"generation"`
	Position         int    `json:"position"`
	Kind             string `json:"kind"`
	Value            string `json:"value"`
	OutboundOverride string `json:"outbound_override,omitempty"`
	RawExpr          string `json:"raw_expr,omitempty"`
}

// MITMConfig stores standalone MITM settings and independent DAE linkage intents.
type MITMConfig struct {
	ServiceEnabled    bool     `json:"service_enabled"`
	DAEHTTPSRedirect  bool     `json:"dae_https_redirect"`
	DAEDNSIntercept   bool     `json:"dae_dns_intercept"`
	Listen            string   `json:"listen"`
	InspectListen     string   `json:"inspect_listen"`
	CaptureEnabled    bool     `json:"capture_enabled"`
	CADir             string   `json:"ca_dir"`
	StorePath         string   `json:"store_path"`
	AllowedClients    []string `json:"allowed_clients"`
	AllowedDomains    []string `json:"allowed_domains"`
	ExcludedDomains   []string `json:"excluded_domains"`
	AllowWildcardMITM bool     `json:"allow_wildcard_mitm"`
	MaxBodyBytes      int      `json:"max_body_bytes"`
	JSTimeoutMS       int      `json:"js_timeout_ms"`
}

// MITMModule stores one module file (.sgmodule/.plugin/.conf) in SQLite.
type MITMModule struct {
	ID        int64   `json:"id"`
	Filename  string  `json:"filename"`
	Position  int     `json:"position"`
	Enabled   bool    `json:"enabled"`
	Content   string  `json:"content"`
	SHA256    string  `json:"sha256"`
	ScriptIDs []int64 `json:"script_ids,omitempty"`
	UpdatedAt string  `json:"updated_at,omitempty"`
}

// MITMScript stores one shared JS script under scripts/<name>.js.
type MITMScript struct {
	ID        int64  `json:"id"`
	Filename  string `json:"filename"`
	Content   string `json:"content"`
	SHA256    string `json:"sha256"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// ComponentOwnership records router-kit vs external ownership.
type ComponentOwnership struct {
	Component   string   `json:"component"`
	Ownership   string   `json:"ownership"` // router-kit | external
	InstalledAt string   `json:"installed_at,omitempty"`
	Source      string   `json:"source,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Package     string   `json:"package,omitempty"`
}

// ManagedAddon records addon enablement and file reference ownership.
type ManagedAddon struct {
	Addon     string `json:"addon"`
	Enabled   bool   `json:"enabled"`
	ConfigRef string `json:"config_ref,omitempty"`
	Ownership string `json:"ownership"` // router-kit | external
}

// CredentialRef stores non-secret filesystem references to keys/passwords/certs.
type CredentialRef struct {
	Key          string `json:"key"`
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	ExpectedMode string `json:"expected_mode"`
}

// MigrationRun records one inspect/prepare/import/verify/activate/recover run.
type MigrationRun struct {
	MigrationID   string `json:"migration_id"`
	SourceVersion string `json:"source_version"`
	InputDigest   string `json:"input_digest"`
	Status        string `json:"status"`
	ReportJSON    string `json:"report_json"`
	IDMapJSON     string `json:"id_map_json"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// ActivationState persists crash/reboot-safe cutover stage metadata.
type ActivationState struct {
	Stage           string            `json:"stage"` // idle | prepared | switching | activated | recovering | failed
	PrevMode        string            `json:"prev_mode,omitempty"`
	PrevRevision    int64             `json:"prev_revision"`
	TargetRevision  int64             `json:"target_revision"`
	BackupDir       string            `json:"backup_dir,omitempty"`
	TimerStates     map[string]string `json:"timer_states,omitempty"`
	StartedAt       string            `json:"started_at,omitempty"`
	UpdatedAt       string            `json:"updated_at,omitempty"`
}

// Snapshot is a consistent, cross-table read-only view of the entire configuration.
type Snapshot struct {
	SchemaVersion      int                              `json:"schema_version"`
	Meta               ConfigMeta                       `json:"meta"`
	Network            NetworkConfig                    `json:"network"`
	DNS                DNSConfig                        `json:"dns"`
	DNSRules           []DNSRule                        `json:"dns_rules"`
	DAE                DAEConfig                        `json:"dae"`
	DAESubscriptions   []DAESubscription                `json:"dae_subscriptions"`
	DAENodes           []DAENode                        `json:"dae_nodes"`
	DAEGroups          []DAEGroup                       `json:"dae_groups"`
	DAERules           []DAERule                        `json:"dae_rules"`
	DAERulesets        []DAERuleset                     `json:"dae_rulesets"`
	DAERulesetEntries  map[int64][]DAERulesetEntry      `json:"dae_ruleset_entries"`
	MITM               MITMConfig                       `json:"mitm"`
	MITMModules        []MITMModule                     `json:"mitm_modules"`
	MITMScripts        []MITMScript                     `json:"mitm_scripts"`
	ComponentOwnership map[string]ComponentOwnership    `json:"component_ownership"`
	ComponentConsumers map[string][]string              `json:"component_consumers"`
	TrackedUnits       []string                         `json:"tracked_units"`
	ManagedAddons      map[string]ManagedAddon          `json:"managed_addons"`
	CredentialRefs     map[string]CredentialRef         `json:"credential_refs"`
	ApplyStates        map[string]ApplyState            `json:"apply_states"`
	Activation         ActivationState                  `json:"activation"`
}

// RuleCursor implements stable keyset pagination over (position, id).
type RuleCursor struct {
	Position int   `json:"position"`
	ID       int64 `json:"id"`
}

// RuleQuery filters and paginates manual DAE rules.
type RuleQuery struct {
	Limit       int         `json:"limit"`
	After       *RuleCursor `json:"after,omitempty"`
	EnabledOnly bool        `json:"enabled_only,omitempty"`
	Kind        string      `json:"kind,omitempty"`
	Outbound    string      `json:"outbound,omitempty"`
	Search      string      `json:"search,omitempty"`
}

// RulePage holds one page of manual DAE rules.
type RulePage struct {
	Items      []DAERule   `json:"items"`
	Total      int         `json:"total"`
	HasMore    bool        `json:"has_more"`
	NextCursor *RuleCursor `json:"next_cursor,omitempty"`
}

// RuleShadowWarning reports a lower-priority rule shadowed by an earlier rule.
type RuleShadowWarning struct {
	EarlierID       int64  `json:"earlier_id"`
	EarlierPosition int    `json:"earlier_position"`
	EarlierKind     string `json:"earlier_kind"`
	EarlierValue    string `json:"earlier_value"`
	ShadowedID      int64  `json:"shadowed_id"`
	ShadowedPos     int    `json:"shadowed_position"`
	ShadowedKind    string `json:"shadowed_kind"`
	ShadowedValue   string `json:"shadowed_value"`
	Reason          string `json:"reason"`
}

// SecretFieldMode distinguishes unchanged, clear, and replace on write/import.
type SecretFieldMode string

const (
	SecretUnchanged SecretFieldMode = "unchanged"
	SecretClear     SecretFieldMode = "clear"
	SecretReplace   SecretFieldMode = "replace"
)

// SecretFieldPatch represents a tri-state update for sensitive URLs/URIs.
type SecretFieldPatch struct {
	Mode  SecretFieldMode `json:"mode"`
	Value string          `json:"value,omitempty"`
}

// RedactedExport is explicitly marked non-restorable so operators never confuse
// redacted JSON exports with full SQLite backups.
type RedactedExport struct {
	Redacted         bool     `json:"redacted"`
	RestorableBackup bool     `json:"restorable_backup"`
	Warning          string   `json:"warning"`
	Snapshot         Snapshot `json:"snapshot"`
}
