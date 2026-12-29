package configdb

type migration struct {
	version     int
	description string
	sql         string
}

var schemaMigrations = []migration{
	{
		version:     1,
		description: "initial normalized configuration, DAE rules/rulesets, MITM, ownership, and migration state schema",
		sql: `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL,
	description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_meta (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	current_revision INTEGER NOT NULL DEFAULT 1,
	active_mode TEXT NOT NULL DEFAULT 'uninitialized'
		CHECK (active_mode IN ('uninitialized', 'legacy', 'sqlite_managed', 'external_dae')),
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_revisions (
	revision INTEGER PRIMARY KEY,
	parent_revision INTEGER NOT NULL DEFAULT 0,
	actor TEXT NOT NULL,
	summary TEXT NOT NULL,
	config_digest TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apply_state (
	component TEXT PRIMARY KEY,
	desired_revision INTEGER NOT NULL,
	applied_revision INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'failed', 'rolled_back')),
	artifact_path TEXT NOT NULL DEFAULT '',
	artifact_digest TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	configured INTEGER NOT NULL DEFAULT 0 CHECK (configured IN (0, 1)),
	link_only INTEGER NOT NULL DEFAULT 0 CHECK (link_only IN (0, 1)),
	wan_interface TEXT NOT NULL DEFAULT '',
	wan_mode TEXT NOT NULL DEFAULT 'dhcp' CHECK (wan_mode IN ('dhcp', 'static', 'pppoe')),
	wan_address_cidr TEXT NOT NULL DEFAULT '',
	wan_gateway TEXT NOT NULL DEFAULT '',
	wan_dns_json TEXT NOT NULL DEFAULT '[]',
	pppoe_username TEXT NOT NULL DEFAULT '',
	pppoe_mtu INTEGER NOT NULL DEFAULT 0 CHECK (pppoe_mtu = 0 OR (pppoe_mtu >= 576 AND pppoe_mtu <= 1492)),
	pppoe_secret_ref TEXT NOT NULL DEFAULT '',
	lan_address_cidr TEXT NOT NULL DEFAULT '',
	lan_dhcp_start TEXT NOT NULL DEFAULT '',
	lan_dhcp_end TEXT NOT NULL DEFAULT '',
	lan_tailscale_management INTEGER NOT NULL DEFAULT 0 CHECK (lan_tailscale_management IN (0, 1)),
	lan_management_json TEXT NOT NULL DEFAULT '[]',
	ipv6_configured INTEGER NOT NULL DEFAULT 0 CHECK (ipv6_configured IN (0, 1)),
	ipv6_enabled INTEGER NOT NULL DEFAULT 0 CHECK (ipv6_enabled IN (0, 1)),
	ipv6_wan_mode TEXT NOT NULL DEFAULT '' CHECK (ipv6_wan_mode IN ('', 'auto', 'static', 'disabled')),
	ipv6_wan_request_pd INTEGER CHECK (ipv6_wan_request_pd IS NULL OR ipv6_wan_request_pd IN (0, 1)),
	ipv6_wan_pd_hint_length INTEGER NOT NULL DEFAULT 0 CHECK (ipv6_wan_pd_hint_length = 0 OR (ipv6_wan_pd_hint_length >= 48 AND ipv6_wan_pd_hint_length <= 64)),
	ipv6_wan_address_cidr TEXT NOT NULL DEFAULT '',
	ipv6_wan_gateway TEXT NOT NULL DEFAULT '',
	ipv6_wan_dns_json TEXT NOT NULL DEFAULT '[]',
	ipv6_lan_mode TEXT NOT NULL DEFAULT '' CHECK (ipv6_lan_mode IN ('', 'slaac', 'disabled')),
	ipv6_lan_static_prefix TEXT NOT NULL DEFAULT '',
	ipv6_lan_ula_enabled INTEGER NOT NULL DEFAULT 0 CHECK (ipv6_lan_ula_enabled IN (0, 1)),
	ipv6_lan_ula_prefix TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS network_interfaces (
	name TEXT PRIMARY KEY,
	role TEXT NOT NULL CHECK (role IN ('wan', 'lan')),
	position INTEGER NOT NULL,
	expected_mac TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS static_routes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	dst_cidr TEXT NOT NULL,
	via_ip TEXT NOT NULL,
	scope TEXT NOT NULL DEFAULT '' CHECK (scope IN ('', 'lan', 'wan'))
);

CREATE TABLE IF NOT EXISTS dhcp_reservations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	mac TEXT NOT NULL,
	ip TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS port_forwards (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'both')),
	external_port INTEGER NOT NULL CHECK (external_port BETWEEN 1 AND 65535),
	internal_ip TEXT NOT NULL,
	internal_port INTEGER NOT NULL DEFAULT 0 CHECK (internal_port BETWEEN 0 AND 65535),
	disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
);

CREATE TABLE IF NOT EXISTS ipv6_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'both')),
	match_mode TEXT NOT NULL DEFAULT '' CHECK (match_mode IN ('', 'suffix', 'address')),
	target TEXT NOT NULL,
	port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
	port_end INTEGER NOT NULL DEFAULT 0 CHECK (port_end BETWEEN 0 AND 65535),
	disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
);

CREATE TABLE IF NOT EXISTS tailscale_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	configured INTEGER NOT NULL DEFAULT 0 CHECK (configured IN (0, 1)),
	enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
	allow_wan_direct INTEGER NOT NULL DEFAULT 0 CHECK (allow_wan_direct IN (0, 1)),
	advertise_lan INTEGER NOT NULL DEFAULT 0 CHECK (advertise_lan IN (0, 1)),
	advertise_routes_json TEXT NOT NULL DEFAULT '[]',
	exit_node INTEGER NOT NULL DEFAULT 0 CHECK (exit_node IN (0, 1))
);

CREATE TABLE IF NOT EXISTS dns_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	bind_addr TEXT NOT NULL DEFAULT 'tcp+udp://127.0.0.1:15353',
	direct_dns TEXT NOT NULL DEFAULT '',
	protected_dns TEXT NOT NULL DEFAULT '',
	direct_domains_json TEXT NOT NULL DEFAULT '[]',
	upstream_json TEXT NOT NULL DEFAULT '[]',
	fallback_upstream TEXT NOT NULL DEFAULT 'cn',
	home_dns_enabled INTEGER NOT NULL DEFAULT 0 CHECK (home_dns_enabled IN (0, 1))
);

CREATE TABLE IF NOT EXISTS dns_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	kind TEXT NOT NULL,
	value TEXT NOT NULL,
	target TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dae_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	mode TEXT NOT NULL DEFAULT 'disabled' CHECK (mode IN ('disabled', 'builtin', 'managed_custom', 'external')),
	custom_path TEXT NOT NULL DEFAULT '',
	lan_interface TEXT NOT NULL DEFAULT '',
	dial_mode TEXT NOT NULL DEFAULT 'domain',
	log_level TEXT NOT NULL DEFAULT 'warn',
	auto_config_kernel_parameter INTEGER NOT NULL DEFAULT 1 CHECK (auto_config_kernel_parameter IN (0, 1)),
	disable_waiting_network INTEGER NOT NULL DEFAULT 1 CHECK (disable_waiting_network IN (0, 1)),
	fallback_outbound TEXT NOT NULL DEFAULT 'direct',
	proxy_direct_json TEXT NOT NULL DEFAULT '[]',
	proxy_ordinary_json TEXT NOT NULL DEFAULT '[]',
	proxy_forced_json TEXT NOT NULL DEFAULT '[]',
	proxy_allow_fallback INTEGER NOT NULL DEFAULT 0 CHECK (proxy_allow_fallback IN (0, 1)),
	node_url_ref TEXT NOT NULL DEFAULT '',
	external_reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS dae_subscriptions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	url TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	position INTEGER NOT NULL,
	updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS dae_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	uri TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	position INTEGER NOT NULL,
	updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS dae_groups (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	policy TEXT NOT NULL DEFAULT 'min_moving_avg',
	extra_filters_json TEXT NOT NULL DEFAULT '[]',
	position INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dae_group_members (
	group_id INTEGER NOT NULL REFERENCES dae_groups(id) ON DELETE CASCADE,
	member_kind TEXT NOT NULL CHECK (member_kind IN ('subscription', 'node')),
	subscription_id INTEGER REFERENCES dae_subscriptions(id) ON DELETE CASCADE,
	node_id INTEGER REFERENCES dae_nodes(id) ON DELETE CASCADE,
	position INTEGER NOT NULL,
	CHECK (
		(member_kind = 'subscription' AND subscription_id IS NOT NULL AND node_id IS NULL)
		OR
		(member_kind = 'node' AND node_id IS NOT NULL AND subscription_id IS NULL)
	)
);

CREATE TABLE IF NOT EXISTS dae_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	kind TEXT NOT NULL,
	value TEXT NOT NULL,
	outbound TEXT NOT NULL,
	outbound_group_id INTEGER REFERENCES dae_groups(id) ON DELETE RESTRICT,
	raw_expr TEXT NOT NULL DEFAULT '',
	options_json TEXT NOT NULL DEFAULT '[]',
	comment TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_dae_rules_ord ON dae_rules(enabled, position, id);
CREATE INDEX IF NOT EXISTS idx_dae_rules_pos ON dae_rules(position, id);

CREATE TABLE IF NOT EXISTS dae_rulesets (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	position INTEGER NOT NULL,
	name TEXT NOT NULL UNIQUE,
	source_url TEXT NOT NULL,
	default_outbound TEXT NOT NULL,
	default_group_id INTEGER REFERENCES dae_groups(id) ON DELETE RESTRICT,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	active_generation INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS dae_ruleset_generations (
	ruleset_id INTEGER NOT NULL REFERENCES dae_rulesets(id) ON DELETE CASCADE,
	generation INTEGER NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('staging', 'active', 'failed', 'archived')),
	source_digest TEXT NOT NULL,
	entry_count INTEGER NOT NULL DEFAULT 0,
	skipped_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	PRIMARY KEY (ruleset_id, generation)
);

CREATE TABLE IF NOT EXISTS dae_ruleset_entries (
	ruleset_id INTEGER NOT NULL,
	generation INTEGER NOT NULL,
	position INTEGER NOT NULL,
	kind TEXT NOT NULL,
	value TEXT NOT NULL,
	outbound_override TEXT NOT NULL DEFAULT '',
	raw_expr TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (ruleset_id, generation, position),
	FOREIGN KEY (ruleset_id, generation) REFERENCES dae_ruleset_generations(ruleset_id, generation) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mitm_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	service_enabled INTEGER NOT NULL DEFAULT 0 CHECK (service_enabled IN (0, 1)),
	dae_https_redirect INTEGER NOT NULL DEFAULT 0 CHECK (dae_https_redirect IN (0, 1)),
	dae_dns_intercept INTEGER NOT NULL DEFAULT 0 CHECK (dae_dns_intercept IN (0, 1)),
	listen TEXT NOT NULL DEFAULT '127.0.0.1:8888',
	inspect_listen TEXT NOT NULL DEFAULT '127.0.0.1:8889',
	capture_enabled INTEGER NOT NULL DEFAULT 0 CHECK (capture_enabled IN (0, 1)),
	ca_dir TEXT NOT NULL DEFAULT '/var/lib/lrk-mitm/ca',
	store_path TEXT NOT NULL DEFAULT '/var/lib/lrk-mitm/persistent_store.json',
	allowed_clients_json TEXT NOT NULL DEFAULT '["127.0.0.1/32"]',
	allowed_domains_json TEXT NOT NULL DEFAULT '[]',
	excluded_domains_json TEXT NOT NULL DEFAULT '[]',
	allow_wildcard_mitm INTEGER NOT NULL DEFAULT 0 CHECK (allow_wildcard_mitm IN (0, 1)),
	max_body_bytes INTEGER NOT NULL DEFAULT 2097152 CHECK (max_body_bytes BETWEEN 65536 AND 33554432),
	js_timeout_ms INTEGER NOT NULL DEFAULT 100 CHECK (js_timeout_ms BETWEEN 10 AND 5000)
);

CREATE TABLE IF NOT EXISTS mitm_modules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	filename TEXT NOT NULL UNIQUE,
	position INTEGER NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	content TEXT NOT NULL,
	sha256 TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mitm_scripts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	filename TEXT NOT NULL UNIQUE,
	content TEXT NOT NULL,
	sha256 TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mitm_module_scripts (
	module_id INTEGER NOT NULL REFERENCES mitm_modules(id) ON DELETE CASCADE,
	script_id INTEGER NOT NULL REFERENCES mitm_scripts(id) ON DELETE RESTRICT,
	PRIMARY KEY (module_id, script_id)
);

CREATE TABLE IF NOT EXISTS component_ownership (
	component TEXT PRIMARY KEY,
	ownership TEXT NOT NULL CHECK (ownership IN ('router-kit', 'external')),
	installed_at TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	paths_json TEXT NOT NULL DEFAULT '[]',
	package TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS component_consumers (
	unit TEXT NOT NULL,
	consumer TEXT NOT NULL,
	PRIMARY KEY (unit, consumer)
);

CREATE TABLE IF NOT EXISTS component_tracked_units (
	unit TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS managed_addons (
	addon TEXT PRIMARY KEY,
	enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
	config_ref TEXT NOT NULL DEFAULT '',
	ownership TEXT NOT NULL DEFAULT 'router-kit' CHECK (ownership IN ('router-kit', 'external'))
);

CREATE TABLE IF NOT EXISTS credential_refs (
	key TEXT PRIMARY KEY,
	path TEXT NOT NULL,
	kind TEXT NOT NULL,
	expected_mode TEXT NOT NULL DEFAULT '0600'
);

CREATE TABLE IF NOT EXISTS migration_runs (
	migration_id TEXT PRIMARY KEY,
	source_version TEXT NOT NULL,
	input_digest TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('inspected', 'prepared', 'imported', 'verified', 'activated', 'recovered', 'failed')),
	report_json TEXT NOT NULL DEFAULT '{}',
	id_map_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activation_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	stage TEXT NOT NULL DEFAULT 'idle' CHECK (stage IN ('idle', 'prepared', 'switching', 'activated', 'recovering', 'failed')),
	prev_mode TEXT NOT NULL DEFAULT '',
	prev_revision INTEGER NOT NULL DEFAULT 0,
	target_revision INTEGER NOT NULL DEFAULT 0,
	backup_dir TEXT NOT NULL DEFAULT '',
	timer_states_json TEXT NOT NULL DEFAULT '{}',
	started_at TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config_snapshots (
	revision INTEGER PRIMARY KEY,
	snapshot_json TEXT NOT NULL,
	created_at TEXT NOT NULL
);
`,
	},
	{
		version:     2,
		description: "add DAE extra global lines, DNS fakeip/fixed_domain_ttl/extra options, and ruleset proto filter",
		sql: `
ALTER TABLE dae_config ADD COLUMN extra_global_lines_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE dns_config ADD COLUMN extra_options_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE dns_config ADD COLUMN fakeip_enabled INTEGER NOT NULL DEFAULT 0 CHECK (fakeip_enabled IN (0, 1));
ALTER TABLE dns_config ADD COLUMN fakeip_inet4_range TEXT NOT NULL DEFAULT '';
ALTER TABLE dns_config ADD COLUMN fakeip_ttl INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dns_config ADD COLUMN fakeip_store TEXT NOT NULL DEFAULT '';
ALTER TABLE dns_config ADD COLUMN fakeip_direct_upstream TEXT NOT NULL DEFAULT '';
ALTER TABLE dns_config ADD COLUMN fixed_domain_ttl_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE dae_rulesets ADD COLUMN proto TEXT NOT NULL DEFAULT '' CHECK (proto IN ('', 'tcp', 'udp'));
`,
	},
	{
		version:     3,
		description: "add dae_groups.extra_options_json for failover/primary/fallback/recovery group directives",
		sql: `
ALTER TABLE dae_groups ADD COLUMN extra_options_json TEXT NOT NULL DEFAULT '[]';
`,
	},
}
