package configdb

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"linux-router-kit/internal/router"
)

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Meta returns the current business revision and active mode.
func (s *Store) Meta(ctx context.Context) (ConfigMeta, error) {
	var m ConfigMeta
	err := s.db.QueryRowContext(ctx, `SELECT current_revision, active_mode, updated_at FROM config_meta WHERE id = 1`).
		Scan(&m.CurrentRevision, &m.ActiveMode, &m.UpdatedAt)
	return m, err
}

// SetActiveMode updates the active_mode column (e.g. during activate/recover).
func (s *Store) SetActiveMode(ctx context.Context, mode string) error {
	if s.readOnly {
		return errors.New("configdb: read-only store")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE config_meta SET active_mode = ?, updated_at = ? WHERE id = 1`, mode, nowRFC3339())
	return err
}

// WithCandidate groups revisioned edits, ruleset staging and ReadSnapshot in
// one transaction. Only use these operations on the scoped store. Do not retain
// it or close the shared pool. A failed apply must abort the entire batch.
func (s *Store) WithCandidate(ctx context.Context, apply func(*Store) error) error {
	if s.readOnly || s.candidate != nil {
		return errors.New("configdb: cannot start candidate transaction")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	scoped := *s
	scoped.candidate = tx
	if err := apply(&scoped); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) writeTransaction(ctx context.Context) (*sql.Tx, error) {
	if s.candidate != nil {
		return s.candidate, nil
	}
	return s.db.BeginTx(ctx, nil)
}

func (s *Store) withWriteTx(ctx context.Context, baseRevision int64, actor, summary string, fn func(tx *sql.Tx) error) (int64, error) {
	if s.readOnly {
		return 0, errors.New("configdb: read-only store")
	}
	if actor == "" {
		actor = "system"
	}
	tx, err := s.writeTransaction(ctx)
	if err != nil {
		return 0, err
	}
	var currentRev int64
	if err := tx.QueryRowContext(ctx, `SELECT current_revision FROM config_meta WHERE id = 1`).Scan(&currentRev); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if baseRevision > 0 && currentRev != baseRevision {
		_ = tx.Rollback()
		return currentRev, &RevisionConflictError{Expected: baseRevision, Actual: currentRev}
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return currentRev, err
	}
	nextRev := currentRev + 1
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET current_revision = ?, updated_at = ? WHERE id = 1`, nextRev, ts); err != nil {
		_ = tx.Rollback()
		return currentRev, err
	}
	digest := sha256Hex(fmt.Sprintf("%d:%s:%s:%s", nextRev, actor, summary, ts))
	if _, err := tx.ExecContext(ctx, `INSERT INTO config_revisions(revision, parent_revision, actor, summary, config_digest, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		nextRev, currentRev, actor, summary, digest, ts); err != nil {
		_ = tx.Rollback()
		return currentRev, err
	}
	if s.candidate == nil {
		if err := tx.Commit(); err != nil {
			return currentRev, err
		}
	}
	return nextRev, nil
}

// SaveNetworkConfig atomically replaces core network, interface order/MACs,
// static routes, DHCP reservations, port forwards, IPv6 rules, and Tailscale intent.
func (s *Store) SaveNetworkConfig(ctx context.Context, baseRevision int64, actor, summary string, cfg NetworkConfig) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, summary, func(tx *sql.Tx) error {
		return saveNetworkConfigTx(ctx, tx, cfg)
	})
}

func saveNetworkConfigTx(ctx context.Context, tx *sql.Tx, cfg NetworkConfig) error {
	r := cfg.Router
	wanMode := r.WAN.Mode
	if wanMode == "" {
		wanMode = "dhcp"
	}
	var pppoeUser string
	var pppoeMTU int
	if r.WAN.PPPoE != nil {
		pppoeUser = r.WAN.PPPoE.Username
		pppoeMTU = int(r.WAN.PPPoE.MTU)
	}
	ipv6Configured := r.IPv6 != nil
	var ipv6Enabled bool
	var ipv6WANMode, ipv6WANAddr, ipv6WANGW, ipv6LANMode, ipv6LANStatic, ipv6LANULA string
	var ipv6PDHint int
	var ipv6ReqPD sql.NullInt64
	var ipv6LANULAEn bool
	var ipv6WANDNS []string
	if r.IPv6 != nil {
		ipv6Enabled = r.IPv6.Enabled
		ipv6WANMode = r.IPv6.WAN.Mode
		if r.IPv6.WAN.RequestPD != nil {
			ipv6ReqPD = sql.NullInt64{Int64: int64(boolToInt(*r.IPv6.WAN.RequestPD)), Valid: true}
		}
		ipv6PDHint = int(r.IPv6.WAN.PDHintLength)
		ipv6WANAddr = r.IPv6.WAN.AddressCIDR
		ipv6WANGW = r.IPv6.WAN.Gateway
		ipv6WANDNS = r.IPv6.WAN.DNS
		ipv6LANMode = r.IPv6.LAN.Mode
		ipv6LANStatic = r.IPv6.LAN.StaticPrefix
		ipv6LANULAEn = r.IPv6.LAN.ULAEnabled
		ipv6LANULA = r.IPv6.LAN.ULAPrefix
	}
	if ipv6WANDNS == nil {
		ipv6WANDNS = []string{}
	}
	wanDNS := r.WAN.DNS
	if wanDNS == nil {
		wanDNS = []string{}
	}
	mgmt := r.LAN.Management
	if mgmt == nil {
		mgmt = []router.Service{}
	}

	_, err := tx.ExecContext(ctx, `UPDATE network_config SET
		configured = 1, link_only = ?, wan_interface = ?, wan_mode = ?,
		wan_address_cidr = ?, wan_gateway = ?, wan_dns_json = ?,
		pppoe_username = ?, pppoe_mtu = ?, pppoe_secret_ref = ?,
		lan_address_cidr = ?, lan_dhcp_start = ?, lan_dhcp_end = ?,
		lan_tailscale_management = ?, lan_management_json = ?,
		ipv6_configured = ?, ipv6_enabled = ?, ipv6_wan_mode = ?,
		ipv6_wan_request_pd = ?, ipv6_wan_pd_hint_length = ?,
		ipv6_wan_address_cidr = ?, ipv6_wan_gateway = ?, ipv6_wan_dns_json = ?,
		ipv6_lan_mode = ?, ipv6_lan_static_prefix = ?,
		ipv6_lan_ula_enabled = ?, ipv6_lan_ula_prefix = ?
		WHERE id = 1`,
		boolToInt(cfg.LinkOnly), r.WAN.Interface, wanMode,
		r.WAN.AddressCIDR, r.WAN.Gateway, mustJSON(wanDNS),
		pppoeUser, pppoeMTU, cfg.PPPoESecretRef,
		r.LAN.AddressCIDR, r.LAN.DHCPStart, r.LAN.DHCPEnd,
		boolToInt(r.LAN.TailscaleManagement), mustJSON(mgmt),
		boolToInt(ipv6Configured), boolToInt(ipv6Enabled), ipv6WANMode,
		ipv6ReqPD, ipv6PDHint,
		ipv6WANAddr, ipv6WANGW, mustJSON(ipv6WANDNS),
		ipv6LANMode, ipv6LANStatic,
		boolToInt(ipv6LANULAEn), ipv6LANULA,
	)
	if err != nil {
		return err
	}

	for _, tbl := range []string{"network_interfaces", "static_routes", "dhcp_reservations", "port_forwards", "ipv6_rules"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
			return err
		}
	}

	seenIface := map[string]bool{}
	if r.WAN.Interface != "" {
		seenIface[r.WAN.Interface] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO network_interfaces(name, role, position, expected_mac) VALUES (?, 'wan', 0, ?)`,
			r.WAN.Interface, r.ExpectedMAC[r.WAN.Interface]); err != nil {
			return err
		}
	}
	for i, name := range r.LAN.Interfaces {
		if name == "" || seenIface[name] {
			continue
		}
		seenIface[name] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO network_interfaces(name, role, position, expected_mac) VALUES (?, 'lan', ?, ?)`,
			name, (i+1)*10, r.ExpectedMAC[name]); err != nil {
			return err
		}
	}

	for i, rt := range r.Routes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO static_routes(position, name, dst_cidr, via_ip, scope) VALUES (?, ?, ?, ?, ?)`,
			(i+1)*10, rt.Name, rt.To, rt.Via, rt.Scope); err != nil {
			return err
		}
	}
	for i, sl := range r.LAN.StaticLeases {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dhcp_reservations(position, mac, ip, name) VALUES (?, ?, ?, ?)`,
			(i+1)*10, sl.MAC, sl.IP, sl.Name); err != nil {
			return err
		}
	}
	for i, pf := range r.PortForwards {
		if _, err := tx.ExecContext(ctx, `INSERT INTO port_forwards(position, name, protocol, external_port, internal_ip, internal_port, disabled) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			(i+1)*10, pf.Name, pf.Protocol, pf.ExternalPort, pf.InternalIP, pf.InternalPort, boolToInt(pf.Disabled)); err != nil {
			return err
		}
	}
	for i, rule := range r.IPv6Rules {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ipv6_rules(position, name, protocol, match_mode, target, port, port_end, disabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			(i+1)*10, rule.Name, rule.Protocol, rule.MatchMode, rule.Target, rule.Port, rule.PortEnd, boolToInt(rule.Disabled)); err != nil {
			return err
		}
	}

	tsConfigured := r.Tailscale != nil
	var tsEnabled, tsWANDirect, tsAdvLAN, tsExit bool
	tsRoutes := []string{}
	if r.Tailscale != nil {
		tsEnabled = r.Tailscale.Enabled
		tsWANDirect = r.Tailscale.AllowWANDirect
		tsAdvLAN = r.Tailscale.AdvertiseLAN
		if r.Tailscale.AdvertiseRoutes != nil {
			tsRoutes = r.Tailscale.AdvertiseRoutes
		}
		tsExit = r.Tailscale.ExitNode
	}
	_, err = tx.ExecContext(ctx, `UPDATE tailscale_config SET configured=?, enabled=?, allow_wan_direct=?, advertise_lan=?, advertise_routes_json=?, exit_node=? WHERE id=1`,
		boolToInt(tsConfigured), boolToInt(tsEnabled), boolToInt(tsWANDirect), boolToInt(tsAdvLAN), mustJSON(tsRoutes), boolToInt(tsExit))
	return err
}

// SaveDNSConfig saves DNS config and ordered DNS rules.
func (s *Store) SaveDNSConfig(ctx context.Context, baseRevision int64, actor string, cfg DNSConfig, rules []DNSRule) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "update dns config", func(tx *sql.Tx) error {
		return saveDNSConfigTx(ctx, tx, cfg, rules)
	})
}

func saveDNSConfigTx(ctx context.Context, tx *sql.Tx, cfg DNSConfig, rules []DNSRule) error {
	if cfg.BindAddr == "" {
		cfg.BindAddr = "tcp+udp://127.0.0.1:15353"
	}
	if cfg.DirectDomains == nil {
		cfg.DirectDomains = []string{}
	}
	if cfg.Upstreams == nil {
		cfg.Upstreams = []DNSUpstream{}
	}
	if cfg.ExtraOptions == nil {
		cfg.ExtraOptions = []string{}
	}
	if cfg.FixedDomainTTL == nil {
		cfg.FixedDomainTTL = map[string]int{}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE dns_config SET
		bind_addr=?, direct_dns=?, protected_dns=?, direct_domains_json=?, upstream_json=?,
		fallback_upstream=?, home_dns_enabled=?, extra_options_json=?,
		fakeip_enabled=?, fakeip_inet4_range=?, fakeip_ttl=?, fakeip_store=?, fakeip_direct_upstream=?,
		fixed_domain_ttl_json=? WHERE id=1`,
		cfg.BindAddr, cfg.DirectDNS, cfg.ProtectedDNS, mustJSON(cfg.DirectDomains), mustJSON(cfg.Upstreams),
		cfg.FallbackUpstream, boolToInt(cfg.HomeDNSEnabled), mustJSON(cfg.ExtraOptions),
		boolToInt(cfg.FakeIPEnabled), cfg.FakeIPInet4Range, cfg.FakeIPTTL, cfg.FakeIPStore, cfg.FakeIPDirectUpstream,
		mustJSON(cfg.FixedDomainTTL)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dns_rules`); err != nil {
		return err
	}
	for i, r := range rules {
		pos := r.Position
		if pos == 0 {
			pos = (i + 1) * 10
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_rules(position, enabled, kind, value, target) VALUES (?, ?, ?, ?, ?)`,
			pos, boolToInt(r.Enabled), r.Kind, r.Value, r.Target); err != nil {
			return err
		}
	}
	return nil
}

// SaveDAEConfig updates singleton DAE settings.
func (s *Store) SaveDAEConfig(ctx context.Context, baseRevision int64, actor string, cfg DAEConfig) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "update dae config", func(tx *sql.Tx) error {
		return saveDAEConfigTx(ctx, tx, cfg)
	})
}

// SaveDAEAndDNSConfig atomically updates DAE global settings, DNS config, and DNS rules.
func (s *Store) SaveDAEAndDNSConfig(ctx context.Context, baseRevision int64, actor string, daeCfg DAEConfig, dnsCfg DNSConfig, dnsRules []DNSRule) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "update dae and dns config", func(tx *sql.Tx) error {
		if err := saveDAEConfigTx(ctx, tx, daeCfg); err != nil {
			return err
		}
		return saveDNSConfigTx(ctx, tx, dnsCfg, dnsRules)
	})
}

func saveDAEConfigTx(ctx context.Context, tx *sql.Tx, cfg DAEConfig) error {
	if cfg.Mode == "" {
		cfg.Mode = "disabled"
	}
	if cfg.DialMode == "" {
		cfg.DialMode = "domain"
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "warn"
	}
	if cfg.FallbackOutbound == "" {
		cfg.FallbackOutbound = "direct"
	}
	if _, err := ValidateOutboundName(cfg.FallbackOutbound); err != nil {
		return err
	}
	if cfg.ExtraGlobalLines == nil {
		cfg.ExtraGlobalLines = []string{}
	}
	if cfg.ProxyDirect == nil {
		cfg.ProxyDirect = []string{}
	}
	if cfg.ProxyOrdinary == nil {
		cfg.ProxyOrdinary = []string{}
	}
	if cfg.ProxyForced == nil {
		cfg.ProxyForced = []string{}
	}
	_, err := tx.ExecContext(ctx, `UPDATE dae_config SET
		mode=?, custom_path=?, lan_interface=?, dial_mode=?, log_level=?,
		auto_config_kernel_parameter=?, disable_waiting_network=?, fallback_outbound=?,
		extra_global_lines_json=?,
		proxy_direct_json=?, proxy_ordinary_json=?, proxy_forced_json=?, proxy_allow_fallback=?,
		node_url_ref=?, external_reason=? WHERE id=1`,
		cfg.Mode, cfg.CustomPath, cfg.LANInterface, cfg.DialMode, cfg.LogLevel,
		boolToInt(cfg.AutoConfigKernelParameter), boolToInt(cfg.DisableWaitingNetwork), cfg.FallbackOutbound,
		mustJSON(cfg.ExtraGlobalLines),
		mustJSON(cfg.ProxyDirect), mustJSON(cfg.ProxyOrdinary), mustJSON(cfg.ProxyForced), boolToInt(cfg.ProxyAllowFallback),
		cfg.NodeURLRef, cfg.ExternalReason)
	return err
}

// UpsertDAESubscription creates or updates a subscription by name.
func (s *Store) UpsertDAESubscription(ctx context.Context, baseRevision int64, actor string, sub DAESubscription) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert dae subscription "+sub.Name, func(tx *sql.Tx) error {
		var e error
		id, e = upsertDAESubscriptionTx(ctx, tx, sub)
		return e
	})
	return id, rev, err
}

func upsertDAESubscriptionTx(ctx context.Context, tx *sql.Tx, sub DAESubscription) (int64, error) {
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `INSERT INTO dae_subscriptions(name, url, enabled, position, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET url=excluded.url, enabled=excluded.enabled, position=excluded.position, updated_at=excluded.updated_at`,
		sub.Name, sub.URL, boolToInt(sub.Enabled), sub.Position, ts); err != nil {
		return 0, err
	}
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM dae_subscriptions WHERE name = ?`, sub.Name).Scan(&id)
	return id, err
}

// DeleteDAESubscription deletes a subscription by name.
func (s *Store) DeleteDAESubscription(ctx context.Context, baseRevision int64, actor, name string) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete dae subscription "+name, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dae_subscriptions WHERE name = ?`, name)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpsertDAENode creates or updates a static DAE node by name.
func (s *Store) UpsertDAENode(ctx context.Context, baseRevision int64, actor string, node DAENode) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert dae node "+node.Name, func(tx *sql.Tx) error {
		var e error
		id, e = upsertDAENodeTx(ctx, tx, node)
		return e
	})
	return id, rev, err
}

func upsertDAENodeTx(ctx context.Context, tx *sql.Tx, node DAENode) (int64, error) {
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `INSERT INTO dae_nodes(name, uri, enabled, position, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET uri=excluded.uri, enabled=excluded.enabled, position=excluded.position, updated_at=excluded.updated_at`,
		node.Name, node.URI, boolToInt(node.Enabled), node.Position, ts); err != nil {
		return 0, err
	}
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM dae_nodes WHERE name = ?`, node.Name).Scan(&id)
	return id, err
}

// DeleteDAENode deletes a static node by name.
func (s *Store) DeleteDAENode(ctx context.Context, baseRevision int64, actor, name string) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete dae node "+name, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dae_nodes WHERE name = ?`, name)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpsertDAEGroup creates or updates a proxy group and its member links.
func (s *Store) UpsertDAEGroup(ctx context.Context, baseRevision int64, actor string, g DAEGroup) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert dae group "+g.Name, func(tx *sql.Tx) error {
		var e error
		id, e = upsertDAEGroupTx(ctx, tx, g)
		return e
	})
	return id, rev, err
}

func upsertDAEGroupTx(ctx context.Context, tx *sql.Tx, g DAEGroup) (int64, error) {
	if _, err := ValidateOutboundName(g.Name); err != nil {
		return 0, err
	}
	if g.Policy == "" {
		g.Policy = "min_moving_avg"
	}
	if g.ExtraFilters == nil {
		g.ExtraFilters = []string{}
	}
	if g.ExtraOptions == nil {
		g.ExtraOptions = []string{}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO dae_groups(name, policy, extra_filters_json, extra_options_json, position)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET policy=excluded.policy, extra_filters_json=excluded.extra_filters_json, extra_options_json=excluded.extra_options_json, position=excluded.position`,
		g.Name, g.Policy, mustJSON(g.ExtraFilters), mustJSON(g.ExtraOptions), g.Position); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM dae_groups WHERE name = ?`, g.Name).Scan(&id); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dae_group_members WHERE group_id = ?`, id); err != nil {
		return 0, err
	}
	for i, m := range g.Members {
		pos := m.Position
		if pos == 0 {
			pos = (i + 1) * 10
		}
		var subID, nodeID sql.NullInt64
		if m.MemberKind == "subscription" {
			subID = sql.NullInt64{Int64: m.SubscriptionID, Valid: true}
		} else {
			nodeID = sql.NullInt64{Int64: m.NodeID, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO dae_group_members(group_id, member_kind, subscription_id, node_id, position) VALUES (?, ?, ?, ?, ?)`,
			id, m.MemberKind, subID, nodeID, pos); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// RenameDAEGroup renames a group by stable ID and keeps all rules and rulesets synchronized.
func (s *Store) RenameDAEGroup(ctx context.Context, baseRevision int64, actor string, groupID int64, newName string) (int64, error) {
	clean, err := ValidateOutboundName(newName)
	if err != nil {
		return 0, err
	}
	return s.withWriteTx(ctx, baseRevision, actor, "rename dae group", func(tx *sql.Tx) error {
		var oldName string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM dae_groups WHERE id = ?`, groupID).Scan(&oldName); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dae_groups SET name = ? WHERE id = ?`, clean, groupID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dae_rules SET outbound = ? WHERE outbound_group_id = ?`, clean, groupID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dae_rulesets SET default_outbound = ? WHERE default_group_id = ?`, clean, groupID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dae_config SET fallback_outbound = ? WHERE id = 1 AND fallback_outbound = ?`, clean, oldName); err != nil {
			return err
		}
		return nil
	})
}

// BulkInsertDAERules inserts rules in a single prepared-statement transaction.
func (s *Store) BulkInsertDAERules(ctx context.Context, baseRevision int64, actor string, rules []DAERule) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, fmt.Sprintf("bulk insert %d dae rules", len(rules)), func(tx *sql.Tx) error {
		return insertDAERulesTx(ctx, tx, rules, false)
	})
}

// ReplaceDAERules replaces all manual DAE rules atomically in one transaction.
func (s *Store) ReplaceDAERules(ctx context.Context, baseRevision int64, actor string, rules []DAERule) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, fmt.Sprintf("replace %d dae rules", len(rules)), func(tx *sql.Tx) error {
		return insertDAERulesTx(ctx, tx, rules, true)
	})
}

// ReplaceDAERulesAndFallback atomically replaces manual DAE rules (or appends
// when replaceAll=false) and optionally updates dae_config.fallback_outbound in
// a single SQLite transaction so partial failure never leaves split state.
func (s *Store) ReplaceDAERulesAndFallback(ctx context.Context, baseRevision int64, actor string, rules []DAERule, replaceAll bool, fallback string) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, fmt.Sprintf("update %d dae rules", len(rules)), func(tx *sql.Tx) error {
		if err := insertDAERulesTx(ctx, tx, rules, replaceAll); err != nil {
			return err
		}
		if fb := strings.TrimSpace(fallback); fb != "" {
			if _, err := ValidateOutboundName(fb); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE dae_config SET fallback_outbound = ? WHERE id = 1`, fb); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpsertDAESourceAndBindGroup atomically upserts a subscription or node and
// ensures the named group (e.g. "proxy") includes it in a single transaction.
func (s *Store) UpsertDAESourceAndBindGroup(ctx context.Context, baseRevision int64, actor, kind, name, rawURL string, enabled bool, position int, groupName string) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert dae "+kind+" "+name, func(tx *sql.Tx) error {
		var e error
		if kind == "subscription" {
			id, e = upsertDAESubscriptionTx(ctx, tx, DAESubscription{Name: name, URL: rawURL, Enabled: enabled, Position: position})
		} else {
			id, e = upsertDAENodeTx(ctx, tx, DAENode{Name: name, URI: rawURL, Enabled: enabled, Position: position})
		}
		if e != nil {
			return e
		}
		if groupName == "" {
			return nil
		}
		var gid int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM dae_groups WHERE name = ?`, groupName).Scan(&gid)
		if errors.Is(err, sql.ErrNoRows) {
			gid, e = upsertDAEGroupTx(ctx, tx, DAEGroup{Name: groupName, Policy: "min_moving_avg", Position: 10})
			if e != nil {
				return e
			}
		} else if err != nil {
			return err
		}
		var exists int
		if kind == "subscription" {
			_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dae_group_members WHERE group_id = ? AND member_kind = 'subscription' AND subscription_id = ?`, gid, id).Scan(&exists)
		} else {
			_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dae_group_members WHERE group_id = ? AND member_kind = 'node' AND node_id = ?`, gid, id).Scan(&exists)
		}
		if exists == 0 {
			var maxPos sql.NullInt64
			_ = tx.QueryRowContext(ctx, `SELECT MAX(position) FROM dae_group_members WHERE group_id = ?`, gid).Scan(&maxPos)
			nextPos := int(maxPos.Int64) + 10
			var subID, nodeID sql.NullInt64
			if kind == "subscription" {
				subID = sql.NullInt64{Int64: id, Valid: true}
			} else {
				nodeID = sql.NullInt64{Int64: id, Valid: true}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO dae_group_members(group_id, member_kind, subscription_id, node_id, position) VALUES (?, ?, ?, ?, ?)`,
				gid, kind, subID, nodeID, nextPos); err != nil {
				return err
			}
		}
		return nil
	})
	return id, rev, err
}

func insertDAERulesTx(ctx context.Context, tx *sql.Tx, rules []DAERule, replace bool) error {
	if replace {
		if _, err := tx.ExecContext(ctx, `DELETE FROM dae_rules`); err != nil {
			return err
		}
	}
	groupByName := map[string]int64{}
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM dae_groups`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return err
		}
		groupByName[name] = id
	}
	rows.Close()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO dae_rules(position, enabled, kind, value, outbound, outbound_group_id, raw_expr, options_json, comment) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for i, r := range rules {
		if err := ValidateRuleKind(r.Kind); err != nil {
			return err
		}
		out, err := ValidateOutboundName(r.Outbound)
		if err != nil {
			return err
		}
		pos := r.Position
		if pos == 0 {
			pos = (i + 1) * 10
		}
		var grpID sql.NullInt64
		if r.OutboundGroupID > 0 {
			grpID = sql.NullInt64{Int64: r.OutboundGroupID, Valid: true}
		} else if id, ok := groupByName[out]; ok {
			grpID = sql.NullInt64{Int64: id, Valid: true}
		}
		opts := r.Options
		if opts == nil {
			opts = []string{}
		}
		if _, err := stmt.ExecContext(ctx, pos, boolToInt(r.Enabled), r.Kind, r.Value, out, grpID, r.RawExpr, mustJSON(opts), r.Comment); err != nil {
			return err
		}
	}
	return nil
}

// ReorderDAERules sets explicit positions for the given rule IDs in order.
func (s *Store) ReorderDAERules(ctx context.Context, baseRevision int64, actor string, orderedIDs []int64) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "reorder dae rules", func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE dae_rules SET position = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for i, id := range orderedIDs {
			res, err := stmt.ExecContext(ctx, (i+1)*10, id)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return fmt.Errorf("%w: rule id %d", ErrNotFound, id)
			}
		}
		return nil
	})
}

// ListDAERulesPage returns cursor-paginated manual DAE rules ordered by (position, id).
func (s *Store) ListDAERulesPage(ctx context.Context, q RuleQuery) (RulePage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	var where []string
	var args []any
	if q.EnabledOnly {
		where = append(where, "enabled = 1")
	}
	if q.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, q.Kind)
	}
	if q.Outbound != "" {
		where = append(where, "outbound = ?")
		args = append(args, q.Outbound)
	}
	if q.Search != "" {
		where = append(where, "(value LIKE ? OR raw_expr LIKE ? OR comment LIKE ?)")
		pat := "%" + q.Search + "%"
		args = append(args, pat, pat, pat)
	}

	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	countSQL := `SELECT COUNT(*) FROM dae_rules` + whereSQL
	if err := s.db.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return RulePage{}, err
	}

	pageWhere := append([]string{}, where...)
	pageArgs := append([]any{}, args...)
	if q.After != nil {
		pageWhere = append(pageWhere, "(position > ? OR (position = ? AND id > ?))")
		pageArgs = append(pageArgs, q.After.Position, q.After.Position, q.After.ID)
	}
	pageWhereSQL := ""
	if len(pageWhere) > 0 {
		pageWhereSQL = " WHERE " + strings.Join(pageWhere, " AND ")
	}
	pageArgs = append(pageArgs, limit+1)

	query := `SELECT id, position, enabled, kind, value, outbound, COALESCE(outbound_group_id, 0), raw_expr, options_json, comment
		FROM dae_rules` + pageWhereSQL + ` ORDER BY position, id LIMIT ?`

	rows, err := s.db.QueryContext(ctx, query, pageArgs...)
	if err != nil {
		return RulePage{}, err
	}
	defer rows.Close()

	items := make([]DAERule, 0, limit)
	for rows.Next() {
		var r DAERule
		var en int
		var optsJSON string
		if err := rows.Scan(&r.ID, &r.Position, &en, &r.Kind, &r.Value, &r.Outbound, &r.OutboundGroupID, &r.RawExpr, &optsJSON, &r.Comment); err != nil {
			return RulePage{}, err
		}
		r.Enabled = intToBool(en)
		r.Options, _ = parseJSONStringSlice(optsJSON)
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return RulePage{}, err
	}
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	var nextCursor *RuleCursor
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = &RuleCursor{Position: last.Position, ID: last.ID}
	}
	return RulePage{Items: items, Total: total, HasMore: hasMore, NextCursor: nextCursor}, nil
}

// StreamActiveDAERules streams enabled manual rules in canonical (position, id) order
// using idx_dae_rules_ord with zero temp B-tree sorting.
func (s *Store) StreamActiveDAERules(ctx context.Context, fn func(DAERule) error) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, position, kind, value, outbound, COALESCE(outbound_group_id, 0), raw_expr
		FROM dae_rules WHERE enabled = 1 ORDER BY position, id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r DAERule
		r.Enabled = true
		if err := rows.Scan(&r.ID, &r.Position, &r.Kind, &r.Value, &r.Outbound, &r.OutboundGroupID, &r.RawExpr); err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// UpsertDAERuleset creates or updates a ruleset definition.
func (s *Store) UpsertDAERuleset(ctx context.Context, baseRevision int64, actor string, rs DAERuleset) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert dae ruleset "+rs.Name, func(tx *sql.Tx) error {
		var e error
		id, e = upsertDAERulesetTx(ctx, tx, rs)
		return e
	})
	return id, rev, err
}

func upsertDAERulesetTx(ctx context.Context, tx *sql.Tx, rs DAERuleset) (int64, error) {
	out, err := ValidateOutboundName(rs.DefaultOutbound)
	if err != nil {
		return 0, err
	}
	proto := strings.ToLower(strings.TrimSpace(rs.Proto))
	if proto != "" && proto != "tcp" && proto != "udp" {
		return 0, fmt.Errorf("invalid ruleset proto %q (allowed: '', 'tcp', 'udp')", rs.Proto)
	}
	var grpID sql.NullInt64
	if rs.DefaultGroupID > 0 {
		grpID = sql.NullInt64{Int64: rs.DefaultGroupID, Valid: true}
	} else {
		var foundID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM dae_groups WHERE name = ?`, out).Scan(&foundID); err == nil {
			grpID = sql.NullInt64{Int64: foundID, Valid: true}
		}
	}
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `INSERT INTO dae_rulesets(position, name, source_url, default_outbound, default_group_id, proto, enabled, active_generation, last_error, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET position=excluded.position, source_url=excluded.source_url, default_outbound=excluded.default_outbound, default_group_id=excluded.default_group_id, proto=excluded.proto, enabled=excluded.enabled, last_error=excluded.last_error, updated_at=excluded.updated_at`,
		rs.Position, rs.Name, rs.SourceURL, out, grpID, proto, boolToInt(rs.Enabled), rs.ActiveGeneration, rs.LastError, ts); err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM dae_rulesets WHERE name = ?`, rs.Name).Scan(&id)
	return id, err
}

// DeleteDAEGroup deletes a proxy group by name if not referenced as fallback or by rules/rulesets.
func (s *Store) DeleteDAEGroup(ctx context.Context, baseRevision int64, actor, name string) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete dae group "+name, func(tx *sql.Tx) error {
		var fb string
		if err := tx.QueryRowContext(ctx, `SELECT fallback_outbound FROM dae_config WHERE id = 1`).Scan(&fb); err == nil && fb == name {
			return fmt.Errorf("group %q is currently used as fallback_outbound", name)
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM dae_groups WHERE name = ?`, name)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteDAERuleset deletes a ruleset (and its generations/entries via CASCADE) by name.
func (s *Store) DeleteDAERuleset(ctx context.Context, baseRevision int64, actor, name string) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete dae ruleset "+name, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dae_rulesets WHERE name = ?`, name)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpsertDAERule inserts (ID==0) or updates (ID>0) a single manual DAE rule.
func (s *Store) UpsertDAERule(ctx context.Context, baseRevision int64, actor string, r DAERule) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert dae rule", func(tx *sql.Tx) error {
		if err := ValidateRuleKind(r.Kind); err != nil {
			return err
		}
		out, err := ValidateOutboundName(r.Outbound)
		if err != nil {
			return err
		}
		var grpID sql.NullInt64
		if r.OutboundGroupID > 0 {
			grpID = sql.NullInt64{Int64: r.OutboundGroupID, Valid: true}
		} else {
			var found int64
			if err := tx.QueryRowContext(ctx, `SELECT id FROM dae_groups WHERE name = ?`, out).Scan(&found); err == nil {
				grpID = sql.NullInt64{Int64: found, Valid: true}
			}
		}
		opts := r.Options
		if opts == nil {
			opts = []string{}
		}
		pos := r.Position
		if pos == 0 {
			var maxPos sql.NullInt64
			_ = tx.QueryRowContext(ctx, `SELECT MAX(position) FROM dae_rules`).Scan(&maxPos)
			pos = int(maxPos.Int64) + 10
		}
		if r.ID > 0 {
			res, err := tx.ExecContext(ctx, `UPDATE dae_rules SET position=?, enabled=?, kind=?, value=?, outbound=?, outbound_group_id=?, raw_expr=?, options_json=?, comment=? WHERE id=?`,
				pos, boolToInt(r.Enabled), r.Kind, r.Value, out, grpID, r.RawExpr, mustJSON(opts), r.Comment, r.ID)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return ErrNotFound
			}
			id = r.ID
			return nil
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO dae_rules(position, enabled, kind, value, outbound, outbound_group_id, raw_expr, options_json, comment) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			pos, boolToInt(r.Enabled), r.Kind, r.Value, out, grpID, r.RawExpr, mustJSON(opts), r.Comment)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, rev, err
}

// DeleteDAERule deletes a single manual DAE rule by ID.
func (s *Store) DeleteDAERule(ctx context.Context, baseRevision int64, actor string, id int64) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete dae rule", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dae_rules WHERE id = ?`, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// StageRulesetGeneration writes a candidate generation and its expanded entries
// without altering the currently active generation.
func (s *Store) StageRulesetGeneration(ctx context.Context, rulesetID int64, sourceDigest string, entries []DAERulesetEntry, skippedCount int) (int64, error) {
	if s.readOnly {
		return 0, errors.New("configdb: read-only store")
	}
	tx, err := s.writeTransaction(ctx)
	if err != nil {
		return 0, err
	}
	var maxGen sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(generation) FROM dae_ruleset_generations WHERE ruleset_id = ?`, rulesetID).Scan(&maxGen); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	nextGen := maxGen.Int64 + 1
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `INSERT INTO dae_ruleset_generations(ruleset_id, generation, status, source_digest, entry_count, skipped_count, created_at) VALUES (?, ?, 'staging', ?, ?, ?, ?)`,
		rulesetID, nextGen, sourceDigest, len(entries), skippedCount, ts); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO dae_ruleset_entries(ruleset_id, generation, position, kind, value, outbound_override, raw_expr) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	defer stmt.Close()
	for i, e := range entries {
		if err := ValidateRuleKind(e.Kind); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		pos := e.Position
		if pos == 0 {
			pos = (i + 1) * 10
		}
		if _, err := stmt.ExecContext(ctx, rulesetID, nextGen, pos, e.Kind, e.Value, e.OutboundOverride, e.RawExpr); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	}
	if s.candidate == nil {
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	return nextGen, nil
}

// ActivateRulesetGeneration promotes a staged generation only if it has >0 valid
// entries; otherwise it marks the candidate failed and preserves the previous generation.
func (s *Store) ActivateRulesetGeneration(ctx context.Context, baseRevision int64, actor string, rulesetID, generation int64) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, fmt.Sprintf("activate ruleset %d gen %d", rulesetID, generation), func(tx *sql.Tx) error {
		var entryCount int
		if err := tx.QueryRowContext(ctx, `SELECT entry_count FROM dae_ruleset_generations WHERE ruleset_id = ? AND generation = ?`, rulesetID, generation).Scan(&entryCount); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if entryCount <= 0 {
			return fmt.Errorf("refusing to activate empty ruleset generation %d for ruleset %d", generation, rulesetID)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dae_ruleset_generations SET status = 'archived' WHERE ruleset_id = ? AND status = 'active'`, rulesetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dae_ruleset_generations SET status = 'active' WHERE ruleset_id = ? AND generation = ?`, rulesetID, generation); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE dae_rulesets SET active_generation = ?, last_error = '', updated_at = ? WHERE id = ?`, generation, nowRFC3339(), rulesetID)
		return err
	})
}

// SaveMITMConfig updates standalone MITM settings and independent DAE linkage flags.
func (s *Store) SaveMITMConfig(ctx context.Context, baseRevision int64, actor string, cfg MITMConfig) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "update mitm config", func(tx *sql.Tx) error {
		return saveMITMConfigTx(ctx, tx, cfg)
	})
}

func saveMITMConfigTx(ctx context.Context, tx *sql.Tx, cfg MITMConfig) error {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8888"
	}
	if cfg.InspectListen == "" {
		cfg.InspectListen = "127.0.0.1:8889"
	}
	if cfg.CADir == "" {
		cfg.CADir = "/var/lib/lrk-mitm/ca"
	}
	if cfg.StorePath == "" {
		cfg.StorePath = "/var/lib/lrk-mitm/persistent_store.json"
	}
	if len(cfg.AllowedClients) == 0 {
		cfg.AllowedClients = []string{"127.0.0.1/32"}
	}
	if cfg.AllowedDomains == nil {
		cfg.AllowedDomains = []string{}
	}
	if cfg.ExcludedDomains == nil {
		cfg.ExcludedDomains = []string{}
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = 2 * 1024 * 1024
	}
	if cfg.JSTimeoutMS == 0 {
		cfg.JSTimeoutMS = 100
	}
	_, err := tx.ExecContext(ctx, `UPDATE mitm_config SET
		service_enabled=?, dae_https_redirect=?, dae_dns_intercept=?,
		listen=?, inspect_listen=?, capture_enabled=?, ca_dir=?, store_path=?,
		allowed_clients_json=?, allowed_domains_json=?, excluded_domains_json=?,
		allow_wildcard_mitm=?, max_body_bytes=?, js_timeout_ms=? WHERE id=1`,
		boolToInt(cfg.ServiceEnabled), boolToInt(cfg.DAEHTTPSRedirect), boolToInt(cfg.DAEDNSIntercept),
		cfg.Listen, cfg.InspectListen, boolToInt(cfg.CaptureEnabled), cfg.CADir, cfg.StorePath,
		mustJSON(cfg.AllowedClients), mustJSON(cfg.AllowedDomains), mustJSON(cfg.ExcludedDomains),
		boolToInt(cfg.AllowWildcardMITM), cfg.MaxBodyBytes, cfg.JSTimeoutMS)
	return err
}

// UpsertMITMScript inserts or updates a shared JS script file.
func (s *Store) UpsertMITMScript(ctx context.Context, baseRevision int64, actor string, sc MITMScript) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert mitm script "+sc.Filename, func(tx *sql.Tx) error {
		var e error
		id, e = upsertMITMScriptTx(ctx, tx, sc)
		return e
	})
	return id, rev, err
}

func upsertMITMScriptTx(ctx context.Context, tx *sql.Tx, sc MITMScript) (int64, error) {
	sum := sha256Hex(sc.Content)
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `INSERT INTO mitm_scripts(filename, content, sha256, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(filename) DO UPDATE SET content=excluded.content, sha256=excluded.sha256, updated_at=excluded.updated_at`,
		sc.Filename, sc.Content, sum, ts); err != nil {
		return 0, err
	}
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM mitm_scripts WHERE filename = ?`, sc.Filename).Scan(&id)
	return id, err
}

// DeleteMITMScript deletes a script only if no MITM module references it (enforced by FK RESTRICT).
func (s *Store) DeleteMITMScript(ctx context.Context, baseRevision int64, actor, filename string) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete mitm script "+filename, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM mitm_scripts WHERE filename = ?`, filename)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpsertMITMModule inserts or updates a MITM module and its script dependencies.
func (s *Store) UpsertMITMModule(ctx context.Context, baseRevision int64, actor string, m MITMModule, scriptIDs []int64) (int64, int64, error) {
	var id int64
	rev, err := s.withWriteTx(ctx, baseRevision, actor, "upsert mitm module "+m.Filename, func(tx *sql.Tx) error {
		var e error
		id, e = upsertMITMModuleTx(ctx, tx, m, scriptIDs)
		return e
	})
	return id, rev, err
}

func upsertMITMModuleTx(ctx context.Context, tx *sql.Tx, m MITMModule, scriptIDs []int64) (int64, error) {
	sum := sha256Hex(m.Content)
	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `INSERT INTO mitm_modules(filename, position, enabled, content, sha256, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(filename) DO UPDATE SET position=excluded.position, enabled=excluded.enabled, content=excluded.content, sha256=excluded.sha256, updated_at=excluded.updated_at`,
		m.Filename, m.Position, boolToInt(m.Enabled), m.Content, sum, ts); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM mitm_modules WHERE filename = ?`, m.Filename).Scan(&id); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mitm_module_scripts WHERE module_id = ?`, id); err != nil {
		return 0, err
	}
	for _, sid := range scriptIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO mitm_module_scripts(module_id, script_id) VALUES (?, ?)`, id, sid); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// DeleteMITMModule deletes a MITM module by ID.
func (s *Store) DeleteMITMModule(ctx context.Context, baseRevision int64, actor string, id int64) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "delete mitm module", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM mitm_modules WHERE id = ?`, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SaveApplyState records per-component runtime apply progress without bumping user config revision.
func (s *Store) SaveApplyState(ctx context.Context, st ApplyState) (ApplyState, error) {
	if s.readOnly {
		return ApplyState{}, errors.New("configdb: read-only store")
	}
	st.UpdatedAt = nowRFC3339()
	_, err := s.db.ExecContext(ctx, `INSERT INTO apply_state(component, desired_revision, applied_revision, status, artifact_path, artifact_digest, last_error, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(component) DO UPDATE SET
			desired_revision=excluded.desired_revision,
			applied_revision=excluded.applied_revision,
			status=excluded.status,
			artifact_path=excluded.artifact_path,
			artifact_digest=excluded.artifact_digest,
			last_error=excluded.last_error,
			updated_at=excluded.updated_at`,
		st.Component, st.DesiredRevision, st.AppliedRevision, st.Status, st.ArtifactPath, st.ArtifactDigest, st.LastError, st.UpdatedAt)
	return st, err
}

// SaveComponentState persists component ownership, consumers, tracked units, addons, and credential refs.
func (s *Store) SaveComponentState(ctx context.Context, baseRevision int64, actor string, ownership map[string]ComponentOwnership, consumers map[string][]string, trackedUnits []string, addons map[string]ManagedAddon, credRefs map[string]CredentialRef) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "update component ownership and consumers", func(tx *sql.Tx) error {
		return saveComponentStateTx(ctx, tx, ownership, consumers, trackedUnits, addons, credRefs)
	})
}

func saveComponentStateTx(ctx context.Context, tx *sql.Tx, ownership map[string]ComponentOwnership, consumers map[string][]string, trackedUnits []string, addons map[string]ManagedAddon, credRefs map[string]CredentialRef) error {
	for _, tbl := range []string{"component_ownership", "component_consumers", "component_tracked_units", "managed_addons", "credential_refs"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
			return err
		}
	}
	for comp, o := range ownership {
		if o.Component == "" {
			o.Component = comp
		}
		if o.Paths == nil {
			o.Paths = []string{}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO component_ownership(component, ownership, installed_at, source, paths_json, package) VALUES (?, ?, ?, ?, ?, ?)`,
			o.Component, o.Ownership, o.InstalledAt, o.Source, mustJSON(o.Paths), o.Package); err != nil {
			return err
		}
	}
	trackedSet := map[string]bool{}
	for _, u := range trackedUnits {
		trackedSet[u] = true
	}
	for unit, list := range consumers {
		trackedSet[unit] = true
		for _, c := range list {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO component_consumers(unit, consumer) VALUES (?, ?)`, unit, c); err != nil {
				return err
			}
		}
	}
	for unit := range trackedSet {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO component_tracked_units(unit) VALUES (?)`, unit); err != nil {
			return err
		}
	}
	for name, a := range addons {
		if a.Addon == "" {
			a.Addon = name
		}
		if a.Ownership == "" {
			a.Ownership = "router-kit"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO managed_addons(addon, enabled, config_ref, ownership) VALUES (?, ?, ?, ?)`,
			a.Addon, boolToInt(a.Enabled), a.ConfigRef, a.Ownership); err != nil {
			return err
		}
	}
	for key, ref := range credRefs {
		if ref.Key == "" {
			ref.Key = key
		}
		if ref.ExpectedMode == "" {
			ref.ExpectedMode = "0600"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO credential_refs(key, path, kind, expected_mode) VALUES (?, ?, ?, ?)`,
			ref.Key, ref.Path, ref.Kind, ref.ExpectedMode); err != nil {
			return err
		}
	}
	return nil
}

// SaveActivationState persists the cutover stage for crash/reboot recovery.
func (s *Store) SaveActivationState(ctx context.Context, st ActivationState) error {
	if s.readOnly {
		return errors.New("configdb: read-only store")
	}
	if st.TimerStates == nil {
		st.TimerStates = map[string]string{}
	}
	st.UpdatedAt = nowRFC3339()
	if st.StartedAt == "" {
		st.StartedAt = st.UpdatedAt
	}
	_, err := s.db.ExecContext(ctx, `UPDATE activation_state SET stage=?, prev_mode=?, prev_revision=?, target_revision=?, backup_dir=?, timer_states_json=?, started_at=?, updated_at=? WHERE id=1`,
		st.Stage, st.PrevMode, st.PrevRevision, st.TargetRevision, st.BackupDir, mustJSON(st.TimerStates), st.StartedAt, st.UpdatedAt)
	return err
}

// SaveMigrationRun upserts one migration audit entry.
func (s *Store) SaveMigrationRun(ctx context.Context, run MigrationRun) error {
	if s.readOnly {
		return errors.New("configdb: read-only store")
	}
	ts := nowRFC3339()
	if run.CreatedAt == "" {
		run.CreatedAt = ts
	}
	run.UpdatedAt = ts
	if run.ReportJSON == "" {
		run.ReportJSON = "{}"
	}
	if run.IDMapJSON == "" {
		run.IDMapJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO migration_runs(migration_id, source_version, input_digest, status, report_json, id_map_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(migration_id) DO UPDATE SET status=excluded.status, report_json=excluded.report_json, id_map_json=excluded.id_map_json, updated_at=excluded.updated_at`,
		run.MigrationID, run.SourceVersion, run.InputDigest, run.Status, run.ReportJSON, run.IDMapJSON, run.CreatedAt, run.UpdatedAt)
	return err
}

// SaveRevisionSnapshot stores a full serialized snapshot for rollback/power-loss recovery.
func (s *Store) SaveRevisionSnapshot(ctx context.Context, snap Snapshot) error {
	if s.readOnly {
		return errors.New("configdb: read-only store")
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO config_snapshots(revision, snapshot_json, created_at) VALUES (?, ?, ?)`,
		snap.Meta.CurrentRevision, string(b), nowRFC3339())
	return err
}

// LoadRevisionSnapshot retrieves a previously persisted snapshot by revision.
func (s *Store) LoadRevisionSnapshot(ctx context.Context, revision int64) (Snapshot, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT snapshot_json FROM config_snapshots WHERE revision = ?`, revision).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrNotFound
	}
	if err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// ApplyFullSnapshot writes a full normalized Snapshot in one atomic transaction
// (used by migration import and rollback recovery).
func (s *Store) ApplyFullSnapshot(ctx context.Context, baseRevision int64, actor, summary string, snap Snapshot) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, summary, func(tx *sql.Tx) error {
		if snap.Network.Configured {
			if err := saveNetworkConfigTx(ctx, tx, snap.Network); err != nil {
				return err
			}
		}
		if err := saveDNSConfigTx(ctx, tx, snap.DNS, snap.DNSRules); err != nil {
			return err
		}
		if err := saveDAEConfigTx(ctx, tx, snap.DAE); err != nil {
			return err
		}
		// Clear DAE child tables in FK-safe order.
		for _, tbl := range []string{"dae_ruleset_entries", "dae_ruleset_generations", "dae_rulesets", "dae_rules", "dae_group_members", "dae_groups", "dae_subscriptions", "dae_nodes"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
				return err
			}
		}
		subIDMap := map[int64]int64{}
		subNameMap := map[string]int64{}
		for _, sub := range snap.DAESubscriptions {
			newID, err := upsertDAESubscriptionTx(ctx, tx, sub)
			if err != nil {
				return err
			}
			subIDMap[sub.ID] = newID
			subNameMap[sub.Name] = newID
		}
		nodeIDMap := map[int64]int64{}
		nodeNameMap := map[string]int64{}
		for _, node := range snap.DAENodes {
			newID, err := upsertDAENodeTx(ctx, tx, node)
			if err != nil {
				return err
			}
			nodeIDMap[node.ID] = newID
			nodeNameMap[node.Name] = newID
		}
		grpIDMap := map[int64]int64{}
		for _, g := range snap.DAEGroups {
			remapped := g
			remapped.Members = make([]DAEGroupMember, 0, len(g.Members))
			for _, m := range g.Members {
				mm := m
				if mm.MemberKind == "subscription" {
					if mapped, ok := subIDMap[mm.SubscriptionID]; ok {
						mm.SubscriptionID = mapped
					}
				} else if mm.MemberKind == "node" {
					if mapped, ok := nodeIDMap[mm.NodeID]; ok {
						mm.NodeID = mapped
					}
				}
				remapped.Members = append(remapped.Members, mm)
			}
			newID, err := upsertDAEGroupTx(ctx, tx, remapped)
			if err != nil {
				return err
			}
			grpIDMap[g.ID] = newID
		}
		remappedRules := make([]DAERule, len(snap.DAERules))
		for i, r := range snap.DAERules {
			if r.OutboundGroupID > 0 {
				if mapped, ok := grpIDMap[r.OutboundGroupID]; ok {
					r.OutboundGroupID = mapped
				} else {
					r.OutboundGroupID = 0
				}
			}
			remappedRules[i] = r
		}
		if err := insertDAERulesTx(ctx, tx, remappedRules, true); err != nil {
			return err
		}
		for _, rs := range snap.DAERulesets {
			origID := rs.ID
			if rs.DefaultGroupID > 0 {
				if mapped, ok := grpIDMap[rs.DefaultGroupID]; ok {
					rs.DefaultGroupID = mapped
				} else {
					rs.DefaultGroupID = 0
				}
			}
			newID, err := upsertDAERulesetTx(ctx, tx, rs)
			if err != nil {
				return err
			}
			entries := snap.DAERulesetEntries[origID]
			if len(entries) > 0 && rs.ActiveGeneration > 0 {
				ts := nowRFC3339()
				if _, err := tx.ExecContext(ctx, `INSERT INTO dae_ruleset_generations(ruleset_id, generation, status, source_digest, entry_count, skipped_count, created_at) VALUES (?, ?, 'active', ?, ?, 0, ?)`,
					newID, rs.ActiveGeneration, sha256Hex(mustJSON(entries)), len(entries), ts); err != nil {
					return err
				}
				for i, e := range entries {
					pos := e.Position
					if pos == 0 {
						pos = (i + 1) * 10
					}
					if _, err := tx.ExecContext(ctx, `INSERT INTO dae_ruleset_entries(ruleset_id, generation, position, kind, value, outbound_override, raw_expr) VALUES (?, ?, ?, ?, ?, ?, ?)`,
						newID, rs.ActiveGeneration, pos, e.Kind, e.Value, e.OutboundOverride, e.RawExpr); err != nil {
						return err
					}
				}
			}
		}

		// MITM
		if err := saveMITMConfigTx(ctx, tx, snap.MITM); err != nil {
			return err
		}
		for _, tbl := range []string{"mitm_module_scripts", "mitm_modules", "mitm_scripts"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
				return err
			}
		}
		scriptIDMap := map[int64]int64{}
		for _, sc := range snap.MITMScripts {
			newID, err := upsertMITMScriptTx(ctx, tx, sc)
			if err != nil {
				return err
			}
			scriptIDMap[sc.ID] = newID
		}
		for _, mod := range snap.MITMModules {
			var sids []int64
			for _, oldSID := range mod.ScriptIDs {
				if mapped, ok := scriptIDMap[oldSID]; ok {
					sids = append(sids, mapped)
				}
			}
			if _, err := upsertMITMModuleTx(ctx, tx, mod, sids); err != nil {
				return err
			}
		}
		if err := saveComponentStateTx(ctx, tx, snap.ComponentOwnership, snap.ComponentConsumers, snap.TrackedUnits, snap.ManagedAddons, snap.CredentialRefs); err != nil {
			return err
		}
		_ = subNameMap
		_ = nodeNameMap
		return nil
	})
}

// ReadSnapshot loads a cross-table consistent read-only Snapshot in a single transaction.
func (s *Store) ReadSnapshot(ctx context.Context) (Snapshot, error) {
	if s.candidate != nil {
		return s.readSnapshot(ctx, s.candidate)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	return s.readSnapshot(ctx, tx)
}
func (s *Store) readSnapshot(ctx context.Context, tx *sql.Tx) (Snapshot, error) {
	snap := Snapshot{
		SchemaVersion:      CurrentSchemaVersion,
		DAERulesetEntries:  map[int64][]DAERulesetEntry{},
		ComponentOwnership: map[string]ComponentOwnership{},
		ComponentConsumers: map[string][]string{},
		TrackedUnits:       []string{},
		ManagedAddons:      map[string]ManagedAddon{},
		CredentialRefs:     map[string]CredentialRef{},
		ApplyStates:        map[string]ApplyState{},
	}

	if err := tx.QueryRowContext(ctx, `SELECT current_revision, active_mode, updated_at FROM config_meta WHERE id = 1`).
		Scan(&snap.Meta.CurrentRevision, &snap.Meta.ActiveMode, &snap.Meta.UpdatedAt); err != nil {
		return Snapshot{}, err
	}

	// Network config
	var cfgInt, linkOnlyInt, tsMgmtInt, v6CfgInt, v6EnInt, v6ULAInt int
	var wanDNSJSON, lanMgmtJSON, v6WANDNSJSON string
	var pppoeUser string
	var pppoeMTU int
	var v6ReqPD sql.NullInt64
	var v6WANMode, v6WANAddr, v6WANGW, v6LANMode, v6LANStatic, v6LANULA string
	var v6PDHint int
	if err := tx.QueryRowContext(ctx, `SELECT configured, link_only, wan_interface, wan_mode,
		wan_address_cidr, wan_gateway, wan_dns_json,
		pppoe_username, pppoe_mtu, pppoe_secret_ref,
		lan_address_cidr, lan_dhcp_start, lan_dhcp_end,
		lan_tailscale_management, lan_management_json,
		ipv6_configured, ipv6_enabled, ipv6_wan_mode,
		ipv6_wan_request_pd, ipv6_wan_pd_hint_length,
		ipv6_wan_address_cidr, ipv6_wan_gateway, ipv6_wan_dns_json,
		ipv6_lan_mode, ipv6_lan_static_prefix, ipv6_lan_ula_enabled, ipv6_lan_ula_prefix
		FROM network_config WHERE id = 1`).Scan(
		&cfgInt, &linkOnlyInt, &snap.Network.Router.WAN.Interface, &snap.Network.Router.WAN.Mode,
		&snap.Network.Router.WAN.AddressCIDR, &snap.Network.Router.WAN.Gateway, &wanDNSJSON,
		&pppoeUser, &pppoeMTU, &snap.Network.PPPoESecretRef,
		&snap.Network.Router.LAN.AddressCIDR, &snap.Network.Router.LAN.DHCPStart, &snap.Network.Router.LAN.DHCPEnd,
		&tsMgmtInt, &lanMgmtJSON,
		&v6CfgInt, &v6EnInt, &v6WANMode,
		&v6ReqPD, &v6PDHint,
		&v6WANAddr, &v6WANGW, &v6WANDNSJSON,
		&v6LANMode, &v6LANStatic, &v6ULAInt, &v6LANULA,
	); err != nil {
		return Snapshot{}, err
	}
	snap.Network.Configured = intToBool(cfgInt)
	snap.Network.LinkOnly = intToBool(linkOnlyInt)
	snap.Network.Router.LAN.TailscaleManagement = intToBool(tsMgmtInt)
	if wanDNS, err := parseJSONStringSlice(wanDNSJSON); err == nil && len(wanDNS) > 0 {
		snap.Network.Router.WAN.DNS = wanDNS
	}
	if pppoeUser != "" || pppoeMTU != 0 || snap.Network.Router.WAN.Mode == "pppoe" {
		snap.Network.Router.WAN.PPPoE = &router.PPPoEConfig{Username: pppoeUser, MTU: uint16(pppoeMTU)}
	}
	var mgmt []router.Service
	if err := json.Unmarshal([]byte(lanMgmtJSON), &mgmt); err == nil && len(mgmt) > 0 {
		snap.Network.Router.LAN.Management = mgmt
	}
	if intToBool(v6CfgInt) {
		v6 := &router.IPv6Config{
			Enabled: intToBool(v6EnInt),
			WAN: router.IPv6WAN{
				Mode:         v6WANMode,
				PDHintLength: uint8(v6PDHint),
				AddressCIDR:  v6WANAddr,
				Gateway:      v6WANGW,
			},
			LAN: router.IPv6LAN{
				Mode:         v6LANMode,
				StaticPrefix: v6LANStatic,
				ULAEnabled:   intToBool(v6ULAInt),
				ULAPrefix:    v6LANULA,
			},
		}
		if v6ReqPD.Valid {
			b := v6ReqPD.Int64 != 0
			v6.WAN.RequestPD = &b
		}
		if v6DNS, err := parseJSONStringSlice(v6WANDNSJSON); err == nil && len(v6DNS) > 0 {
			v6.WAN.DNS = v6DNS
		}
		snap.Network.Router.IPv6 = v6
	}

	// Interfaces + ExpectedMAC
	expectedMAC := map[string]string{}
	if rows, err := tx.QueryContext(ctx, `SELECT name, role, expected_mac FROM network_interfaces ORDER BY position, name`); err == nil {
		for rows.Next() {
			var name, role, mac string
			if err := rows.Scan(&name, &role, &mac); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			if role == "lan" {
				snap.Network.Router.LAN.Interfaces = append(snap.Network.Router.LAN.Interfaces, name)
			}
			if mac != "" {
				expectedMAC[name] = mac
			}
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	if len(expectedMAC) > 0 {
		snap.Network.Router.ExpectedMAC = expectedMAC
	}

	// Static routes
	if rows, err := tx.QueryContext(ctx, `SELECT name, dst_cidr, via_ip, scope FROM static_routes ORDER BY position, id`); err == nil {
		for rows.Next() {
			var rt router.StaticRoute
			if err := rows.Scan(&rt.Name, &rt.To, &rt.Via, &rt.Scope); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.Network.Router.Routes = append(snap.Network.Router.Routes, rt)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Static DHCP reservations
	if rows, err := tx.QueryContext(ctx, `SELECT mac, ip, name FROM dhcp_reservations ORDER BY position, id`); err == nil {
		for rows.Next() {
			var sl router.StaticLease
			if err := rows.Scan(&sl.MAC, &sl.IP, &sl.Name); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.Network.Router.LAN.StaticLeases = append(snap.Network.Router.LAN.StaticLeases, sl)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Port forwards
	if rows, err := tx.QueryContext(ctx, `SELECT name, protocol, external_port, internal_ip, internal_port, disabled FROM port_forwards ORDER BY position, id`); err == nil {
		for rows.Next() {
			var pf router.PortForward
			var extP, intP, dis int
			if err := rows.Scan(&pf.Name, &pf.Protocol, &extP, &pf.InternalIP, &intP, &dis); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			pf.ExternalPort = uint16(extP)
			pf.InternalPort = uint16(intP)
			pf.Disabled = intToBool(dis)
			snap.Network.Router.PortForwards = append(snap.Network.Router.PortForwards, pf)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// IPv6 rules
	if rows, err := tx.QueryContext(ctx, `SELECT name, protocol, match_mode, target, port, port_end, disabled FROM ipv6_rules ORDER BY position, id`); err == nil {
		for rows.Next() {
			var rule router.IPv6FirewallRule
			var p1, p2, dis int
			if err := rows.Scan(&rule.Name, &rule.Protocol, &rule.MatchMode, &rule.Target, &p1, &p2, &dis); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			rule.Port = uint16(p1)
			rule.PortEnd = uint16(p2)
			rule.Disabled = intToBool(dis)
			snap.Network.Router.IPv6Rules = append(snap.Network.Router.IPv6Rules, rule)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Tailscale
	var tsCfgInt, tsEnInt, tsWANDirInt, tsAdvLANInt, tsExitInt int
	var tsRoutesJSON string
	if err := tx.QueryRowContext(ctx, `SELECT configured, enabled, allow_wan_direct, advertise_lan, advertise_routes_json, exit_node FROM tailscale_config WHERE id = 1`).
		Scan(&tsCfgInt, &tsEnInt, &tsWANDirInt, &tsAdvLANInt, &tsRoutesJSON, &tsExitInt); err != nil {
		return Snapshot{}, err
	}
	if intToBool(tsCfgInt) {
		routes, _ := parseJSONStringSlice(tsRoutesJSON)
		ts := &router.TailscaleConfig{
			Enabled:        intToBool(tsEnInt),
			AllowWANDirect: intToBool(tsWANDirInt),
			AdvertiseLAN:   intToBool(tsAdvLANInt),
			ExitNode:       intToBool(tsExitInt),
		}
		if len(routes) > 0 {
			ts.AdvertiseRoutes = routes
		}
		snap.Network.Router.Tailscale = ts
	}

	// DNS config & rules
	var directDomJSON, upstreamsJSON string
	var homeDNSInt int
	if s.schemaVersion >= 2 {
		var extraOptsJSON, fixedTTLJSON string
		var fakeIPEnInt int
		if err := tx.QueryRowContext(ctx, `SELECT bind_addr, direct_dns, protected_dns, direct_domains_json, upstream_json,
			fallback_upstream, home_dns_enabled, extra_options_json,
			fakeip_enabled, fakeip_inet4_range, fakeip_ttl, fakeip_store, fakeip_direct_upstream, fixed_domain_ttl_json
			FROM dns_config WHERE id = 1`).
			Scan(&snap.DNS.BindAddr, &snap.DNS.DirectDNS, &snap.DNS.ProtectedDNS, &directDomJSON, &upstreamsJSON,
				&snap.DNS.FallbackUpstream, &homeDNSInt, &extraOptsJSON,
				&fakeIPEnInt, &snap.DNS.FakeIPInet4Range, &snap.DNS.FakeIPTTL, &snap.DNS.FakeIPStore, &snap.DNS.FakeIPDirectUpstream, &fixedTTLJSON); err != nil {
			return Snapshot{}, err
		}
		snap.DNS.FakeIPEnabled = intToBool(fakeIPEnInt)
		snap.DNS.ExtraOptions, _ = parseJSONStringSlice(extraOptsJSON)
		if strings.TrimSpace(fixedTTLJSON) != "" {
			var m map[string]int
			if err := json.Unmarshal([]byte(fixedTTLJSON), &m); err == nil && len(m) > 0 {
				snap.DNS.FixedDomainTTL = m
			}
		}
	} else {
		if err := tx.QueryRowContext(ctx, `SELECT bind_addr, direct_dns, protected_dns, direct_domains_json, upstream_json, fallback_upstream, home_dns_enabled FROM dns_config WHERE id = 1`).
			Scan(&snap.DNS.BindAddr, &snap.DNS.DirectDNS, &snap.DNS.ProtectedDNS, &directDomJSON, &upstreamsJSON, &snap.DNS.FallbackUpstream, &homeDNSInt); err != nil {
			return Snapshot{}, err
		}
	}
	snap.DNS.HomeDNSEnabled = intToBool(homeDNSInt)
	snap.DNS.DirectDomains, _ = parseJSONStringSlice(directDomJSON)
	_ = json.Unmarshal([]byte(upstreamsJSON), &snap.DNS.Upstreams)
	if snap.DNS.Upstreams == nil {
		snap.DNS.Upstreams = []DNSUpstream{}
	}
	if rows, err := tx.QueryContext(ctx, `SELECT id, position, enabled, kind, value, target FROM dns_rules ORDER BY position, id`); err == nil {
		for rows.Next() {
			var r DNSRule
			var en int
			if err := rows.Scan(&r.ID, &r.Position, &en, &r.Kind, &r.Value, &r.Target); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			r.Enabled = intToBool(en)
			snap.DNSRules = append(snap.DNSRules, r)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// DAE config
	var autoKPInt, disableWaitInt, allowFbInt int
	var pDirJSON, pOrdJSON, pForJSON, extraGlobJSON string
	if s.schemaVersion >= 2 {
		if err := tx.QueryRowContext(ctx, `SELECT mode, custom_path, lan_interface, dial_mode, log_level,
			auto_config_kernel_parameter, disable_waiting_network, fallback_outbound,
			extra_global_lines_json,
			proxy_direct_json, proxy_ordinary_json, proxy_forced_json, proxy_allow_fallback,
			node_url_ref, external_reason FROM dae_config WHERE id = 1`).Scan(
			&snap.DAE.Mode, &snap.DAE.CustomPath, &snap.DAE.LANInterface, &snap.DAE.DialMode, &snap.DAE.LogLevel,
			&autoKPInt, &disableWaitInt, &snap.DAE.FallbackOutbound,
			&extraGlobJSON,
			&pDirJSON, &pOrdJSON, &pForJSON, &allowFbInt,
			&snap.DAE.NodeURLRef, &snap.DAE.ExternalReason,
		); err != nil {
			return Snapshot{}, err
		}
		snap.DAE.ExtraGlobalLines, _ = parseJSONStringSlice(extraGlobJSON)
	} else {
		if err := tx.QueryRowContext(ctx, `SELECT mode, custom_path, lan_interface, dial_mode, log_level,
			auto_config_kernel_parameter, disable_waiting_network, fallback_outbound,
			proxy_direct_json, proxy_ordinary_json, proxy_forced_json, proxy_allow_fallback,
			node_url_ref, external_reason FROM dae_config WHERE id = 1`).Scan(
			&snap.DAE.Mode, &snap.DAE.CustomPath, &snap.DAE.LANInterface, &snap.DAE.DialMode, &snap.DAE.LogLevel,
			&autoKPInt, &disableWaitInt, &snap.DAE.FallbackOutbound,
			&pDirJSON, &pOrdJSON, &pForJSON, &allowFbInt,
			&snap.DAE.NodeURLRef, &snap.DAE.ExternalReason,
		); err != nil {
			return Snapshot{}, err
		}
	}
	snap.DAE.AutoConfigKernelParameter = intToBool(autoKPInt)
	snap.DAE.DisableWaitingNetwork = intToBool(disableWaitInt)
	snap.DAE.ProxyAllowFallback = intToBool(allowFbInt)
	snap.DAE.ProxyDirect, _ = parseJSONStringSlice(pDirJSON)
	snap.DAE.ProxyOrdinary, _ = parseJSONStringSlice(pOrdJSON)
	snap.DAE.ProxyForced, _ = parseJSONStringSlice(pForJSON)

	// Subscriptions
	if rows, err := tx.QueryContext(ctx, `SELECT id, name, url, enabled, position, updated_at FROM dae_subscriptions ORDER BY position, id`); err == nil {
		for rows.Next() {
			var sub DAESubscription
			var en int
			if err := rows.Scan(&sub.ID, &sub.Name, &sub.URL, &en, &sub.Position, &sub.UpdatedAt); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			sub.Enabled = intToBool(en)
			sub.MaskedURL = MaskURL(sub.URL)
			snap.DAESubscriptions = append(snap.DAESubscriptions, sub)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Nodes
	if rows, err := tx.QueryContext(ctx, `SELECT id, name, uri, enabled, position, updated_at FROM dae_nodes ORDER BY position, id`); err == nil {
		for rows.Next() {
			var n DAENode
			var en int
			if err := rows.Scan(&n.ID, &n.Name, &n.URI, &en, &n.Position, &n.UpdatedAt); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			n.Enabled = intToBool(en)
			n.MaskedURI = MaskURL(n.URI)
			snap.DAENodes = append(snap.DAENodes, n)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Groups & members
	groupIdx := map[int64]int{}
	grpQuery := `SELECT id, name, policy, extra_filters_json, position FROM dae_groups ORDER BY position, id`
	if s.schemaVersion >= 3 {
		grpQuery = `SELECT id, name, policy, extra_filters_json, extra_options_json, position FROM dae_groups ORDER BY position, id`
	}
	if rows, err := tx.QueryContext(ctx, grpQuery); err == nil {
		for rows.Next() {
			var g DAEGroup
			var efJSON, eoJSON string
			var scanErr error
			if s.schemaVersion >= 3 {
				scanErr = rows.Scan(&g.ID, &g.Name, &g.Policy, &efJSON, &eoJSON, &g.Position)
			} else {
				scanErr = rows.Scan(&g.ID, &g.Name, &g.Policy, &efJSON, &g.Position)
			}
			if scanErr != nil {
				rows.Close()
				return Snapshot{}, scanErr
			}
			g.ExtraFilters, _ = parseJSONStringSlice(efJSON)
			if eoJSON != "" {
				g.ExtraOptions, _ = parseJSONStringSlice(eoJSON)
			}
			g.Members = []DAEGroupMember{}
			groupIdx[g.ID] = len(snap.DAEGroups)
			snap.DAEGroups = append(snap.DAEGroups, g)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	if rows, err := tx.QueryContext(ctx, `SELECT group_id, member_kind, COALESCE(subscription_id, 0), COALESCE(node_id, 0), position FROM dae_group_members ORDER BY group_id, position`); err == nil {
		for rows.Next() {
			var gid int64
			var m DAEGroupMember
			if err := rows.Scan(&gid, &m.MemberKind, &m.SubscriptionID, &m.NodeID, &m.Position); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			if idx, ok := groupIdx[gid]; ok {
				snap.DAEGroups[idx].Members = append(snap.DAEGroups[idx].Members, m)
			}
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Manual DAE rules
	if rows, err := tx.QueryContext(ctx, `SELECT r.id, r.position, r.enabled, r.kind, r.value, COALESCE(g.name, r.outbound), COALESCE(r.outbound_group_id, 0), r.raw_expr, r.options_json, r.comment
		FROM dae_rules r LEFT JOIN dae_groups g ON g.id = r.outbound_group_id ORDER BY r.position, r.id`); err == nil {
		for rows.Next() {
			var r DAERule
			var en int
			var optsJSON string
			if err := rows.Scan(&r.ID, &r.Position, &en, &r.Kind, &r.Value, &r.Outbound, &r.OutboundGroupID, &r.RawExpr, &optsJSON, &r.Comment); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			r.Enabled = intToBool(en)
			r.Options, _ = parseJSONStringSlice(optsJSON)
			snap.DAERules = append(snap.DAERules, r)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Rulesets and active entries
	rsQuery := `SELECT rs.id, rs.position, rs.name, rs.source_url, COALESCE(g.name, rs.default_outbound), COALESCE(rs.default_group_id, 0), rs.enabled, rs.active_generation, rs.last_error, rs.updated_at
		FROM dae_rulesets rs LEFT JOIN dae_groups g ON g.id = rs.default_group_id ORDER BY rs.position, rs.id`
	if s.schemaVersion >= 2 {
		rsQuery = `SELECT rs.id, rs.position, rs.name, rs.source_url, COALESCE(g.name, rs.default_outbound), COALESCE(rs.default_group_id, 0), rs.proto, rs.enabled, rs.active_generation, rs.last_error, rs.updated_at
			FROM dae_rulesets rs LEFT JOIN dae_groups g ON g.id = rs.default_group_id ORDER BY rs.position, rs.id`
	}
	if rows, err := tx.QueryContext(ctx, rsQuery); err == nil {
		for rows.Next() {
			var rs DAERuleset
			var en int
			var scanErr error
			if s.schemaVersion >= 2 {
				scanErr = rows.Scan(&rs.ID, &rs.Position, &rs.Name, &rs.SourceURL, &rs.DefaultOutbound, &rs.DefaultGroupID, &rs.Proto, &en, &rs.ActiveGeneration, &rs.LastError, &rs.UpdatedAt)
			} else {
				scanErr = rows.Scan(&rs.ID, &rs.Position, &rs.Name, &rs.SourceURL, &rs.DefaultOutbound, &rs.DefaultGroupID, &en, &rs.ActiveGeneration, &rs.LastError, &rs.UpdatedAt)
			}
			if scanErr != nil {
				rows.Close()
				return Snapshot{}, scanErr
			}
			rs.Enabled = intToBool(en)
			rs.MaskedSourceURL = MaskURL(rs.SourceURL)
			snap.DAERulesets = append(snap.DAERulesets, rs)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	for i := range snap.DAERulesets {
		rs := &snap.DAERulesets[i]
		if rs.ActiveGeneration <= 0 {
			continue
		}
		rows, err := tx.QueryContext(ctx, `SELECT ruleset_id, generation, position, kind, value, outbound_override, raw_expr
			FROM dae_ruleset_entries WHERE ruleset_id = ? AND generation = ? ORDER BY position`, rs.ID, rs.ActiveGeneration)
		if err != nil {
			return Snapshot{}, err
		}
		var entries []DAERulesetEntry
		for rows.Next() {
			var e DAERulesetEntry
			if err := rows.Scan(&e.RulesetID, &e.Generation, &e.Position, &e.Kind, &e.Value, &e.OutboundOverride, &e.RawExpr); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			entries = append(entries, e)
		}
		rows.Close()
		snap.DAERulesetEntries[rs.ID] = entries
		rs.EntryCount = len(entries)
	}

	// MITM config, modules, scripts
	var svcEn, httpsRedir, dnsInt, capEn, wildEn int
	var clientsJSON, domsJSON, exclJSON string
	if err := tx.QueryRowContext(ctx, `SELECT service_enabled, dae_https_redirect, dae_dns_intercept,
		listen, inspect_listen, capture_enabled, ca_dir, store_path,
		allowed_clients_json, allowed_domains_json, excluded_domains_json,
		allow_wildcard_mitm, max_body_bytes, js_timeout_ms FROM mitm_config WHERE id = 1`).Scan(
		&svcEn, &httpsRedir, &dnsInt,
		&snap.MITM.Listen, &snap.MITM.InspectListen, &capEn, &snap.MITM.CADir, &snap.MITM.StorePath,
		&clientsJSON, &domsJSON, &exclJSON,
		&wildEn, &snap.MITM.MaxBodyBytes, &snap.MITM.JSTimeoutMS,
	); err != nil {
		return Snapshot{}, err
	}
	snap.MITM.ServiceEnabled = intToBool(svcEn)
	snap.MITM.DAEHTTPSRedirect = intToBool(httpsRedir)
	snap.MITM.DAEDNSIntercept = intToBool(dnsInt)
	snap.MITM.CaptureEnabled = intToBool(capEn)
	snap.MITM.AllowWildcardMITM = intToBool(wildEn)
	snap.MITM.AllowedClients, _ = parseJSONStringSlice(clientsJSON)
	snap.MITM.AllowedDomains, _ = parseJSONStringSlice(domsJSON)
	snap.MITM.ExcludedDomains, _ = parseJSONStringSlice(exclJSON)

	modIdx := map[int64]int{}
	if rows, err := tx.QueryContext(ctx, `SELECT id, filename, position, enabled, content, sha256, updated_at FROM mitm_modules ORDER BY position, filename`); err == nil {
		for rows.Next() {
			var m MITMModule
			var en int
			if err := rows.Scan(&m.ID, &m.Filename, &m.Position, &en, &m.Content, &m.SHA256, &m.UpdatedAt); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			m.Enabled = intToBool(en)
			modIdx[m.ID] = len(snap.MITMModules)
			snap.MITMModules = append(snap.MITMModules, m)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	if rows, err := tx.QueryContext(ctx, `SELECT module_id, script_id FROM mitm_module_scripts ORDER BY module_id, script_id`); err == nil {
		for rows.Next() {
			var mid, sid int64
			if err := rows.Scan(&mid, &sid); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			if idx, ok := modIdx[mid]; ok {
				snap.MITMModules[idx].ScriptIDs = append(snap.MITMModules[idx].ScriptIDs, sid)
			}
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	if rows, err := tx.QueryContext(ctx, `SELECT id, filename, content, sha256, updated_at FROM mitm_scripts ORDER BY filename`); err == nil {
		for rows.Next() {
			var sc MITMScript
			if err := rows.Scan(&sc.ID, &sc.Filename, &sc.Content, &sc.SHA256, &sc.UpdatedAt); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.MITMScripts = append(snap.MITMScripts, sc)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Component ownership & consumers
	if rows, err := tx.QueryContext(ctx, `SELECT component, ownership, installed_at, source, paths_json, package FROM component_ownership`); err == nil {
		for rows.Next() {
			var o ComponentOwnership
			var pathsJSON string
			if err := rows.Scan(&o.Component, &o.Ownership, &o.InstalledAt, &o.Source, &pathsJSON, &o.Package); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			o.Paths, _ = parseJSONStringSlice(pathsJSON)
			snap.ComponentOwnership[o.Component] = o
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	if rows, err := tx.QueryContext(ctx, `SELECT unit FROM component_tracked_units ORDER BY unit`); err == nil {
		for rows.Next() {
			var u string
			if err := rows.Scan(&u); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.TrackedUnits = append(snap.TrackedUnits, u)
			snap.ComponentConsumers[u] = []string{}
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}
	if rows, err := tx.QueryContext(ctx, `SELECT unit, consumer FROM component_consumers ORDER BY unit, consumer`); err == nil {
		for rows.Next() {
			var u, c string
			if err := rows.Scan(&u, &c); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.ComponentConsumers[u] = append(snap.ComponentConsumers[u], c)
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Managed addons
	if rows, err := tx.QueryContext(ctx, `SELECT addon, enabled, config_ref, ownership FROM managed_addons`); err == nil {
		for rows.Next() {
			var a ManagedAddon
			var en int
			if err := rows.Scan(&a.Addon, &en, &a.ConfigRef, &a.Ownership); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			a.Enabled = intToBool(en)
			snap.ManagedAddons[a.Addon] = a
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Credential refs
	if rows, err := tx.QueryContext(ctx, `SELECT key, path, kind, expected_mode FROM credential_refs`); err == nil {
		for rows.Next() {
			var ref CredentialRef
			if err := rows.Scan(&ref.Key, &ref.Path, &ref.Kind, &ref.ExpectedMode); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.CredentialRefs[ref.Key] = ref
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Apply states
	if rows, err := tx.QueryContext(ctx, `SELECT component, desired_revision, applied_revision, status, artifact_path, artifact_digest, last_error, updated_at FROM apply_state`); err == nil {
		for rows.Next() {
			var a ApplyState
			if err := rows.Scan(&a.Component, &a.DesiredRevision, &a.AppliedRevision, &a.Status, &a.ArtifactPath, &a.ArtifactDigest, &a.LastError, &a.UpdatedAt); err != nil {
				rows.Close()
				return Snapshot{}, err
			}
			snap.ApplyStates[a.Component] = a
		}
		rows.Close()
	} else {
		return Snapshot{}, err
	}

	// Activation state
	var timerJSON string
	if err := tx.QueryRowContext(ctx, `SELECT stage, prev_mode, prev_revision, target_revision, backup_dir, timer_states_json, started_at, updated_at FROM activation_state WHERE id = 1`).
		Scan(&snap.Activation.Stage, &snap.Activation.PrevMode, &snap.Activation.PrevRevision, &snap.Activation.TargetRevision, &snap.Activation.BackupDir, &timerJSON, &snap.Activation.StartedAt, &snap.Activation.UpdatedAt); err != nil {
		return Snapshot{}, err
	}
	_ = json.Unmarshal([]byte(timerJSON), &snap.Activation.TimerStates)
	if snap.Activation.TimerStates == nil {
		snap.Activation.TimerStates = map[string]string{}
	}

	return snap, nil
}

// ExportRedacted produces a sanitized export where secret URLs/URIs are removed
// and masked, explicitly marked as NOT a restorable full backup.
func (s *Store) ExportRedacted(ctx context.Context) (RedactedExport, error) {
	snap, err := s.ReadSnapshot(ctx)
	if err != nil {
		return RedactedExport{}, err
	}
	for i := range snap.DAESubscriptions {
		snap.DAESubscriptions[i].MaskedURL = MaskURL(snap.DAESubscriptions[i].URL)
		snap.DAESubscriptions[i].URL = ""
	}
	for i := range snap.DAENodes {
		snap.DAENodes[i].MaskedURI = MaskURL(snap.DAENodes[i].URI)
		snap.DAENodes[i].URI = ""
	}
	for i := range snap.DAERulesets {
		snap.DAERulesets[i].MaskedSourceURL = MaskURL(snap.DAERulesets[i].SourceURL)
		snap.DAERulesets[i].SourceURL = ""
	}
	// Redact raw MITM module/script contents by default in redacted exports
	// (they may contain bearer tokens or cookies), preserving hashes & filenames.
	for i := range snap.MITMModules {
		snap.MITMModules[i].Content = "<redacted>"
	}
	for i := range snap.MITMScripts {
		snap.MITMScripts[i].Content = "<redacted>"
	}
	sort.Strings(snap.TrackedUnits)
	return RedactedExport{
		Redacted:         true,
		RestorableBackup: false,
		Warning:          "This redacted export strips subscription tokens, node URIs, and MITM script/module contents; use SQLite backup for full disaster recovery.",
		Snapshot:         snap,
	}, nil
}

// ApplySecretPatch resolves a tri-state secret field update against an existing value.
func ApplySecretPatch(current string, patch SecretFieldPatch) (string, error) {
	switch patch.Mode {
	case "", SecretUnchanged:
		return current, nil
	case SecretClear:
		return "", nil
	case SecretReplace:
		if strings.TrimSpace(patch.Value) == "" {
			return "", errors.New("replace mode requires non-empty value")
		}
		return strings.TrimSpace(patch.Value), nil
	default:
		return "", fmt.Errorf("unknown secret patch mode %q", patch.Mode)
	}
}

// ListRevisions returns recent configuration revision history.
func (s *Store) ListRevisions(ctx context.Context, limit int) ([]ConfigRevision, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT revision, parent_revision, actor, summary, config_digest, created_at FROM config_revisions ORDER BY revision DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigRevision
	for rows.Next() {
		var r ConfigRevision
		if err := rows.Scan(&r.Revision, &r.ParentRevision, &r.Actor, &r.Summary, &r.ConfigDigest, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReorderDAERulesets updates ruleset order by ID slice.
func (s *Store) ReorderDAERulesets(ctx context.Context, baseRevision int64, actor string, orderedIDs []int64) (int64, error) {
	return s.withWriteTx(ctx, baseRevision, actor, "reorder dae rulesets", func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE dae_rulesets SET position = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for i, id := range orderedIDs {
			res, err := stmt.ExecContext(ctx, (i+1)*10, id)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return fmt.Errorf("%w: ruleset id %d", ErrNotFound, id)
			}
		}
		return nil
	})
}

// Ensure slices imported stays used cleanly across builds.
var _ = slices.Equal[[]string]
