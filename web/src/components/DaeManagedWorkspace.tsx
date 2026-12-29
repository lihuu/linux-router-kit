import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type {
  ConfigDAEOverviewPayload,
  ConfigPreviewPayload,
  ConfigRulesPagePayload,
  StructuredDAEConfig,
  StructuredDAEGroup,
  StructuredDAERule,
  StructuredDAERuleset,
  StructuredDNSConfig,
  StructuredDNSRule,
  StructuredDNSUpstream,
} from "../types";

type TabKey = "global_dns" | "sources" | "groups" | "rulesets" | "rules";

const RULE_KINDS = [
  { value: "domain_suffix", label: "域名后缀 (domain_suffix)" },
  { value: "domain", label: "精确域名 (domain)" },
  { value: "domain_keyword", label: "域名关键词 (domain_keyword)" },
  { value: "geosite", label: "GeoSite (geosite)" },
  { value: "ip_cidr", label: "目标网段 (ip_cidr)" },
  { value: "geoip", label: "GeoIP (geoip)" },
  { value: "src_ip_cidr", label: "来源网段 (src_ip_cidr)" },
  { value: "dport", label: "目标端口 (dport)" },
  { value: "l4proto", label: "传输协议 (l4proto)" },
  { value: "raw", label: "高级表达式 (raw)" },
];

export function DaeManagedWorkspace({
  overview,
  onReloadOverview,
  onNotice,
}: {
  overview: ConfigDAEOverviewPayload;
  onReloadOverview: () => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const [tab, setTab] = useState<TabKey>("sources");
  const [busy, setBusy] = useState("");
  const [preview, setPreview] = useState<ConfigPreviewPayload | null>(null);

  // Tab 1: Global & DNS draft state
  const [daeDraft, setDaeDraft] = useState<StructuredDAEConfig | null>(overview.dae || null);
  const [dnsDraft, setDnsDraft] = useState<StructuredDNSConfig | null>(overview.dns || null);
  const [dnsRulesDraft, setDnsRulesDraft] = useState<StructuredDNSRule[]>(overview.dns_rules || []);
  const [extraGlobalText, setExtraGlobalText] = useState("");
  const [extraDNSOptsText, setExtraDNSOptsText] = useState("");
  const [fixedTTLText, setFixedTTLText] = useState("");
  const [newUpName, setNewUpName] = useState("");
  const [newUpURL, setNewUpURL] = useState("");
  const [newDNSExpr, setNewDNSExpr] = useState("");
  const [newDNSTarget, setNewDNSTarget] = useState("cn");

  // Tab 2: Sources add/edit
  const [srcKind, setSrcKind] = useState<"subscription" | "node">("subscription");
  const [srcName, setSrcName] = useState("");
  const [srcURL, setSrcURL] = useState("");
  const [srcBindGroup, setSrcBindGroup] = useState("proxy");
  const [nodeSearch, setNodeSearch] = useState("");
  const [showAllNodes, setShowAllNodes] = useState(false);

  // Tab 3: Group editor
  const [grpName, setGrpName] = useState("");
  const [grpPolicy, setGrpPolicy] = useState("min_moving_avg");
  const [grpSubIDs, setGrpSubIDs] = useState<number[]>([]);
  const [grpNodeIDs, setGrpNodeIDs] = useState<number[]>([]);
  const [grpExtraFilters, setGrpExtraFilters] = useState("");
  const [grpExtraOptions, setGrpExtraOptions] = useState("");
  const [grpPosition, setGrpPosition] = useState(10);

  // Tab 4: Ruleset editor
  const [rsName, setRsName] = useState("");
  const [rsURL, setRsURL] = useState("");
  const [rsOutbound, setRsOutbound] = useState("proxy");
  const [rsProto, setRsProto] = useState("");
  const [rsPosition, setRsPosition] = useState(500);
  const [rsEnabled, setRsEnabled] = useState(true);
  const [rsEditing, setRsEditing] = useState(false);

  // Tab 5: Manual rules table + quick add + batch import
  const [rulesPage, setRulesPage] = useState<ConfigRulesPagePayload | null>(null);
  const [ruleSearch, setRuleSearch] = useState("");
  const [ruleOutboundFilter, setRuleOutboundFilter] = useState("");
  const [ruleID, setRuleID] = useState(0);
  const [rulePos, setRulePos] = useState(200);
  const [ruleKind, setRuleKind] = useState("domain_suffix");
  const [ruleValue, setRuleValue] = useState("");
  const [ruleOutbound, setRuleOutbound] = useState("proxy");
  const [ruleComment, setRuleComment] = useState("");
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [showBatch, setShowBatch] = useState(false);
  const [batchText, setBatchText] = useState("");
  const [batchReplace, setBatchReplace] = useState(false);

  useEffect(() => {
    setDaeDraft(overview.dae || null);
    setDnsDraft(overview.dns || null);
    setDnsRulesDraft(overview.dns_rules || []);
    setExtraGlobalText((overview.dae?.extra_global_lines || []).join("\n"));
    setExtraDNSOptsText((overview.dns?.extra_options || []).join("\n"));
    const ttlEntries = Object.entries(overview.dns?.fixed_domain_ttl || {}).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    setFixedTTLText(ttlEntries.map(([k, v]) => `${k}: ${v}`).join("\n"));
  }, [overview]);

  const outboundOptions = useMemo(() => {
    const base = ["direct", "proxy", "block"];
    const set = new Set<string>(base);
    for (const g of overview.groups || []) {
      if (g.name) set.add(g.name);
    }
    return Array.from(set);
  }, [overview.groups]);

  const loadRulesPage = async (cursor?: { position: number; id: number } | null) => {
    const res = await api<ConfigRulesPagePayload>("config_rules_page", {
      config_page_limit: 50,
      config_rule_search: ruleSearch.trim() || undefined,
      config_rule_outbound: ruleOutboundFilter || undefined,
      config_rule_cursor: cursor || undefined,
    });
    if (cursor && rulesPage) {
      setRulesPage({ ...res, items: [...rulesPage.items, ...res.items] });
    } else {
      setRulesPage(res);
    }
  };

  useEffect(() => {
    if (tab !== "rules") return;
    loadRulesPage(null).catch(() => {});
  }, [tab, overview.current_revision, ruleSearch, ruleOutboundFilter]);

  const mutate = async (label: string, payload: Record<string, unknown>, noticeMsg: string) => {
    setBusy(label);
    try {
      await api("config_dae_mutate", {
        config_dae_mutate: {
          base_revision: overview.current_revision,
          ...payload,
        },
      });
      await onReloadOverview();
      onNotice(noticeMsg);
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handlePreview = async () => {
    setBusy("preview");
    try {
      const res = await api<ConfigPreviewPayload>("config_preview");
      setPreview(res);
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handleExport = async () => {
    setBusy("export");
    try {
      const res = await api<Record<string, unknown>>("config_export_redacted");
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "router-kit-dae-config.json";
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotice("已导出脱敏配置 JSON");
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handleSaveGlobalDNS = async () => {
    if (!daeDraft || !dnsDraft) return;
    const fixedTTL: Record<string, number> = {};
    for (const line of fixedTTLText.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const idx = trimmed.indexOf(":");
      if (idx > 0) {
        const host = trimmed.slice(0, idx).trim();
        const ttl = Number(trimmed.slice(idx + 1).trim());
        if (host && Number.isFinite(ttl) && ttl > 0) {
          fixedTTL[host] = Math.round(ttl);
        }
      }
    }
    await mutate(
      "global_dns",
      {
        op: "save_global_dns",
        dae_config: {
          ...daeDraft,
          extra_global_lines: extraGlobalText
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
        },
        dns_config: {
          ...dnsDraft,
          extra_options: extraDNSOptsText
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          fixed_domain_ttl: fixedTTL,
        },
        dns_rules: dnsRulesDraft,
      },
      "已保存基础与 DNS 配置并重新加载 DAE",
    );
  };

  const handleSaveSource = async () => {
    if (!srcName.trim() || !srcURL.trim()) return;
    await mutate(
      "upsert_source",
      {
        op: "upsert_source",
        source_kind: srcKind,
        source_name: srcName.trim(),
        source_url_patch: { mode: "replace", value: srcURL.trim() },
        source_enabled: true,
        bind_group: srcBindGroup,
      },
      `已保存${srcKind === "subscription" ? "订阅" : "节点"} ${srcName.trim()} 并热重载 DAE`,
    );
    setSrcName("");
    setSrcURL("");
  };

  const handleSaveGroup = async () => {
    if (!grpName.trim()) return;
    const members: StructuredDAEGroup["members"] = [
      ...grpSubIDs.map((id, i) => ({
        member_kind: "subscription" as const,
        subscription_id: id,
        position: (i + 1) * 10,
      })),
      ...grpNodeIDs.map((id, i) => ({
        member_kind: "node" as const,
        node_id: id,
        position: (grpSubIDs.length + i + 1) * 10,
      })),
    ];
    await mutate(
      "upsert_group",
      {
        op: "upsert_group",
        group: {
          name: grpName.trim(),
          policy: grpPolicy.trim() || "min_moving_avg",
          position: grpPosition || 10,
          members,
          extra_filters: grpExtraFilters
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          extra_options: grpExtraOptions
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
        },
      },
      `已保存出口组 ${grpName.trim()}`,
    );
    setGrpName("");
    setGrpSubIDs([]);
    setGrpNodeIDs([]);
    setGrpExtraFilters("");
    setGrpExtraOptions("");
  };

  const handleSaveRuleset = async () => {
    if (!rsName.trim()) return;
    const payload: Record<string, unknown> = {
      op: "upsert_ruleset",
      ruleset: {
        name: rsName.trim(),
        position: rsPosition || 500,
        default_outbound: rsOutbound,
        proto: rsProto,
        enabled: rsEnabled,
      },
    };
    if (rsURL.trim()) {
      payload.ruleset_url_patch = { mode: "replace", value: rsURL.trim() };
    } else if (rsEditing) {
      payload.ruleset_url_patch = { mode: "unchanged" };
    }
    await mutate("upsert_ruleset", payload, `已保存规则集 ${rsName.trim()}`);
    setRsName("");
    setRsURL("");
    setRsProto("");
    setRsEditing(false);
  };

  const handleRefreshRulesets = async () => {
    setBusy("refresh_rulesets");
    try {
      const rep = await api<{ items?: Array<{ name: string; status: string; entry_count: number }> }>(
        "config_dae_mutate",
        {
          config_dae_mutate: {
            op: "refresh_rulesets",
            base_revision: overview.current_revision,
          },
        },
      );
      await onReloadOverview();
      const updated = (rep.items || []).filter((x) => x.status === "updated").length;
      onNotice(`规则集刷新完成（成功更新 ${updated} 项并已热重载 DAE）`);
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handleSaveRule = async () => {
    if (!ruleValue.trim()) return;
    await mutate(
      "upsert_rule",
      {
        op: "upsert_rule",
        rule: {
          id: ruleID,
          position: rulePos || 200,
          enabled: ruleEnabled,
          kind: ruleKind,
          value: ruleValue.trim(),
          raw_expr: ruleKind === "raw" ? ruleValue.trim() : "",
          outbound: ruleOutbound,
          comment: ruleComment.trim(),
        },
      },
      ruleID > 0 ? "已更新分流规则" : "已添加分流规则",
    );
    setRuleID(0);
    setRuleValue("");
    setRuleComment("");
  };

  const handleBatchImport = async () => {
    if (!batchText.trim()) return;
    await mutate(
      "batch_import",
      {
        op: "import_rules_text",
        rules_text: batchText,
        replace_all: batchReplace,
      },
      "批量导入分流规则已完成",
    );
    setBatchText("");
    setShowBatch(false);
  };

  const subs = overview.subscriptions || [];
  const nodes = overview.nodes || [];
  const groups = overview.groups || [];
  const rulesets = overview.rulesets || [];

  return (
    <div className="col-12">
      <div className="card">
        <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
          <ul className="nav nav-tabs card-header-tabs" role="tablist">
            {(
              [
                ["sources", `订阅与节点 (${subs.length + nodes.length})`],
                ["groups", `代理出口组 (${groups.length})`],
                ["rulesets", `远程规则集 (${rulesets.length})`],
                ["rules", `自定义分流规则 (${overview.rules_total || 0})`],
                ["global_dns", "基础与 DNS"],
              ] as [TabKey, string][]
            ).map(([k, label]) => (
              <li className="nav-item" key={k}>
                <button
                  type="button"
                  className={`nav-link${tab === k ? " active" : ""}`}
                  onClick={() => setTab(k)}
                >
                  {label}
                </button>
              </li>
            ))}
          </ul>
          <div className="btn-list">
            <button
              type="button"
              className="btn btn-sm btn-outline-secondary"
              disabled={busy !== ""}
              onClick={handlePreview}
            >
              {busy === "preview" ? "生成中…" : "预览 config.dae"}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-outline-secondary"
              disabled={busy !== ""}
              onClick={handleExport}
            >
              导出配置
            </button>
          </div>
        </div>

        <div className="card-body">
          {/* TAB 1: Global & DNS */}
          {tab === "global_dns" && daeDraft && dnsDraft && (
            <div className="d-flex flex-column gap-3">
              <div className="row g-3">
                <div className="col-md-3">
                  <label className="form-label small">拨号模式 (dial_mode)</label>
                  <select
                    className="form-select form-select-sm"
                    value={daeDraft.dial_mode}
                    onChange={(e) => setDaeDraft({ ...daeDraft, dial_mode: e.target.value })}
                  >
                    <option value="domain">domain</option>
                    <option value="domain+">domain+</option>
                    <option value="domain++">domain++</option>
                    <option value="ip">ip</option>
                  </select>
                </div>
                <div className="col-md-3">
                  <label className="form-label small">默认出口 (fallback)</label>
                  <select
                    className="form-select form-select-sm"
                    value={daeDraft.fallback_outbound}
                    onChange={(e) =>
                      setDaeDraft({ ...daeDraft, fallback_outbound: e.target.value })
                    }
                  >
                    {outboundOptions.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="col-md-3">
                  <label className="form-label small">日志级别</label>
                  <select
                    className="form-select form-select-sm"
                    value={daeDraft.log_level}
                    onChange={(e) => setDaeDraft({ ...daeDraft, log_level: e.target.value })}
                  >
                    <option value="error">error</option>
                    <option value="warn">warn</option>
                    <option value="info">info</option>
                    <option value="debug">debug</option>
                  </select>
                </div>
                <div className="col-md-3">
                  <label className="form-label small">LAN 接口</label>
                  <input
                    className="form-control form-control-sm font-mono-num"
                    value={daeDraft.lan_interface || ""}
                    onChange={(e) => setDaeDraft({ ...daeDraft, lan_interface: e.target.value })}
                  />
                </div>
              </div>

              <div className="row g-3 align-items-end">
                <div className="col-md-2">
                  <label className="form-check form-switch m-0">
                    <input
                      className="form-check-input"
                      type="checkbox"
                      checked={Boolean(dnsDraft.fakeip_enabled)}
                      onChange={(e) =>
                        setDnsDraft({ ...dnsDraft, fakeip_enabled: e.target.checked })
                      }
                    />
                    <span className="form-check-label small">启用 FakeIP</span>
                  </label>
                </div>
                {dnsDraft.fakeip_enabled && (
                  <>
                    <div className="col-md-3">
                      <label className="form-label small">FakeIP 网段</label>
                      <input
                        className="form-control form-control-sm font-mono-num"
                        placeholder="198.18.0.0/15"
                        value={dnsDraft.fakeip_inet4_range || ""}
                        onChange={(e) =>
                          setDnsDraft({ ...dnsDraft, fakeip_inet4_range: e.target.value })
                        }
                      />
                    </div>
                    <div className="col-md-2">
                      <label className="form-label small">TTL (秒)</label>
                      <input
                        type="number"
                        className="form-control form-control-sm font-mono-num"
                        value={dnsDraft.fakeip_ttl || 60}
                        onChange={(e) =>
                          setDnsDraft({ ...dnsDraft, fakeip_ttl: Number(e.target.value) || 0 })
                        }
                      />
                    </div>
                    <div className="col-md-3">
                      <label className="form-label small">持久化路径</label>
                      <input
                        className="form-control form-control-sm font-mono-num"
                        placeholder="/var/lib/dae/fakeip.db"
                        value={dnsDraft.fakeip_store || ""}
                        onChange={(e) =>
                          setDnsDraft({ ...dnsDraft, fakeip_store: e.target.value })
                        }
                      />
                    </div>
                    <div className="col-md-2">
                      <label className="form-label small">直连上游</label>
                      <input
                        className="form-control form-control-sm font-mono-num"
                        placeholder="cn"
                        value={dnsDraft.fakeip_direct_upstream || ""}
                        onChange={(e) =>
                          setDnsDraft({ ...dnsDraft, fakeip_direct_upstream: e.target.value })
                        }
                      />
                    </div>
                  </>
                )}
              </div>

              {/* DNS Upstreams Table */}
              <div>
                <div className="fw-semibold small mb-2">DNS 上游表（默认上游：{dnsDraft.fallback_upstream || "cn"}）</div>
                <div className="table-responsive">
                  <table className="table table-sm table-vcenter">
                    <thead>
                      <tr>
                        <th style={{ width: 180 }}>名称</th>
                        <th>上游地址</th>
                        <th style={{ width: 100 }}>默认</th>
                        <th style={{ width: 80 }}>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(dnsDraft.upstreams || []).map((u: StructuredDNSUpstream, idx: number) => (
                        <tr key={`${u.name}-${idx}`}>
                          <td className="font-mono-num small fw-medium">{u.name}</td>
                          <td className="font-mono-num small">{u.url}</td>
                          <td>
                            <input
                              type="radio"
                              name="dns_fallback"
                              checked={dnsDraft.fallback_upstream === u.name}
                              onChange={() =>
                                setDnsDraft({ ...dnsDraft, fallback_upstream: u.name })
                              }
                            />
                          </td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost-danger"
                              onClick={() =>
                                setDnsDraft({
                                  ...dnsDraft,
                                  upstreams: dnsDraft.upstreams.filter((_, i) => i !== idx),
                                })
                              }
                            >
                              删除
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="row g-2">
                  <div className="col-md-3">
                    <input
                      className="form-control form-control-sm font-mono-num"
                      placeholder="名称 (如 foreign)"
                      value={newUpName}
                      onChange={(e) => setNewUpName(e.target.value)}
                    />
                  </div>
                  <div className="col-md-7">
                    <input
                      className="form-control form-control-sm font-mono-num"
                      placeholder="地址 (如 https://8.8.8.8:443/dns-query)"
                      value={newUpURL}
                      onChange={(e) => setNewUpURL(e.target.value)}
                    />
                  </div>
                  <div className="col-md-2">
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-primary w-100"
                      onClick={() => {
                        if (!newUpName.trim() || !newUpURL.trim()) return;
                        setDnsDraft({
                          ...dnsDraft,
                          upstreams: [
                            ...(dnsDraft.upstreams || []),
                            { name: newUpName.trim(), url: newUpURL.trim() },
                          ],
                        });
                        setNewUpName("");
                        setNewUpURL("");
                      }}
                    >
                      添加上游
                    </button>
                  </div>
                </div>
              </div>

              {/* DNS Rules Table */}
              <div>
                <div className="fw-semibold small mb-2">DNS 分流规则表 ({dnsRulesDraft.length} 条)</div>
                <div className="table-responsive" style={{ maxHeight: 240 }}>
                  <table className="table table-sm table-vcenter">
                    <thead>
                      <tr>
                        <th style={{ width: 70 }}>启用</th>
                        <th>匹配条件</th>
                        <th style={{ width: 160 }}>目标上游</th>
                        <th style={{ width: 80 }}>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dnsRulesDraft.map((r, idx) => (
                        <tr key={r.id || idx}>
                          <td>
                            <input
                              type="checkbox"
                              className="form-check-input"
                              checked={r.enabled}
                              onChange={(e) => {
                                const next = [...dnsRulesDraft];
                                next[idx] = { ...r, enabled: e.target.checked };
                                setDnsRulesDraft(next);
                              }}
                            />
                          </td>
                          <td className="font-mono-num small text-break">{r.value}</td>
                          <td className="font-mono-num small fw-medium">{r.target}</td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost-danger"
                              onClick={() =>
                                setDnsRulesDraft(dnsRulesDraft.filter((_, i) => i !== idx))
                              }
                            >
                              删除
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="row g-2 mt-1">
                  <div className="col-md-7">
                    <input
                      className="form-control form-control-sm font-mono-num"
                      placeholder="匹配条件 (如 qname(suffix: cn) 或 qtype(AAAA))"
                      value={newDNSExpr}
                      onChange={(e) => setNewDNSExpr(e.target.value)}
                    />
                  </div>
                  <div className="col-md-3">
                    <input
                      className="form-control form-control-sm font-mono-num"
                      placeholder="目标 (cn / foreign / fakeip / reject)"
                      value={newDNSTarget}
                      onChange={(e) => setNewDNSTarget(e.target.value)}
                    />
                  </div>
                  <div className="col-md-2">
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-primary w-100"
                      onClick={() => {
                        if (!newDNSExpr.trim() || !newDNSTarget.trim()) return;
                        setDnsRulesDraft([
                          ...dnsRulesDraft,
                          {
                            position: (dnsRulesDraft.length + 1) * 10,
                            enabled: true,
                            kind: "native",
                            value: newDNSExpr.trim(),
                            target: newDNSTarget.trim(),
                          },
                        ]);
                        setNewDNSExpr("");
                      }}
                    >
                      添加规则
                    </button>
                  </div>
                </div>
              </div>

              <details>
                <summary className="small text-secondary" style={{ cursor: "pointer" }}>
                  高级全局/DNS 参数（可选：bootstrap_resolver、fixed_domain_ttl 等）
                </summary>
                <div className="row g-2 mt-2">
                  <div className="col-md-4">
                    <label className="form-label small">Global 扩展项（每行一条）</label>
                    <textarea
                      className="form-control form-control-sm font-mono-num"
                      rows={4}
                      value={extraGlobalText}
                      onChange={(e) => setExtraGlobalText(e.target.value)}
                    />
                  </div>
                  <div className="col-md-4">
                    <label className="form-label small">DNS 扩展项（每行一条）</label>
                    <textarea
                      className="form-control form-control-sm font-mono-num"
                      rows={4}
                      value={extraDNSOptsText}
                      onChange={(e) => setExtraDNSOptsText(e.target.value)}
                    />
                  </div>
                  <div className="col-md-4">
                    <label className="form-label small">固定域名 TTL（host: 秒）</label>
                    <textarea
                      className="form-control form-control-sm font-mono-num"
                      rows={4}
                      value={fixedTTLText}
                      onChange={(e) => setFixedTTLText(e.target.value)}
                    />
                  </div>
                </div>
              </details>

              <div className="d-flex justify-content-end">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busy !== ""}
                  onClick={handleSaveGlobalDNS}
                >
                  {busy === "global_dns" ? "保存并校验中…" : "保存基础与 DNS 配置"}
                </button>
              </div>
            </div>
          )}

          {/* TAB 2: Subscriptions & Nodes (separated clearly) */}
          {tab === "sources" && (
            <div className="d-flex flex-column gap-4">
              <div className="row g-2 align-items-end">
                <div className="col-md-2">
                  <label className="form-label small">类型</label>
                  <select
                    className="form-select form-select-sm"
                    value={srcKind}
                    onChange={(e) => setSrcKind(e.target.value as "subscription" | "node")}
                  >
                    <option value="subscription">机场订阅</option>
                    <option value="node">单节点</option>
                  </select>
                </div>
                <div className="col-md-2">
                  <label className="form-label small">名称</label>
                  <input
                    className="form-control form-control-sm font-mono-num"
                    placeholder="如 main_sub"
                    value={srcName}
                    onChange={(e) => setSrcName(e.target.value)}
                  />
                </div>
                <div className="col-md-4">
                  <label className="form-label small">订阅链接 / 节点 URI</label>
                  <input
                    type="password"
                    className="form-control form-control-sm font-mono-num"
                    placeholder="https://... 或 vless://..."
                    value={srcURL}
                    onChange={(e) => setSrcURL(e.target.value)}
                  />
                </div>
                <div className="col-md-2">
                  <label className="form-label small">加入出口组</label>
                  <select
                    className="form-select form-select-sm"
                    value={srcBindGroup}
                    onChange={(e) => setSrcBindGroup(e.target.value)}
                  >
                    <option value="">不自动加入</option>
                    {groups.map((g) => (
                      <option key={g.name} value={g.name}>
                        {g.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="col-md-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary w-100"
                    disabled={busy !== "" || !srcName.trim() || !srcURL.trim()}
                    onClick={handleSaveSource}
                  >
                    保存并生效
                  </button>
                </div>
              </div>

              {/* Section 2A: Subscriptions */}
              <div>
                <div className="fw-semibold small mb-2">
                  机场订阅（{subs.length} 个）
                </div>
                <div className="table-responsive">
                  <table className="table table-sm table-vcenter">
                    <thead>
                      <tr>
                        <th style={{ width: 180 }}>订阅名称</th>
                        <th>订阅地址（已脱敏）</th>
                        <th style={{ width: 80 }}>状态</th>
                        <th style={{ width: 150 }}>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {subs.map((s) => (
                        <tr key={`sub-${s.id}`}>
                          <td className="font-mono-num small fw-medium">{s.name}</td>
                          <td className="font-mono-num small text-secondary text-break">
                            {s.masked_url || "(已配置)"}
                          </td>
                          <td>
                            <span
                              className={`badge ${s.enabled ? "bg-green-lt" : "bg-secondary-lt"}`}
                            >
                              {s.enabled ? "启用" : "停用"}
                            </span>
                          </td>
                          <td>
                            <div className="btn-list flex-nowrap">
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-secondary"
                                disabled={busy !== ""}
                                onClick={() =>
                                  mutate(
                                    "toggle_sub",
                                    {
                                      op: "upsert_source",
                                      source_kind: "subscription",
                                      source_name: s.name,
                                      source_url_patch: { mode: "unchanged" },
                                      source_enabled: !s.enabled,
                                    },
                                    `已${s.enabled ? "停用" : "启用"}订阅 ${s.name}`,
                                  )
                                }
                              >
                                {s.enabled ? "停用" : "启用"}
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-danger"
                                disabled={busy !== ""}
                                onClick={() =>
                                  mutate(
                                    "del_sub",
                                    {
                                      op: "delete_source",
                                      source_kind: "subscription",
                                      source_name: s.name,
                                    },
                                    `已删除订阅 ${s.name}`,
                                  )
                                }
                              >
                                删除
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                      {subs.length === 0 && (
                        <tr>
                          <td colSpan={4} className="text-secondary text-center small">
                            暂未添加订阅链接
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Section 2B: Manual/Static Nodes (searchable & collapsible when large) */}
              <div className="border-top pt-3">
                <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
                  <div className="fw-semibold small">
                    手工单节点（{nodes.length} 个）
                  </div>
                  {nodes.length > 8 && (
                    <div className="d-flex align-items-center gap-2">
                      <input
                        className="form-control form-control-sm"
                        style={{ width: 200 }}
                        placeholder="按节点名筛选…"
                        value={nodeSearch}
                        onChange={(e) => setNodeSearch(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn btn-sm btn-outline-secondary"
                        onClick={() => setShowAllNodes(!showAllNodes)}
                      >
                        {showAllNodes ? "收起列表" : `展开全部 (${nodes.length})`}
                      </button>
                    </div>
                  )}
                </div>
                {(() => {
                  const filteredNodes = nodeSearch.trim()
                    ? nodes.filter((n) =>
                        n.name.toLowerCase().includes(nodeSearch.trim().toLowerCase()),
                      )
                    : nodes;
                  const visibleNodes =
                    showAllNodes || nodeSearch.trim() ? filteredNodes : filteredNodes.slice(0, 8);
                  return (
                    <>
                      <div className="table-responsive" style={{ maxHeight: 320 }}>
                        <table className="table table-sm table-vcenter">
                          <thead>
                            <tr>
                              <th style={{ width: 220 }}>节点名称</th>
                              <th>节点地址（已脱敏）</th>
                              <th style={{ width: 80 }}>状态</th>
                              <th style={{ width: 150 }}>操作</th>
                            </tr>
                          </thead>
                          <tbody>
                            {visibleNodes.map((n) => (
                              <tr key={`node-${n.id}`}>
                                <td className="font-mono-num small fw-medium">{n.name}</td>
                                <td className="font-mono-num small text-secondary text-break">
                                  {n.masked_uri || "(已配置)"}
                                </td>
                                <td>
                                  <span
                                    className={`badge ${n.enabled ? "bg-green-lt" : "bg-secondary-lt"}`}
                                  >
                                    {n.enabled ? "启用" : "停用"}
                                  </span>
                                </td>
                                <td>
                                  <div className="btn-list flex-nowrap">
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-outline-secondary"
                                      disabled={busy !== ""}
                                      onClick={() =>
                                        mutate(
                                          "toggle_node",
                                          {
                                            op: "upsert_source",
                                            source_kind: "node",
                                            source_name: n.name,
                                            source_url_patch: { mode: "unchanged" },
                                            source_enabled: !n.enabled,
                                          },
                                          `已${n.enabled ? "停用" : "启用"}节点 ${n.name}`,
                                        )
                                      }
                                    >
                                      {n.enabled ? "停用" : "启用"}
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-outline-danger"
                                      disabled={busy !== ""}
                                      onClick={() =>
                                        mutate(
                                          "del_node",
                                          {
                                            op: "delete_source",
                                            source_kind: "node",
                                            source_name: n.name,
                                          },
                                          `已删除节点 ${n.name}`,
                                        )
                                      }
                                    >
                                      删除
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            ))}
                            {visibleNodes.length === 0 && (
                              <tr>
                                <td colSpan={4} className="text-secondary text-center small">
                                  暂无匹配的单节点
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>
                      {!showAllNodes && !nodeSearch.trim() && filteredNodes.length > 8 && (
                        <div className="text-secondary small mt-1">
                          仅显示前 8 个节点，其余 {filteredNodes.length - 8} 个已折叠（可搜索或点右上角展开）。
                        </div>
                      )}
                    </>
                  );
                })()}
              </div>
            </div>
          )}

          {/* TAB 3: Proxy Groups */}
          {tab === "groups" && (
            <div className="d-flex flex-column gap-3">
              <div className="table-responsive">
                <table className="table table-sm table-vcenter">
                  <thead>
                    <tr>
                      <th style={{ width: 180 }}>出口组名称</th>
                      <th style={{ width: 160 }}>选路策略</th>
                      <th>成员与过滤条件</th>
                      <th style={{ width: 140 }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.map((g) => (
                      <tr key={g.name}>
                        <td className="font-mono-num small fw-semibold">{g.name}</td>
                        <td className="font-mono-num small">{g.policy}</td>
                        <td className="font-mono-num small text-secondary">
                          {[
                            ...g.members.map((m) =>
                              m.member_kind === "subscription"
                                ? `subtag(${subs.find((s) => s.id === m.subscription_id)?.name || m.subscription_id})`
                                : `name(${nodes.find((n) => n.id === m.node_id)?.name || m.node_id})`,
                            ),
                            ...(g.extra_filters || []),
                            ...(g.extra_options || []),
                          ].join(" ; ") || "(全部可用节点)"}
                        </td>
                        <td>
                          <div className="btn-list flex-nowrap">
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-secondary"
                              onClick={() => {
                                setGrpName(g.name);
                                setGrpPolicy(g.policy);
                                setGrpPosition(g.position || 10);
                                setGrpSubIDs(
                                  g.members
                                    .filter((m) => m.member_kind === "subscription" && m.subscription_id)
                                    .map((m) => m.subscription_id as number),
                                );
                                setGrpNodeIDs(
                                  g.members
                                    .filter((m) => m.member_kind === "node" && m.node_id)
                                    .map((m) => m.node_id as number),
                                );
                                setGrpExtraFilters((g.extra_filters || []).join("\n"));
                                setGrpExtraOptions((g.extra_options || []).join("\n"));
                              }}
                            >
                              编辑
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-danger"
                              disabled={busy !== ""}
                              onClick={() =>
                                mutate(
                                  "del_group",
                                  { op: "delete_group", group_name: g.name },
                                  `已删除出口组 ${g.name}`,
                                )
                              }
                            >
                              删除
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="border-top pt-3">
                <div className="row g-2">
                  <div className="col-md-3">
                    <label className="form-label small">组名</label>
                    <input
                      className="form-control form-control-sm font-mono-num"
                      placeholder="如 proxy_download"
                      value={grpName}
                      onChange={(e) => setGrpName(e.target.value)}
                    />
                  </div>
                  <div className="col-md-3">
                    <label className="form-label small">选路策略 (policy)</label>
                    <input
                      className="form-control form-control-sm font-mono-num"
                      placeholder="min_moving_avg / fixed(0)"
                      value={grpPolicy}
                      onChange={(e) => setGrpPolicy(e.target.value)}
                    />
                  </div>
                  <div className="col-md-3">
                    <label className="form-label small">额外过滤条件（每行一条 filter）</label>
                    <textarea
                      className="form-control form-control-sm font-mono-num"
                      rows={2}
                      placeholder="如 name(keyword: 'US')"
                      value={grpExtraFilters}
                      onChange={(e) => setGrpExtraFilters(e.target.value)}
                    />
                  </div>
                  <div className="col-md-3">
                    <label className="form-label small">组扩展项（primary / fallback / failover 参数）</label>
                    <textarea
                      className="form-control form-control-sm font-mono-num"
                      rows={2}
                      placeholder="如 primary: name(a, b)"
                      value={grpExtraOptions}
                      onChange={(e) => setGrpExtraOptions(e.target.value)}
                    />
                  </div>
                </div>
                {(subs.length > 0 || nodes.length > 0) && (
                  <div className="d-flex flex-wrap gap-3 mt-2">
                    {subs.map((s) => (
                      <label className="form-check m-0 small" key={`gs-${s.id}`}>
                        <input
                          type="checkbox"
                          className="form-check-input"
                          checked={grpSubIDs.includes(s.id)}
                          onChange={(e) =>
                            setGrpSubIDs(
                              e.target.checked
                                ? [...grpSubIDs, s.id]
                                : grpSubIDs.filter((x) => x !== s.id),
                            )
                          }
                        />
                        <span className="form-check-label">订阅: {s.name}</span>
                      </label>
                    ))}
                    {nodes.map((n) => (
                      <label className="form-check m-0 small" key={`gn-${n.id}`}>
                        <input
                          type="checkbox"
                          className="form-check-input"
                          checked={grpNodeIDs.includes(n.id)}
                          onChange={(e) =>
                            setGrpNodeIDs(
                              e.target.checked
                                ? [...grpNodeIDs, n.id]
                                : grpNodeIDs.filter((x) => x !== n.id),
                            )
                          }
                        />
                        <span className="form-check-label">节点: {n.name}</span>
                      </label>
                    ))}
                  </div>
                )}
                <div className="mt-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busy !== "" || !grpName.trim()}
                    onClick={handleSaveGroup}
                  >
                    保存出口组
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* TAB 4: Remote Rulesets */}
          {tab === "rulesets" && (
            <div className="d-flex flex-column gap-3">
              <div className="d-flex justify-content-between align-items-center flex-wrap gap-2">
                <div className="text-secondary small">
                  远程规则集按顺序号与自定义规则交错生效；大列表在后台自动展开校验，不占用页面渲染。
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-primary"
                  disabled={busy !== ""}
                  onClick={handleRefreshRulesets}
                >
                  {busy === "refresh_rulesets" ? "正在拉取刷新…" : "立即刷新全部规则集"}
                </button>
              </div>

              <div className="table-responsive">
                <table className="table table-sm table-vcenter">
                  <thead>
                    <tr>
                      <th style={{ width: 70 }}>顺序</th>
                      <th style={{ width: 140 }}>名称</th>
                      <th>来源 URL（已脱敏）</th>
                      <th style={{ width: 130 }}>出口组</th>
                      <th style={{ width: 75 }}>协议</th>
                      <th style={{ width: 90 }}>生效条数</th>
                      <th style={{ width: 70 }}>状态</th>
                      <th style={{ width: 130 }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rulesets.map((rs: StructuredDAERuleset) => (
                      <tr key={rs.name}>
                        <td className="font-mono-num small text-secondary">{rs.position}</td>
                        <td className="font-mono-num small fw-medium">{rs.name}</td>
                        <td className="font-mono-num small text-secondary text-break">
                          {rs.masked_source_url || "(已配置)"}
                          {rs.last_error && (
                            <div className="text-danger small">{rs.last_error}</div>
                          )}
                        </td>
                        <td className="font-mono-num small fw-semibold">{rs.default_outbound}</td>
                        <td className="font-mono-num small">{rs.proto || "全部"}</td>
                        <td className="font-mono-num small">{rs.entry_count ?? 0}</td>
                        <td>
                          <span
                            className={`badge ${rs.enabled ? "bg-green-lt" : "bg-secondary-lt"}`}
                          >
                            {rs.enabled ? "启用" : "停用"}
                          </span>
                        </td>
                        <td>
                          <div className="btn-list flex-nowrap">
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-secondary"
                              onClick={() => {
                                setRsName(rs.name);
                                setRsURL("");
                                setRsOutbound(rs.default_outbound);
                                setRsProto(rs.proto || "");
                                setRsPosition(rs.position);
                                setRsEnabled(rs.enabled);
                                setRsEditing(true);
                              }}
                            >
                              编辑
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-danger"
                              disabled={busy !== ""}
                              onClick={() =>
                                mutate(
                                  "del_rs",
                                  { op: "delete_ruleset", ruleset_name: rs.name },
                                  `已删除规则集 ${rs.name}`,
                                )
                              }
                            >
                              删除
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {rulesets.length === 0 && (
                      <tr>
                        <td colSpan={8} className="text-secondary text-center small">
                          暂无远程规则集
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <div className="border-top pt-3 row g-2 align-items-end">
                <div className="col-md-1">
                  <label className="form-label small">顺序</label>
                  <input
                    type="number"
                    className="form-control form-control-sm font-mono-num"
                    value={rsPosition}
                    onChange={(e) => setRsPosition(Number(e.target.value) || 0)}
                  />
                </div>
                <div className="col-md-2">
                  <label className="form-label small">名称</label>
                  <input
                    className="form-control form-control-sm font-mono-num"
                    placeholder="如 adblock"
                    value={rsName}
                    onChange={(e) => setRsName(e.target.value)}
                  />
                </div>
                <div className="col-md-4">
                  <label className="form-label small">
                    规则集 URL{rsEditing ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    className="form-control form-control-sm font-mono-num"
                    placeholder="https://raw.githubusercontent.com/..."
                    value={rsURL}
                    onChange={(e) => setRsURL(e.target.value)}
                  />
                </div>
                <div className="col-md-2">
                  <label className="form-label small">出口组</label>
                  <select
                    className="form-select form-select-sm"
                    value={rsOutbound}
                    onChange={(e) => setRsOutbound(e.target.value)}
                  >
                    {outboundOptions.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="col-md-1">
                  <label className="form-label small">协议</label>
                  <select
                    className="form-select form-select-sm"
                    value={rsProto}
                    onChange={(e) => setRsProto(e.target.value)}
                  >
                    <option value="">全部</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                </div>
                <div className="col-md-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary w-100"
                    disabled={busy !== "" || !rsName.trim() || (!rsEditing && !rsURL.trim())}
                    onClick={handleSaveRuleset}
                  >
                    {rsEditing ? "更新规则集" : "添加规则集"}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: Manual Routing Rules */}
          {tab === "rules" && (
            <div className="d-flex flex-column gap-3">
              <div className="row g-2 align-items-end">
                <div className="col-md-1">
                  <label className="form-label small">顺序</label>
                  <input
                    type="number"
                    className="form-control form-control-sm font-mono-num"
                    value={rulePos}
                    onChange={(e) => setRulePos(Number(e.target.value) || 0)}
                  />
                </div>
                <div className="col-md-2">
                  <label className="form-label small">类型</label>
                  <select
                    className="form-select form-select-sm"
                    value={ruleKind}
                    onChange={(e) => setRuleKind(e.target.value)}
                  >
                    {RULE_KINDS.map((k) => (
                      <option key={k.value} value={k.value}>
                        {k.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="col-md-4">
                  <label className="form-label small">匹配值 / 原生表达式</label>
                  <input
                    className="form-control form-control-sm font-mono-num"
                    placeholder="如 github.com 或 domain(full: a.com) && l4proto(tcp)"
                    value={ruleValue}
                    onChange={(e) => setRuleValue(e.target.value)}
                  />
                </div>
                <div className="col-md-2">
                  <label className="form-label small">目标出口</label>
                  <select
                    className="form-select form-select-sm"
                    value={ruleOutbound}
                    onChange={(e) => setRuleOutbound(e.target.value)}
                  >
                    {outboundOptions.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="col-md-2">
                  <label className="form-label small">备注</label>
                  <input
                    className="form-control form-control-sm"
                    placeholder="可选"
                    value={ruleComment}
                    onChange={(e) => setRuleComment(e.target.value)}
                  />
                </div>
                <div className="col-md-1">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary w-100"
                    disabled={busy !== "" || !ruleValue.trim()}
                    onClick={handleSaveRule}
                  >
                    {ruleID > 0 ? "更新" : "添加"}
                  </button>
                </div>
              </div>

              <div className="d-flex align-items-center justify-content-between flex-wrap gap-2">
                <div className="d-flex gap-2 flex-wrap">
                  <input
                    className="form-control form-control-sm"
                    style={{ width: 220 }}
                    placeholder="搜索域名 / 表达式 / 备注…"
                    value={ruleSearch}
                    onChange={(e) => setRuleSearch(e.target.value)}
                  />
                  <select
                    className="form-select form-select-sm"
                    style={{ width: 150 }}
                    value={ruleOutboundFilter}
                    onChange={(e) => setRuleOutboundFilter(e.target.value)}
                  >
                    <option value="">全部出口</option>
                    {outboundOptions.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-secondary"
                  onClick={() => setShowBatch(!showBatch)}
                >
                  {showBatch ? "收起批量导入" : "批量文本导入"}
                </button>
              </div>

              {showBatch && (
                <div className="border rounded p-2 bg-body-tertiary">
                  <textarea
                    className="form-control form-control-sm font-mono-num"
                    rows={4}
                    placeholder="每行一条：DOMAIN-SUFFIX,example.com,proxy 或原生 domain(suffix: example.com) -> proxy"
                    value={batchText}
                    onChange={(e) => setBatchText(e.target.value)}
                  />
                  <div className="d-flex justify-content-between align-items-center mt-2">
                    <label className="form-check m-0 small">
                      <input
                        type="checkbox"
                        className="form-check-input"
                        checked={batchReplace}
                        onChange={(e) => setBatchReplace(e.target.checked)}
                      />
                      <span className="form-check-label">替换全部手工规则</span>
                    </label>
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={busy !== "" || !batchText.trim()}
                      onClick={handleBatchImport}
                    >
                      开始导入
                    </button>
                  </div>
                </div>
              )}

              {rulesPage && rulesPage.shadows.length > 0 && (
                <div className="alert alert-warning py-2 px-3 small mb-0">
                  检测到 {rulesPage.shadows.length} 条规则可能被前序规则覆盖：
                  {rulesPage.shadows[0].reason}
                </div>
              )}

              <div className="table-responsive" style={{ maxHeight: 380 }}>
                <table className="table table-sm table-vcenter">
                  <thead>
                    <tr>
                      <th style={{ width: 70 }}>顺序</th>
                      <th style={{ width: 120 }}>类型</th>
                      <th>匹配值 / 表达式</th>
                      <th style={{ width: 130 }}>出口</th>
                      <th style={{ width: 120 }}>备注</th>
                      <th style={{ width: 130 }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(rulesPage?.items || []).map((r: StructuredDAERule) => (
                      <tr key={r.id}>
                        <td className="font-mono-num small text-secondary">{r.position}</td>
                        <td className="font-mono-num small">{r.kind}</td>
                        <td className="font-mono-num small text-break">
                          {r.kind === "raw" ? r.raw_expr || r.value : r.value}
                        </td>
                        <td className="font-mono-num small fw-semibold">{r.outbound}</td>
                        <td className="small text-secondary">{r.comment || ""}</td>
                        <td>
                          <div className="btn-list flex-nowrap">
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-secondary"
                              onClick={() => {
                                setRuleID(r.id);
                                setRulePos(r.position);
                                setRuleKind(r.kind);
                                setRuleValue(r.kind === "raw" ? r.raw_expr || r.value : r.value);
                                setRuleOutbound(r.outbound);
                                setRuleComment(r.comment || "");
                                setRuleEnabled(r.enabled);
                              }}
                            >
                              编辑
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-danger"
                              disabled={busy !== ""}
                              onClick={() =>
                                mutate(
                                  "del_rule",
                                  { op: "delete_rule", rule_id: r.id },
                                  "已删除分流规则",
                                )
                              }
                            >
                              删除
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {(rulesPage?.items || []).length === 0 && (
                      <tr>
                        <td colSpan={6} className="text-secondary text-center small">
                          暂无匹配的手工分流规则
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {rulesPage?.has_more && (
                <div>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={busy !== ""}
                    onClick={() => loadRulesPage(rulesPage.next_cursor)}
                  >
                    加载更多（已显示 {rulesPage.items.length} / {rulesPage.total} 条）
                  </button>
                </div>
              )}
            </div>
          )}

          {preview && (
            <div className="mt-3 pt-3 border-top">
              <div className="d-flex justify-content-between align-items-center mb-2">
                <span className="fw-semibold small">
                  生成的 config.dae 预览（已脱敏 · 共 {preview.dae?.rule_count ?? 0} 条路由规则）
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost-secondary"
                  onClick={() => setPreview(null)}
                >
                  关闭预览
                </button>
              </div>
              <pre className="lrk-pre mb-0" style={{ maxHeight: 300 }}>
                {preview.dae?.config_text || preview.dae_error || "(暂无预览内容)"}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
