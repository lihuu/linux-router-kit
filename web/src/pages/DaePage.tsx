import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  IconActivity,
  IconAlertTriangle,
  IconCheck,
  IconCopy,
  IconEye,
  IconEyeOff,
  IconInfoCircle,
  IconLink,
  IconLock,
  IconPlus,
  IconRefresh,
  IconReload,
  IconTerminal2,
  IconTrash,
} from "@tabler/icons-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { DaeDailyChart } from "../components/DaeDailyChart";
import { DaeManagedWorkspace } from "../components/DaeManagedWorkspace";
import { StructuredConfigPanel } from "../components/StructuredConfigPanel";
import { api } from "../api/client";
import { copyText } from "../lib/format";
import type {
  ConfigDAEOverviewPayload,
  DAERulesProfile,
  DAESourceEntry,
  DAESourcesPayload,
  DAEStatusPayload,
  StatusPayload,
  TrafficPayload,
} from "../types";

const SOURCE_NAME_RE = /^[A-Za-z0-9_-]+$/;
const URL_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;

const INSTALL_COMMANDS = [
  {
    cmd: "sudo router-kit init --skip-bootstrap",
    desc: "交互式 TUI 选择上游原版或魔改版 lihuu/dae",
  },
  {
    cmd: "sudo router-kit components install dae --repo lihuu/dae",
    desc: "直接安装魔改版 lihuu/dae 组件",
  },
];

const ROUTING_PRESETS: Array<{
  key: string;
  label: string;
  body: string;
  profile: DAERulesProfile;
}> = [
  {
    key: "smart",
    label: "国内直连 · 海外代理",
    body: [
      "dip(127.0.0.1) -> direct",
      "dip(geoip:private) -> direct",
      "dip(geoip:cn) -> direct",
      "domain(geosite:cn) -> direct",
      "fallback: proxy",
    ].join("\n"),
    profile: {
      rules: [
        "IP-CIDR,127.0.0.1,direct",
        "GEOIP,private,direct",
        "GEOIP,cn,direct",
        "GEOSITE,cn,direct",
      ],
      rule_sets: [],
      fallback: "proxy",
    },
  },
  {
    key: "direct",
    label: "全局直连",
    body: [
      "dip(127.0.0.1) -> direct",
      "dip(geoip:private) -> direct",
      "fallback: direct",
    ].join("\n"),
    profile: {
      rules: ["IP-CIDR,127.0.0.1,direct", "GEOIP,private,direct"],
      rule_sets: [],
      fallback: "direct",
    },
  },
  {
    key: "proxy",
    label: "全局代理",
    body: [
      "dip(127.0.0.1) -> direct",
      "dip(geoip:private) -> direct",
      "fallback: proxy",
    ].join("\n"),
    profile: {
      rules: ["IP-CIDR,127.0.0.1,direct", "GEOIP,private,direct"],
      rule_sets: [],
      fallback: "proxy",
    },
  },
];

function splitLastComma(line: string): [string, string] {
  if (line.includes("->")) {
    const idx = line.lastIndexOf("->");
    return [line.slice(0, idx).trim(), line.slice(idx + 2).trim()];
  }
  const idx = line.lastIndexOf(",");
  if (idx <= 0) return [line, "proxy"];
  return [line.slice(0, idx), line.slice(idx + 1)];
}

function cloneProfile(p?: DAERulesProfile | null): DAERulesProfile {
  return {
    rules: [...(p?.rules || [])],
    rule_sets: [...(p?.rule_sets || [])],
    fallback: p?.fallback || "direct",
  };
}

export function DaePage({
  status,
  traffic,
  isActive,
  onRefreshStatus,
  onPreviewPolicy,
  onNotice,
}: {
  status: StatusPayload;
  traffic: TrafficPayload | null;
  isActive: boolean;
  onRefreshStatus: () => Promise<void>;
  onPreviewPolicy: (proxyOn: boolean, policyText: string) => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const isCustom = Boolean(status.plan.custom_dae);
  const ipv6Enabled = Boolean(status.plan.Config.ipv6?.enabled);
  const [daeStatus, setDaeStatus] = useState<DAEStatusPayload | null>(null);
  const [daeSources, setDaeSources] = useState<DAESourcesPayload | null>(null);
  const [daeOverview, setDaeOverview] = useState<ConfigDAEOverviewPayload | null>(null);
  const [sourcesLoading, setSourcesLoading] = useState(false);
  const [sourcesError, setSourcesError] = useState("");
  const [sourceFeedback, setSourceFeedback] = useState<{
    kind: "success" | "danger";
    text: string;
  } | null>(null);

  const [daily, setDaily] = useState(traffic?.dae_daily || null);
  const [opOut, setOpOut] = useState("");
  const [busy, setBusy] = useState("");

  const [sourceKind, setSourceKind] = useState<"subscription" | "node">("subscription");
  const [sourceName, setSourceName] = useState("");
  const [sourceUrl, setSourceUrl] = useState("");
  const [showUrl, setShowUrl] = useState(false);
  const [formError, setFormError] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<DAESourceEntry | null>(null);
  const [copiedCmd, setCopiedCmd] = useState("");

  const [routingModeTab, setRoutingModeTab] = useState<"json" | "raw">("json");
  const [routingDraft, setRoutingDraft] = useState("");
  const [routingDirty, setRoutingDirty] = useState(false);
  const [profileDraft, setProfileDraft] = useState<DAERulesProfile>({
    rules: [],
    rule_sets: [],
    fallback: "direct",
  });
  const [profileDirty, setProfileDirty] = useState(false);
  const [routingFeedback, setRoutingFeedback] = useState<{
    kind: "success" | "danger";
    text: string;
  } | null>(null);

  const [proxyOn, setProxyOn] = useState(Boolean(status.plan.Proxy));
  const [policyText, setPolicyText] = useState(() =>
    JSON.stringify(
      status.plan.Proxy || {
        direct: [],
        ordinary: [],
        forced: [],
        allow_fallback: false,
        direct_dns: "",
        protected_dns: "",
        direct_domains: [],
      },
      null,
      2,
    ),
  );

  useEffect(() => {
    if (!isCustom) {
      setProxyOn(Boolean(status.plan.Proxy));
      setPolicyText(
        JSON.stringify(
          status.plan.Proxy || {
            direct: [],
            ordinary: [],
            forced: [],
            allow_fallback: false,
            direct_dns: "",
            protected_dns: "",
            direct_domains: [],
          },
          null,
          2,
        ),
      );
    }
  }, [isCustom, status.plan.Proxy]);

  const loadSources = async () => {
    setSourcesLoading(true);
    setSourcesError("");
    try {
      const s = await api<DAESourcesPayload>("dae_sources");
      setDaeSources(s);
      if (!routingDirty && typeof s.routing_body === "string") {
        setRoutingDraft(s.routing_body);
      }
      if (!profileDirty && s.rules_profile) {
        setProfileDraft(cloneProfile(s.rules_profile));
      }
    } catch (err) {
      setSourcesError(err instanceof Error ? err.message : String(err));
    } finally {
      setSourcesLoading(false);
    }
  };

  const loadDAE = async () => {
    const [d, tr] = await Promise.all([
      api<DAEStatusPayload>("dae_status"),
      api<TrafficPayload>("traffic").catch(() => null),
    ]);
    setDaeStatus(d);
    if (tr?.dae_daily) setDaily(tr.dae_daily);
  };

  const loadOverview = async () => {
    try {
      const ov = await api<ConfigDAEOverviewPayload>("config_dae_overview");
      setDaeOverview(ov);
    } catch {
      setDaeOverview(null);
    }
  };

  useEffect(() => {
    if (!isActive) return;
    loadSources();
    loadOverview();
    if (isCustom) {
      loadDAE().catch((err) => onNotice(err instanceof Error ? err.message : String(err)));
    }
  }, [isActive, isCustom]);

  const isManagedSQLiteDAE = Boolean(
    daeOverview?.db_present &&
      daeOverview.active_mode === "sqlite_managed" &&
      daeOverview.dae?.mode === "managed_custom",
  );

  const runOp = async (op: string) => {
    setBusy(op);
    setOpOut(`正在执行 ${op}，请稍候…`);
    onNotice("");
    try {
      const out = await api<unknown>("dae_op", { dae_action: op });
      setOpOut(typeof out === "string" ? out : JSON.stringify(out, null, 2));
      await Promise.all([loadDAE(), loadSources()]);
      await onRefreshStatus();
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
      setOpOut(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy("");
    }
  };

  const handleCopyCmd = async (cmd: string) => {
    const ok = await copyText(cmd);
    if (ok) {
      setCopiedCmd(cmd);
      window.setTimeout(() => {
        setCopiedCmd((cur) => (cur === cmd ? "" : cur));
      }, 1800);
    } else {
      onNotice("复制失败，请手动选中命令复制");
    }
  };

  const handleAddSource = async (e: FormEvent) => {
    e.preventDefault();
    setFormError("");
    setSourceFeedback(null);

    const name = sourceName.trim();
    const url = sourceUrl.trim();
    if (!name) {
      setFormError("请输入名称");
      return;
    }
    if (!SOURCE_NAME_RE.test(name)) {
      setFormError("名称仅支持字母、数字、下划线和连字符");
      return;
    }
    if (
      daeSources?.entries?.some(
        (item) => item.kind === sourceKind && item.name === name,
      )
    ) {
      setFormError(`已存在同名${sourceKind === "subscription" ? "订阅" : "节点"}：${name}`);
      return;
    }
    if (!url) {
      setFormError("请输入订阅或节点链接");
      return;
    }
    if (!URL_SCHEME_RE.test(url)) {
      setFormError(
        sourceKind === "subscription"
          ? "请输入带协议头的有效链接（如 https://example.com/sub?...）"
          : "请输入带协议头的有效节点链接（如 vless://... / ss://... / socks5://...）",
      );
      return;
    }

    setBusy("source_add");
    onNotice("");
    try {
      const res = await api<DAESourcesPayload>("dae_source_op", {
        dae_source_op: "add",
        dae_source_kind: sourceKind,
        dae_source_name: name,
        dae_source_url: url,
      });
      setDaeSources(res);
      if (!routingDirty && typeof res.routing_body === "string") {
        setRoutingDraft(res.routing_body);
      }
      setSourceUrl("");
      setSourceName("");
      setShowUrl(false);
      const msg =
        res.message ||
        `已校验并添加${sourceKind === "subscription" ? "订阅" : "节点"} ${name}`;
      setSourceFeedback({ kind: "success", text: msg });
      onNotice(msg);
      if (isCustom) {
        loadDAE().catch(() => {});
      }
      onRefreshStatus().catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setSourceFeedback({ kind: "danger", text: msg });
      onNotice(msg);
    } finally {
      setBusy("");
    }
  };

  const handleConfirmDelete = async () => {
    const target = deleteTarget;
    if (!target) return;
    setDeleteTarget(null);
    setSourceFeedback(null);
    setBusy(`source_del_${target.kind}_${target.name}`);
    onNotice("");
    try {
      const res = await api<DAESourcesPayload>("dae_source_op", {
        dae_source_op: "delete",
        dae_source_kind: target.kind,
        dae_source_name: target.name,
      });
      setDaeSources(res);
      if (!routingDirty && typeof res.routing_body === "string") {
        setRoutingDraft(res.routing_body);
      }
      const msg =
        res.message ||
        `已删除${target.kind === "subscription" ? "订阅" : "节点"} ${target.name}`;
      setSourceFeedback({ kind: "success", text: msg });
      onNotice(msg);
      if (isCustom) {
        loadDAE().catch(() => {});
      }
      onRefreshStatus().catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setSourceFeedback({ kind: "danger", text: msg });
      onNotice(msg);
    } finally {
      setBusy("");
    }
  };

  const handleSaveRouting = async () => {
    setRoutingFeedback(null);
    setBusy("save_routing");
    onNotice("");
    try {
      const res = await api<DAESourcesPayload>("dae_source_op", {
        dae_source_op: "save_routing",
        dae_routing_body: routingDraft,
      });
      setDaeSources(res);
      setRoutingDraft(res.routing_body ?? routingDraft);
      if (res.rules_profile) setProfileDraft(cloneProfile(res.rules_profile));
      setRoutingDirty(false);
      setProfileDirty(false);
      const msg = res.message || "分流规则已保存并通过校验";
      setRoutingFeedback({ kind: "success", text: msg });
      onNotice(msg);
      if (isCustom) {
        loadDAE().catch(() => {});
      }
      onRefreshStatus().catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setRoutingFeedback({ kind: "danger", text: msg });
      onNotice(msg);
    } finally {
      setBusy("");
    }
  };

  const handleSaveProfile = async () => {
    setRoutingFeedback(null);
    setBusy("save_rules_profile");
    onNotice("");
    try {
      const payload: DAERulesProfile = {
        rules: profileDraft.rules.map((r) => r.trim()).filter(Boolean),
        rule_sets: profileDraft.rule_sets.map((r) => r.trim()).filter(Boolean),
        fallback: profileDraft.fallback.trim() || "direct",
      };
      const res = await api<DAESourcesPayload>("dae_source_op", {
        dae_source_op: "save_rules_profile",
        dae_rules_profile: payload,
      });
      setDaeSources(res);
      if (res.rules_profile) setProfileDraft(cloneProfile(res.rules_profile));
      if (typeof res.routing_body === "string") setRoutingDraft(res.routing_body);
      setProfileDirty(false);
      setRoutingDirty(false);
      const msg = res.message || "已编译保存并通过校验";
      setRoutingFeedback({ kind: "success", text: msg });
      onNotice(msg);
      if (isCustom) {
        loadDAE().catch(() => {});
      }
      onRefreshStatus().catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setRoutingFeedback({ kind: "danger", text: msg });
      onNotice(msg);
    } finally {
      setBusy("");
    }
  };

  const routingCard =
    daeSources &&
    (isCustom ||
      Boolean(daeSources.routing_editable) ||
      Boolean(daeSources.routing_body)) ? (
      <div className="card">
        <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
          <div className="d-flex align-items-center gap-2 flex-wrap">
            <h3 className="card-title m-0">分流规则（routing）</h3>
            {daeSources.routing_mode && (
              <span
                className={`badge ${
                  daeSources.routing_mode === "smart_split"
                    ? "bg-green-lt"
                    : daeSources.routing_mode === "direct_skeleton"
                      ? "bg-secondary-lt"
                      : "bg-blue-lt"
                }`}
              >
                {daeSources.routing_mode === "smart_split"
                  ? "智能分流"
                  : daeSources.routing_mode === "direct_skeleton"
                    ? "纯净直连"
                    : "自定义规则"}
              </span>
            )}
            {(routingDirty || profileDirty) && <span className="badge bg-yellow-lt">未保存</span>}
          </div>
          <div className="d-flex align-items-center gap-2">
            <div className="btn-group btn-group-sm" role="group" aria-label="规则编辑模式">
              <button
                type="button"
                className={`btn ${routingModeTab === "json" ? "btn-primary" : "btn-outline-secondary"}`}
                onClick={() => setRoutingModeTab("json")}
              >
                简洁规则（JSON）
              </button>
              <button
                type="button"
                className={`btn ${routingModeTab === "raw" ? "btn-primary" : "btn-outline-secondary"}`}
                onClick={() => setRoutingModeTab("raw")}
              >
                原生文本
              </button>
            </div>
            <button
              type="button"
              className="btn btn-icon btn-sm btn-outline-secondary"
              title="从配置文件重新读取分流规则"
              aria-label="从配置文件重新读取分流规则"
              disabled={sourcesLoading || busy !== ""}
              onClick={() => {
                setRoutingDirty(false);
                setProfileDirty(false);
                setRoutingFeedback(null);
                loadSources();
              }}
            >
              <IconRefresh size={15} />
            </button>
          </div>
        </div>

        <div className="card-body">
          <div className="d-flex align-items-center gap-2 text-secondary small mb-3">
            <IconLock size={14} className="flex-shrink-0" />
            <span>
              {routingModeTab === "json" ? (
                <>
                  扁平 JSON 存储于 <code>{daeSources.rules_profile_path || "/etc/linux-router-kit/dae-rules.json"}</code>（规则与规则集均按最后一个逗号拆分出口），保存时编译为 <code>routing &#123; ... &#125;</code> 并经 <code>dae validate</code> 校验，失败自动回滚。
                </>
              ) : (
                <>
                  仅读取和编辑 <code>routing &#123; ... &#125;</code> 区块（不回传订阅/节点密钥与其它配置）；保存前经 <code>dae validate</code> 校验，重载失败自动回滚。
                </>
              )}
            </span>
          </div>

          {!daeSources.routing_editable && (
            <div
              className={`alert ${daeSources.legacy_rules_script ? "alert-warning" : "alert-info"} py-2 px-3 small d-flex align-items-start gap-2 mb-3`}
              role="alert"
            >
              {daeSources.legacy_rules_script ? (
                <IconAlertTriangle size={16} className="flex-shrink-0 mt-1" />
              ) : (
                <IconInfoCircle size={16} className="flex-shrink-0 mt-1" />
              )}
              <div>
                <div className="fw-semibold">
                  {daeSources.legacy_rules_script
                    ? "只读保护：旧版规则构建脚本托管"
                    : "当前分流规则为只读"}
                </div>
                <div>
                  {daeSources.routing_read_only_reason ||
                    "当前环境不允许通过面板修改 routing 规则。"}
                </div>
              </div>
            </div>
          )}

          {routingFeedback && (
            <div
              className={`alert ${routingFeedback.kind === "success" ? "alert-success" : "alert-danger"} alert-dismissible py-2 px-3 small mb-3`}
              role="alert"
            >
              <div>{routingFeedback.text}</div>
              <button
                type="button"
                className="btn-close"
                aria-label="关闭提示"
                onClick={() => setRoutingFeedback(null)}
              />
            </div>
          )}

          {daeSources.routing_editable && (
            <div className="d-flex align-items-center gap-2 flex-wrap mb-3">
              <span className="small text-secondary">预置模板（点击填入编辑区）：</span>
              {ROUTING_PRESETS.map((preset) => (
                <button
                  key={preset.key}
                  type="button"
                  className="btn btn-sm btn-outline-secondary"
                  disabled={busy !== ""}
                  onClick={() => {
                    if (routingModeTab === "json") {
                      setProfileDraft(cloneProfile(preset.profile));
                      setProfileDirty(true);
                    } else {
                      setRoutingDraft(preset.body);
                      setRoutingDirty(preset.body !== (daeSources.routing_body || ""));
                    }
                    setRoutingFeedback(null);
                  }}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          )}

          {routingModeTab === "json" ? (
            <div className="d-flex flex-column gap-3">
              <datalist id="lrk-dae-outbound-hints">
                <option value="direct" />
                <option value="proxy" />
              </datalist>

              <div>
                <div className="d-flex align-items-center justify-content-between mb-2">
                  <span className="fw-semibold small">
                    普通规则（<code>rules</code>，一行一条：<code>规则,出口</code>）
                  </span>
                  {daeSources.routing_editable && (
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-primary"
                      disabled={busy !== ""}
                      onClick={() => {
                        setProfileDraft((p) => ({
                          ...p,
                          rules: [...p.rules, "DOMAIN-SUFFIX,,proxy"],
                        }));
                        setProfileDirty(true);
                      }}
                    >
                      <IconPlus size={14} className="me-1" />
                      添加规则
                    </button>
                  )}
                </div>
                {!profileDraft.rules.length ? (
                  <div className="text-secondary small border rounded p-3 text-center">
                    暂无普通规则
                  </div>
                ) : (
                  <div className="d-flex flex-column gap-2">
                    {profileDraft.rules.map((line, idx) => {
                      const [expr, outbound] = splitLastComma(line);
                      return (
                        <div key={`r-${idx}`} className="row g-2 align-items-center">
                          <div className="col">
                            <input
                              type="text"
                              className="form-control form-control-sm font-mono-num"
                              readOnly={!daeSources.routing_editable}
                              value={expr}
                              placeholder="DOMAIN-SUFFIX,openai.com 或 GEOSITE,cn"
                              onChange={(e) => {
                                const next = `${e.target.value},${outbound}`;
                                setProfileDraft((p) => {
                                  const rules = [...p.rules];
                                  rules[idx] = next;
                                  return { ...p, rules };
                                });
                                setProfileDirty(true);
                              }}
                            />
                          </div>
                          <div className="col-sm-3 col-4">
                            <input
                              type="text"
                              list="lrk-dae-outbound-hints"
                              className="form-control form-control-sm font-mono-num"
                              readOnly={!daeSources.routing_editable}
                              value={outbound}
                              placeholder="proxy / direct"
                              onChange={(e) => {
                                const next = `${expr},${e.target.value}`;
                                setProfileDraft((p) => {
                                  const rules = [...p.rules];
                                  rules[idx] = next;
                                  return { ...p, rules };
                                });
                                setProfileDirty(true);
                              }}
                            />
                          </div>
                          {daeSources.routing_editable && (
                            <div className="col-auto">
                              <button
                                type="button"
                                className="btn btn-icon btn-sm btn-outline-danger"
                                aria-label="删除规则"
                                onClick={() => {
                                  setProfileDraft((p) => ({
                                    ...p,
                                    rules: p.rules.filter((_, i) => i !== idx),
                                  }));
                                  setProfileDirty(true);
                                }}
                              >
                                <IconTrash size={14} />
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div>
                <div className="d-flex align-items-center justify-content-between mb-2">
                  <span className="fw-semibold small">
                    规则集（<code>rule_sets</code>，一行一条：<code>https://...,出口</code>）
                  </span>
                  {daeSources.routing_editable && (
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-primary"
                      disabled={busy !== ""}
                      onClick={() => {
                        setProfileDraft((p) => ({
                          ...p,
                          rule_sets: [...p.rule_sets, "https://,proxy"],
                        }));
                        setProfileDirty(true);
                      }}
                    >
                      <IconPlus size={14} className="me-1" />
                      添加规则集
                    </button>
                  )}
                </div>
                {!profileDraft.rule_sets.length ? (
                  <div className="text-secondary small border rounded p-3 text-center">
                    暂无远程规则集
                  </div>
                ) : (
                  <div className="d-flex flex-column gap-2">
                    {profileDraft.rule_sets.map((line, idx) => {
                      const [urlPart, outbound] = splitLastComma(line);
                      return (
                        <div key={`rs-${idx}`} className="row g-2 align-items-center">
                          <div className="col">
                            <input
                              type="text"
                              className="form-control form-control-sm font-mono-num"
                              readOnly={!daeSources.routing_editable}
                              value={urlPart}
                              placeholder="https://example.com/openai.list"
                              onChange={(e) => {
                                const next = `${e.target.value},${outbound}`;
                                setProfileDraft((p) => {
                                  const rule_sets = [...p.rule_sets];
                                  rule_sets[idx] = next;
                                  return { ...p, rule_sets };
                                });
                                setProfileDirty(true);
                              }}
                            />
                          </div>
                          <div className="col-sm-3 col-4">
                            <input
                              type="text"
                              list="lrk-dae-outbound-hints"
                              className="form-control form-control-sm font-mono-num"
                              readOnly={!daeSources.routing_editable}
                              value={outbound}
                              placeholder="proxy / direct"
                              onChange={(e) => {
                                const next = `${urlPart},${e.target.value}`;
                                setProfileDraft((p) => {
                                  const rule_sets = [...p.rule_sets];
                                  rule_sets[idx] = next;
                                  return { ...p, rule_sets };
                                });
                                setProfileDirty(true);
                              }}
                            />
                          </div>
                          {daeSources.routing_editable && (
                            <div className="col-auto">
                              <button
                                type="button"
                                className="btn btn-icon btn-sm btn-outline-danger"
                                aria-label="删除规则集"
                                onClick={() => {
                                  setProfileDraft((p) => ({
                                    ...p,
                                    rule_sets: p.rule_sets.filter((_, i) => i !== idx),
                                  }));
                                  setProfileDirty(true);
                                }}
                              >
                                <IconTrash size={14} />
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="row g-2 align-items-center">
                <div className="col-auto">
                  <label className="col-form-label col-form-label-sm fw-semibold">
                    默认出口（<code>fallback</code>）
                  </label>
                </div>
                <div className="col-sm-4 col-6">
                  <input
                    type="text"
                    list="lrk-dae-outbound-hints"
                    className="form-control form-control-sm font-mono-num"
                    readOnly={!daeSources.routing_editable}
                    value={profileDraft.fallback}
                    placeholder="direct / proxy"
                    onChange={(e) => {
                      setProfileDraft((p) => ({ ...p, fallback: e.target.value }));
                      setProfileDirty(true);
                    }}
                  />
                </div>
              </div>
            </div>
          ) : (
            <>
              <textarea
                className="form-control font-mono-num"
                rows={8}
                spellCheck={false}
                readOnly={!daeSources.routing_editable}
                value={routingDraft}
                onChange={(e) => {
                  const val = e.target.value;
                  setRoutingDraft(val);
                  setRoutingDirty(val !== (daeSources.routing_body || ""));
                  if (routingFeedback) setRoutingFeedback(null);
                }}
                placeholder={"dip(127.0.0.1) -> direct\ndip(geoip:private) -> direct\nfallback: direct"}
              />
              <div className="form-hint small">
                直接填写 <code>routing &#123; ... &#125;</code> 内部规则（不含外层花括号）；例如把最后一行改为{" "}
                <code>fallback: proxy</code> 或 <code>fallback: direct</code>。
              </div>
            </>
          )}
        </div>

        {daeSources.routing_editable && (
          <div className="card-footer d-flex align-items-center justify-content-end gap-2">
            <button
              type="button"
              className="btn btn-outline-secondary"
              disabled={(routingModeTab === "json" ? !profileDirty : !routingDirty) || busy !== ""}
              onClick={() => {
                if (routingModeTab === "json") {
                  setProfileDraft(cloneProfile(daeSources.rules_profile));
                  setProfileDirty(false);
                } else {
                  setRoutingDraft(daeSources.routing_body || "");
                  setRoutingDirty(false);
                }
                setRoutingFeedback(null);
              }}
            >
              还原
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={
                busy !== "" ||
                (routingModeTab === "json"
                  ? !profileDirty && Boolean(daeSources.rules_profile)
                  : !routingDirty && Boolean(daeSources.routing_body))
              }
              onClick={routingModeTab === "json" ? handleSaveProfile : handleSaveRouting}
            >
              <IconCheck size={15} className="me-1" />
              {busy === "save_rules_profile"
                ? "编译校验中…"
                : busy === "save_routing"
                  ? "校验保存中…"
                  : routingModeTab === "json"
                    ? "编译校验并保存"
                    : "校验并保存规则"}
            </button>
          </div>
        )}
      </div>
    ) : null;

  const subCount = daeSources?.entries?.filter((e) => e.kind === "subscription").length || 0;
  const nodeCount = daeSources?.entries?.filter((e) => e.kind === "node").length || 0;
  const showSourcesCard =
    Boolean(daeSources) &&
    (isCustom || (daeSources?.entries?.length || 0) > 0 || Boolean(daeSources?.editable));

  const ipv6AdvisoryCard = ipv6Enabled ? (
    <div className="card">
      <div className="card-status-start bg-azure" />
      <div className="card-body py-3 d-flex align-items-start gap-2">
        <IconInfoCircle size={18} className="text-azure flex-shrink-0 mt-1" />
        <div className="small">
          <div className="fw-semibold mb-1">IPv6 双栈已开启 · DAE 联动提示</div>
          <div className="text-secondary">
            IPv6 双栈已开启：底座已放开 LAN IPv6 与双栈 DNS 转发至 DAE。若代理节点不支持 IPv6
            出站，请在 <code>/etc/dae/config.dae</code> 中为代理域名设置{" "}
            <code>qtype(aaaa) -&gt; reject</code>，或确认已启用 fake-ip /{" "}
            <code>dial_mode: domain</code>。
          </div>
        </div>
      </div>
    </div>
  ) : null;

  const componentGuidanceCard = (() => {
    if (!daeSources) return null;
    if (!daeSources.dae_installed) {
      return (
        <div className="card">
          <div className="card-status-start bg-azure" />
          <div className="card-body py-3">
            <div className="d-flex align-items-start gap-2 mb-3">
              <IconTerminal2 size={18} className="text-azure flex-shrink-0 mt-1" />
              <div className="small">
                <div className="fw-semibold mb-1">尚未检测到 DAE 组件</div>
                <div className="text-secondary">
                  当前系统未安装 <code>dae</code> 二进制。请在路由器终端执行以下任一命令安装，安装完成后刷新此页面即可管理配置与订阅节点：
                </div>
              </div>
            </div>
            <div className="d-flex flex-column gap-2">
              {INSTALL_COMMANDS.map((item) => {
                const isCopied = copiedCmd === item.cmd;
                return (
                  <div
                    key={item.cmd}
                    className="d-flex align-items-center justify-content-between gap-2 flex-wrap p-2 rounded border bg-body-tertiary"
                  >
                    <div className="min-w-0">
                      <code className="font-mono-num small d-block text-break">{item.cmd}</code>
                      <div className="text-secondary" style={{ fontSize: "0.75rem" }}>
                        {item.desc}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-secondary flex-shrink-0"
                      onClick={() => handleCopyCmd(item.cmd)}
                    >
                      {isCopied ? (
                        <>
                          <IconCheck size={14} className="me-1 text-green" /> 已复制
                        </>
                      ) : (
                        <>
                          <IconCopy size={14} className="me-1" /> 复制
                        </>
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      );
    }

    if (!isCustom) {
      return (
        <div className="card">
          <div className="card-status-start bg-azure" />
          <div className="card-body py-3 d-flex align-items-start gap-2">
            <IconInfoCircle size={18} className="text-azure flex-shrink-0 mt-1" />
            <div className="small flex-fill">
              <div className="d-flex align-items-center gap-2 flex-wrap mb-1">
                <span className="fw-semibold">已检测到 DAE 组件</span>
                <span
                  className={`badge ${daeSources.dae_active ? "bg-green-lt" : "bg-secondary-lt"}`}
                >
                  {daeSources.dae_active ? "运行中" : "未运行"}
                </span>
              </div>
              <div className="text-secondary">
                当前使用内建简化策略模式。如需启用完整的自定义 <code>/etc/dae/config.dae</code>（含订阅与节点可视化管理、定时任务与流量日报），请部署或指定{" "}
                <code>{daeSources.config_path || "/etc/dae/config.dae"}</code> 并执行{" "}
                <code>dae validate</code> 校验后启用自定义 DAE 模式。
              </div>
            </div>
          </div>
        </div>
      );
    }

    return null;
  })();

  const sourcesCard = showSourcesCard && daeSources ? (
    <div className="card">
      <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
        <div className="d-flex align-items-center gap-2 flex-wrap">
          <h3 className="card-title d-flex align-items-center gap-2 m-0">
            <IconLink size={18} className="text-primary" />
            订阅与节点管理
          </h3>
          <span className="badge bg-azure-lt font-mono-num">
            订阅 {subCount} · 节点 {nodeCount}
          </span>
          {daeSources.routing_mode && (
            <span
              className={`badge ${
                daeSources.routing_mode === "smart_split"
                  ? "bg-green-lt"
                  : daeSources.routing_mode === "direct_skeleton"
                    ? "bg-secondary-lt"
                    : "bg-blue-lt"
              }`}
            >
              {daeSources.routing_mode === "smart_split"
                ? "智能分流"
                : daeSources.routing_mode === "direct_skeleton"
                  ? "纯净直连"
                  : "自定义规则"}
            </span>
          )}
        </div>
        <button
          type="button"
          className="btn btn-icon btn-sm btn-outline-secondary"
          title="刷新订阅与节点列表"
          aria-label="刷新订阅与节点列表"
          disabled={sourcesLoading || busy !== ""}
          onClick={() => {
            setSourceFeedback(null);
            loadSources();
          }}
        >
          <IconRefresh size={15} />
        </button>
      </div>

      <div className="card-body pb-2">
        <div className="d-flex align-items-center gap-2 text-secondary small mb-3">
          <IconLock size={14} className="flex-shrink-0" />
          <span>为防密钥泄露，仅展示脱敏域名与摘要，提交后经 dae validate 校验并自动热重载</span>
        </div>

        {!daeSources.editable && (
          <div
            className={`alert ${daeSources.legacy_sub_script ? "alert-warning" : "alert-info"} py-2 px-3 small d-flex align-items-start gap-2 mb-3`}
            role="alert"
          >
            {daeSources.legacy_sub_script ? (
              <IconAlertTriangle size={16} className="flex-shrink-0 mt-1" />
            ) : (
              <IconInfoCircle size={16} className="flex-shrink-0 mt-1" />
            )}
            <div>
              <div className="fw-semibold">
                {daeSources.legacy_sub_script ? "只读保护：旧版订阅脚本托管" : "当前配置为只读"}
              </div>
              <div>
                {daeSources.read_only_reason ||
                  "当前环境不允许通过面板增删订阅或节点，仅展示脱敏列表。"}
              </div>
            </div>
          </div>
        )}

        {sourcesError && (
          <div className="alert alert-warning py-2 px-3 small mb-3" role="alert">
            刷新订阅与节点失败：{sourcesError}
          </div>
        )}

        {sourceFeedback && (
          <div
            className={`alert ${sourceFeedback.kind === "success" ? "alert-success" : "alert-danger"} alert-dismissible py-2 px-3 small mb-3`}
            role="alert"
          >
            <div>{sourceFeedback.text}</div>
            <button
              type="button"
              className="btn-close"
              aria-label="关闭提示"
              onClick={() => setSourceFeedback(null)}
            />
          </div>
        )}
      </div>

      <div className="table-responsive border-top">
        <table className="table table-vcenter card-table">
          <thead>
            <tr>
              <th>类型</th>
              <th>名称</th>
              <th>协议 / 主机</th>
              <th>脱敏地址</th>
              <th>代理组</th>
              <th className="text-end">操作</th>
            </tr>
          </thead>
          <tbody>
            {!daeSources.entries?.length ? (
              <tr>
                <td colSpan={6} className="text-secondary text-center py-4 small">
                  {sourcesLoading
                    ? "正在加载订阅与节点…"
                    : daeSources.routing_mode === "direct_skeleton"
                      ? "当前未配置订阅或节点，处于纯净直连模式（全流量直连，不影响正常上网）；添加首条订阅或节点后会自动切换为「国内直连 · 海外代理」分流。"
                      : "暂无已配置的订阅或节点"}
                </td>
              </tr>
            ) : (
              daeSources.entries.map((entry) => {
                const isSub = entry.kind === "subscription";
                const delBusy = busy === `source_del_${entry.kind}_${entry.name}`;
                return (
                  <tr key={`${entry.kind}:${entry.name}`}>
                    <td>
                      <span className={`badge ${isSub ? "bg-azure-lt" : "bg-blue-lt"}`}>
                        {isSub ? "订阅" : "节点"}
                      </span>
                    </td>
                    <td className="font-mono-num small fw-medium text-nowrap">{entry.name}</td>
                    <td>
                      <div className="d-flex align-items-center gap-1 flex-wrap">
                        <span className="badge bg-secondary-lt font-mono-num text-uppercase">
                          {entry.scheme || "—"}
                        </span>
                        <span className="font-mono-num small">{entry.host || "—"}</span>
                      </div>
                    </td>
                    <td className="font-mono-num small text-secondary text-break">
                      {entry.masked_url || "—"}
                    </td>
                    <td>
                      <span
                        className={`badge ${entry.in_proxy_group ? "bg-green-lt" : "bg-secondary-lt"}`}
                      >
                        {entry.in_proxy_group ? "已加入" : "未加入"}
                      </span>
                    </td>
                    <td className="text-end">
                      {daeSources.editable ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-outline-danger"
                          disabled={busy !== ""}
                          onClick={() => setDeleteTarget(entry)}
                        >
                          <IconTrash size={14} className="me-1" />
                          {delBusy ? "删除中…" : "删除"}
                        </button>
                      ) : (
                        <span className="text-secondary small">—</span>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {daeSources.editable && (
        <div className="card-footer bg-body-tertiary">
          <form onSubmit={handleAddSource} noValidate>
            <div className="fw-semibold small mb-2">添加订阅或节点</div>
            <div className="row g-2 align-items-end">
              <div className="col-md-3">
                <label className="form-label small mb-1">类型</label>
                <div className="btn-group w-100" role="group" aria-label="来源类型">
                  <button
                    type="button"
                    className={`btn btn-sm ${sourceKind === "subscription" ? "btn-primary" : "btn-outline-secondary"}`}
                    disabled={busy !== ""}
                    onClick={() => {
                      setSourceKind("subscription");
                      setFormError("");
                    }}
                  >
                    订阅链接
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${sourceKind === "node" ? "btn-primary" : "btn-outline-secondary"}`}
                    disabled={busy !== ""}
                    onClick={() => {
                      setSourceKind("node");
                      setFormError("");
                    }}
                  >
                    单节点链接
                  </button>
                </div>
              </div>

              <div className="col-md-3">
                <label className="form-label small mb-1" htmlFor="dae-source-name">
                  名称
                </label>
                <input
                  id="dae-source-name"
                  type="text"
                  className="form-control form-control-sm font-mono-num"
                  placeholder={sourceKind === "subscription" ? "main_sub" : "hk_node_1"}
                  value={sourceName}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy !== ""}
                  onChange={(e) => {
                    setSourceName(e.target.value);
                    if (formError) setFormError("");
                  }}
                />
              </div>

              <div className="col-md-4">
                <label className="form-label small mb-1" htmlFor="dae-source-url">
                  {sourceKind === "subscription" ? "订阅地址" : "节点链接"}
                </label>
                <div className="input-group input-group-sm">
                  <input
                    id="dae-source-url"
                    type={showUrl ? "text" : "password"}
                    className="form-control font-mono-num"
                    placeholder={
                      sourceKind === "subscription"
                        ? "https://example.com/sub?..."
                        : "vless://... / ss://... / socks5://..."
                    }
                    value={sourceUrl}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy !== ""}
                    onChange={(e) => {
                      setSourceUrl(e.target.value);
                      if (formError) setFormError("");
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn-outline-secondary"
                    title={showUrl ? "隐藏链接" : "显示链接"}
                    aria-label={showUrl ? "隐藏链接" : "显示链接"}
                    onClick={() => setShowUrl((v) => !v)}
                  >
                    {showUrl ? <IconEyeOff size={14} /> : <IconEye size={14} />}
                  </button>
                </div>
              </div>

              <div className="col-md-2">
                <button
                  type="submit"
                  className="btn btn-sm btn-primary w-100"
                  disabled={busy !== ""}
                >
                  <IconPlus size={14} className="me-1" />
                  {busy === "source_add" ? "校验中…" : "校验并添加"}
                </button>
              </div>
            </div>

            <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mt-2">
              <span className="text-secondary" style={{ fontSize: "0.75rem" }}>
                名称规范：字母/数字/下划线/连字符；写入前自动脱敏回显，提交后保留原配置备份
              </span>
              {formError && (
                <span className="text-danger small fw-medium" role="alert">
                  {formError}
                </span>
              )}
            </div>
          </form>
        </div>
      )}
    </div>
  ) : null;

  const deleteConfirmModal = (
    <ConfirmModal
      open={deleteTarget !== null}
      title="确认删除订阅或节点"
      message={
        deleteTarget
          ? `确定删除${deleteTarget.kind === "subscription" ? "订阅" : "节点"}「${deleteTarget.name}」（${deleteTarget.host || deleteTarget.scheme}）吗？系统将更新 ${daeSources?.config_path || "/etc/dae/config.dae"}，执行 dae validate 校验并自动热重载。`
          : ""
      }
      confirmLabel="确认删除"
      danger
      onConfirm={handleConfirmDelete}
      onCancel={() => setDeleteTarget(null)}
    />
  );

  if (!isCustom) {
    return (
      <div className="row row-cards g-3">
        {ipv6AdvisoryCard && <div className="col-12">{ipv6AdvisoryCard}</div>}
        <StructuredConfigPanel component="dae" isActive={isActive} onNotice={onNotice} />
        {componentGuidanceCard && <div className="col-12">{componentGuidanceCard}</div>}
        {sourcesCard && <div className="col-12">{sourcesCard}</div>}
        {routingCard && <div className="col-12">{routingCard}</div>}
        <div className="col-12">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title m-0">内建简化 DAE 策略</h3>
            </div>
            <div className="card-body">
              {ipv6Enabled && proxyOn && (
                <div className="alert alert-warning py-2 px-3 small mb-3">
                  内建 IPv4 策略代理（Proxy）不支持与 IPv6 双栈共存；请关闭内建代理，或部署自定义
                  DAE（<code>/etc/dae/config.dae</code>）。
                </div>
              )}
              <div className="row g-2 mb-3">
                {[
                  { on: false, title: "关闭代理（直连）", desc: "全部流量走常规内核转发" },
                  { on: true, title: "启用内建 DAE", desc: "使用下方规则分流并保护未匹配流量" },
                ].map((opt) => (
                  <div key={String(opt.on)} className="col-md-6 d-flex">
                    <label className="form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0">
                      <input
                        type="radio"
                        name="proxy-mode"
                        className="form-selectgroup-input"
                        checked={proxyOn === opt.on}
                        onChange={() => setProxyOn(opt.on)}
                      />
                      <span className="form-selectgroup-label d-flex align-items-center p-3 text-start h-100 w-100">
                        <span className="flex-fill min-w-0">
                          <span className="form-selectgroup-title fw-semibold d-block">
                            {opt.title}
                          </span>
                          <span className="text-secondary small">{opt.desc}</span>
                        </span>
                        <span className="form-selectgroup-check ms-2 flex-shrink-0" />
                      </span>
                    </label>
                  </div>
                ))}
              </div>
              <label className="form-label">地址与 DNS 规则 JSON</label>
              <textarea
                className="form-control font-mono-num"
                rows={12}
                spellCheck={false}
                value={policyText}
                onChange={(e) => setPolicyText(e.target.value)}
              />
            </div>
            <div className="card-footer text-end">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onPreviewPolicy(proxyOn, policyText)}
              >
                预览代理变更
              </button>
            </div>
          </div>
        </div>
        {deleteConfirmModal}
      </div>
    );
  }

  return (
    <div className="row row-deck row-cards g-3">
      {ipv6AdvisoryCard && <div className="col-12">{ipv6AdvisoryCard}</div>}
      {componentGuidanceCard && <div className="col-12">{componentGuidanceCard}</div>}
      {/* Control Hero Card */}
      <div className="col-12">
        <div className="card">
          <div className={`card-status-top ${daeStatus?.active ? "bg-green" : "bg-warning"}`} />
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconActivity size={18} className="text-primary" />
              DAE 核心运维
            </h3>
            <span className={`status status-lite ${daeStatus?.active ? "status-green" : "status-yellow"}`}>
              <span className="status-dot status-dot-animated" />
              {daeStatus ? (daeStatus.active ? "运行中" : "已停止") : "加载中…"}
            </span>
          </div>
          <div className="card-body">
            <div className="datagrid mb-3">
              <div className="datagrid-item">
                <div className="datagrid-title">配置文件</div>
                <div className="datagrid-content font-mono-num">
                  {daeStatus?.custom_dae || status.plan.custom_dae || "/etc/dae/config.dae"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">自动任务数</div>
                <div className="datagrid-content font-mono-num">
                  {daeStatus?.timers?.length || 0} 个
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">流量统计保存</div>
                <div className="datagrid-content font-mono-num">
                  {daily?.last_saved || "—"}
                </div>
              </div>
            </div>

            <div className="btn-list">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy !== ""}
                onClick={() => runOp("reload")}
              >
                <IconReload size={15} className="me-1" /> 校验并热重载
              </button>
              <button
                type="button"
                className="btn btn-outline-primary"
                disabled={busy !== ""}
                onClick={() => runOp("validate")}
              >
                <IconCheck size={15} className="me-1" /> 校验配置
              </button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() => runOp("sub_refresh")}
              >
                刷新订阅
              </button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() => runOp("rules_rebuild")}
              >
                重编规则
              </button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() => runOp("geo_update")}
              >
                更新 Geo 库
              </button>
              <button
                type="button"
                className="btn btn-icon btn-outline-secondary ms-auto"
                title="刷新面板"
                aria-label="刷新面板"
                disabled={busy !== ""}
                onClick={() => {
                  loadSources();
                  loadDAE().catch((e) => onNotice(e.message));
                }}
              >
                <IconRefresh size={16} />
              </button>
            </div>

            {opOut && <pre className="lrk-pre mt-3">{opOut}</pre>}
          </div>
        </div>
      </div>

      {isManagedSQLiteDAE && daeOverview ? (
        <DaeManagedWorkspace
          overview={daeOverview}
          onReloadOverview={async () => {
            await Promise.all([loadOverview(), loadSources(), loadDAE().catch(() => {})]);
          }}
          onNotice={onNotice}
        />
      ) : (
        <>
          <StructuredConfigPanel component="dae" isActive={isActive} onNotice={onNotice} />

          {/* Subscription & Node Management Card */}
          {sourcesCard && <div className="col-12">{sourcesCard}</div>}

          {/* Routing Rules Editor Card */}
          {routingCard && <div className="col-12">{routingCard}</div>}
        </>
      )}

      {/* Timers Table */}
      <div className="col-xl-7">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title m-0">自动任务定时器</h3>
          </div>
          <div className="table-responsive">
            <table className="table table-vcenter card-table">
              <thead>
                <tr>
                  <th>任务</th>
                  <th>脚本</th>
                  <th>上次结果</th>
                  <th>下次触发</th>
                </tr>
              </thead>
              <tbody>
                {!daeStatus?.timers?.length ? (
                  <tr>
                    <td colSpan={4} className="text-secondary">
                      暂无定时器信息
                    </td>
                  </tr>
                ) : (
                  daeStatus.timers.map((t) => (
                    <tr key={t.name}>
                      <td>
                        <div className="font-mono-num small fw-medium">
                          {t.name.replace("linux-router-kit-", "")}
                        </div>
                        <div className="text-secondary" style={{ fontSize: "0.72rem" }}>
                          {t.enabled || "-"} / {t.active || "-"}
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${t.script_ready ? "bg-green-lt" : "bg-secondary-lt"}`}>
                          {t.script_ready ? "就绪" : "缺脚本"}
                        </span>
                      </td>
                      <td>
                        <span
                          className={`status status-lite ${
                            t.last_result === "success"
                              ? "status-green"
                              : t.last_result
                                ? "status-yellow"
                                : "status-secondary"
                          }`}
                        >
                          <span className="status-dot" />
                          {t.last_result || "未运行"}
                        </span>
                      </td>
                      <td className="small text-secondary">{t.next_trigger || "—"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* 7-Day Traffic with ECharts Stacked Bar + breakdown table */}
      <div className="col-xl-5">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title m-0">近 7 天代理流量</h3>
          </div>
          {!daily?.rows?.length ? (
            <div className="card-body">
              <div className="empty py-3">
                <p className="empty-title">暂无流量日报</p>
              </div>
            </div>
          ) : (
            <>
              <div className="card-body pb-2 border-bottom">
                <DaeDailyChart rows={daily.rows} />
              </div>
              <div className="table-responsive">
                <table className="table table-vcenter card-table table-sm">
                  <thead>
                    <tr>
                      <th>日期</th>
                      <th className="text-end">下载</th>
                      <th className="text-end">上传</th>
                      <th className="text-end">合计</th>
                    </tr>
                  </thead>
                  <tbody>
                    {daily.rows.map((r) => {
                      const dl = Number(r.download_gb) || 0;
                      const ul = Number(r.upload_gb) || 0;
                      const tot = Number(r.total_gb) || dl + ul;
                      return (
                        <tr key={r.date}>
                          <td className="font-mono-num small text-secondary">{r.date}</td>
                          <td className="text-end font-mono-num small text-primary text-nowrap">
                            {dl.toFixed(2)} GB
                          </td>
                          <td className="text-end font-mono-num small text-orange text-nowrap">
                            {ul.toFixed(2)} GB
                          </td>
                          <td className="text-end font-mono-num small fw-semibold text-nowrap">
                            {tot.toFixed(2)} GB
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Collapsible Logs */}
      <div className="col-12">
        <div className="card">
          <div className="card-body py-3">
            <details>
              <summary className="small fw-medium" style={{ cursor: "pointer" }}>
                查看最近 DAE 与任务日志（已脱敏）
              </summary>
              <pre className="lrk-pre mt-2">{daeStatus?.logs || "加载中…"}</pre>
            </details>
          </div>
        </div>
      </div>
      {deleteConfirmModal}
    </div>
  );
}
