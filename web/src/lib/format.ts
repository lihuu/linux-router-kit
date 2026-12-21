import type { DiffItem, IPv6Config, IPv6FirewallRule, Plan, PortForward } from "../types";

export function fmtUptime(sec?: number): string {
  if (!sec || sec <= 0) return "未知";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return `${d ? d + " 天 " : ""}${h ? h + " 小时 " : ""}${m} 分钟`;
}

export function fmtExpiry(exp?: number): string {
  if (!exp) return "永久/未知";
  const left = exp - Math.floor(Date.now() / 1000);
  if (left <= 0) return "即将到期";
  const h = Math.floor(left / 3600);
  const m = Math.floor((left % 3600) / 60);
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

export function fmtBytes(n?: number): string {
  const v = Number(n || 0);
  if (v < 1024) return `${v} B`;
  if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
  if (v < 1073741824) return `${(v / 1048576).toFixed(2)} MB`;
  return `${(v / 1073741824).toFixed(2)} GB`;
}

export function fmtRate(bps?: number | null): string {
  if (bps === null || bps === undefined || Number.isNaN(bps) || bps < 0) return "—";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1048576) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / 1048576).toFixed(2)} MB/s`;
}

export function formatPFHits(
  pf: PortForward,
  counters: Record<string, [number, number]>,
): string {
  if (pf.disabled) return "已停用";
  const protos = pf.protocol === "both" ? ["tcp", "udp"] : [pf.protocol];
  let pkts = 0;
  let bytes = 0;
  let found = false;
  for (const pr of protos) {
    const c = counters[`${pr}:${pf.external_port}`];
    if (c) {
      pkts += c[0];
      bytes += c[1];
      found = true;
    }
  }
  if (!found) return "0 pkts";
  return `${pkts.toLocaleString()} pkts / ${fmtBytes(bytes)}`;
}

export function splitListInput(raw: string): string[] {
  return String(raw || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function fmtLifetime(sec?: number): string {
  if (!sec || sec <= 0) return "—";
  if (sec < 60) return `${sec}s`;
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return h > 0 ? `${d} 天 ${h} 小时` : `${d} 天`;
  if (h > 0) return m > 0 ? `${h}h ${m}m` : `${h}h`;
  return `${m}m`;
}

export function generateRandomULAPrefix(): string {
  const bytes = new Uint8Array(5);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const g0 = (0xfd00 | bytes[0]).toString(16);
  const g1Val = (bytes[1] << 8) | bytes[2];
  const g2Val = (bytes[3] << 8) | bytes[4];
  const g1 = (g1Val === 0 ? 1 : g1Val).toString(16);
  const g2 = (g2Val === 0 ? 1 : g2Val).toString(16);
  return `${g0}:${g1}:${g2}::/64`;
}

export async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fallback below
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

function effectiveIPv6WANMode(v6: IPv6Config | undefined, wanMode: string): string {
  const m = v6?.wan?.mode || "";
  if (m) return m;
  return wanMode === "static" ? "static" : "auto";
}

function effectiveIPv6LANMode(v6: IPv6Config | undefined): string {
  return v6?.lan?.mode || "slaac";
}

function describeIPv6WAN(v6: IPv6Config | undefined, wanMode: string): string {
  const m = effectiveIPv6WANMode(v6, wanMode);
  if (m === "static") {
    const parts = [v6?.wan?.address_cidr, v6?.wan?.gateway ? `GW ${v6.wan.gateway}` : ""].filter(Boolean);
    return `static${parts.length ? `（${parts.join(" · ")}）` : ""}`;
  }
  if (m === "disabled") {
    return "disabled（关闭 WAN IPv6）";
  }
  const pdOn = v6?.wan?.request_pd !== false;
  const hint = v6?.wan?.pd_hint_length || 60;
  return `auto（${pdOn ? `请求 PD /${hint}` : "不请求 PD"}）`;
}

function describeIPv6LAN(v6: IPv6Config | undefined): string {
  const m = effectiveIPv6LANMode(v6);
  if (m === "disabled") {
    return "仅路由器本机 IPv6（关闭 LAN 分发）";
  }
  const extras: string[] = [];
  if (v6?.lan?.static_prefix) extras.push(`静态前缀 ${v6.lan.static_prefix}`);
  if (v6?.lan?.ula_enabled) extras.push(`ULA ${v6.lan.ula_prefix || "已开启"}`);
  return `SLAAC + 无状态 DHCPv6${extras.length ? `（${extras.join(" · ")}）` : ""}`;
}

function formatIPv6RulePort(r: IPv6FirewallRule): string {
  return r.port_end && r.port_end !== r.port ? `${r.port}-${r.port_end}` : String(r.port);
}

export function buildDiffItems(before: Plan, after: Plan): DiffItem[] {
  const items: DiffItem[] = [];
  const bc = before.Config;
  const ac = after.Config;

  if (JSON.stringify(bc.wan) !== JSON.stringify(ac.wan)) {
    const detail = ac.wan.address_cidr
      ? ` (${ac.wan.address_cidr})`
      : ac.wan.pppoe
        ? ` (${ac.wan.pppoe.username} · MTU ${ac.wan.pppoe.mtu || 1492})`
        : "";
    items.push({
      kind: "mod",
      text: `修改 WAN 上网设置：${bc.wan.mode} → ${ac.wan.mode}${detail}`,
    });
  }

  if (bc.lan.dhcp_start !== ac.lan.dhcp_start || bc.lan.dhcp_end !== ac.lan.dhcp_end) {
    items.push({
      kind: "mod",
      text: `修改 DHCP 地址池：${ac.lan.dhcp_start || ""} – ${ac.lan.dhcp_end || ""}`,
    });
  }

  const diffList = <T,>(
    oldArr: T[] | undefined,
    newArr: T[] | undefined,
    keyFn: (item: T) => string,
    labelFn: (item: T) => string,
  ) => {
    const om = new Map((oldArr || []).map((x) => [keyFn(x), x]));
    const nm = new Map((newArr || []).map((x) => [keyFn(x), x]));
    for (const [k, v] of nm) {
      if (!om.has(k)) {
        items.push({ kind: "add", text: `新增 ${labelFn(v)}` });
      } else if (JSON.stringify(om.get(k)) !== JSON.stringify(v)) {
        items.push({ kind: "mod", text: `修改 ${labelFn(v)}` });
      }
    }
    for (const [k, v] of om) {
      if (!nm.has(k)) {
        items.push({ kind: "del", text: `删除 ${labelFn(v)}` });
      }
    }
  };

  diffList(
    bc.lan.static_leases,
    ac.lan.static_leases,
    (x) => x.mac,
    (x) => `静态绑定 ${x.ip} (${x.mac}${x.name ? " · " + x.name : ""})`,
  );

  diffList(
    bc.routes,
    ac.routes,
    (x) => x.to,
    (x) => `静态路由 ${x.to} → ${x.via} (${x.scope || "lan"})`,
  );

  diffList(
    bc.port_forwards,
    ac.port_forwards,
    (x) => `${x.protocol}:${x.external_port}`,
    (x) =>
      `端口映射 ${x.protocol.toUpperCase()}/${x.external_port} → ${x.internal_ip}:${x.internal_port || x.external_port}${x.disabled ? " [已停用]" : ""}`,
  );

  // IPv6 dual-stack config diff
  const bv6 = bc.ipv6;
  const av6 = ac.ipv6;
  const bv6On = Boolean(bv6?.enabled);
  const av6On = Boolean(av6?.enabled);
  const beforeIPv6Count = items.length;
  if (bv6On !== av6On) {
    items.push({
      kind: av6On ? "add" : "del",
      text: av6On
        ? `开启 IPv6 双栈（WAN: ${describeIPv6WAN(av6, ac.wan.mode)}；LAN: ${describeIPv6LAN(av6)}）`
        : "关闭 IPv6 双栈（恢复纯 IPv4 单栈）",
    });
  }
  if (JSON.stringify(bv6?.wan || null) !== JSON.stringify(av6?.wan || null)) {
    if (!(bv6On !== av6On && !av6On)) {
      if (bv6On === av6On) {
        items.push({
          kind: "mod",
          text: `修改 IPv6 WAN 配置：${describeIPv6WAN(bv6, bc.wan.mode)} → ${describeIPv6WAN(av6, ac.wan.mode)}`,
        });
      }
    }
  }
  if (JSON.stringify(bv6?.lan || null) !== JSON.stringify(av6?.lan || null)) {
    if (!(bv6On !== av6On && !av6On)) {
      if (bv6On === av6On) {
        items.push({
          kind: "mod",
          text: `修改 IPv6 LAN 分发：${describeIPv6LAN(bv6)} → ${describeIPv6LAN(av6)}`,
        });
      }
    }
  }
  if (
    items.length === beforeIPv6Count &&
    JSON.stringify(bv6 || null) !== JSON.stringify(av6 || null)
  ) {
    items.push({ kind: "mod", text: "更新 IPv6 双栈配置" });
  }

  // IPv6 Pinhole rules diff
  const beforeRulesCount = items.length;
  diffList(
    bc.ipv6_rules,
    ac.ipv6_rules,
    (x) => `${x.protocol}:${x.match_mode || "suffix"}:${x.target}:${formatIPv6RulePort(x)}`,
    (x) => {
      const pLabel = x.protocol === "both" ? "TCP+UDP" : x.protocol.toUpperCase();
      const modeLabel = (x.match_mode || "suffix") === "address" ? "完整地址" : "接口后缀";
      return `IPv6 入站放行 ${pLabel}/${formatIPv6RulePort(x)} → ${x.target}（${modeLabel}${x.name ? " · " + x.name : ""}）${x.disabled ? " [已停用]" : ""}`;
    },
  );
  if (
    items.length === beforeRulesCount &&
    JSON.stringify(bc.ipv6_rules || []) !== JSON.stringify(ac.ipv6_rules || [])
  ) {
    items.push({
      kind: "mod",
      text: `更新 IPv6 入站放行规则（共 ${(ac.ipv6_rules || []).length} 条）`,
    });
  }

  diffList(
    bc.lan.management,
    ac.lan.management,
    (x) => `${x.protocol}:${x.port}`,
    (x) => `管理端口放行 ${x.protocol.toUpperCase()}/${x.port}`,
  );

  if (
    Boolean(bc.lan.tailscale_management) !== Boolean(ac.lan.tailscale_management) ||
    JSON.stringify(bc.tailscale || null) !== JSON.stringify(ac.tailscale || null)
  ) {
    items.push({
      kind: "mod",
      text: `更新 Tailscale 联动配置（管理:${ac.lan.tailscale_management ? "开" : "关"} / 41641:${ac.tailscale?.allow_wan_direct ? "开" : "关"} / 子网:${ac.tailscale?.advertise_lan ? "开" : "关"} / ExitNode:${ac.tailscale?.exit_node ? "开" : "关"}）`,
    });
  }

  if (JSON.stringify(before.Proxy || null) !== JSON.stringify(after.Proxy || null)) {
    items.push({ kind: "mod", text: "修改内建 DAE 代理策略" });
  }

  if (!items.length) {
    items.push({ kind: "mod", text: "当前表单与现网配置一致，无待变更项" });
  }

  return items;
}

export function clonePlan(p: Plan): Plan {
  return JSON.parse(JSON.stringify(p)) as Plan;
}
