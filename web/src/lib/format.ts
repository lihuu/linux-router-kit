import type { DiffItem, Plan, PortForward } from "../types";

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
