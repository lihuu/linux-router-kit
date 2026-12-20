import { useEffect, useMemo, useRef, useState } from "react";
import { init, graphic, type ECharts, type EChartsOption } from "../lib/echarts";
import { fmtRate } from "../lib/format";
import { useThemeTokens, withAlpha } from "../lib/useThemeTokens";
import type { TrafficPayload } from "../types";

const BINARY_STEPS = [
  256,
  512,
  1024,
  2 * 1024,
  5 * 1024,
  10 * 1024,
  25 * 1024,
  50 * 1024,
  100 * 1024,
  250 * 1024,
  500 * 1024,
  1024 * 1024,
  2 * 1024 * 1024,
  5 * 1024 * 1024,
  10 * 1024 * 1024,
  25 * 1024 * 1024,
  50 * 1024 * 1024,
  100 * 1024 * 1024,
  250 * 1024 * 1024,
  500 * 1024 * 1024,
  1024 * 1024 * 1024,
];

function calcNiceBinaryAxis(peakBps: number): { max: number; interval: number } {
  const minStep = Math.max(peakBps / 4, 256);
  let step = BINARY_STEPS[BINARY_STEPS.length - 1];
  for (const candidate of BINARY_STEPS) {
    if (candidate >= minStep) {
      step = candidate;
      break;
    }
  }
  return { max: step * 4, interval: step };
}

function fmtAxisRate(bps: number): string {
  if (bps <= 0) return "0";
  const KB = 1024;
  const MB = 1024 * 1024;
  const GB = 1024 * 1024 * 1024;
  const strip = (n: number) => (Number.isInteger(n) ? String(n) : n.toFixed(1).replace(/\.0$/, ""));
  if (bps >= GB) return `${strip(bps / GB)} GB/s`;
  if (bps >= MB) return `${strip(bps / MB)} MB/s`;
  if (bps >= KB) return `${strip(bps / KB)} KB/s`;
  return `${Math.round(bps)} B/s`;
}

export function BandwidthChart({
  data,
  winMode,
  ifMode,
  compact = false,
}: {
  data: TrafficPayload | null;
  winMode: "2s" | "1m";
  ifMode: "wan" | "lan";
  compact?: boolean;
}) {
  const hostRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<ECharts | null>(null);
  const tokens = useThemeTokens();
  const [showRx, setShowRx] = useState(true);
  const [showTx, setShowTx] = useState(true);

  const raw = (winMode === "1m" ? data?.history_1m : data?.history_2s) || [];
  const pts = useMemo(
    () =>
      raw.map((p) => ({
        ts: p.ts_ms || 0,
        rx: ifMode === "lan" ? p.lan_rx_bps || 0 : p.wan_rx_bps || 0,
        tx: ifMode === "lan" ? p.lan_tx_bps || 0 : p.wan_tx_bps || 0,
      })),
    [raw, ifMode],
  );

  const ifaceName =
    ifMode === "lan" ? data?.lan_iface || "LAN" : data?.wan_iface || "WAN";
  const curRx = pts.length ? pts[pts.length - 1].rx : 0;
  const curTx = pts.length ? pts[pts.length - 1].tx : 0;

  let peak = 0;
  let visiblePeak = 0;
  for (const p of pts) {
    if (p.rx > peak) peak = p.rx;
    if (p.tx > peak) peak = p.tx;
    if (showRx && p.rx > visiblePeak) visiblePeak = p.rx;
    if (showTx && p.tx > visiblePeak) visiblePeak = p.tx;
  }

  const toggleRx = () => {
    if (showRx && !showTx) return;
    setShowRx((v) => !v);
  };

  const toggleTx = () => {
    if (showTx && !showRx) return;
    setShowTx((v) => !v);
  };

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const chart = init(el, undefined, { renderer: "canvas" });
    chartRef.current = chart;

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(el);

    return () => {
      ro.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;

    const fmtT = (ms: number) =>
      ms
        ? new Date(ms).toLocaleTimeString("zh-CN", {
            hour12: false,
            hour: "2-digit",
            minute: "2-digit",
            ...(winMode === "1m" ? {} : { second: "2-digit" }),
          })
        : "";

    const labels = pts.map((p) => fmtT(p.ts));
    const rxData = pts.map((p) => Math.max(0, p.rx));
    const txData = pts.map((p) => Math.max(0, p.tx));
    const { max, interval } = calcNiceBinaryAxis(visiblePeak);

    const series: NonNullable<EChartsOption["series"]> = [];
    if (showRx) {
      series.push({
        name: "下载",
        type: "line",
        smooth: 0.25,
        smoothMonotone: "x",
        showSymbol: false,
        symbol: "circle",
        symbolSize: 6,
        lineStyle: { width: 2.2, color: tokens.primary },
        itemStyle: { color: tokens.primary },
        areaStyle: {
          color: new graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: withAlpha(tokens.primary, 0.22) },
            { offset: 1, color: withAlpha(tokens.primary, 0.01) },
          ]),
        },
        data: rxData,
        z: 3,
      });
    }
    if (showTx) {
      series.push({
        name: "上传",
        type: "line",
        smooth: 0.25,
        smoothMonotone: "x",
        showSymbol: false,
        symbol: "circle",
        symbolSize: 6,
        lineStyle: { width: 2, color: tokens.orange },
        itemStyle: { color: tokens.orange },
        areaStyle: {
          color: new graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: withAlpha(tokens.orange, 0.14) },
            { offset: 1, color: withAlpha(tokens.orange, 0.01) },
          ]),
        },
        data: txData,
        z: 2,
      });
    }

    const option: EChartsOption = {
      animation: true,
      animationDuration: 300,
      animationDurationUpdate: 180,
      grid: {
        left: 6,
        right: 12,
        top: 12,
        bottom: 4,
        containLabel: true,
      },
      tooltip: {
        trigger: "axis",
        confine: true,
        backgroundColor: tokens.surface,
        borderColor: tokens.borderColor,
        borderWidth: 1,
        padding: [8, 12],
        textStyle: {
          color: tokens.bodyColor,
          fontSize: 12,
        },
        axisPointer: {
          type: "line",
          lineStyle: {
            color: tokens.borderColor,
            type: "dashed",
            width: 1,
          },
        },
        formatter(params: unknown) {
          const list = Array.isArray(params) ? params : [];
          if (!list.length) return "";
          const idx = typeof list[0]?.dataIndex === "number" ? list[0].dataIndex : -1;
          const timeLabel = idx >= 0 && pts[idx] ? fmtT(pts[idx].ts) : String(list[0]?.axisValueLabel || "");
          const rows = list.map((item) => {
            const name = item.seriesName === "上传" ? "上传" : "下载";
            const color = item.seriesName === "上传" ? tokens.orange : tokens.primary;
            const val = typeof item.value === "number" ? item.value : Number(item.value) || 0;
            return `<div style="display:flex;align-items:center;justify-content:space-between;gap:14px;margin-top:3px;">
              <span style="display:inline-flex;align-items:center;gap:6px;">
                <span style="width:8px;height:8px;border-radius:999px;background:${color};display:inline-block;"></span>
                ${name}
              </span>
              <strong style="font-family:ui-monospace,Menlo,monospace;font-variant-numeric:tabular-nums;">${fmtRate(val)}</strong>
            </div>`;
          });
          return `<div style="font-family:ui-monospace,Menlo,monospace;font-size:11px;color:${tokens.secondaryColor};margin-bottom:2px;">${timeLabel}</div>${rows.join("")}`;
        },
      },
      xAxis: {
        type: "category",
        boundaryGap: false,
        data: labels,
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: {
          color: tokens.secondaryColor,
          fontSize: 11,
          fontFamily: "ui-monospace, Menlo, monospace",
          hideOverlap: true,
        },
      },
      yAxis: {
        type: "value",
        min: 0,
        max,
        interval,
        axisLine: { show: false },
        axisTick: { show: false },
        splitLine: {
          lineStyle: {
            color: tokens.borderColor,
            type: "dashed",
            opacity: tokens.isDark ? 0.55 : 0.8,
          },
        },
        axisLabel: {
          color: tokens.secondaryColor,
          fontSize: 11,
          fontFamily: "ui-monospace, Menlo, monospace",
          formatter: (val: number) => fmtAxisRate(val),
        },
      },
      series,
    };

    chart.setOption(option, { notMerge: true, lazyUpdate: true });
  }, [pts, winMode, tokens, showRx, showTx, visiblePeak]);

  return (
    <div className="d-flex flex-column flex-fill h-100">
      <div className="row g-3 mb-3 align-items-end">
        <div className="col-4">
          <button
            type="button"
            className={`lrk-series-toggle${showRx ? "" : " is-off"}`}
            onClick={toggleRx}
            aria-pressed={showRx}
            title={showRx ? "点击隐藏下载曲线" : "点击显示下载曲线"}
          >
            <div className="subheader d-flex align-items-center gap-1">
              <span className="status-dot" style={{ backgroundColor: "var(--tblr-primary)" }} />
              下载 ({ifaceName})
            </div>
            <div className="h2 mb-0 font-mono-num">{fmtRate(curRx)}</div>
          </button>
        </div>
        <div className="col-4">
          <button
            type="button"
            className={`lrk-series-toggle${showTx ? "" : " is-off"}`}
            onClick={toggleTx}
            aria-pressed={showTx}
            title={showTx ? "点击隐藏上传曲线" : "点击显示上传曲线"}
          >
            <div className="subheader d-flex align-items-center gap-1">
              <span className="status-dot" style={{ backgroundColor: "var(--tblr-orange)" }} />
              上传 ({ifaceName})
            </div>
            <div className="h2 mb-0 font-mono-num">{fmtRate(curTx)}</div>
          </button>
        </div>
        <div className="col-4">
          <div className="subheader">窗口峰值 · {pts.length} 点</div>
          <div className="h2 mb-0 font-mono-num text-secondary">{fmtRate(peak)}</div>
        </div>
      </div>

      <div className="lrk-chart-wrap" role="img" aria-label="实时带宽趋势图">
        <div ref={hostRef} className={compact ? "lrk-chart-box compact" : "lrk-chart-box"} />
        {pts.length < 2 && (
          <div className="lrk-chart-empty">
            {pts.length ? "正在积累采样点（每 2 秒更新）…" : "暂无采样历史"}
          </div>
        )}
      </div>
    </div>
  );
}
