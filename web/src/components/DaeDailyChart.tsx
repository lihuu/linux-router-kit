import { useEffect, useMemo, useRef } from "react";
import { init, type ECharts, type EChartsOption } from "../lib/echarts";
import { useThemeTokens } from "../lib/useThemeTokens";

export interface DaeDailyRow {
  date: string;
  upload_gb: number | string;
  download_gb: number | string;
  total_gb: number | string;
}

export function DaeDailyChart({ rows }: { rows: DaeDailyRow[] }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<ECharts | null>(null);
  const tokens = useThemeTokens();

  const ordered = useMemo(() => [...rows].reverse(), [rows]);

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

    const dates = ordered.map((r) => (r.date.length >= 10 ? r.date.slice(5) : r.date));
    const dlData = ordered.map((r) => Number(r.download_gb) || 0);
    const ulData = ordered.map((r) => Number(r.upload_gb) || 0);

    const option: EChartsOption = {
      animation: true,
      animationDuration: 300,
      grid: {
        left: 6,
        right: 8,
        top: 28,
        bottom: 4,
        containLabel: true,
      },
      legend: {
        right: 0,
        top: 0,
        itemWidth: 10,
        itemHeight: 10,
        icon: "roundRect",
        textStyle: {
          color: tokens.secondaryColor,
          fontSize: 12,
        },
        data: ["下载 (GB)", "上传 (GB)"],
      },
      tooltip: {
        trigger: "axis",
        axisPointer: {
          type: "line",
          lineStyle: {
            color: tokens.borderColor,
            type: "dashed",
            width: 1,
          },
        },
        confine: true,
        backgroundColor: tokens.surface,
        borderColor: tokens.borderColor,
        borderWidth: 1,
        padding: [8, 12],
        textStyle: { color: tokens.bodyColor, fontSize: 12 },
        formatter(params: unknown) {
          const list = Array.isArray(params) ? params : [];
          if (!list.length) return "";
          const idx = typeof list[0]?.dataIndex === "number" ? list[0].dataIndex : -1;
          const row = idx >= 0 ? ordered[idx] : null;
          if (!row) return "";
          const dl = Number(row.download_gb) || 0;
          const ul = Number(row.upload_gb) || 0;
          const total = Number(row.total_gb) || dl + ul;
          return `<div style="font-family:ui-monospace,Menlo,monospace;font-size:11px;color:${tokens.secondaryColor};margin-bottom:4px;">${row.date}</div>
            <div style="display:flex;justify-content:space-between;gap:14px;">
              <span style="display:inline-flex;align-items:center;gap:6px;"><span style="width:8px;height:8px;border-radius:2px;background:${tokens.primary};"></span>下载</span>
              <strong style="font-family:ui-monospace,Menlo,monospace;">${dl.toFixed(2)} GB</strong>
            </div>
            <div style="display:flex;justify-content:space-between;gap:14px;margin-top:2px;">
              <span style="display:inline-flex;align-items:center;gap:6px;"><span style="width:8px;height:8px;border-radius:2px;background:${tokens.orange};"></span>上传</span>
              <strong style="font-family:ui-monospace,Menlo,monospace;">${ul.toFixed(2)} GB</strong>
            </div>
            <div style="border-top:1px solid ${tokens.borderColor};margin-top:5px;padding-top:4px;display:flex;justify-content:space-between;gap:14px;">
              <span>合计</span>
              <strong style="font-family:ui-monospace,Menlo,monospace;">${total.toFixed(2)} GB</strong>
            </div>`;
        },
      },
      xAxis: {
        type: "category",
        data: dates,
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: {
          color: tokens.secondaryColor,
          fontSize: 11,
          fontFamily: "ui-monospace, Menlo, monospace",
        },
      },
      yAxis: {
        type: "value",
        min: 0,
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
          formatter: (val: number) => `${val} G`,
        },
      },
      series: [
        {
          name: "下载 (GB)",
          type: "bar",
          stack: "total",
          barMaxWidth: 28,
          itemStyle: { color: tokens.primary },
          data: dlData,
        },
        {
          name: "上传 (GB)",
          type: "bar",
          stack: "total",
          barMaxWidth: 28,
          itemStyle: { color: tokens.orange, borderRadius: [4, 4, 0, 0] },
          data: ulData,
        },
      ],
    };

    chart.setOption(option, { notMerge: false, lazyUpdate: true });
  }, [ordered, tokens]);

  return (
    <div
      ref={hostRef}
      style={{ width: "100%", height: "190px" }}
      role="img"
      aria-label="近 7 天代理流量柱状图"
    />
  );
}
