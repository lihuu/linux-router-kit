import { useEffect, useRef } from "react";
import { init, graphic, type ECharts, type EChartsOption } from "../lib/echarts";
import { fmtRate } from "../lib/format";
import { useThemeTokens, withAlpha } from "../lib/useThemeTokens";

export function Sparkline({
  values,
  timestamps,
  height = 48,
  label = "下载",
}: {
  values: number[];
  timestamps?: number[];
  height?: number;
  label?: string;
}) {
  const hostRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<ECharts | null>(null);
  const tokens = useThemeTokens();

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

    const hasData = values.length >= 2;
    const option: EChartsOption = {
      animation: true,
      animationDuration: 250,
      animationDurationUpdate: 160,
      grid: { left: 0, right: 0, top: 6, bottom: 0 },
      tooltip: hasData
        ? {
            trigger: "axis",
            appendToBody: true,
            confine: false,
            backgroundColor: tokens.surface,
            borderColor: tokens.borderColor,
            borderWidth: 1,
            padding: [4, 8],
            textStyle: { color: tokens.bodyColor, fontSize: 11 },
            axisPointer: {
              type: "line",
              lineStyle: { color: withAlpha(tokens.primary, 0.45), width: 1 },
            },
            formatter(params: unknown) {
              const list = Array.isArray(params) ? params : [];
              if (!list.length) return "";
              const idx = typeof list[0]?.dataIndex === "number" ? list[0].dataIndex : -1;
              const ts = idx >= 0 && timestamps ? timestamps[idx] : 0;
              const timeText = ts
                ? new Date(ts).toLocaleTimeString("zh-CN", {
                    hour12: false,
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  })
                : "";
              const val = typeof list[0]?.value === "number" ? list[0].value : Number(list[0]?.value) || 0;
              const prefix = timeText
                ? `<span style="color:${tokens.secondaryColor};margin-right:6px;">${timeText}</span>`
                : `<span style="color:${tokens.secondaryColor};margin-right:6px;">${label}</span>`;
              return `<div style="font-family:ui-monospace,Menlo,monospace;">${prefix}<strong>${fmtRate(val)}</strong></div>`;
            },
          }
        : { show: false },
      xAxis: {
        type: "category",
        boundaryGap: false,
        show: false,
        data: values.map((_, i) => i),
      },
      yAxis: {
        type: "value",
        show: false,
        min: 0,
      },
      series: [
        {
          name: label,
          type: "line",
          smooth: 0.25,
          smoothMonotone: "x",
          showSymbol: false,
          symbol: "circle",
          symbolSize: 5,
          lineStyle: {
            width: 2,
            color: tokens.primary,
          },
          itemStyle: {
            color: tokens.primary,
          },
          areaStyle: {
            color: new graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: withAlpha(tokens.primary, 0.28) },
              { offset: 1, color: withAlpha(tokens.primary, 0.02) },
            ]),
          },
          data: hasData ? values.map((v) => Math.max(0, v)) : [],
        },
      ],
    };

    chart.setOption(option, { notMerge: true, lazyUpdate: true });
  }, [values, timestamps, label, tokens]);

  return (
    <div
      ref={hostRef}
      style={{ width: "100%", height: `${height}px` }}
      aria-label={`${label}趋势迷你图`}
    />
  );
}
