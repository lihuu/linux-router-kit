import { useEffect, useState } from "react";

export interface ThemeTokens {
  isDark: boolean;
  primary: string;
  orange: string;
  teal: string;
  bodyColor: string;
  secondaryColor: string;
  borderColor: string;
  surface: string;
  surfaceSecondary: string;
}

const FALLBACK_LIGHT: ThemeTokens = {
  isDark: false,
  primary: "rgb(6, 111, 209)",
  orange: "rgb(247, 103, 7)",
  teal: "rgb(12, 166, 120)",
  bodyColor: "rgb(24, 36, 51)",
  secondaryColor: "rgb(102, 115, 130)",
  borderColor: "rgb(220, 225, 231)",
  surface: "rgb(255, 255, 255)",
  surfaceSecondary: "rgb(246, 248, 251)",
};

const FALLBACK_DARK: ThemeTokens = {
  isDark: true,
  primary: "rgb(66, 153, 225)",
  orange: "rgb(247, 103, 7)",
  teal: "rgb(12, 166, 120)",
  bodyColor: "rgb(241, 245, 249)",
  secondaryColor: "rgb(148, 163, 184)",
  borderColor: "rgb(45, 55, 72)",
  surface: "rgb(31, 41, 55)",
  surfaceSecondary: "rgb(21, 31, 44)",
};

/**
 * Resolves any modern CSS color expression (oklch, light-dark, color-mix, var)
 * into a plain rgb()/rgba() string that ECharts / ZRender Canvas 2D can parse reliably.
 */
function readThemeTokens(): ThemeTokens {
  const isDark = document.documentElement.getAttribute("data-bs-theme") === "dark";
  const fb = isDark ? FALLBACK_DARK : FALLBACK_LIGHT;

  const canvas = document.createElement("canvas");
  canvas.width = 1;
  canvas.height = 1;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });

  const container = document.body || document.documentElement;
  const probe = document.createElement("span");
  probe.style.position = "fixed";
  probe.style.visibility = "hidden";
  probe.style.pointerEvents = "none";
  probe.style.width = "0";
  probe.style.height = "0";
  container.appendChild(probe);

  const resolve = (varName: string, fallback: string): string => {
    try {
      probe.style.color = "";
      probe.style.color = `var(${varName})`;
      const computed = getComputedStyle(probe).color;
      if (!computed) return fallback;

      const rgbMatch = computed.match(
        /^rgba?\(\s*([\d.]+)\s*[, ]\s*([\d.]+)\s*[, ]\s*([\d.]+)(?:\s*[,/]\s*([\d.]+))?\s*\)$/i,
      );
      if (rgbMatch) {
        const r = Math.round(Number(rgbMatch[1]));
        const g = Math.round(Number(rgbMatch[2]));
        const b = Math.round(Number(rgbMatch[3]));
        const a = rgbMatch[4] !== undefined ? Number(rgbMatch[4]) : 1;
        if (a <= 0) return fallback;
        return a >= 1 ? `rgb(${r}, ${g}, ${b})` : `rgba(${r}, ${g}, ${b}, ${a.toFixed(3)})`;
      }

      if (!ctx) return fallback;
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = "rgba(0, 0, 0, 0)";
      ctx.fillStyle = computed;
      ctx.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
      if (a === 0) return fallback;
      if (a === 255) return `rgb(${r}, ${g}, ${b})`;
      return `rgba(${r}, ${g}, ${b}, ${(a / 255).toFixed(3)})`;
    } catch {
      return fallback;
    }
  };

  try {
    return {
      isDark,
      primary: resolve("--tblr-primary", fb.primary),
      orange: resolve("--tblr-orange", fb.orange),
      teal: resolve("--tblr-teal", fb.teal),
      bodyColor: resolve("--tblr-body-color", fb.bodyColor),
      secondaryColor: resolve("--tblr-secondary-color", fb.secondaryColor),
      borderColor: resolve("--tblr-border-color", fb.borderColor),
      surface: resolve("--tblr-bg-surface", fb.surface),
      surfaceSecondary: resolve("--tblr-bg-surface-secondary", fb.surfaceSecondary),
    };
  } finally {
    probe.remove();
  }
}

export function useThemeTokens(): ThemeTokens {
  const [tokens, setTokens] = useState<ThemeTokens>(() =>
    typeof window !== "undefined" ? readThemeTokens() : FALLBACK_LIGHT,
  );

  useEffect(() => {
    let rafId = 0;
    const sync = () => {
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        setTokens(readThemeTokens());
      });
    };

    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-bs-theme", "data-bs-theme-primary", "data-bs-theme-base"],
    });
    sync();

    return () => {
      cancelAnimationFrame(rafId);
      observer.disconnect();
    };
  }, []);

  return tokens;
}

export function withAlpha(color: string, alpha: number): string {
  const c = color.trim();
  const a = Math.max(0, Math.min(1, alpha));

  if (c.startsWith("#")) {
    let hex = c.slice(1);
    if (hex.length === 3) {
      hex = hex[0] + hex[0] + hex[1] + hex[1] + hex[2] + hex[2];
    }
    if (hex.length === 6) {
      const r = parseInt(hex.slice(0, 2), 16);
      const g = parseInt(hex.slice(2, 4), 16);
      const b = parseInt(hex.slice(4, 6), 16);
      if (Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b)) {
        return `rgba(${r}, ${g}, ${b}, ${a})`;
      }
    }
  }

  const rgbMatch = c.match(/^rgba?\(\s*([\d.]+)\s*[, ]\s*([\d.]+)\s*[, ]\s*([\d.]+)/i);
  if (rgbMatch) {
    return `rgba(${Math.round(Number(rgbMatch[1]))}, ${Math.round(Number(rgbMatch[2]))}, ${Math.round(Number(rgbMatch[3]))}, ${a})`;
  }

  return `rgba(6, 111, 209, ${a})`;
}
