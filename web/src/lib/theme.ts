export type ThemeMode = "light" | "dark";

export type NavLayout = "top" | "sidebar";

export type PrimaryColor =
  | "blue"
  | "azure"
  | "indigo"
  | "purple"
  | "teal"
  | "green"
  | "orange"
  | "red";

export type BaseTone = "slate" | "gray" | "zinc" | "neutral";

export interface ThemeState {
  mode: ThemeMode;
  primary: PrimaryColor;
  base: BaseTone;
  layout: NavLayout;
}

export const PRIMARY_OPTIONS: { id: PrimaryColor; label: string; hex: string }[] = [
  { id: "blue", label: "钴蓝", hex: "#066fd1" },
  { id: "azure", label: "天青", hex: "#4299e1" },
  { id: "indigo", label: "靛蓝", hex: "#4263eb" },
  { id: "purple", label: "暮紫", hex: "#ae3ec9" },
  { id: "teal", label: "碧绿", hex: "#0ca678" },
  { id: "green", label: "翡翠", hex: "#2fb344" },
  { id: "orange", label: "琥珀", hex: "#f76707" },
  { id: "red", label: "赤红", hex: "#d63939" },
];

export const BASE_OPTIONS: { id: BaseTone; label: string }[] = [
  { id: "slate", label: "Slate" },
  { id: "gray", label: "Gray" },
  { id: "zinc", label: "Zinc" },
  { id: "neutral", label: "Neutral" },
];

const THEME_STORAGE_KEY = "lrk_theme";

export const DEFAULT_THEME: ThemeState = {
  mode: "light",
  primary: "blue",
  base: "slate",
  layout: "top",
};

export function loadTheme(): ThemeState {
  try {
    const raw = localStorage.getItem(THEME_STORAGE_KEY);
    if (!raw) return DEFAULT_THEME;
    const parsed = JSON.parse(raw) as Partial<ThemeState>;
    const mode: ThemeMode = parsed.mode === "dark" ? "dark" : "light";
    const primary = PRIMARY_OPTIONS.some((o) => o.id === parsed.primary)
      ? (parsed.primary as PrimaryColor)
      : DEFAULT_THEME.primary;
    const base = BASE_OPTIONS.some((o) => o.id === parsed.base)
      ? (parsed.base as BaseTone)
      : DEFAULT_THEME.base;
    const layout: NavLayout = parsed.layout === "sidebar" ? "sidebar" : "top";
    return { mode, primary, base, layout };
  } catch {
    return DEFAULT_THEME;
  }
}

export function applyTheme(theme: ThemeState) {
  const root = document.documentElement;
  root.setAttribute("data-bs-theme", theme.mode);
  root.setAttribute("data-bs-theme-primary", theme.primary);
  root.setAttribute("data-bs-theme-base", theme.base);
  root.setAttribute(
    "data-bs-navbar-position",
    theme.layout === "sidebar" ? "combined" : "horizontal",
  );
  try {
    localStorage.setItem(THEME_STORAGE_KEY, JSON.stringify(theme));
  } catch {
    // ignore storage errors
  }
}
