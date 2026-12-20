import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

const EXTERNAL_IMPORT_RE = /@import\s+(?:url\()?["']?https?:\/\/[^"')]+["']?\)?[^;]*;/gi;
const EXTERNAL_FONT_FACE_RE = /@font-face\s*\{[^}]*url\(["']?https?:\/\/[^}]*\}/gi;

function stripExternalCdnCss(): Plugin {
  return {
    name: "strip-external-cdn-css",
    enforce: "pre",
    transform(code, id) {
      if (!id.endsWith(".css")) return null;
      const cleaned = code
        .replace(EXTERNAL_IMPORT_RE, "")
        .replace(EXTERNAL_FONT_FACE_RE, "");
      if (cleaned === code) return null;
      return { code: cleaned, map: null };
    },
    generateBundle(_options, bundle) {
      for (const item of Object.values(bundle)) {
        if (item.type === "asset" && item.fileName.endsWith(".css") && typeof item.source === "string") {
          item.source = item.source
            .replace(EXTERNAL_IMPORT_RE, "")
            .replace(EXTERNAL_FONT_FACE_RE, "");
        }
      }
    },
  };
}

export default defineConfig({
  base: "/",
  plugins: [react(), stripExternalCdnCss()],
  build: {
    outDir: "../internal/gateway/webdist",
    emptyOutDir: true,
    assetsInlineLimit: 4096,
    rollupOptions: {
      output: {
        manualChunks: {
          echarts: ["echarts"],
        },
      },
    },
  },
  server: {
    proxy: {
      "/api": {
        target: process.env.LRK_API_TARGET || "https://192.168.2.1:8443",
        changeOrigin: true,
        secure: false,
        configure(proxy) {
          const target = process.env.LRK_API_TARGET || "https://192.168.2.1:8443";
          proxy.on("proxyReq", (proxyReq) => {
            if (proxyReq.getHeader("origin")) {
              proxyReq.setHeader("origin", target);
            }
          });
        },
      },
    },
  },
});
