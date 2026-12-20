---
version: alpha
name: Router Kit Console
description: Crisp industrial network-appliance light theme in Charcoal Slate and Cobalt Blue for Router Kit home gateway management. Calm, authoritative, zero green/purple tint, strict tabular monospace telemetry, and unmistakable safety guardrails.
colors:
  primary: "#1D4ED8"
  secondary: "#1E293B"
  tertiary: "#B45309"
  neutral: "#F5F7FA"
  surface: "#FFFFFF"
  surfaceSubtle: "#EFF6FF"
  surfaceMuted: "#E2E8F0"
  ink: "#0F172A"
  inkMuted: "#475569"
  border: "#CBD5E1"
  danger: "#B91C1C"
  dangerBg: "#FEE2E2"
  success: "#0369A1"
  successBg: "#E0F2FE"
  warningBg: "#FEF3C7"
typography:
  h1:
    fontFamily: Inter
    fontSize: 1.5rem
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  h2:
    fontFamily: Inter
    fontSize: 1.0625rem
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "-0.01em"
  body-md:
    fontFamily: Inter
    fontSize: 0.9375rem
    fontWeight: 400
    lineHeight: 1.55
  label-sm:
    fontFamily: Inter
    fontSize: 0.75rem
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "0.02em"
  mono-data:
    fontFamily: JetBrains Mono
    fontSize: 0.8125rem
    fontWeight: 500
    lineHeight: 1.45
rounded:
  sm: 6px
  md: 8px
  lg: 10px
  pill: 999px
spacing:
  xs: 4px
  sm: 8px
  md: 16px
  lg: 24px
  xl: 32px
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "#FFFFFF"
    rounded: "{rounded.sm}"
    padding: 10px
    typography: "{typography.body-md}"
  button-primary-hover:
    backgroundColor: "#1E40AF"
    textColor: "#FFFFFF"
  button-secondary:
    backgroundColor: "#E2E8F0"
    textColor: "#1E293B"
    rounded: "{rounded.sm}"
    padding: 10px
  button-danger:
    backgroundColor: "{colors.dangerBg}"
    textColor: "{colors.danger}"
    rounded: "{rounded.sm}"
    padding: 8px
  sidebar-item-active:
    backgroundColor: "#2563EB"
    textColor: "#FFFFFF"
    rounded: "{rounded.sm}"
    padding: 10px
  card:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.lg}"
    padding: 20px
  badge-ok:
    backgroundColor: "{colors.successBg}"
    textColor: "{colors.success}"
    rounded: "{rounded.pill}"
    padding: 4px
  badge-warn:
    backgroundColor: "{colors.warningBg}"
    textColor: "#92400E"
    rounded: "{rounded.pill}"
    padding: 4px
  badge-off:
    backgroundColor: "{colors.surfaceMuted}"
    textColor: "#475569"
    rounded: "{rounded.pill}"
    padding: 4px
  input-field:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
    padding: 10px
  notice-warning:
    backgroundColor: "{colors.warningBg}"
    textColor: "#78350F"
    rounded: "{rounded.md}"
    padding: 14px
  app-canvas:
    backgroundColor: "{colors.neutral}"
    textColor: "{colors.ink}"
  wizard-callout:
    backgroundColor: "{colors.surfaceSubtle}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: 16px
  muted-label:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.inkMuted}"
  table-header:
    backgroundColor: "{colors.border}"
    textColor: "{colors.ink}"
---

## Overview

**Router Kit Console** is a zero-dependency, single-binary embedded gateway administration interface for home and lab Linux routers. Its visual language follows a **Charcoal Slate & Cobalt Blue** network-appliance aesthetic: neutral architectural grays keep long-running dashboards effortless to read, crisp cobalt blue drives primary actions, and strict tabular monospace telemetry makes IPs, MACs, and port rules scannable at a glance.

The layout uses a persistent left two-tier sidebar (monitoring, network settings with sub-pages, security, proxy, diagnostics) paired with focused single-purpose white cards on the right.

## Colors

- **Primary (`#1D4ED8` Cobalt Blue):** Reserved strictly for primary confirmation actions, active sidebar selection (`#2563EB`), focus rings, and interactive links. Zero neon, zero purple, zero green dominance.
- **Secondary (`#1E293B` Charcoal Slate):** Anchors the persistent left navigation rail (`236px`) with crisp white and cool gray `#CBD5E1` typography.
- **Tertiary (`#B45309` Guardrail Amber):** Exclusively signals transaction pending confirmation (the 120-second rollback countdown bar) or cautionary warnings on `#FEF3C7`.
- **Neutral Canvas (`#F5F7FA`) & Surface (`#FFFFFF`):** Cool mist canvas separates crisp white cards bounded by hairline `#CBD5E1` / `#E2E8F0` borders instead of blurred shadows.
- **Operational Status (`#0369A1` on `#E0F2FE`):** Clean sky-steel tone for active/running states; tiny `6px` hardware LED indicators (`#10B981` only for physical Ethernet UP / `#94A3B8` for DOWN) mirror real RJ45 port LEDs without tinting cards.
- **Danger (`#B91C1C` on `#FEE2E2`):** Used solely for rule deletion, stopping services, and drop/block indicators.

## Typography

- **UI Sans (`Inter` / `Noto Sans SC`):** Clean, crisp sans-serif (`15px` base body, `24px` page headings, `17px` card section headers).
- **Telemetry Monospace (`JetBrains Mono`):** Mandatory with `tabular-nums` for IPv4 addresses, CIDR prefixes, MAC addresses, TCP/UDP port numbers, link speeds (`1000 Mbps`), nftables counters, and raw log lines.

## Layout

- **App Shell:** Fixed left navigation rail (`236px` desktop, collapsible drawer `< 900px`, `#1E293B`) with grouped primary items (`系统概览`, `监控中心`, `网络配置`, `安全与远控`, `DAE 与代理`, `诊断与日志`) and compact sub-links under `网络配置` (`WAN 上网`, `DHCP 与静态绑定`, `静态路由与路由表`, `端口映射`).
- **Focused Work Area:** Max content width `1200px` with `20px–24px` spacing rhythm. Each sub-page focuses on one task using clean white cards.
- **Persistent Guardrail Slot:** Pending 120-second rollback transactions render as a pinned amber banner at the top of the workspace (`#pending`).

## Elevation & Depth

- **Flat Precision (`0px` blur default):** Cards rely on `1px solid #E2E8F0` hairline borders on `#F5F7FA` canvas.
- **Drawer / Confirmation Overlay:** Diff drawers and modals use crisp elevation (`0 12px 32px rgba(15, 23, 42, 0.14)`).

## Shapes

- **Compact Precision Radii:** `6px` for buttons, inputs, and port tiles; `8px` for banners and wizard callouts; `10px` for primary cards; `999px` pills for status badges.

## Components

- **Physical Port Strip:** Horizontal 6-port appliance bar (`enp1s0` WAN through `enp6s0` `br-lan`) showing subtle hardware link dot, `1000M` speed pill, role tag (`WAN` / `LAN`), and interface name.
- **Rule Tables with Inline Edit & Hit Counters:** Port forwarding and static route tables show status pill, protocol/port pair, live `nft` packet/byte hit counter pill, and inline `编辑` / `启用|停用` / `删除` actions.
- **Human-Readable Diff Summary:** Previews highlight concise `+ 新增`, `~ 修改`, `- 删除` summary lines before collapsing full JSON into an expandable `<details>` block.
- **Wizard Callout (`#EFF6FF`):** Multi-step guided selection cards use selectable `#1D4ED8` border-highlighted option tiles with plain-language rule previews.

## Do's and Don'ts

- **Do:** Keep the console self-contained with zero external CDN dependencies in production HTML.
- **Do:** Maintain high contrast slate (`#0F172A` / `#1E293B`) and cobalt (`#1D4ED8`) consistency across all views.
- **Don't:** Use dark green themes or purple/violet AI gradients.
- **Don't:** Dump raw `preview.before`/`after` JSON blobs as the primary diff view.
