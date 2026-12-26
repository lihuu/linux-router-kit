import { describe, expect, it } from "vitest";
import type { Plan, PortForward } from "../types";
import {
  clonePlan,
  fmtBytes,
  fmtLifetime,
  fmtRate,
  fmtUptime,
  formatPFHits,
  splitListInput,
} from "./format";

describe("fmtBytes", () => {
  it("formats zero and undefined as 0 B", () => {
    expect(fmtBytes(0)).toBe("0 B");
    expect(fmtBytes(undefined)).toBe("0 B");
  });

  it("formats bytes, KB, MB, and GB boundaries", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(1024)).toBe("1.0 KB");
    expect(fmtBytes(1536)).toBe("1.5 KB");
    expect(fmtBytes(1048576)).toBe("1.00 MB");
    expect(fmtBytes(1073741824)).toBe("1.00 GB");
    expect(fmtBytes(2.5 * 1073741824)).toBe("2.50 GB");
  });

  it("passes negative values through the < 1024 branch", () => {
    expect(fmtBytes(-10)).toBe("-10 B");
  });

  it("handles NaN gracefully as 0 B via fallback", () => {
    expect(fmtBytes(Number.NaN)).toBe("0 B");
  });
});

describe("fmtRate", () => {
  it("returns em-dash for null, undefined, NaN, and negative rates", () => {
    expect(fmtRate(null)).toBe("—");
    expect(fmtRate(undefined)).toBe("—");
    expect(fmtRate(Number.NaN)).toBe("—");
    expect(fmtRate(-1)).toBe("—");
  });

  it("formats zero, B/s, KB/s, and MB/s", () => {
    expect(fmtRate(0)).toBe("0 B/s");
    expect(fmtRate(99.6)).toBe("100 B/s");
    expect(fmtRate(1024)).toBe("1.0 KB/s");
    expect(fmtRate(2048)).toBe("2.0 KB/s");
    expect(fmtRate(1048576)).toBe("1.00 MB/s");
    expect(fmtRate(5.25 * 1048576)).toBe("5.25 MB/s");
  });
});

describe("fmtUptime", () => {
  it("returns 未知 for undefined, zero, or negative values", () => {
    expect(fmtUptime(undefined)).toBe("未知");
    expect(fmtUptime(0)).toBe("未知");
    expect(fmtUptime(-60)).toBe("未知");
  });

  it("formats minutes, hours, and days", () => {
    expect(fmtUptime(45)).toBe("0 分钟");
    expect(fmtUptime(300)).toBe("5 分钟");
    expect(fmtUptime(3660)).toBe("1 小时 1 分钟");
    expect(fmtUptime(90060)).toBe("1 天 1 小时 1 分钟");
    expect(fmtUptime(86400)).toBe("1 天 0 分钟");
  });
});

describe("fmtLifetime", () => {
  it("returns em-dash for missing or non-positive durations", () => {
    expect(fmtLifetime(undefined)).toBe("—");
    expect(fmtLifetime(0)).toBe("—");
    expect(fmtLifetime(-5)).toBe("—");
  });

  it("formats seconds, minutes, hours, and days", () => {
    expect(fmtLifetime(30)).toBe("30s");
    expect(fmtLifetime(120)).toBe("2m");
    expect(fmtLifetime(3600)).toBe("1h");
    expect(fmtLifetime(3900)).toBe("1h 5m");
    expect(fmtLifetime(86400)).toBe("1 天");
    expect(fmtLifetime(93600)).toBe("1 天 2 小时");
  });
});

describe("splitListInput", () => {
  it("splits on commas and newlines, trimming whitespace and skipping empties", () => {
    expect(splitListInput(" 1.1.1.1 , 8.8.8.8\n\n9.9.9.9 , ")).toEqual([
      "1.1.1.1",
      "8.8.8.8",
      "9.9.9.9",
    ]);
    expect(splitListInput("")).toEqual([]);
  });
});

describe("formatPFHits", () => {
  const basePf: PortForward = {
    protocol: "tcp",
    external_port: 8443,
    internal_ip: "192.168.2.10",
  };

  it("marks disabled forwards", () => {
    expect(formatPFHits({ ...basePf, disabled: true }, { "tcp:8443": [10, 2048] })).toBe("已停用");
  });

  it("returns 0 pkts when no counter matches", () => {
    expect(formatPFHits(basePf, {})).toBe("0 pkts");
  });

  it("sums tcp and udp counters when protocol is both", () => {
    expect(
      formatPFHits(
        { ...basePf, protocol: "both" },
        { "tcp:8443": [3, 1024], "udp:8443": [2, 1024] },
      ),
    ).toBe("5 pkts / 2.0 KB");
  });
});

describe("clonePlan", () => {
  it("deep-clones nested plan config without sharing mutable references", () => {
    const plan: Plan = {
      Config: {
        wan: { interface: "enp1s0", mode: "dhcp", dns: ["1.1.1.1"] },
        lan: {
          interfaces: ["enp2s0"],
          address_cidr: "192.168.2.1/24",
          static_leases: [{ mac: "aa:bb:cc:dd:ee:ff", ip: "192.168.2.10", name: "nas" }],
        },
        port_forwards: [{ protocol: "tcp", external_port: 8080, internal_ip: "192.168.2.10" }],
      },
      Proxy: { enabled: true, nested: { mode: "rule" } },
    };

    const copy = clonePlan(plan);
    expect(copy).toEqual(plan);
    expect(copy).not.toBe(plan);
    expect(copy.Config).not.toBe(plan.Config);
    expect(copy.Config.lan.static_leases).not.toBe(plan.Config.lan.static_leases);
    expect(copy.Proxy).not.toBe(plan.Proxy);

    copy.Config.wan.mode = "static";
    copy.Config.lan.static_leases![0].name = "changed";
    (copy.Proxy!.nested as Record<string, unknown>).mode = "direct";

    expect(plan.Config.wan.mode).toBe("dhcp");
    expect(plan.Config.lan.static_leases![0].name).toBe("nas");
    expect((plan.Proxy!.nested as Record<string, unknown>).mode).toBe("rule");
  });
});
