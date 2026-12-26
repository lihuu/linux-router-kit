#!/bin/sh
set -eu
# Run from the repository root on a Linux builder (or with dpkg-deb available).
# A cross-built binary may be supplied in ROUTER_KIT_BIN.
#
# By default this builds the router package (5 core systemd units + bundled lrk-mitm
# optional component; set ROUTER_KIT_SKIP_MITM=1 to omit lrk-mitm). Third-party
# proxy addons are bundled when supplied via ROUTER_KIT_DAE (+ ROUTER_KIT_DAE_ASSETS)
# and/or ROUTER_KIT_ADDONS.
# Pre-built binaries may be supplied via ROUTER_KIT_BIN and ROUTER_KIT_MITM_BIN.
version=${1:?version}
output=${2:?output directory}
dpkg --validate-version "$version"
mkdir -p "$output"
output_abs=$(cd "$output" && pwd)
for old in "$output_abs"/.build-deb-stage.*; do
 [ -e "$old" ] && rm -rf "$old"
done
stage_root=$(mktemp -d "$output_abs/.build-deb-stage.XXXXXX")
trap 'rm -rf "$stage_root"' EXIT INT TERM
stage="$stage_root/pkg"
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/lib/systemd/system" "$stage_root/tmp"
export TMPDIR="$stage_root/tmp"

if [ "${ROUTER_KIT_SKIP_WEB_BUILD:-0}" != "1" ] && [ -f "web/package.json" ]; then
 if command -v pnpm >/dev/null 2>&1; then
  [ -d "web/node_modules" ] || pnpm --dir web install --frozen-lockfile
  pnpm --dir web run build
 elif command -v npm >/dev/null 2>&1; then
  [ -d "web/node_modules" ] || npm --prefix web install --no-audit --no-fund
  npm --prefix web run build
 elif [ ! -f "internal/gateway/webdist/index.html" ]; then
  echo "error: web/ exists but neither pnpm/npm nor prebuilt internal/gateway/webdist/index.html is available" >&2
  exit 1
 fi
fi

if [ -z "${ROUTER_KIT_BIN:-}" ]; then
 commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
 GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X linux-router-kit/internal/gateway.BuildVersion=$version -X linux-router-kit/internal/gateway.BuildCommit=$commit" -o "$stage/usr/bin/router-kit" ./cmd/router-kit
else
 install -m755 "$ROUTER_KIT_BIN" "$stage/usr/bin/router-kit"
fi

# Core router systemd slice, targets, and units (early guard, unified daemon, dnsmasq, pppoe, dhcp6c).
install -m644 packaging/linux-router-kit.slice "$stage/usr/lib/systemd/system/linux-router-kit.slice"
for unit in \
 linux-router-kit-core.target \
 linux-router-kit-components.target \
 linux-router-kit.service \
 linux-router-kit-guard.service \
 linux-router-kit-dns.service \
 linux-router-kit-pppoe.service \
 linux-router-kit-dhcp6c.service; do
 install -m644 "packaging/$unit" "$stage/usr/lib/systemd/system/$unit"
done

# Optional first-party component: lrk-mitm (included by default unless ROUTER_KIT_SKIP_MITM=1).
if [ "${ROUTER_KIT_SKIP_MITM:-0}" != "1" ]; then
 mitm_bin=${ROUTER_KIT_MITM_BIN:-}
 if [ -z "$mitm_bin" ]; then
  if [ -n "${ROUTER_KIT_MITM_TARGET:-}" ]; then
   cargo build --release --manifest-path tools/lrk-mitm/Cargo.toml --target "$ROUTER_KIT_MITM_TARGET"
   mitm_bin="tools/lrk-mitm/target/$ROUTER_KIT_MITM_TARGET/release/lrk-mitm"
  else
   cargo build --release --manifest-path tools/lrk-mitm/Cargo.toml
   mitm_bin="tools/lrk-mitm/target/release/lrk-mitm"
  fi
 fi
 install -Dm755 "$mitm_bin" "$stage/usr/lib/linux-router-kit/lrk-mitm"
 ln -sf /usr/lib/linux-router-kit/lrk-mitm "$stage/usr/bin/lrk-mitm"
 install -m644 packaging/linux-router-kit-mitm.service "$stage/usr/lib/systemd/system/linux-router-kit-mitm.service"
 install -Dm644 tools/lrk-mitm/examples/lrk-mitm.toml.example "$stage/usr/share/linux-router-kit/mitm/config.toml.example"
 install -Dm644 tools/lrk-mitm/examples/demo-adblock.sgmodule "$stage/usr/share/linux-router-kit/mitm/examples/demo-adblock.sgmodule"
 install -Dm644 tools/lrk-mitm/examples/scripts/clean-feed.js "$stage/usr/share/linux-router-kit/mitm/examples/scripts/clean-feed.js"
fi

# Optional component: DAE (only included when explicitly provided).
if [ -n "${ROUTER_KIT_DAE:-}" ]; then
 assets=${ROUTER_KIT_DAE_ASSETS:?ROUTER_KIT_DAE requires ROUTER_KIT_DAE_ASSETS}
 install -Dm755 "$ROUTER_KIT_DAE" "$stage/usr/lib/linux-router-kit/dae"
 for file in geoip.dat geosite.dat; do
  install -Dm644 "$assets/$file" "$stage/usr/share/linux-router-kit/dae/$file"
 done
 for unit in \
  linux-router-kit-dae.service \
  linux-router-kit-dae-geo.service \
  linux-router-kit-dae-geo.timer \
  linux-router-kit-dae-rules.service \
  linux-router-kit-dae-rules.timer \
  linux-router-kit-dae-sub.service \
  linux-router-kit-dae-sub.timer; do
  install -m644 "packaging/$unit" "$stage/usr/lib/systemd/system/$unit"
 done
fi

# Optional components: Xray / node-dns / home-dns (home-dns reuses system /usr/sbin/dnsmasq).
if [ -n "${ROUTER_KIT_ADDONS:-}" ]; then
 install -Dm755 "$ROUTER_KIT_ADDONS/local/bin/xray" "$stage/usr/lib/linux-router-kit/xray"
 for f in geoip.dat geosite.dat; do
  install -Dm644 "$ROUTER_KIT_ADDONS/local/share/xray-$f" "$stage/usr/share/linux-router-kit/xray/$f"
 done
 for unit in \
  linux-router-kit-xray.service \
  linux-router-kit-node-dns.service \
  linux-router-kit-home-dns.service; do
  install -m644 "packaging/$unit" "$stage/usr/lib/systemd/system/$unit"
 done
fi

install -Dm755 packaging/dhcp6c-hook "$stage/usr/lib/linux-router-kit/dhcp6c-hook"
install -Dm644 packaging/needrestart-linux-router-kit.conf "$stage/etc/needrestart/conf.d/90-linux-router-kit.conf"
install -Dm755 packaging/ppp-ip-up "$stage/etc/ppp/ip-up.d/90-linux-router-kit"
install -Dm755 packaging/ppp-ip-down "$stage/etc/ppp/ip-down.d/90-linux-router-kit"
install -Dm755 packaging/ppp-ipv6-up "$stage/etc/ppp/ipv6-up.d/90-linux-router-kit"
install -Dm755 packaging/ppp-ipv6-down "$stage/etc/ppp/ipv6-down.d/90-linux-router-kit"
install -m755 packaging/postinst packaging/prerm packaging/postrm "$stage/DEBIAN/"
cat >"$stage/DEBIAN/control" <<EOF
Package: linux-router-kit
Version: $version
Section: net
Priority: optional
Architecture: amd64
Maintainer: Linux Router Kit <maintainer@linux-router-kit.invalid>
Depends: systemd, systemd-resolved, iproute2, netplan.io, nftables, dnsmasq-base, procps, tcpdump, iputils-ping, bind9-dnsutils, ppp, dhcpcd-base
Description: Linux Router Kit IPv4/IPv6 dual-stack home router core
 Standalone Ubuntu Server 26.04 LTS IPv4/IPv6 dual-stack router core with
 Netlink telemetry, unified event-driven control daemon, LAN console,
 managed DHCPv6-PD, and optional addon hooks.
EOF
chmod 755 "$stage"
dpkg-deb --root-owner-group -Zgzip -z2 --build "$stage" "$output/linux-router-kit_${version}_amd64.deb"
