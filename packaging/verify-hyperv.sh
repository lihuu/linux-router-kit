#!/usr/bin/env bash
set -euo pipefail

# End-to-end Hyper-V Ubuntu 26.04 regression suite for linux-router-kit.
# Runs from a developer workstation with SSH access to `windows-11`.
# By default it restores the clean reusable VM checkpoint both at startup
# (deterministic baseline) and on exit.
#
# Usage:
#   ./packaging/verify-hyperv.sh [--no-restore] [--skip-initial-restore]
#                                [--upgrade-from <deb-path>] [--version 0.4.3~rc1]
#
# Flags:
#   --no-restore            Skip restoring the clean VM checkpoint on exit.
#   --skip-initial-restore  Skip restoring the clean VM checkpoint at startup.
#   --upgrade-from <path>   Install baseline .deb first, record service state/PID,
#                           then upgrade to the newly built .deb and verify update.
#   --version <ver>         Package version for the newly built .deb (default: 0.4.3~rc1).
#
# Environment overrides:
#   LRK_WIN_HOST=windows-11
#   LRK_VM_NAME=lrk-router-2604
#   LRK_VM_SNAPSHOT=lrk-ready-2g-20261225
#   LRK_VM_USER=ubuntu
#   LRK_VM_IP=                 # auto-resolved from Hyper-V Default Switch ARP if empty

WIN_HOST="${LRK_WIN_HOST:-windows-11}"
VM_NAME="${LRK_VM_NAME:-lrk-router-2604}"
VM_SNAPSHOT="${LRK_VM_SNAPSHOT:-lrk-ready-2g-20261225}"
VM_USER="${LRK_VM_USER:-ubuntu}"
VM_IP="${LRK_VM_IP:-}"
VERSION="${LRK_TEST_VERSION:-0.4.3~rc1}"
RESTORE_ON_EXIT=1
SKIP_INITIAL_RESTORE=0
UPGRADE_FROM=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-restore) RESTORE_ON_EXIT=0; shift ;;
    --skip-initial-restore) SKIP_INITIAL_RESTORE=1; shift ;;
    --upgrade-from) UPGRADE_FROM="${2:?missing deb path for --upgrade-from}"; shift 2 ;;
    --version) VERSION="${2:?missing version}"; shift 2 ;;
    -h|--help) sed -n '4,25p' "$0"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

HAS_UPGRADE_FROM=0
if [[ -n "$UPGRADE_FROM" ]]; then
  if [[ ! -f "$UPGRADE_FROM" ]]; then
    echo "ERROR: --upgrade-from file not found: $UPGRADE_FROM" >&2
    exit 2
  fi
  HAS_UPGRADE_FROM=1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lrk-verify-hyperv.XXXXXX")"

win_ps() {
  local script="\$ProgressPreference = 'SilentlyContinue'; $1"
  local enc
  enc="$(python3 -c 'import base64,sys; print(base64.b64encode(sys.stdin.read().encode("utf-16le")).decode())' <<<"$script")"
  ssh -n -o BatchMode=yes -o ConnectTimeout=8 -o ControlMaster=no -o ControlPath=none \
    "$WIN_HOST" "powershell -NoProfile -EncodedCommand $enc"
}

restore_checkpoint() {
  echo "==> Restoring $VM_NAME to checkpoint $VM_SNAPSHOT"
  if ! win_ps "\$ErrorActionPreference='Stop'; Restore-VMSnapshot -VMName '$VM_NAME' -Name '$VM_SNAPSHOT' -Confirm:\$false" >/dev/null; then
    echo "ERROR: failed to restore $VM_NAME to checkpoint $VM_SNAPSHOT" >&2
    return 1
  fi
  echo "    checkpoint restored."
  return 0
}

SUITE_OK=0
cleanup() {
  local body_rc=$?
  local restore_rc=0
  set +e
  if [[ "$RESTORE_ON_EXIT" -eq 1 ]]; then
    restore_checkpoint || restore_rc=$?
  fi
  rm -rf "$WORK_DIR"
  if [[ "$body_rc" -ne 0 && "$restore_rc" -ne 0 ]]; then
    echo "ERROR: verification failed (exit=$body_rc) AND checkpoint restore failed (exit=$restore_rc)" >&2
    exit "$body_rc"
  fi
  if [[ "$restore_rc" -ne 0 ]]; then
    echo "ERROR: checkpoint restore failed after suite (exit=$restore_rc)" >&2
    exit "$restore_rc"
  fi
  if [[ "$body_rc" -eq 0 && "$SUITE_OK" -eq 1 ]]; then
    echo "==> SUCCESS: All Hyper-V Ubuntu 26.04 regression checks passed!"
  fi
  exit "$body_rc"
}
trap cleanup EXIT

echo "==> Step 1: Resolve VM IP & initial checkpoint state ($VM_SNAPSHOT)"
if [[ "$SKIP_INITIAL_RESTORE" -eq 0 ]]; then
  restore_checkpoint
else
  echo "    skipping initial checkpoint restore (--skip-initial-restore)"
fi
if [[ -z "$VM_IP" ]]; then
  VM_IP="$(win_ps "
\$mac = (Get-VMNetworkAdapter -VMName '$VM_NAME' | Where-Object { \$_.SwitchName -eq 'Default Switch' } | Select-Object -First 1).MacAddress
if (-not \$mac) { throw 'No Default Switch adapter found' }
\$norm = (\$mac -replace '(.{2})(?=.)', '\$1-').ToUpper()
\$ip = (Get-NetNeighbor -AddressFamily IPv4 | Where-Object { \$_.LinkLayerAddress -eq \$norm } | Select-Object -First 1).IPAddress
if (-not \$ip) { throw 'VM IP not found in Default Switch neighbor table' }
Write-Output \$ip
" | tr -d '\r\n' | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | tail -n 1)"
fi
echo "    VM: $VM_USER@$VM_IP (via $WIN_HOST)"

SSH_OPTS=(
  -o BatchMode=yes
  -o ConnectTimeout=6
  -o ControlMaster=no
  -o ControlPath=none
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o "ProxyJump=$WIN_HOST"
)

echo "==> Step 2: Cross-build linux/amd64 binary and bundle packaging/ + examples/"
(cd "$REPO_ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$WORK_DIR/router-kit-linux-amd64" ./cmd/router-kit)
COPYFILE_DISABLE=1 tar --no-mac-metadata -C "$REPO_ROOT" -czf "$WORK_DIR/lrk-packaging.tgz" packaging examples

echo "==> Step 3: Upload artifacts to VM (/var/tmp)"
scp -q "${SSH_OPTS[@]}" "$WORK_DIR/router-kit-linux-amd64" "$WORK_DIR/lrk-packaging.tgz" "$VM_USER@$VM_IP:/var/tmp/"
if [[ "$HAS_UPGRADE_FROM" -eq 1 ]]; then
  echo "    uploading baseline .deb: $UPGRADE_FROM -> /var/tmp/lrk-baseline.deb"
  scp -q "${SSH_OPTS[@]}" "$UPGRADE_FROM" "$VM_USER@$VM_IP:/var/tmp/lrk-baseline.deb"
fi

echo "==> Step 4: Execute live Ubuntu 26.04 regression suite"
REMOTE_LOG="$WORK_DIR/remote.log"
ssh "${SSH_OPTS[@]}" "$VM_USER@$VM_IP" "VERSION='$VERSION' HAS_UPGRADE_FROM='$HAS_UPGRADE_FROM' bash -s" <<'REMOTE' | tee "$REMOTE_LOG"
set -euo pipefail

echo "--- [1/8] Build and install real .deb on disk-backed /var/tmp ---"
rm -rf /var/tmp/lrk-deb-src /var/tmp/lrk-deb-out
mkdir -p /var/tmp/lrk-deb-src /var/tmp/lrk-deb-out
tar -xzf /var/tmp/lrk-packaging.tgz -C /var/tmp/lrk-deb-src 2>/dev/null
chmod +x /var/tmp/router-kit-linux-amd64
(cd /var/tmp/lrk-deb-src && ROUTER_KIT_BIN=/var/tmp/router-kit-linux-amd64 ROUTER_KIT_SKIP_WEB_BUILD=1 ROUTER_KIT_SKIP_MITM=1 ./packaging/build-deb.sh "$VERSION" /var/tmp/lrk-deb-out)
NEW_DEB="/var/tmp/lrk-deb-out/linux-router-kit_${VERSION}_amd64.deb"

if [[ "${HAS_UPGRADE_FROM:-0}" -eq 1 ]]; then
  echo "    --upgrade-from enabled: installing baseline /var/tmp/lrk-baseline.deb first"
  test -f /var/tmp/lrk-baseline.deb || { echo "ERROR: /var/tmp/lrk-baseline.deb missing" >&2; exit 1; }
  sudo DEBIAN_FRONTEND=noninteractive dpkg -i /var/tmp/lrk-baseline.deb
  BASELINE_VER="$(dpkg-query -W -f='${Version}' linux-router-kit)"
  if [[ "$(systemctl is-active linux-router-kit.service 2>/dev/null || true)" != "active" ]]; then
    sudo router-kit install
    sleep 1
  fi
  BASELINE_ACTIVE="$(systemctl is-active linux-router-kit.service 2>/dev/null || true)"
  BASELINE_ENABLED="$(systemctl is-enabled linux-router-kit.service 2>/dev/null || true)"
  BASELINE_PID="$(systemctl show -p MainPID --value linux-router-kit.service)"
  echo "    baseline: version=$BASELINE_VER active=$BASELINE_ACTIVE enabled=$BASELINE_ENABLED pid=$BASELINE_PID"

  sudo DEBIAN_FRONTEND=noninteractive dpkg -i "$NEW_DEB"
  sleep 1
  UPGRADED_VER="$(dpkg-query -W -f='${Version}' linux-router-kit)"
  UPGRADED_PID="$(systemctl show -p MainPID --value linux-router-kit.service)"
  [[ "$UPGRADED_VER" == "$VERSION" ]] || { echo "ERROR: package version did not update (got=$UPGRADED_VER want=$VERSION)" >&2; exit 1; }
  [[ "$UPGRADED_PID" != "$BASELINE_PID" && -n "$UPGRADED_PID" && "$UPGRADED_PID" != "0" ]] || {
    echo "ERROR: linux-router-kit.service did not restart cleanly on upgrade (old=$BASELINE_PID new=$UPGRADED_PID)" >&2
    exit 1
  }
  for u in linux-router-kit-guard.service linux-router-kit.service linux-router-kit-core.target; do
    [[ "$(systemctl is-active "$u")" == "active" ]] || { echo "ERROR: $u not active after upgrade" >&2; exit 1; }
  done
  echo "    baseline upgrade ($BASELINE_VER/$BASELINE_PID -> $UPGRADED_VER/$UPGRADED_PID): OK"
  # Stop daemon before read-only /var/lib absence test in step [3/8]; step [5/8] re-enables and verifies it.
  sudo systemctl stop linux-router-kit.service
else
  sudo DEBIAN_FRONTEND=noninteractive dpkg -i "$NEW_DEB"
fi

echo "--- [2/8] systemd-analyze verify core units & targets ---"
VERIFY_OUT="$(sudo systemd-analyze verify \
  /usr/lib/systemd/system/linux-router-kit.slice \
  /usr/lib/systemd/system/linux-router-kit-core.target \
  /usr/lib/systemd/system/linux-router-kit-components.target \
  /usr/lib/systemd/system/linux-router-kit-guard.service \
  /usr/lib/systemd/system/linux-router-kit.service \
  /usr/lib/systemd/system/linux-router-kit-dns.service \
  /usr/lib/systemd/system/linux-router-kit-pppoe.service \
  /usr/lib/systemd/system/linux-router-kit-dhcp6c.service 2>&1 || true)"
if echo "$VERIFY_OUT" | grep -E "linux-router-kit|ordering cycle|Failed to"; then
  echo "ERROR: systemd-analyze verify reported router-kit issues" >&2
  exit 1
fi
echo "    systemd-analyze verify: OK (0 cycles, 0 unit errors)"

echo "--- [3/8] Read-only timers/status/services checks (zero state dir creation) ---"
sudo rm -rf /var/lib/linux-router-kit
sudo router-kit timers list --json >/dev/null
if sudo test -d /var/lib/linux-router-kit; then
  echo "ERROR: timers list created /var/lib/linux-router-kit" >&2
  exit 1
fi
sudo router-kit status >/var/tmp/lrk-status.json
if sudo test -d /var/lib/linux-router-kit; then
  echo "ERROR: status created /var/lib/linux-router-kit" >&2
  exit 1
fi
python3 -c '
import json
d = json.load(open("/var/tmp/lrk-status.json"))
w = d.get("service_inventory_warning")
assert w is None, f"unexpected warning: {w}"
assert d.get("needrestart_protected") is True, "needrestart_protected must be true"
print("    read-only status/timers: OK (services=%d, no state dir)" % len(d["services"]))
'

echo "--- [4/8] Alias deduplication, independent external unit & /etc override audit ---"
sudo cp /var/tmp/lrk-deb-src/packaging/linux-router-kit-dae.service /run/systemd/system/
sudo cp /var/tmp/lrk-deb-src/packaging/linux-router-kit-xray.service /run/systemd/system/
sudo cp /var/tmp/lrk-deb-src/packaging/linux-router-kit-dae-sub.timer /var/tmp/lrk-deb-src/packaging/linux-router-kit-dae-sub.service /run/systemd/system/
sudo ln -sf linux-router-kit-dae.service /run/systemd/system/dae.service
printf "[Unit]\nDescription=Independent host xray\n[Service]\nExecStart=/bin/true\n" | sudo tee /run/systemd/system/xray.service >/dev/null
sudo cp /usr/lib/systemd/system/linux-router-kit.service /etc/systemd/system/linux-router-kit.service
sudo systemctl daemon-reload

sudo router-kit services status --json >/var/tmp/lrk-services.json
sudo router-kit services audit --json >/var/tmp/lrk-audit.json
python3 -c '
import json
svc = {s["unit"]: s for s in json.load(open("/var/tmp/lrk-services.json"))["services"]}
assert "dae.service" not in svc, "aliased dae.service must be deduplicated"
assert "linux-router-kit-dae.service" in svc
assert "xray.service" in svc and svc["xray.service"]["ownership"] == "unmanaged", "independent xray.service must remain unmanaged"
aud = {r["unit"]: r for r in json.load(open("/var/tmp/lrk-audit.json"))["overrides"]}
assert aud["linux-router-kit.service"]["shadows_lib"] is True, "audit must detect /etc override"
print("    alias dedup / external xray / override audit: OK")
'
if sudo router-kit services logs sshd.service >/dev/null 2>&1; then
  echo "ERROR: services logs allowed non-inventory unit sshd.service" >&2
  exit 1
fi
sudo rm -f /etc/systemd/system/linux-router-kit.service
sudo systemctl daemon-reload

echo "--- [5/8] router-kit install, ready check & live .deb upgrade (DAE timer must stay disabled) ---"
sudo router-kit install
sudo router-kit ready core
for u in linux-router-kit-guard.service linux-router-kit.service linux-router-kit-core.target; do
  [[ "$(systemctl is-enabled "$u")" == "enabled" ]]
  [[ "$(systemctl is-active "$u")" == "active" ]]
done
[[ "$(systemctl is-enabled linux-router-kit-dae-sub.timer 2>&1 || true)" == "disabled" ]]
[[ "$(systemctl is-active linux-router-kit-dae-sub.timer 2>&1 || true)" == "inactive" ]]

OLD_PID="$(systemctl show -p MainPID --value linux-router-kit.service)"
sudo DEBIAN_FRONTEND=noninteractive dpkg -i "/var/tmp/lrk-deb-out/linux-router-kit_${VERSION}_amd64.deb" >/dev/null
sleep 1
NEW_PID="$(systemctl show -p MainPID --value linux-router-kit.service)"
[[ "$OLD_PID" != "$NEW_PID" ]]
[[ "$(systemctl is-active linux-router-kit.service)" == "active" ]]
[[ "$(systemctl is-active linux-router-kit-core.target)" == "active" ]]
[[ "$(systemctl is-enabled linux-router-kit-dae-sub.timer 2>&1 || true)" == "disabled" ]]
echo "    install + upgrade restart ($OLD_PID -> $NEW_PID): OK"

echo "--- [6/8] Real netns client E2E: dnsmasq base/home-dns/restricted + nftables drop ---"
sudo ip netns add lrk-verify-cli
sudo ip link add lrk-veth-r type veth peer name lrk-veth-c
sudo ip link set lrk-veth-c netns lrk-verify-cli
sudo ip addr add 192.168.99.1/24 dev lrk-veth-r
sudo ip link set lrk-veth-r up
sudo ip netns exec lrk-verify-cli ip addr add 192.168.99.10/24 dev lrk-veth-c
sudo ip netns exec lrk-verify-cli ip link set lo up
sudo ip netns exec lrk-verify-cli ip link set lrk-veth-c up
sudo ip netns exec lrk-verify-cli ip route add default via 192.168.99.1

# 6a. Base DNS with local=/home.arpa/local/ must return NXDOMAIN (no upstream leak)
cat >/var/tmp/dns-base.conf <<'EOF'
interface=lrk-veth-r
bind-interfaces
no-hosts
no-resolv
local=/home.arpa/local/
EOF
sudo dnsmasq --test --conf-file=/var/tmp/dns-base.conf
sudo dnsmasq --pid-file=/var/tmp/dns-base.pid --conf-file=/var/tmp/dns-base.conf
sleep 0.3
OUT_BASE="$(sudo ip netns exec lrk-verify-cli dig +short +time=2 +tries=1 @192.168.99.1 test.home.arpa || true)"
sudo kill "$(cat /var/tmp/dns-base.pid)" 2>/dev/null || true
[[ -z "$OUT_BASE" ]] || { echo "ERROR: home.arpa leaked: $OUT_BASE" >&2; exit 1; }

# 6b. Healthy loopback home-dns responder resolves test.home.arpa -> 192.168.99.42
sudo dnsmasq --pid-file=/var/tmp/mock-home.pid --listen-address=127.0.0.1 --port=5354 --bind-interfaces --no-resolv --no-hosts --address=/test.home.arpa/192.168.99.42
cat >/var/tmp/dns-home.conf <<'EOF'
interface=lrk-veth-r
bind-interfaces
no-hosts
no-resolv
server=/home.arpa/local/127.0.0.1#5354
EOF
sudo dnsmasq --test --conf-file=/var/tmp/dns-home.conf
sudo dnsmasq --pid-file=/var/tmp/dns-home.pid --conf-file=/var/tmp/dns-home.conf
sleep 0.3
OUT_HOME="$(sudo ip netns exec lrk-verify-cli dig +short +time=2 +tries=1 @192.168.99.1 test.home.arpa)"
[[ "$OUT_HOME" == "192.168.99.42" ]] || { echo "ERROR: home-dns did not resolve: $OUT_HOME" >&2; exit 1; }
sudo kill "$(cat /var/tmp/dns-home.pid)" "$(cat /var/tmp/mock-home.pid)" 2>/dev/null || true

# 6c. Restricted CustomDAE DNS (15353 down) + nftables port-53 & non-DNS egress drop
sudo sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.lrk-veth-r.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.lrk-veth-r.rp_filter=0
sudo nft -f - <<'EOF'
table inet lrk_verify {
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    iifname "lrk-veth-r" meta l4proto { tcp, udp } th dport 53 counter drop
    iifname "lrk-veth-r" oifname != "lrk-veth-r" counter drop comment "lrk: custom_dae restricted"
  }
}
EOF
cat >/var/tmp/dns-restricted.conf <<'EOF'
interface=lrk-veth-r
bind-interfaces
no-hosts
no-resolv
cache-size=0
server=127.0.0.1#15353
local=/home.arpa/local/
EOF
sudo dnsmasq --test --conf-file=/var/tmp/dns-restricted.conf
sudo dnsmasq --pid-file=/var/tmp/dns-restricted.pid --conf-file=/var/tmp/dns-restricted.conf
sleep 0.3
# Direct DNS bypass to 8.8.8.8:53 must be blocked by nftables forward drop.
sudo ip netns exec lrk-verify-cli dig +time=1 +tries=1 @8.8.8.8 example.com >/dev/null 2>&1 || true
DROP_PKTS="$(sudo nft list chain inet lrk_verify forward | grep -oE 'packets [0-9]+' | awk '{print $2}' | head -n 1)"
if [[ "${DROP_PKTS:-0}" -lt 1 ]]; then
  echo "DEBUG route:" >&2
  sudo ip route get 8.8.8.8 from 192.168.99.10 iif lrk-veth-r >&2 || true
  echo "DEBUG chain:" >&2
  sudo nft list chain inet lrk_verify forward >&2 || true
  echo "DEBUG dig:" >&2
  sudo ip netns exec lrk-verify-cli dig +time=1 +tries=1 @8.8.8.8 example.com >&2 || true
  echo "ERROR: nftables did not drop bypassed DNS (packets=${DROP_PKTS:-0})" >&2
  exit 1
fi
# Non-DNS direct IP egress must also be dropped by custom_dae restricted rule.
sudo ip netns exec lrk-verify-cli ping -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 || true
EGRESS_DROP="$(sudo nft list chain inet lrk_verify forward | grep 'custom_dae restricted' | grep -oE 'packets [0-9]+' | awk '{print $2}' | head -n 1)"
if [[ "${EGRESS_DROP:-0}" -lt 1 ]]; then
  echo "ERROR: nftables did not drop non-DNS egress under restricted CustomDAE (packets=${EGRESS_DROP:-0})" >&2
  exit 1
fi
# Local restricted DNS with DAE 15353 down must NOT resolve via plain upstream.
OUT_RESTRICTED="$(sudo ip netns exec lrk-verify-cli dig +short +time=1 +tries=1 @192.168.99.1 example.com || true)"
sudo kill "$(cat /var/tmp/dns-restricted.pid)" 2>/dev/null || true
if echo "$OUT_RESTRICTED" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
  echo "ERROR: restricted DNS leaked IP while DAE 15353 was down: $OUT_RESTRICTED" >&2
  exit 1
fi
sudo nft delete table inet lrk_verify
sudo ip link delete lrk-veth-r
sudo ip netns delete lrk-verify-cli
echo "    netns E2E (base / home-dns / restricted dns=$DROP_PKTS egress=$EGRESS_DROP): OK"

echo "--- [7/8] Product-config-driven CLI verification (synthetic examples, non-live-netns) ---"
EX="/var/tmp/lrk-deb-src/examples"
test -f "$EX/inventory.synthetic.json" || { echo "ERROR: bundled examples missing" >&2; exit 1; }
sudo router-kit discover -inventory "$EX/inventory.synthetic.json" >/var/tmp/lrk-discover.json
sudo router-kit validate -config "$EX/static-single.json" -inventory "$EX/inventory.synthetic.json" >/var/tmp/lrk-validate-static.json

# dhcp-based examples legitimately exit 3 (needs_verification) against synthetic inventory.
set +e
sudo router-kit validate -config "$EX/dual-stack-bridge.json" -inventory "$EX/inventory.synthetic.json" >/var/tmp/lrk-validate-v6.json
V6_RC=$?
sudo router-kit preview -config "$EX/dhcp-bridge.json" -inventory "$EX/inventory.synthetic.json" >/var/tmp/lrk-preview.json
PREV_RC=$?
set -e
[[ "$V6_RC" -eq 0 || "$V6_RC" -eq 3 ]] || { echo "ERROR: validate dual-stack-bridge failed unexpectedly (rc=$V6_RC)" >&2; exit 1; }
[[ "$PREV_RC" -eq 0 || "$PREV_RC" -eq 3 ]] || { echo "ERROR: preview dhcp-bridge failed unexpectedly (rc=$PREV_RC)" >&2; exit 1; }

sudo router-kit ready core
sudo router-kit services status --json >/var/tmp/lrk-prod-services.json
sudo router-kit services audit --json >/var/tmp/lrk-prod-audit.json
sudo router-kit timers list --json >/var/tmp/lrk-prod-timers.json
python3 -c '
import json
disc = json.load(open("/var/tmp/lrk-discover.json"))
assert isinstance(disc.get("interfaces"), list) and len(disc["interfaces"]) > 0, "discover missing interfaces"
v_static = json.load(open("/var/tmp/lrk-validate-static.json"))
assert v_static.get("status") == "valid" and v_static.get("errors") == [], f"static validate failed: {v_static}"
v_v6 = json.load(open("/var/tmp/lrk-validate-v6.json"))
assert v_v6.get("status") in ("valid", "needs_verification") and v_v6.get("errors") == [], f"dual-stack validate failed: {v_v6}"
prev = json.load(open("/var/tmp/lrk-preview.json"))
assert prev.get("read_only") is True, f"preview must be read_only: {prev}"
assert prev["report"]["status"] in ("valid", "needs_verification") and prev["report"]["errors"] == [], f"preview failed: {prev}"
assert isinstance(prev.get("changes"), list), "preview missing changes list"
svcs = json.load(open("/var/tmp/lrk-prod-services.json"))
assert isinstance(svcs.get("services"), list), "services status JSON missing services list"
aud = json.load(open("/var/tmp/lrk-prod-audit.json"))
assert isinstance(aud.get("overrides"), list), "services audit JSON missing overrides list"
timers = json.load(open("/var/tmp/lrk-prod-timers.json"))
assert isinstance(timers, list), f"timers list JSON must be an array, got {type(timers).__name__}"
print("    product CLI checks (synthetic configs + live inventory/timers): OK (services=%d timers=%d)" % (len(svcs["services"]), len(timers)))
'

echo "--- [8/8] Final check ---"
sudo rm -f /run/systemd/system/dae.service /run/systemd/system/xray.service /run/systemd/system/linux-router-kit*
sudo systemctl daemon-reload
echo "HYPERV_VERIFY_ALL_PASSED=OK"
REMOTE

grep -q '^HYPERV_VERIFY_ALL_PASSED=OK$' "$REMOTE_LOG" || {
  echo "ERROR: remote suite did not finish cleanly (missing HYPERV_VERIFY_ALL_PASSED=OK)" >&2
  exit 1
}
SUITE_OK=1
