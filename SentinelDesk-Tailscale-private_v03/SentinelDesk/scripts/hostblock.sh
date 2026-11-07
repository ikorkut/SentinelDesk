#!/usr/bin/env bash
# SentinelDesk host-level blocklist (nftables): block IPs/CIDRs and MAC addresses
# BEFORE traffic reaches Docker/the app. Run on the Debian server as root.
#
#   sudo ./hostblock.sh init
#   sudo ./hostblock.sh add-ip  203.0.113.7 [1h]        # IP or CIDR, optional timeout (30m, 2h, 1d)
#   sudo ./hostblock.sh add-mac aa:bb:cc:dd:ee:ff [1h]  # only same-LAN-segment devices
#   sudo ./hostblock.sh del-ip  203.0.113.7
#   sudo ./hostblock.sh del-mac aa:bb:cc:dd:ee:ff
#   sudo ./hostblock.sh list | status | flush | save | restore | install-service
#
# IMPORTANT LIMITS
#  * A MAC address is only visible for devices on the SAME Layer-2 segment (same switch /
#    Wi-Fi). Behind a router you only see the router's MAC (the script refuses to block
#    the default gateway). Traffic that arrives through Tailscale (tailscale0) has no MAC
#    at all: block those clients by Tailscale IP (100.x.y.z), by tailnet ACL, or in the app.
#  * MACs are trivially spoofed. Treat this as a quick containment tool, not an identity check.
#  * Rules work on ingress (prerouting), so they also cover ports published by Docker.
#
# Env: DRY_RUN=1 prints nft commands without running them; FORCE=1 skips safety refusals;
#      SD_STATE_DIR (default /etc/sentineldesk) holds the persisted ruleset.
set -euo pipefail

TABLE="sentinel_block"
FAMILY="inet"
STATE_DIR="${SD_STATE_DIR:-/etc/sentineldesk}"
STATE_FILE="${STATE_DIR}/blocklist.nft"
NFT="${NFT:-nft}"
DRY_RUN="${DRY_RUN:-0}"
FORCE="${FORCE:-0}"
TS_IFACE="${TS_IFACE:-tailscale0}"

die() { echo "error: $*" >&2; exit 1; }

need_root() {
  if [[ "$DRY_RUN" != "1" && "$(id -u)" -ne 0 ]]; then
    die "run as root (sudo)"
  fi
}

run() {
  if [[ "$DRY_RUN" == "1" ]]; then
    printf 'DRY-RUN:'; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

ruleset() {
  cat <<EOF
table ${FAMILY} ${TABLE} {
  set blocked_ip4 { type ipv4_addr; flags interval,timeout; }
  set blocked_ip6 { type ipv6_addr; flags interval,timeout; }
  set blocked_mac { type ether_addr; flags timeout; }
  chain pre {
    type filter hook prerouting priority -310; policy accept;
    iifname != "${TS_IFACE}" ether saddr @blocked_mac counter drop
    ip saddr @blocked_ip4 counter drop
    ip6 saddr @blocked_ip6 counter drop
  }
}
EOF
}

table_exists() { "$NFT" list table "$FAMILY" "$TABLE" >/dev/null 2>&1; }

ensure_table() {
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "DRY-RUN: nft -f - <<< (ruleset below)"; ruleset; return
  fi
  table_exists || ruleset | "$NFT" -f -
}

# Prints "<family> <normalized>" for an IP or CIDR, or fails.
parse_ip() {
  python3 - "$1" <<'PY'
import ipaddress, sys
raw = sys.argv[1].strip()
try:
    net = ipaddress.ip_network(raw, strict=False)
except ValueError:
    sys.exit(1)
if net.is_loopback or net.is_unspecified or net.is_multicast:
    sys.exit(2)
min_prefix = 8 if net.version == 4 else 32
if net.prefixlen < min_prefix:
    sys.exit(3)
print(("ip4" if net.version == 4 else "ip6"), str(net))
PY
}

valid_timeout() { [[ -z "${1:-}" || "$1" =~ ^[0-9]+[smhd]$ ]]; }

ssh_client_ip() {
  if [[ -n "${SSH_CLIENT:-}" ]]; then echo "${SSH_CLIENT%% *}"; fi
}

gateway_mac() {
  local gw
  gw="$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}')" || true
  [[ -n "${gw:-}" ]] || return 0
  ip neigh show "$gw" 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="lladdr") {print tolower($(i+1)); exit}}' || true
}

save_state() {
  [[ "$DRY_RUN" == "1" ]] && return 0
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  local tmp
  tmp="$(mktemp "${STATE_DIR}/blocklist.XXXXXX")"
  "$NFT" list table "$FAMILY" "$TABLE" > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$STATE_FILE"
}

cmd_init() { need_root; ensure_table; save_state; echo "Table ${FAMILY} ${TABLE} ready."; }

cmd_add_ip() {
  need_root
  local target="${1:-}" timeout="${2:-}"
  [[ -n "$target" ]] || die "usage: add-ip <ip|cidr> [timeout]"
  valid_timeout "$timeout" || die "timeout must look like 30m, 2h or 1d"
  local parsed rc=0
  parsed="$(parse_ip "$target")" || rc=$?
  case "$rc" in
    0) ;;
    1) die "not a valid IP/CIDR: $target" ;;
    2) die "refusing loopback/unspecified/multicast address" ;;
    3) die "network too wide (minimum /8 IPv4, /32 IPv6)" ;;
    *) die "validation failed" ;;
  esac
  local fam val
  fam="${parsed%% *}"; val="${parsed#* }"
  if [[ "$FORCE" != "1" ]]; then
    local ssh_ip
    ssh_ip="$(ssh_client_ip)"
    if [[ -n "$ssh_ip" ]] && python3 - "$ssh_ip" "$val" <<'PY'
import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1]); net = ipaddress.ip_network(sys.argv[2], strict=False)
sys.exit(0 if ip in net else 1)
PY
    then
      die "that range contains your current SSH client (${ssh_ip}); use FORCE=1 to override"
    fi
  fi
  ensure_table
  local elem="$val"
  [[ -n "$timeout" ]] && elem="$val timeout $timeout"
  run "$NFT" add element "$FAMILY" "$TABLE" "blocked_${fam}" "{ ${elem} }"
  save_state
  echo "Blocked ${val}${timeout:+ for $timeout}."
}

cmd_del_ip() {
  need_root
  local target="${1:-}"
  [[ -n "$target" ]] || die "usage: del-ip <ip|cidr>"
  local parsed rc=0
  parsed="$(parse_ip "$target")" || rc=$?
  [[ "$rc" -eq 0 ]] || die "not a valid IP/CIDR: $target"
  local fam val
  fam="${parsed%% *}"; val="${parsed#* }"
  ensure_table
  run "$NFT" delete element "$FAMILY" "$TABLE" "blocked_${fam}" "{ ${val} }"
  save_state
  echo "Unblocked ${val}."
}

norm_mac() {
  local m
  m="$(echo "${1:-}" | tr 'A-F' 'a-f' | tr '-' ':')"
  [[ "$m" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || return 1
  echo "$m"
}

cmd_add_mac() {
  need_root
  local mac timeout="${2:-}"
  mac="$(norm_mac "${1:-}")" || die "usage: add-mac aa:bb:cc:dd:ee:ff [timeout]"
  valid_timeout "$timeout" || die "timeout must look like 30m, 2h or 1d"
  if [[ "$FORCE" != "1" ]]; then
    [[ "$mac" != "ff:ff:ff:ff:ff:ff" ]] || die "refusing broadcast address"
    local gwm
    gwm="$(gateway_mac)"
    if [[ -n "$gwm" && "$gwm" == "$mac" ]]; then
      die "that is the default gateway's MAC; blocking it would cut off all routed traffic (FORCE=1 to override)"
    fi
  fi
  ensure_table
  local elem="$mac"
  [[ -n "$timeout" ]] && elem="$mac timeout $timeout"
  run "$NFT" add element "$FAMILY" "$TABLE" blocked_mac "{ ${elem} }"
  save_state
  echo "Blocked MAC ${mac}${timeout:+ for $timeout}."
}

cmd_del_mac() {
  need_root
  local mac
  mac="$(norm_mac "${1:-}")" || die "usage: del-mac aa:bb:cc:dd:ee:ff"
  ensure_table
  run "$NFT" delete element "$FAMILY" "$TABLE" blocked_mac "{ ${mac} }"
  save_state
  echo "Unblocked MAC ${mac}."
}

cmd_list() { need_root; table_exists || die "table not initialised; run: $0 init"; "$NFT" list table "$FAMILY" "$TABLE"; }

cmd_status() {
  need_root
  table_exists || die "table not initialised; run: $0 init"
  "$NFT" list chain "$FAMILY" "$TABLE" pre
  echo; echo "Blocked IPv4:"; "$NFT" list set "$FAMILY" "$TABLE" blocked_ip4 | sed -n '/elements/,$p'
  echo "Blocked IPv6:"; "$NFT" list set "$FAMILY" "$TABLE" blocked_ip6 | sed -n '/elements/,$p'
  echo "Blocked MAC:";  "$NFT" list set "$FAMILY" "$TABLE" blocked_mac | sed -n '/elements/,$p'
}

cmd_flush() {
  need_root
  ensure_table
  for s in blocked_ip4 blocked_ip6 blocked_mac; do run "$NFT" flush set "$FAMILY" "$TABLE" "$s"; done
  save_state
  echo "All host-level blocks cleared."
}

cmd_save() { need_root; save_state; echo "Saved to ${STATE_FILE}."; }

cmd_restore() {
  need_root
  if [[ -f "$STATE_FILE" ]]; then
    table_exists && run "$NFT" delete table "$FAMILY" "$TABLE"
    run "$NFT" -f "$STATE_FILE"
    echo "Restored from ${STATE_FILE}."
  else
    ensure_table
    echo "No saved state; created empty table."
  fi
}

cmd_install_service() {
  need_root
  local self unit="/etc/systemd/system/sentinel-blocklist.service"
  self="$(readlink -f "$0")"
  cat > "$unit" <<EOF
[Unit]
Description=SentinelDesk host blocklist (nftables)
Before=network-pre.target docker.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${self} restore

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable sentinel-blocklist.service
  echo "Installed ${unit} (restores the blocklist at boot)."
}

case "${1:-}" in
  init)             cmd_init ;;
  add-ip)           shift; cmd_add_ip "$@" ;;
  del-ip)           shift; cmd_del_ip "$@" ;;
  add-mac)          shift; cmd_add_mac "$@" ;;
  del-mac)          shift; cmd_del_mac "$@" ;;
  list)             cmd_list ;;
  status)           cmd_status ;;
  flush)            cmd_flush ;;
  save)             cmd_save ;;
  restore)          cmd_restore ;;
  install-service)  cmd_install_service ;;
  *) sed -n '2,22p' "$0"; exit 1 ;;
esac
