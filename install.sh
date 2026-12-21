#!/usr/bin/env bash
set -euo pipefail

ARG_USER="${1:-}"
ARG_PASS="${2:-}"
ARG_LISTEN="${3:-auto}"
ARG_TARGET="${4:-auto}"
ARG_DOMAIN="${5:-}"
ARG_PANEL="${6:-https://sak426.github.io/Ansh_DDOS_PROTECTION}"

PANEL_URL="${ARG_PANEL%/}"
FIREBASE_URL="https://ansh-ddos-protection-default-rtdb.asia-southeast1.firebasedatabase.app"
INSTALL_DIR="/opt/ansh-ddos-agent"
CONFIG_FILE="${INSTALL_DIR}/config.env"
SERVICE_NAME="ansh-ddos.service"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"
SYSCTL_FILE="/etc/sysctl.d/99-ansh-ddos.conf"

RED='\033[1;31m'
GREEN='\033[1;32m'
CYAN='\033[1;36m'
YELLOW='\033[1;33m'
WHITE='\033[1;37m'
BOLD='\033[1m'
NC='\033[0m'

if [ "$(id -u)" -ne 0 ]; then
  echo -e "${RED}[ERROR] Please run this command with sudo (root).${NC}"
  exit 1
fi

read_tty() {
  local prompt="$1"
  local var_name="$2"
  local val=""
  if [ -r /dev/tty ]; then
    read -r -p "$prompt" val < /dev/tty || true
  else
    read -r -p "$prompt" val || true
  fi
  printf -v "$var_name" '%s' "$val"
}

show_banner() {
  clear 2>/dev/null || true
  echo -e "${CYAN}"
  cat << 'EOF'
   ███   ██  ███ ███     ██  █  █  ███ █  █
   █  █ █  █  █  █  █   █  █ ██ █ █    █  █
   ███  ████  █  █  █   ████ █ ██  ██  ████
   █    █  █  █  █  █   █  █ █  █    █ █  █
   █    █  █ ███ ███    █  █ █  █ ███  █  █
EOF
  echo -e "${RED}"
  cat << 'EOF'
             ███  ███   ██   ███
             █  █ █  █ █  █ █
             █  █ █  █ █  █  ██
             █  █ █  █ █  █    █
             ███  ███   ██  ███

███  ███   ██  ███ ████  ███ ███ ███  ██  █  █
█  █ █  █ █  █  █  █    █     █   █  █  █ ██ █
███  ███  █  █  █  ███  █     █   █  █  █ █ ██
█    █ █  █  █  █  █    █     █   █  █  █ █  █
█    █  █  ██   █  ████  ███  █  ███  ██  █  █
EOF
  echo -e "${WHITE}"
  echo "================================================"
  echo "        FULL 7-LAYER SHIELD (L3 + L4 + L7)"
  echo "================================================"
  echo -e "${NC}"
  echo -e "  ${GREEN}1)${NC} Install PAID ANSH DDOS PROTECTION"
  echo -e "  ${RED}2)${NC} Uninstall PAID ANSH DDOS PROTECTION"
  echo -e "  ${YELLOW}0)${NC} Exit"
  echo ""
  echo "================================================"
}

is_valid_port() {
  local p="${1:-}"
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ]
}

is_ignored_port() {
  case "$1" in
    21|22|25|53|110|143|443|465|587|993|995|3306|3389|5432|6379|20241|20242|27017) return 0 ;;
    *) return 1 ;;
  esac
}

is_port_in_use() {
  local p="$1"
  ss -tln 2>/dev/null | tail -n +2 | awk '{print $4}' | grep -Eq ":${p}$"
}

is_http_port() {
  local p="$1"
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${p}/" || true)"
  [[ "$code" =~ ^[1-5][0-9]{2}$ ]]
}

remove_iptables_rules() {
  if ! command -v iptables >/dev/null 2>&1; then
    return 0
  fi
  while iptables -t mangle -D PREROUTING -j ANSH_DDOS_MANGLE 2>/dev/null; do :; done
  iptables -t mangle -F ANSH_DDOS_MANGLE 2>/dev/null || true
  iptables -t mangle -X ANSH_DDOS_MANGLE 2>/dev/null || true

  while iptables -D INPUT -j ANSH_DDOS_INPUT 2>/dev/null; do :; done
  iptables -F ANSH_DDOS_INPUT 2>/dev/null || true
  iptables -X ANSH_DDOS_INPUT 2>/dev/null || true
}

apply_l3_l4_protection() {
  echo -e "${CYAN}[*] Applying Layer 3 & Layer 4 Kernel DDoS protection...${NC}"
  cat > "$SYSCTL_FILE" <<'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 2
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.core.somaxconn = 4096
EOF
  sysctl --system >/dev/null 2>&1 || true

  if command -v iptables >/dev/null 2>&1; then
    echo -e "${CYAN}[*] Applying Layer 3 & Layer 4 iptables packet filters...${NC}"
    remove_iptables_rules

    if iptables -t mangle -N ANSH_DDOS_MANGLE 2>/dev/null; then
      iptables -t mangle -A ANSH_DDOS_MANGLE -m conntrack --ctstate INVALID -j DROP 2>/dev/null || true
      iptables -t mangle -A ANSH_DDOS_MANGLE -p tcp ! --syn -m conntrack --ctstate NEW -j DROP 2>/dev/null || true
      iptables -t mangle -A ANSH_DDOS_MANGLE -p tcp --tcp-flags ALL NONE -j DROP 2>/dev/null || true
      iptables -t mangle -A ANSH_DDOS_MANGLE -p tcp --tcp-flags ALL ALL -j DROP 2>/dev/null || true
      iptables -t mangle -A ANSH_DDOS_MANGLE -p tcp --tcp-flags FIN,SYN FIN,SYN -j DROP 2>/dev/null || true
      iptables -t mangle -A ANSH_DDOS_MANGLE -p tcp --tcp-flags SYN,RST SYN,RST -j DROP 2>/dev/null || true
      iptables -t mangle -A ANSH_DDOS_MANGLE -j RETURN 2>/dev/null || true
      iptables -t mangle -I PREROUTING 1 -j ANSH_DDOS_MANGLE 2>/dev/null || true
    fi

    if iptables -N ANSH_DDOS_INPUT 2>/dev/null; then
      iptables -A ANSH_DDOS_INPUT -i lo -j RETURN 2>/dev/null || true
      iptables -A ANSH_DDOS_INPUT -p tcp --dport 22 -j RETURN 2>/dev/null || true
      iptables -A ANSH_DDOS_INPUT -p icmp --icmp-type echo-request -m limit --limit 2/s --limit-burst 5 -j RETURN 2>/dev/null || true
      iptables -A ANSH_DDOS_INPUT -p icmp --icmp-type echo-request -j DROP 2>/dev/null || true
      iptables -A ANSH_DDOS_INPUT -p tcp --syn -m connlimit --connlimit-above 60 --connlimit-mask 32 -j REJECT --reject-with tcp-reset 2>/dev/null || true
      iptables -A ANSH_DDOS_INPUT -j RETURN 2>/dev/null || true
      iptables -I INPUT 1 -j ANSH_DDOS_INPUT 2>/dev/null || true
    fi
  fi
}

detect_target_from_cloudflared() {
  local dom="$1"
  local old_listen="$2"
  [ -z "$dom" ] && return 0
  local files=()
  for f in /etc/cloudflared/config.yml /etc/cloudflared/*.yml /etc/cloudflared/*.yaml /root/.cloudflared/config.yml; do
    [ -f "$f" ] && files+=("$f")
  done
  [ "${#files[@]}" -eq 0 ] && return 0

  local line port
  for cf in "${files[@]}"; do
    line="$(awk -v d="$dom" '
      {
        low = tolower($0)
        if (low ~ /hostname[[:space:]]*:/ && index(low, tolower(d)) > 0) { found = 4; next }
        if (found > 0) {
          if (low ~ /service[[:space:]]*:/) { print $0; found = 0 }
          else found--
        }
      }
    ' "$cf" 2>/dev/null | head -n1 || true)"
    port="$(printf '%s' "$line" | sed -nE 's#.*http://(localhost|127\.0\.0\.1|0\.0\.0\.0):([0-9]+).*#\2#p' | head -n1 || true)"
    if is_valid_port "$port" && ! is_ignored_port "$port" && [ "$port" != "$old_listen" ]; then
      if is_port_in_use "$port" && is_http_port "$port"; then
        echo "$port"
        return 0
      fi
    fi
  done
}

detect_target_from_nginx() {
  local dom="$1"
  local old_listen="$2"
  [ -z "$dom" ] && return 0
  [ ! -d /etc/nginx ] && return 0
  local port
  for conf in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ -f "$conf" ] || continue
    if grep -Fqi "$dom" "$conf" 2>/dev/null; then
      while IFS= read -r port; do
        if is_valid_port "$port" && ! is_ignored_port "$port" && [ "$port" != "$old_listen" ]; then
          if is_port_in_use "$port" && is_http_port "$port"; then
            echo "$port"
            return 0
          fi
        fi
      done < <(
        grep -E '^[[:space:]]*listen[[:space:]]+' "$conf" 2>/dev/null \
          | grep -vi 'ssl' | grep -vi '443' \
          | awk '{print $2}' | tr -d ';' \
          | grep -oE '[0-9]+$' | sort -un || true
      )
    fi
  done
}

do_install() {
  echo ""
  echo -e "${GREEN}[+] Starting PAID ANSH DDOS PROTECTION Installation...${NC}"

  local ANSH_USER="$ARG_USER"
  local ANSH_PASS="$ARG_PASS"
  local RAW_DOMAIN="$ARG_DOMAIN"
  local RATE_LIMIT="4"

  if [ -z "$RAW_DOMAIN" ]; then
    read_tty "Enter Website Domain (e.g. gp.voidhost.bond): " RAW_DOMAIN
  fi
  if [ -z "$ANSH_USER" ]; then
    read_tty "Enter Panel Sync Username (Enter chhod do standalone ke liye): " ANSH_USER
  fi
  if [ -n "$ANSH_USER" ] && [ -z "$ANSH_PASS" ]; then
    read_tty "Enter Panel Sync Password: " ANSH_PASS
  fi

  local ANSH_DOMAIN
  ANSH_DOMAIN="$(printf '%s' "$RAW_DOMAIN" | sed -E 's#^https?://##; s#/.*$##; s#\?.*$##' | tr 'A-Z' 'a-z')"
  [ -z "$ANSH_DOMAIN" ] && ANSH_DOMAIN="Protected-Site"

  if ! command -v curl >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y curl ca-certificates
  fi
  if ! command -v ss >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y iproute2
  fi
  if ! command -v iptables >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y iptables
  fi
  if ! command -v node >/dev/null 2>&1; then
    echo -e "${CYAN}[*] Installing Node.js 20...${NC}"
    apt-get update -y && apt-get install -y ca-certificates gnupg
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
    apt-get install -y nodejs
  fi

  local OLD_LISTEN=""
  if [ -f "$CONFIG_FILE" ]; then
    OLD_LISTEN="$(grep -E '^LISTEN_PORT=' "$CONFIG_FILE" | head -n1 | cut -d'=' -f2- | tr -d '"'\''[:space:]' || true)"
  fi

  local ALL_HTTP_PORTS=()
  local p
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    if is_valid_port "$p" && ! is_ignored_port "$p" && [ "$p" != "$OLD_LISTEN" ]; then
      if is_http_port "$p"; then
        ALL_HTTP_PORTS+=("$p")
      fi
    fi
  done < <(ss -tln 2>/dev/null | tail -n +2 | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un || true)

  local TARGET_PORT=""
  local TARGET_SOURCE="manual"
  if is_valid_port "$ARG_TARGET"; then
    TARGET_PORT="$ARG_TARGET"
  else
    echo -e "${CYAN}[*] Auto-detecting active website backend port...${NC}"
    TARGET_PORT="$(detect_target_from_cloudflared "$ANSH_DOMAIN" "$OLD_LISTEN" || true)"
    [ -n "$TARGET_PORT" ] && TARGET_SOURCE="Cloudflare Tunnel config"

    if [ -z "$TARGET_PORT" ]; then
      TARGET_PORT="$(detect_target_from_nginx "$ANSH_DOMAIN" "$OLD_LISTEN" || true)"
      [ -n "$TARGET_PORT" ] && TARGET_SOURCE="Nginx config"
    fi

    if [ -z "$TARGET_PORT" ] && [ "${#ALL_HTTP_PORTS[@]}" -gt 0 ]; then
      for preferred in 80 8000 3000 8080 4333 4000 5000 3001 8433 4334; do
        for found in "${ALL_HTTP_PORTS[@]}"; do
          if [ "$found" = "$preferred" ]; then
            TARGET_PORT="$found"
            TARGET_SOURCE="auto HTTP scan"
            break 2
          fi
        done
      done
      [ -z "$TARGET_PORT" ] && TARGET_PORT="${ALL_HTTP_PORTS[0]}" && TARGET_SOURCE="auto HTTP scan"
    fi
  fi

  if ! is_valid_port "$TARGET_PORT"; then
    read_tty "Auto-detect nahi hua. Backend website port enter karein (e.g. 80 ya 8000): " TARGET_PORT
    TARGET_SOURCE="manual input"
  fi
  if ! is_valid_port "$TARGET_PORT"; then
    echo -e "${RED}[ERROR] Valid backend port nahi mila.${NC}"
    exit 1
  fi

  local LISTEN_PORT=""
  local LISTEN_SOURCE="manual"
  if is_valid_port "$ARG_LISTEN"; then
    LISTEN_PORT="$ARG_LISTEN"
  else
    if is_valid_port "$OLD_LISTEN" && [ "$OLD_LISTEN" != "$TARGET_PORT" ]; then
      LISTEN_PORT="$OLD_LISTEN"
      LISTEN_SOURCE="reused agent port"
    else
      for candidate in $(seq 8081 8099) $(seq 8100 8200); do
        if [ "$candidate" != "$TARGET_PORT" ] && ! is_port_in_use "$candidate"; then
          LISTEN_PORT="$candidate"
          LISTEN_SOURCE="auto free port"
          break
        fi
      done
    fi
  fi

  if ! is_valid_port "$LISTEN_PORT" || [ "$LISTEN_PORT" = "$TARGET_PORT" ]; then
    echo -e "${RED}[ERROR] Valid free Listen Port nahi mila.${NC}"
    exit 1
  fi

  apply_l3_l4_protection

  mkdir -p "$INSTALL_DIR"
  echo -e "${CYAN}[*] Downloading Layer-7 Shield (agent.js)...${NC}"
  curl -fsSL "${PANEL_URL}/agent.js" -o "${INSTALL_DIR}/agent.js.tmp"
  mv "${INSTALL_DIR}/agent.js.tmp" "${INSTALL_DIR}/agent.js"

  cat > "$CONFIG_FILE" <<EOF
FIREBASE_DB_URL=${FIREBASE_URL}
FIREBASE_URL=${FIREBASE_URL}
ANSH_USER=${ANSH_USER}
ANSH_PASS=${ANSH_PASS}
LISTEN_PORT=${LISTEN_PORT}
TARGET_HOST=127.0.0.1
TARGET_PORT=${TARGET_PORT}
SITE_DOMAIN=${ANSH_DOMAIN}
ANSH_DOMAIN=${ANSH_DOMAIN}
RATE_LIMIT=${RATE_LIMIT}
PANEL_URL=${PANEL_URL}
EOF
  chmod 600 "$CONFIG_FILE"

  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=PAID ANSH DDOS PROTECTION (7-Layer Shield)
After=network.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${CONFIG_FILE}
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/bin/env node ${INSTALL_DIR}/agent.js
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME" >/dev/null
  systemctl restart "$SERVICE_NAME"

  sleep 2
  if ! systemctl is-active --quiet "$SERVICE_NAME"; then
    echo -e "${RED}[ERROR] Service start nahi hui! Logs:${NC}"
    journalctl -u "$SERVICE_NAME" -n 20 --no-pager || true
    exit 1
  fi

  echo ""
  echo -e "${GREEN}${BOLD}================================================${NC}"
  echo -e "${GREEN}${BOLD}  PAID ANSH DDOS PROTECTION - INSTALLED!${NC}"
  echo -e "${GREEN}${BOLD}================================================${NC}"
  echo "  Domain           : ${ANSH_DOMAIN}"
  echo "  Listen Port      : ${LISTEN_PORT} (${LISTEN_SOURCE})"
  echo "  Target Port      : ${TARGET_PORT} (${TARGET_SOURCE})"
  echo "  L3/L4 Shield     : Kernel SYN Cookies + iptables"
  echo "  L7 Shield        : Rate Limit + Auto-Ban + PoW"
  echo "  Service Status   : RUNNING (${SERVICE_NAME})"
  echo "  Tunnel URL       : http://localhost:${LISTEN_PORT}"
  echo -e "${GREEN}${BOLD}================================================${NC}"
  echo ""
}

do_uninstall() {
  echo ""
  echo -e "${YELLOW}[-] Uninstalling PAID ANSH DDOS PROTECTION...${NC}"

  if systemctl list-unit-files | grep -q "^${SERVICE_NAME}"; then
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
  fi
  rm -f "$SERVICE_FILE"
  systemctl daemon-reload 2>/dev/null || true

  rm -rf "$INSTALL_DIR"
  rm -f "$SYSCTL_FILE"
  sysctl --system >/dev/null 2>&1 || true

  remove_iptables_rules

  echo ""
  echo -e "${GREEN}${BOLD}================================================${NC}"
  echo -e "${GREEN}${BOLD}  PAID ANSH DDOS PROTECTION - UNINSTALLED!${NC}"
  echo -e "${GREEN}${BOLD}================================================${NC}"
  echo "  - ansh-ddos.service stopped & removed"
  echo "  - /opt/ansh-ddos-agent deleted"
  echo "  - L3/L4 sysctl & iptables rules cleaned"
  echo "  (Note: Agar Cloudflare Tunnel 8081 par tha toh wapas asli port par set kar dena)"
  echo -e "${GREEN}${BOLD}================================================${NC}"
  echo ""
}

show_banner
CHOICE=""
read_tty "Select Option [1-2, 0 to Exit]: " CHOICE

case "$CHOICE" in
  1) do_install ;;
  2) do_uninstall ;;
  0) echo "Exited."; exit 0 ;;
  *) echo -e "${RED}[ERROR] Invalid option. Sirf 1, 2 ya 0 enter karein.${NC}"; exit 1 ;;
esac
