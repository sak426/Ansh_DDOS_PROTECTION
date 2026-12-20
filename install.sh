#!/usr/bin/env bash
set -euo pipefail

ANSH_USER="${1:-}"
ANSH_PASS="${2:-}"
LISTEN_ARG="${3:-auto}"
TARGET_ARG="${4:-auto}"
RAW_DOMAIN="${5:-}"
PANEL_URL="${6:-https://sak426.github.io/Ansh_DDOS_PROTECTION}"

PANEL_URL="${PANEL_URL%/}"
ANSH_DOMAIN="$(printf '%s' "$RAW_DOMAIN" | sed -E 's#^https?://##; s#/.*$##; s#\?.*$##' | tr 'A-Z' 'a-z')"
FIREBASE_URL="https://ansh-ddos-protection-default-rtdb.asia-southeast1.firebasedatabase.app"

INSTALL_DIR="/opt/ansh-ddos-agent"
CONFIG_FILE="${INSTALL_DIR}/config.env"
SERVICE_NAME="ansh-ddos.service"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] Please run this command with sudo (root)."
  exit 1
fi

if [ -z "$ANSH_USER" ] || [ -z "$ANSH_PASS" ]; then
  echo "[ERROR] Username aur Password missing hain."
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  apt-get update -y && apt-get install -y curl ca-certificates
fi
if ! command -v ss >/dev/null 2>&1; then
  apt-get update -y && apt-get install -y iproute2
fi
if ! command -v node >/dev/null 2>&1; then
  apt-get update -y && apt-get install -y ca-certificates gnupg
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi

OLD_LISTEN=""
if [ -f "$CONFIG_FILE" ]; then
  OLD_LISTEN="$(grep -E '^LISTEN_PORT=' "$CONFIG_FILE" | head -n1 | cut -d'=' -f2- | tr -d '"'\''[:space:]' || true)"
fi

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

detect_target_from_cloudflared() {
  local dom="$1"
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
    if is_valid_port "$port" && ! is_ignored_port "$port" && [ "$port" != "$OLD_LISTEN" ]; then
      if is_port_in_use "$port" && is_http_port "$port"; then
        echo "$port"
        return 0
      fi
    fi
  done
}

detect_target_from_nginx() {
  local dom="$1"
  [ -z "$dom" ] && return 0
  [ ! -d /etc/nginx ] && return 0
  local port
  for conf in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ -f "$conf" ] || continue
    if grep -Fqi "$dom" "$conf" 2>/dev/null; then
      while IFS= read -r port; do
        if is_valid_port "$port" && ! is_ignored_port "$port" && [ "$port" != "$OLD_LISTEN" ]; then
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

ALL_HTTP_PORTS=()
while IFS= read -r p; do
  [ -z "$p" ] && continue
  if is_valid_port "$p" && ! is_ignored_port "$p" && [ "$p" != "$OLD_LISTEN" ]; then
    if is_http_port "$p"; then
      ALL_HTTP_PORTS+=("$p")
    fi
  fi
done < <(ss -tln 2>/dev/null | tail -n +2 | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un || true)

TARGET_PORT=""
TARGET_SOURCE="manual"
if is_valid_port "$TARGET_ARG"; then
  TARGET_PORT="$TARGET_ARG"
else
  echo "[*] Auto-detecting active website backend port..."
  TARGET_PORT="$(detect_target_from_cloudflared "$ANSH_DOMAIN" || true)"
  [ -n "$TARGET_PORT" ] && TARGET_SOURCE="Cloudflare Tunnel config"

  if [ -z "$TARGET_PORT" ]; then
    TARGET_PORT="$(detect_target_from_nginx "$ANSH_DOMAIN" || true)"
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
  echo "[ERROR] Koi active HTTP website port auto-detect nahi hua."
  exit 1
fi

LISTEN_PORT=""
LISTEN_SOURCE="manual"
if is_valid_port "$LISTEN_ARG"; then
  LISTEN_PORT="$LISTEN_ARG"
else
  if is_valid_port "$OLD_LISTEN" && [ "$OLD_LISTEN" != "$TARGET_PORT" ]; then
    LISTEN_PORT="$OLD_LISTEN"
    LISTEN_SOURCE="reused existing agent port"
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
  echo "[ERROR] Valid free LISTEN_PORT nahi mila."
  exit 1
fi

# Kernel-level SYN Flood & DDoS Protection
echo "[*] Applying Linux Kernel DDoS protection (SYN cookies & backlog)..."
cat > /etc/sysctl.d/99-ansh-ddos.conf <<'EOF'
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

# Download agent.js
mkdir -p "$INSTALL_DIR"
echo "[*] Downloading real Layer-7 agent.js..."
curl -fsSL "${PANEL_URL}/agent.js" -o "${INSTALL_DIR}/agent.js.tmp"
mv "${INSTALL_DIR}/agent.js.tmp" "${INSTALL_DIR}/agent.js"

# Write full config.env (exact vars required by agent.js)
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
PANEL_URL=${PANEL_URL}
EOF
chmod 600 "$CONFIG_FILE"

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=PAID ANSH DDOS PROTECTION Agent (Real Layer-7 Shield)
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
  echo "[ERROR] ${SERVICE_NAME} start nahi hui! Logs:"
  journalctl -u "$SERVICE_NAME" -n 25 --no-pager || true
  exit 1
fi

echo ""
echo "======================================================"
echo "  PAID ANSH DDOS PROTECTION - REAL SHIELD ACTIVE!"
echo "======================================================"
echo "  Domain           : ${ANSH_DOMAIN:-N/A}"
echo "  Listen Port      : ${LISTEN_PORT} (${LISTEN_SOURCE})"
echo "  Target Port      : ${TARGET_PORT} (${TARGET_SOURCE})"
echo "  Kernel Hardening : ENABLED (SYN Cookies + Backlog)"
echo "  Layer-7 Shield   : Rate Limit + Auto-Ban + PoW Cookie"
echo "  Service Status   : RUNNING (${SERVICE_NAME})"
echo "  Tunnel URL       : http://localhost:${LISTEN_PORT}"
echo "======================================================"
echo ""
