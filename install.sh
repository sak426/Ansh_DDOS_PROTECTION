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

# Dependencies check
if ! command -v curl >/dev/null 2>&1; then
  echo "[*] Installing curl..."
  apt-get update -y && apt-get install -y curl ca-certificates
fi

if ! command -v ss >/dev/null 2>&1; then
  echo "[*] Installing iproute2 (for port detection)..."
  apt-get update -y && apt-get install -y iproute2
fi

if ! command -v node >/dev/null 2>&1; then
  echo "[*] Node.js nahi mila, installing Node.js 20..."
  apt-get update -y && apt-get install -y ca-certificates gnupg
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi

# Read existing config (prevents proxy loop on reinstall)
OLD_LISTEN=""
OLD_TARGET=""
if [ -f "$CONFIG_FILE" ]; then
  OLD_LISTEN="$(grep -E '^LISTEN_PORT=' "$CONFIG_FILE" | head -n1 | cut -d'=' -f2- | tr -d '"'\''[:space:]' || true)"
  OLD_TARGET="$(grep -E '^TARGET_PORT=' "$CONFIG_FILE" | head -n1 | cut -d'=' -f2- | tr -d '"'\''[:space:]' || true)"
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

# Collect all active HTTP listening ports
ALL_HTTP_PORTS=()
while IFS= read -r p; do
  [ -z "$p" ] && continue
  if is_valid_port "$p" && ! is_ignored_port "$p" && [ "$p" != "$OLD_LISTEN" ]; then
    if is_http_port "$p"; then
      ALL_HTTP_PORTS+=("$p")
    fi
  fi
done < <(
  ss -tln 2>/dev/null | tail -n +2 \
    | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un || true
)

# 1) Determine TARGET_PORT (Backend Website Port)
TARGET_PORT=""
TARGET_SOURCE="manual"
if is_valid_port "$TARGET_ARG"; then
  TARGET_PORT="$TARGET_ARG"
else
  echo "[*] Auto-detecting active website backend port..."
  TARGET_PORT="$(detect_target_from_cloudflared "$ANSH_DOMAIN" || true)"
  if [ -n "$TARGET_PORT" ]; then
    TARGET_SOURCE="Cloudflare Tunnel config"
  fi

  if [ -z "$TARGET_PORT" ]; then
    TARGET_PORT="$(detect_target_from_nginx "$ANSH_DOMAIN" || true)"
    if [ -n "$TARGET_PORT" ]; then
      TARGET_SOURCE="Nginx config"
    fi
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
    if [ -z "$TARGET_PORT" ]; then
      TARGET_PORT="${ALL_HTTP_PORTS[0]}"
      TARGET_SOURCE="auto HTTP scan"
    fi
  fi
fi

if ! is_valid_port "$TARGET_PORT"; then
  echo "[ERROR] Koi active HTTP website port auto-detect nahi hua."
  echo "        Check karo: sudo ss -tulpn | grep LISTEN"
  exit 1
fi

# 2) Determine LISTEN_PORT (Public DDoS Agent Port)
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

if ! is_valid_port "$LISTEN_PORT"; then
  echo "[ERROR] Koi free listen port (8081-8200) nahi mila."
  exit 1
fi

if [ "$LISTEN_PORT" = "$TARGET_PORT" ]; then
  echo "[ERROR] Proxy loop roka gaya: LISTEN_PORT aur TARGET_PORT dono ($LISTEN_PORT) same nahi ho sakte."
  exit 1
fi

# Download agent.js safely
mkdir -p "$INSTALL_DIR"
echo "[*] Downloading agent.js from ${PANEL_URL}/agent.js ..."
curl -fsSL "${PANEL_URL}/agent.js" -o "${INSTALL_DIR}/agent.js.tmp"
mv "${INSTALL_DIR}/agent.js.tmp" "${INSTALL_DIR}/agent.js"

# Write config.env using exact agent.js variables
cat > "$CONFIG_FILE" <<EOF
ANSH_USER="${ANSH_USER}"
ANSH_PASS="${ANSH_PASS}"
LISTEN_PORT="${LISTEN_PORT}"
TARGET_PORT="${TARGET_PORT}"
ANSH_DOMAIN="${ANSH_DOMAIN}"
PANEL_URL="${PANEL_URL}"
FIREBASE_URL="${FIREBASE_URL}"
EOF
chmod 600 "$CONFIG_FILE"

# Write systemd service
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=PAID ANSH DDOS PROTECTION Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${CONFIG_FILE}
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/bin/env node ${INSTALL_DIR}/agent.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null
systemctl restart "$SERVICE_NAME"

sleep 2
if ! systemctl is-active --quiet "$SERVICE_NAME"; then
  echo "[ERROR] ${SERVICE_NAME} start nahi ho payi! Recent logs:"
  journalctl -u "$SERVICE_NAME" -n 25 --no-pager || true
  exit 1
fi

OTHER_PORTS=""
for p in "${ALL_HTTP_PORTS[@]:-}"; do
  if [ -n "$p" ] && [ "$p" != "$TARGET_PORT" ]; then
    OTHER_PORTS="${OTHER_PORTS} ${p}"
  fi
done

echo ""
echo "======================================================"
echo "  PAID ANSH DDOS PROTECTION - INSTALLED!"
echo "======================================================"
echo "  Domain           : ${ANSH_DOMAIN:-N/A}"
echo "  Listen Port      : ${LISTEN_PORT} (${LISTEN_SOURCE})"
echo "  Target Port      : ${TARGET_PORT} (${TARGET_SOURCE})"
echo "  Service Status   : RUNNING (${SERVICE_NAME})"
echo "  Tunnel URL       : http://localhost:${LISTEN_PORT}"
echo "======================================================"
if [ -n "$OTHER_PORTS" ]; then
  echo "  [NOTE] Other active HTTP ports found:${OTHER_PORTS}"
  echo "  Agar tumhari site kisi aur port (e.g. 8000) par hai,"
  echo "  toh command mein \"auto\" \"auto\" ki jagah \"${LISTEN_PORT}\" \"<PORT>\" bhejna."
fi
echo ""
