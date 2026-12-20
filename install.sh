#!/usr/bin/env bash
set -e

ANSH_USER="${1:-}"
ANSH_PASS="${2:-}"
LISTEN_PORT="${3:-80}"
TARGET_PORT="${4:-3000}"
SITE_DOMAIN="${5:-Protected Website}"
BASE_URL="${6:-https://sak426.github.io/ansh-ddos-protection}"
FIREBASE_DB_URL="https://ansh-ddos-protection-default-rtdb.asia-southeast1.firebasedatabase.app"

if [ -z "$ANSH_USER" ] || [ -z "$ANSH_PASS" ]; then
  echo "Usage: curl -sL $BASE_URL/install.sh | sudo bash -s -- \"USER\" \"PASS\" \"LISTEN_PORT\" \"TARGET_PORT\" \"DOMAIN\""
  exit 1
fi

echo "=================================================="
echo "        PAID ANSH DDOS PROTECTION INSTALLER       "
echo "=================================================="

# Install Node.js 20 LTS if not installed
if ! command -v node >/dev/null 2>&1; then
  echo "[1/4] Installing Node.js..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y curl ca-certificates gnupg
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
    apt-get install -y nodejs
  else
    echo "Please install Node.js 18+ manually and re-run."
    exit 1
  fi
else
  echo "[1/4] Node.js found: $(node -v)"
fi

echo "[2/4] Downloading PAID ANSH Protection Agent..."
mkdir -p /opt/ansh-ddos-agent
curl -fsSL "$BASE_URL/agent.js" -o /opt/ansh-ddos-agent/agent.js

echo "[3/4] Writing Configuration..."
cat <<EOF > /opt/ansh-ddos-agent/config.env
FIREBASE_DB_URL=$FIREBASE_DB_URL
ANSH_USER=$ANSH_USER
ANSH_PASS=$ANSH_PASS
LISTEN_PORT=$LISTEN_PORT
TARGET_HOST=127.0.0.1
TARGET_PORT=$TARGET_PORT
SITE_DOMAIN=$SITE_DOMAIN
EOF
chmod 600 /opt/ansh-ddos-agent/config.env

echo "[4/4] Setting up 24/7 Background Service (systemd)..."
cat <<EOF > /etc/systemd/system/ansh-ddos.service
[Unit]
Description=PAID ANSH DDOS PROTECTION Agent
After=network.target

[Service]
Type=simple
EnvironmentFile=/opt/ansh-ddos-agent/config.env
ExecStart=$(which node) /opt/ansh-ddos-agent/agent.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable ansh-ddos
systemctl restart ansh-ddos

echo "=================================================="
echo "  SUCCESS! PAID ANSH DDOS PROTECTION IS ACTIVE    "
echo "  Public Port : $LISTEN_PORT -> Target : $TARGET_PORT"
echo "  Check Logs  : journalctl -u ansh-ddos -f        "
echo "=================================================="
