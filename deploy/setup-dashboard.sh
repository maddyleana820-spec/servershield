#!/usr/bin/env bash
# ServerShield dashboard: one-command setup on a fresh Ubuntu 22.04 / 24.04 server.
#
#   sudo bash deploy/setup-dashboard.sh your-name.duckdns.org
#
# What it does (safe to run again to update the app; it keeps your accounts and data):
#   1. installs Python, Caddy (free automatic HTTPS), UFW, fail2ban and automatic security updates
#   2. copies the app to /opt/servershield and runs it with gunicorn as an unprivileged user
#   3. puts Caddy in front on ports 80/443 with a free Let's Encrypt certificate
set -euo pipefail

DOMAIN="${1:-}"
if [[ $EUID -ne 0 ]]; then echo "Please run with sudo."; exit 1; fi
if [[ -z "$DOMAIN" ]]; then
  echo "Usage: sudo bash deploy/setup-dashboard.sh <your-domain>   (for example myteam.duckdns.org)"
  exit 1
fi
if ! [[ "$DOMAIN" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
  echo "'$DOMAIN' doesn't look like a domain name. Use just the name, like myteam.duckdns.org"
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/servershield
DATA_DIR=/var/lib/servershield
CONF_DIR=/etc/servershield
ENV_FILE=$CONF_DIR/dashboard.env
export DEBIAN_FRONTEND=noninteractive

step() { echo; echo "==> $*"; }

step "Installing packages"
apt-get update -y
apt-get install -y python3-venv python3-pip ufw fail2ban unattended-upgrades curl gnupg
if ! command -v caddy >/dev/null 2>&1; then
  if ! apt-get install -y caddy; then           # Ubuntu 24.04 has Caddy; on 22.04 use Caddy's own repository
    apt-get install -y debian-keyring debian-archive-keyring apt-transport-https
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -y
    apt-get install -y caddy
  fi
fi

step "Copying the app to $APP_DIR"
id servershield >/dev/null 2>&1 || adduser --system --group --no-create-home --home "$APP_DIR" servershield
mkdir -p "$APP_DIR" "$DATA_DIR" "$CONF_DIR"
rm -rf "$APP_DIR/server" "$APP_DIR/agent"
cp -a "$REPO_DIR/server" "$REPO_DIR/agent" "$APP_DIR/"
find "$APP_DIR/server" "$APP_DIR/agent" -name '__pycache__' -prune -exec rm -rf {} +
rm -f "$APP_DIR"/server/*.db
[[ -x "$APP_DIR/venv/bin/python" ]] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/venv/bin/pip" install --quiet -r "$APP_DIR/server/requirements.txt"
chown -R root:root "$APP_DIR"
chown servershield:servershield "$DATA_DIR"
chmod 750 "$DATA_DIR"

step "Settings ($ENV_FILE)"
if [[ ! -f "$ENV_FILE" ]]; then
  umask 077
  cat > "$ENV_FILE" <<EOF
SERVERSHIELD_DB=$DATA_DIR/servershield.db
TRUST_PROXY=1
EOF
  umask 022
else
  echo "Keeping the existing settings."
fi
chmod 600 "$ENV_FILE"

step "Running the app with gunicorn (systemd service 'servershield')"
cat > /etc/systemd/system/servershield.service <<EOF
[Unit]
Description=ServerShield dashboard
After=network-online.target
Wants=network-online.target

[Service]
User=servershield
Group=servershield
WorkingDirectory=$APP_DIR/server
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/venv/bin/gunicorn app:app -c gunicorn.conf.py --bind 127.0.0.1:8000
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable servershield >/dev/null
systemctl restart servershield

step "Caddy: HTTPS for $DOMAIN"
cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
	encode gzip
	reverse_proxy 127.0.0.1:8000
}
EOF
systemctl enable caddy >/dev/null
systemctl reload caddy 2>/dev/null || systemctl restart caddy

step "Firewall: only SSH, HTTP and HTTPS"
SSH_PORTS="$(sshd -T 2>/dev/null | awk '/^port /{print $2}')"
for port in ${SSH_PORTS:-22}; do ufw allow "$port/tcp" >/dev/null; done
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw default deny incoming >/dev/null
ufw --force enable >/dev/null
ufw status verbose | sed -n '1,4p'

step "Automatic security updates and fail2ban"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
if [[ ! -f /var/log/auth.log ]]; then             # no classic log file: let fail2ban read the systemd journal
  apt-get install -y python3-systemd >/dev/null
  printf '[sshd]\nenabled = true\nbackend = systemd\n' > /etc/fail2ban/jail.d/servershield.local
fi
systemctl enable --now fail2ban >/dev/null || echo "fail2ban didn't start; see: sudo journalctl -u fail2ban -n 30"

step "Checking that it works"
for _ in $(seq 1 20); do
  if curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1; then break; fi
  sleep 1
done
if curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1; then
  echo "The app is running."
else
  echo "The app didn't start. See: sudo journalctl -u servershield -n 50"
  exit 1
fi

echo
echo "================================================================"
echo " ServerShield is live at:  https://$DOMAIN"
echo " Create an account:        https://$DOMAIN/signup"
echo
echo " The HTTPS certificate can take a minute the first time."
echo " If the page doesn't load, check that $DOMAIN points to this"
echo " server's IP address, then run: sudo journalctl -u caddy -n 30"
echo "================================================================"
