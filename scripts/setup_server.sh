#!/usr/bin/env bash
# One-time setup of the shared Ubuntu server (24.04 LTS or newer). Step by step guide: docs/SERVER.md
#   sudo ./scripts/setup_server.sh             Python, git, the GitHub CLI, the group "s3sentinel" and the shared datasets folder
#   sudo ./scripts/setup_server.sh --console   also run the console from this copy as a service, on the Tailscale address only;
#                                              it starts again after a reboot (needs Tailscale, docs/SERVER.md step 3)
# The datasets folder /srv/s3sentinel/data: everyone in the group can read it and add to it, but only whoever added a file can
# delete or replace it. Add people with scripts/add_friend.sh. Nothing here opens a port to the internet. Safe to run again.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo:  sudo $0 $*" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")/.." && pwd)
GROUP=s3sentinel
DATA=/srv/s3sentinel/data
CONSOLE=0
for arg in "$@"; do
  case "$arg" in
    --console) CONSOLE=1 ;;
    *) echo "unknown option: $arg (see the top of $0)" >&2; exit 2 ;;
  esac
done

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-venv python3-pip git gh tmux rsync
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or newer is needed: use Ubuntu 24.04 LTS or newer." >&2; exit 1; }

echo "== group $GROUP and $DATA"
getent group "$GROUP" >/dev/null || groupadd "$GROUP"
install -d -m 755 /srv/s3sentinel
install -d -m 3775 -g "$GROUP" "$DATA"        # 2000: new files belong to the group; 1000: only a file's owner may delete it
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  usermod -aG "$GROUP" "$SUDO_USER"
  echo "$SUDO_USER is in the group (log out and in again for it to count)"
fi

if [ "$CONSOLE" = 1 ]; then
  echo "== console service"
  command -v tailscale >/dev/null || { echo "Install Tailscale first (docs/SERVER.md, step 3), then run this again." >&2; exit 1; }
  OWNER=$(stat -c %U "$HERE")
  [ "$OWNER" != root ] || { echo "Run it from a copy of the project that belongs to your own account, not root's." >&2; exit 1; }
  [ -x "$HERE/.venv/bin/python" ] || sudo -u "$OWNER" "$HERE/scripts/setup_dev.sh"
  cat > /etc/systemd/system/s3sentinel-console.service <<EOF
[Unit]
Description=S3 Sentinel console (Tailscale network only, key required)
Wants=network-online.target tailscaled.service
After=network-online.target tailscaled.service

[Service]
User=$OWNER
WorkingDirectory=$HERE
ExecStart=$HERE/start_console.sh --tailscale
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable s3sentinel-console.service
  systemctl restart s3sentinel-console.service
  echo "Console service started from $HERE. Its link with the key:  journalctl -u s3sentinel-console -n 20 --no-pager"
fi
echo "Done."
