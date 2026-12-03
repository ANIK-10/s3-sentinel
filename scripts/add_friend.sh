#!/usr/bin/env bash
# Give a friend their own login on the shared server (docs/SERVER.md, step 5):
#   sudo ./scripts/add_friend.sh <username> "<their SSH public key: the one line in their id_ed25519.pub>"
# They get their own home folder, can read and add shared datasets, and cannot use sudo. Running it again with another key adds that
# key too (a second laptop). To remove someone:  sudo deluser --remove-home <username>
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo." >&2; exit 1; }
[ $# -eq 2 ] || { echo "usage: sudo $0 <username> \"ssh-ed25519 AAAA... their-laptop\"" >&2; exit 2; }
NAME=$1
KEY=$2
[[ "$NAME" =~ ^[a-z][a-z0-9_-]{1,30}$ ]] || { echo "username: 2 to 31 lowercase letters, digits, - or _, starting with a letter" >&2; exit 2; }
KEY_RE='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+=*( [^[:cntrl:]]*)?$'
[[ "$KEY" =~ $KEY_RE ]] || { echo "That is not an SSH public key. Ask for the one line in their .pub file (never the file without .pub)." >&2; exit 2; }
getent group s3sentinel >/dev/null || { echo "Run scripts/setup_server.sh first." >&2; exit 1; }

id "$NAME" >/dev/null 2>&1 || adduser --disabled-password --gecos "" "$NAME"
usermod -aG s3sentinel "$NAME"
HOME_DIR=$(getent passwd "$NAME" | cut -d: -f6)
install -d -m 700 -o "$NAME" -g "$NAME" "$HOME_DIR/.ssh"
AUTH="$HOME_DIR/.ssh/authorized_keys"
touch "$AUTH"
grep -qxF -- "$KEY" "$AUTH" || printf '%s\n' "$KEY" >> "$AUTH"
chown "$NAME:$NAME" "$AUTH"
chmod 600 "$AUTH"
echo "Done: $NAME can log in with  ssh $NAME@<this server's Tailscale name>"
