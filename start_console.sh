#!/usr/bin/env bash
# S3 Sentinel console on Linux or macOS (on Windows, double-click start_console.bat).
#   ./start_console.sh               this computer only: http://127.0.0.1:8765
#   ./start_console.sh --tailscale   a shared server: only devices in your Tailscale network, with the key (docs/SERVER.md)
#   ./start_console.sh --lan         phones and computers on the same Wi-Fi, with the key
# Other options go straight to webapp/server.py (see: ./start_console.sh --help).
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "This copy is not set up yet: run ./scripts/setup_dev.sh first." >&2
  exit 1
fi
exec .venv/bin/python webapp/server.py "$@"
