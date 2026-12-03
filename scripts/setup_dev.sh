#!/usr/bin/env bash
# One-time setup of a working copy on Linux or macOS: a Python environment (.venv) with everything the tests, training and
# reports need. On the shared server it also links the shared datasets in as raw/.   Run: ./scripts/setup_dev.sh
# Windows: see CONTRIBUTING.md ("On your own laptop").
set -euo pipefail
cd "$(dirname "$0")/.."
DATA=${S3SENTINEL_DATA:-/srv/s3sentinel/data}
PY=${PYTHON:-python3}

if ! "$PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
  echo "Python 3.11 or newer is needed (found: $("$PY" --version 2>&1 || echo "no $PY")). Ubuntu 24.04 has it: sudo apt install python3 python3-venv" >&2
  exit 1
fi
if [ ! -x .venv/bin/python ]; then
  if ! "$PY" -c 'import ensurepip' 2>/dev/null; then
    echo "Python cannot make virtual environments here. On Ubuntu: sudo apt install python3-venv" >&2
    exit 1
  fi
  "$PY" -m venv .venv
fi
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements-dev.txt

if [ ! -e raw ] && [ -d "$DATA" ]; then
  ln -s "$DATA" raw
  echo "raw/ now points to the shared datasets in $DATA"
elif [ ! -e raw ]; then
  echo "No datasets here (raw/ is missing): the tests that need them are skipped. See CONTRIBUTING.md, 'Datasets'."
fi
chmod +x start_console.sh scripts/*.sh
echo "Ready. Run the tests with:  .venv/bin/python -m pytest -q"
