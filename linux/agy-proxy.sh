#!/bin/bash
# agy-proxy 兼容包装：转发至主入口 proxy 子命令。
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "缺少 python3，无法运行 agy-proxy" >&2
  exit 1
fi

exec "$PY" "$DIR/agy-proxy.py" "$@"
