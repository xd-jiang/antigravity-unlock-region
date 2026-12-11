#!/bin/bash
# agy-proxy 便捷包装：等价于 python3 linux/agy-proxy.py "$@"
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
