#!/bin/bash
# hakimi-linux 兼容包装：无参数时等价于根目录主入口的傻瓜式 up。
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "缺少 python3，无法运行 hakimi-linux" >&2
  exit 1
fi

exec "$PY" "$DIR/hakimi-linux.py" "$@"
