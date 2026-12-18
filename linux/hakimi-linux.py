#!/usr/bin/env python3
"""linux/hakimi-linux.py — 兼容入口，转发至根目录主入口。

原 linux/hakimi-linux.py 的所有子命令、参数与退出码语义完全保留，
此文件仅把调用委托给根目录 hakimi-linux.py 的 main()。
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MAIN = os.path.join(_ROOT, "hakimi-linux.py")

# 根脚本文件名带连字符,无法作为模块名 import,必须按文件路径加载
_spec = importlib.util.spec_from_file_location("hakimi_main", _MAIN)
_main_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_main_mod)

if __name__ == "__main__":
    try:
        sys.exit(_main_mod.main())
    except KeyboardInterrupt:
        print("\n中断", file=sys.stderr)
        sys.exit(130)
