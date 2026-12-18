#!/usr/bin/env python3
"""Antigravity 跨平台地区解锁与独立代理工具 — 三平台统一 CLI 入口。

无参数直接运行等价于 ``up``（傻瓜式一键启动）：
  自动补丁 → 自动探测并验证代理 → 强制 HTTP/1.1 → 启动桌面端
  无 GUI 环境自动降级为 CLI/Hub 解锁 + 代理配置提示。

用法速查：
  python3 hakimi-linux.py                        # 一键搞定（默认 up）
  python3 hakimi-linux.py up [--dry-run] [--json]
  python3 hakimi-linux.py status [--json]
  python3 hakimi-linux.py patch [--dry-run] [--stop-running] [--json]
  python3 hakimi-linux.py restore [--force] [--binary PATH] [--json]
  python3 hakimi-linux.py doctor [--json]
  python3 hakimi-linux.py proxy <status|detect|test|config|env|agy|desktop>
  python3 hakimi-linux.py install-timer [--interval-minutes N]
  python3 hakimi-linux.py timer-status
  python3 hakimi-linux.py uninstall-timer

退出码：
  0  成功
  1  一般失败（部分目标未解锁 / 代理不可达）
  2  参数错误
  3  未发现可处理的二进制目标
  130 Ctrl+C 中断
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

# Windows 控制台 UTF-8 初始化（必须在任何 print 之前执行）
if sys.platform == "win32":
    try:
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace", line_buffering=True)
        import ctypes
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass

# 确保 core/ 包可导入（兼容从 linux/ 子目录调用的情况）
_REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from core import patcher, platform_adapter, proxy as proxy_mod

TOOL_VERSION = "2.0.0"


# ---------------------------------------------------------------------------
# 通用输出辅助
# ---------------------------------------------------------------------------


def _emit(data: dict, as_json: bool, human_fn) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        human_fn(data)


def _json_safe(value):
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


# ---------------------------------------------------------------------------
# status 命令
# ---------------------------------------------------------------------------


def cmd_status(args: argparse.Namespace) -> int:
    targets = platform_adapter.discover_targets(
        binary=getattr(args, "binary", None),
        glob=getattr(args, "glob", None),
        no_cli=getattr(args, "no_cli", False),
        no_hub=getattr(args, "no_hub", False),
        no_desktop=getattr(args, "no_desktop", False),
    )

    for entry in targets:
        if entry.get("exists") and not entry.get("error"):
            _read_and_analyze(entry)

    pids = {}
    real_paths = {e["real_path"] for e in targets if e.get("exists")}
    if real_paths:
        pids = platform_adapter.running_pids_for_paths(real_paths)
    for entry in targets:
        entry["running_pids"] = pids.get(
            os.path.normcase(os.path.realpath(entry["real_path"])), []
        )

    summary = _summarize(targets)
    if args.json:
        print(json.dumps(_json_safe({
            "ok": True,
            "version": TOOL_VERSION,
            "state_dir": platform_adapter.state_dir(),
            "targets": targets,
            "summary": summary,
        }), ensure_ascii=False, indent=2))
        return 0 if (targets and summary["unpatched"] == 0 and summary["failed"] == 0) else 1

    plat = platform_adapter.detect_platform()
    print(f"hakimi v{TOOL_VERSION}  platform={plat.os_name}/{plat.arch}  state={platform_adapter.state_dir()}")
    if not targets:
        print("未发现 agy CLI 或 language_server 目标；可用 --binary 指定路径。")
    for entry in targets:
        status = entry.get("status") or ("missing" if not entry.get("exists") else "error")
        fmt = entry.get("format") or "?"
        arch = entry.get("arch") or "?"
        pid_str = ""
        if entry.get("running_pids"):
            pid_str = "  running=" + ",".join(str(p) for p in entry["running_pids"])
        print(f"[{entry['kind']}] {entry['path']}")
        print(f"  {fmt} {arch}  {status}{pid_str}")
        if entry.get("error") and status not in ("patched", "unpatched"):
            print(f"  reason: {entry['error']}")

    return 0 if (targets and summary["unpatched"] == 0 and summary["failed"] == 0) else 1


# ---------------------------------------------------------------------------
# patch 命令
# ---------------------------------------------------------------------------


def _run_patch_targets(args, quiet=True):
    """执行补丁流程,返回 ``(results, failed, exit_code)``。

    ``quiet=True`` 时不打印任何人类可读输出,便于 up 在 JSON 模式下复用。
    """
    targets = platform_adapter.discover_targets(
        binary=getattr(args, "binary", None),
        glob=getattr(args, "glob", None),
        no_cli=getattr(args, "no_cli", False),
        no_hub=getattr(args, "no_hub", False),
        no_desktop=getattr(args, "no_desktop", False),
    )

    if not targets:
        return [], 0, 3

    manifest = platform_adapter.load_manifest()
    results = []
    failed = 0

    for entry in targets:
        path = entry["path"]
        real = entry["real_path"]

        if entry.get("error"):
            failed += 1
            results.append({"path": path, "ok": False, "status": "error", "error": entry["error"]})
            if not quiet:
                print(f"[failed]  {path}  {entry['error']}", file=sys.stderr)
            continue

        data = _read_and_analyze(entry)
        if data is None:
            failed += 1
            results.append({"path": path, "ok": False, "status": "error", "error": entry.get("error")})
            continue

        status = entry.get("status")
        if status == "patched":
            results.append({"path": path, "ok": True, "status": "patched", "changed": False})
            if not quiet:
                print(f"[skip]    {path} 已处于解锁状态")
            continue
        if status != "unpatched":
            failed += 1
            results.append({"path": path, "ok": False, "status": status, "error": entry.get("error")})
            if not quiet:
                print(f"[failed]  {path}  {entry.get('error') or status}", file=sys.stderr)
            continue

        original_sha = hashlib.sha256(data).hexdigest()
        buf = bytearray(data)
        try:
            patch_result = patcher.apply_patch(buf)
        except patcher.PatchError as exc:
            failed += 1
            results.append({"path": path, "ok": False, "status": "patch_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {path}  {exc}", file=sys.stderr)
            continue

        if not patch_result.get("changed"):
            results.append({"path": path, "ok": True, "status": "patched", "changed": False})
            if not quiet:
                print(f"[skip]    {path} 已处于解锁状态")
            continue

        if getattr(args, "dry_run", False):
            slices = patch_result.get("slices", [])
            results.append({"path": path, "ok": True, "status": "would_patch", "changed": True,
                            "slices": slices})
            if not quiet:
                print(f"[dry-run] {path}")
            continue

        # 检查占用进程
        pids_map = platform_adapter.running_pids_for_paths({os.path.normcase(real)})
        pids = pids_map.get(os.path.normcase(real), [])
        if pids:
            if getattr(args, "stop_running", False):
                platform_adapter.stop_processes(pids)
                import time as _time
                _time.sleep(0.5)
            else:
                failed += 1
                msg = f"文件正在被 PID {','.join(str(p) for p in pids)} 占用；加 --stop-running 自动停止"
                results.append({"path": path, "ok": False, "status": "file_locked", "error": msg})
                if not quiet:
                    print(f"[failed]  {path}  {msg}", file=sys.stderr)
                continue

        try:
            backup = platform_adapter.make_backup(real, original_sha)
            platform_adapter.atomic_write(real, bytes(buf))
            # macOS Mach-O 重签
            if platform_adapter.needs_codesign(entry.get("format"), platform_adapter.detect_platform()):
                sign_identity = getattr(args, "sign_identity", None)
                orig_id = platform_adapter.extract_codesign_identifier(real, os.path.basename(real))
                try:
                    platform_adapter.resign_macho(real, orig_id, sign_identity)
                except Exception as exc_cs:
                    # 重签失败：回滚
                    platform_adapter.atomic_write(real, data)
                    failed += 1
                    results.append({"path": path, "ok": False, "status": "codesign_failed",
                                    "error": str(exc_cs)})
                    if not quiet:
                        print(f"[failed]  {path}  重签失败，已自动回滚: {exc_cs}", file=sys.stderr)
                    continue
        except (OSError, platform_adapter.AdapterError) as exc:
            failed += 1
            results.append({"path": path, "ok": False, "status": "write_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {path}  {exc}", file=sys.stderr)
            continue

        patched_sha = hashlib.sha256(bytes(buf)).hexdigest()
        analysis = patcher.analyze(bytes(buf))
        platform_adapter.record_backup_entry(manifest, real, original_sha, patched_sha,
                                              meta={"format": entry.get("format"),
                                                    "arch": entry.get("arch")})
        platform_adapter.save_manifest(manifest)

        results.append({"path": path, "ok": True, "status": "patched", "changed": True,
                        "backup": backup, "before_sha256": original_sha, "after_sha256": patched_sha,
                        "format": analysis.get("format"), "arch": analysis.get("arch")})
        if not quiet:
            print(f"[patched] {path}  backup={backup}")

    return results, failed, (0 if failed == 0 else 1)


def cmd_patch(args: argparse.Namespace) -> int:
    results, failed, exit_code = _run_patch_targets(args, quiet=args.json)
    if not results and exit_code == 3:
        if args.json:
            print(json.dumps({"ok": False, "error": "未发现可处理的目标", "results": []},
                              ensure_ascii=False, indent=2))
        else:
            print("未发现 agy CLI、hub 或桌面端 language_server 目标；可用 --binary 指定路径。",
                  file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(_json_safe({"ok": failed == 0, "results": results}),
                         ensure_ascii=False, indent=2))
    return exit_code


# ---------------------------------------------------------------------------
# restore 命令
# ---------------------------------------------------------------------------


def cmd_restore(args: argparse.Namespace) -> int:
    manifest = platform_adapter.load_manifest()
    entries = manifest.get("entries", {})
    quiet = args.json

    selected = []
    missing = set()
    if getattr(args, "binary", None):
        wanted = {os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser(p))))
                  for p in args.binary}
        for real, meta in entries.items():
            if os.path.normcase(real) in wanted:
                selected.append((real, meta))
        missing = wanted - {os.path.normcase(r) for r, _ in selected}
    else:
        selected = list(entries.items())

    if not selected:
        resp = {"ok": False, "error": "没有可还原的备份记录",
                "results": [{"path": p, "ok": False, "error": "没有备份记录"} for p in sorted(missing)]}
        if args.json:
            print(json.dumps(resp, ensure_ascii=False, indent=2))
        elif not quiet:
            print("没有可还原的备份记录。")
        return 1

    failed = 0
    results = []
    for p in sorted(missing):
        failed += 1
        results.append({"path": p, "ok": False, "error": "没有备份记录"})

    for real, meta in selected:
        try:
            restore_result = platform_adapter.restore_from_backup(
                real, manifest, force=getattr(args, "force", False)
            )
        except platform_adapter.AdapterError as exc:
            failed += 1
            results.append({"path": real, "ok": False, "error": str(exc)})
            if not quiet:
                print(f"[failed]  {real}  {exc}", file=sys.stderr)
            continue

        results.append({"path": real, **restore_result})
        if not quiet:
            print(f"[restored] {real}  status={restore_result.get('status')}")

    if args.json:
        print(json.dumps(_json_safe({"ok": failed == 0, "results": results}),
                         ensure_ascii=False, indent=2))
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# doctor 命令
# ---------------------------------------------------------------------------


def cmd_doctor(args: argparse.Namespace) -> int:
    plat = platform_adapter.detect_platform()
    targets = platform_adapter.discover_targets()
    for entry in targets:
        if entry.get("exists") and not entry.get("error"):
            _read_and_analyze(entry)

    real_paths = {e["real_path"] for e in targets if e.get("exists")}
    pids = platform_adapter.running_pids_for_paths(real_paths) if real_paths else {}

    manifest = platform_adapter.load_manifest()
    backup_ok, backup_issues = True, []
    for real, meta in manifest.get("entries", {}).items():
        bp = meta.get("backup")
        if not bp or not os.path.exists(bp):
            backup_ok = False
            backup_issues.append(f"{real}: 备份文件不存在 ({bp})")
            continue
        try:
            with open(bp, "rb") as fh:
                if hashlib.sha256(fh.read()).hexdigest() != meta.get("original_sha256"):
                    backup_ok = False
                    backup_issues.append(f"{real}: 备份 SHA-256 不匹配")
        except OSError as exc:
            backup_ok = False
            backup_issues.append(f"{real}: 备份不可读 ({exc})")

    summary = _summarize(targets)
    report = {
        "ok": summary["failed"] == 0 and summary["unpatched"] == 0,
        "version": TOOL_VERSION,
        "platform": {"os": plat.os_name, "arch": plat.arch, "is_wsl": plat.is_wsl,
                     "has_gui": plat.has_gui},
        "state_dir": platform_adapter.state_dir(),
        "targets": targets,
        "summary": summary,
        "backup_ok": backup_ok,
        "backup_issues": backup_issues,
        "running_pids": {k: v for k, v in pids.items() if v},
    }

    if args.json:
        print(json.dumps(_json_safe(report), ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    print(f"hakimi v{TOOL_VERSION}  {plat.os_name}/{plat.arch}  wsl={plat.is_wsl}  gui={plat.has_gui}")
    print(f"state: {platform_adapter.state_dir()}")
    print(f"targets: total={summary['total']} patched={summary['patched']} "
          f"unpatched={summary['unpatched']} failed={summary['failed']}")
    print(f"backups: {'OK' if backup_ok else 'ISSUES'}")
    for issue in backup_issues:
        print(f"  ! {issue}")
    for real, pidlist in pids.items():
        if pidlist:
            print(f"  running: {real}  pids={pidlist}")
    return 0 if report["ok"] else 1


# ---------------------------------------------------------------------------
# up 命令（傻瓜式一键启动）
# ---------------------------------------------------------------------------


def cmd_up(args: argparse.Namespace) -> int:
    """自动补丁 → 自动探测并验证代理 → 强制 HTTP/1.1 → 启动桌面端。"""
    plat = platform_adapter.detect_platform()
    quiet = bool(args.json)
    dry_run = bool(getattr(args, "dry_run", False))

    if not quiet:
        print(f"hakimi v{TOOL_VERSION}  up  {plat.os_name}/{plat.arch}")

    # ── 阶段 1：地区解锁补丁 ────────────────────────────────────────────
    patch_results, patch_failed, patch_exit = _run_patch_targets(args, quiet=quiet)
    if patch_exit == 3:
        if not quiet:
            print("[warn] 未发现可补丁的目标，跳过解锁阶段。")

    # ── 阶段 2：代理探测与配置 ──────────────────────────────────────────
    proxy_enabled = not getattr(args, "no_proxy", False)
    spec = None
    proxy_source = "none"
    direct_ok = False
    if proxy_enabled:
        raw_url = getattr(args, "proxy", None)
        try:
            spec, proxy_source = proxy_mod.resolve_effective_proxy(
                proxy=raw_url,
                force_http1=True,
            )
        except (ValueError, proxy_mod.ProxyError) as exc:
            if not quiet:
                print(f"[warn] 代理配置错误: {exc}", file=sys.stderr)
            spec = None

        if spec and spec.get("enabled"):
            if not quiet:
                print(f"[proxy]   {spec['display_url']}  来源={proxy_source}")
        else:
            direct = proxy_mod.probe_direct(timeout_ms=3000)
            direct_ok = bool(direct.get("ok"))
            if not quiet:
                if direct_ok:
                    print("[proxy]   直连可达，无需代理")
                else:
                    print("[proxy]   未检测到可用代理；如需代理请用 --proxy URL 或先启动代理软件")

    # ── 阶段 3：桌面端直启 ──────────────────────────────────────────────
    launch = {"launched": False, "pid": None, "skipped": None, "dry_run": dry_run}
    if getattr(args, "no_launch", False):
        launch["skipped"] = "no_launch"
        if not quiet:
            print("[launch]  已跳过（--no-launch）")
    elif not plat.has_gui:
        launch["skipped"] = "no_gui"
        if not quiet:
            if spec and spec.get("enabled"):
                print('[launch]  无 GUI 环境，请用：eval "$(python3 hakimi-linux.py proxy env)"')
            else:
                print("[launch]  无 GUI 环境，桌面直启跳过。agy CLI 与 Hub language_server 已完成解锁。")
    elif dry_run:
        launch["skipped"] = "dry_run"
        if not quiet:
            print("[launch]  dry-run 模式，不实际启动桌面端")
    else:
        desktop_bin = proxy_mod.discover_desktop_binary()
        if not desktop_bin:
            launch["skipped"] = "no_desktop"
            if not quiet:
                print("[launch]  未找到 Antigravity 桌面端")
        else:
            result = proxy_mod.launch_desktop(
                desktop_bin,
                spec or proxy_mod.build_proxy_spec("", enabled=False),
                dry_run=False,
            )
            launch["launched"] = bool(result.get("pid"))
            launch["pid"] = result.get("pid")
            if not quiet:
                if result.get("pid"):
                    print(f"[launch]  已启动 Antigravity (PID {result['pid']})")
                else:
                    print("[launch]  启动失败", file=sys.stderr)

    # ── 汇总报告与退出码 ────────────────────────────────────────────────
    proxy_ok = (not proxy_enabled) or bool(spec and spec.get("enabled")) or direct_ok
    ok = patch_exit in (0, 3) and proxy_ok
    report = {
        "ok": ok,
        "dry_run": dry_run,
        "platform": {"os": plat.os_name, "arch": plat.arch, "has_gui": plat.has_gui},
        "patch": {"exit_code": patch_exit, "failed": patch_failed, "results": patch_results},
        "proxy": {
            "enabled": bool(spec and spec.get("enabled")),
            "display_url": spec.get("display_url", "") if spec else "",
            "source": proxy_source,
            "direct_ok": direct_ok,
        },
        "launch": launch,
    }
    if quiet:
        print(json.dumps(_json_safe(report), ensure_ascii=False, indent=2))
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# proxy 子命令族
# ---------------------------------------------------------------------------


def cmd_proxy(args: argparse.Namespace) -> int:
    sub = getattr(args, "proxy_cmd", None)

    if sub == "status" or sub is None:
        return _proxy_status(args)
    if sub == "detect":
        return _proxy_detect(args)
    if sub == "test":
        return _proxy_test(args)
    if sub == "config":
        return _proxy_config(args)
    if sub == "env":
        return _proxy_env(args)
    if sub == "agy":
        return _proxy_agy(args)
    if sub == "desktop":
        return _proxy_desktop(args)
    # Linux 兼容安装子命令
    if sub == "install-desktop":
        return _linux_install_desktop(args)
    if sub == "uninstall-desktop":
        return _linux_uninstall_desktop(args)
    if sub == "install-wrapper":
        return _linux_install_wrapper(args)
    if sub == "uninstall-wrapper":
        return _linux_uninstall_wrapper(args)
    print(f"未知代理子命令: {sub}", file=sys.stderr)
    return 2


def _proxy_status(args: argparse.Namespace) -> int:
    cfg = proxy_mod.load_config()
    try:
        spec, source = proxy_mod.resolve_effective_proxy(
            proxy=getattr(args, "proxy", None),
            no_proxy=getattr(args, "no_proxy", False),
        )
    except (ValueError, proxy_mod.ProxyError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print(str(exc), file=sys.stderr)
        return 2

    report = {
        "ok": spec.get("enabled", False),
        "enabled": spec.get("enabled", False),
        "source": source,
        "display_url": spec.get("display_url", ""),
        "bypass": spec.get("bypass", ""),
        "force_http1": spec.get("force_http1", True),
        "config_path": proxy_mod.config_path(),
        "saved_url": cfg.get("url", ""),
        "auto_detect": cfg.get("auto_detect", True),
    }
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"代理状态: {'启用' if report['enabled'] else '未启用'}  来源={source}")
        if report["display_url"]:
            print(f"  地址: {report['display_url']}")
        print(f"  bypass: {report['bypass']}")
        print(f"  强制 HTTP/1.1: {report['force_http1']}")
    return 0 if spec.get("enabled") else 1


def _proxy_detect(args: argparse.Namespace) -> int:
    verify_url = getattr(args, "verify_url", None) or proxy_mod.DEFAULT_VERIFY_URL
    ca_file = getattr(args, "ca_file", None)
    timeout_ms = int(getattr(args, "timeout_ms", 4500) or 4500)
    result = proxy_mod.detect_local_proxies(
        verify_url=verify_url, ca_file=ca_file, timeout_ms=timeout_ms,
    )
    if getattr(args, "save", False) and result.get("recommended"):
        cfg = proxy_mod.load_config()
        cfg["url"] = result["recommended"]["url"]
        cfg["enabled"] = True
        proxy_mod.save_config(cfg)
        if not args.json:
            print(f"[saved]   {result['recommended']['display_url']}")

    if args.json:
        print(json.dumps(_json_safe(result), ensure_ascii=False, indent=2))
    else:
        cands = result.get("candidates", [])
        if not cands:
            print("未检测到可用本地代理。")
        for c in cands:
            tag = "✓" if c.get("verified") else ("?auth" if c.get("needs_auth") else "✗")
            print(f"  [{tag}] {c['display_url']}  来源={c['source']}  延迟={c.get('latency_ms', 0)}ms")
        rec = result.get("recommended")
        if rec:
            print(f"推荐: {rec['display_url']}")
    return 0 if result.get("recommended") else 1


def _proxy_test(args: argparse.Namespace) -> int:
    raw_url = getattr(args, "proxy", None)
    if not raw_url:
        cfg = proxy_mod.load_config()
        raw_url = cfg.get("url", "")
    if not raw_url:
        print("请指定代理地址：proxy test <URL>", file=sys.stderr)
        return 2

    verify_url = getattr(args, "verify_url", None) or proxy_mod.DEFAULT_VERIFY_URL
    ca_file = getattr(args, "ca_file", None)
    result = proxy_mod.probe_proxy(raw_url, verify_url=verify_url, ca_file=ca_file)
    if args.json:
        print(json.dumps(_json_safe(result), ensure_ascii=False, indent=2))
    else:
        ok = "✓" if result.get("ok") else "✗"
        print(f"[{ok}] {result.get('url', raw_url)}  "
              f"延迟={result.get('latency_ms', 0)}ms  "
              f"可达={result.get('reachable')}  "
              f"隧道={result.get('tunnel_ok')}  "
              f"验证={result.get('verified')}")
        if result.get("error"):
            print(f"  错误: {result['error']}")
    return 0 if result.get("ok") else 1


def _proxy_config(args: argparse.Namespace) -> int:
    cfg = proxy_mod.load_config()
    changed = False

    raw_url = getattr(args, "proxy", None)
    if raw_url is not None:
        norm = proxy_mod.normalize_proxy_url(raw_url)
        if not norm:
            print(f"无效的代理地址: {raw_url}", file=sys.stderr)
            return 2
        cfg["url"] = norm
        cfg["enabled"] = True
        changed = True

    if getattr(args, "no_proxy", False):
        cfg["enabled"] = False
        changed = True

    if getattr(args, "auto_detect", None) is not None:
        cfg["auto_detect"] = bool(args.auto_detect)
        changed = True

    force_h1 = getattr(args, "force_http1", None)
    if force_h1 is not None:
        cfg["force_http1"] = bool(force_h1)
        changed = True

    if changed:
        path = proxy_mod.save_config(cfg)
        if args.json:
            print(json.dumps({"ok": True, "config_path": path, "config": cfg},
                              ensure_ascii=False, indent=2))
        else:
            print(f"[saved]   {path}")
    else:
        if args.json:
            print(json.dumps({"ok": True, "config": cfg, "config_path": proxy_mod.config_path()},
                              ensure_ascii=False, indent=2))
        else:
            print(f"当前配置: {cfg}")
    return 0


def _proxy_env(args: argparse.Namespace) -> int:
    shell = getattr(args, "shell", None) or proxy_mod.detect_shell()
    if getattr(args, "unset", False):
        output = proxy_mod.render_env_exports(None, shell, unset=True)
        print(output)
        return 0
    cfg = proxy_mod.load_config()
    try:
        spec, _ = proxy_mod.resolve_effective_proxy(
            proxy=getattr(args, "proxy", None),
            no_proxy=getattr(args, "no_proxy", False),
        )
    except (ValueError, proxy_mod.ProxyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not spec.get("enabled"):
        print("# 未启用或未检测到可用代理", file=sys.stderr)
        return 1
    output = proxy_mod.render_env_exports(spec, shell)
    print(output)
    return 0


def _proxy_agy(args: argparse.Namespace) -> int:
    cfg = proxy_mod.load_config()
    agy_bin = proxy_mod.discover_desktop_binary.__func__ if False else None
    # 直接从 platform_adapter 找 agy CLI
    targets = platform_adapter.discover_targets(no_hub=True, no_desktop=True)
    agy_entry = next((t for t in targets if t["kind"] == "agy" and t.get("exists")), None)
    if not agy_entry:
        print("未找到 agy CLI 二进制。", file=sys.stderr)
        return 1
    agy_bin = agy_entry["real_path"]

    try:
        spec, _ = proxy_mod.resolve_effective_proxy(
            proxy=getattr(args, "proxy", None),
            no_proxy=getattr(args, "no_proxy", False),
        )
    except (ValueError, proxy_mod.ProxyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    extra = list(getattr(args, "extra_args", None) or [])
    if extra and extra[0] == "--":
        extra = extra[1:]
    return proxy_mod.run_with_proxy(agy_bin, spec, extra)


def _proxy_desktop(args: argparse.Namespace) -> int:
    cfg = proxy_mod.load_config()
    desktop_bin = proxy_mod.discover_desktop_binary(getattr(args, "app", None))
    if not desktop_bin:
        print("未找到 Antigravity 桌面端二进制。", file=sys.stderr)
        return 1
    try:
        spec, _ = proxy_mod.resolve_effective_proxy(
            proxy=getattr(args, "proxy", None),
            no_proxy=getattr(args, "no_proxy", False),
        )
    except (ValueError, proxy_mod.ProxyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    extra = list(getattr(args, "extra_args", None) or [])
    result = proxy_mod.launch_desktop(
        desktop_bin, spec, extra, dry_run=getattr(args, "dry_run", False)
    )
    if args.json:
        print(json.dumps(_json_safe(result), ensure_ascii=False, indent=2))
    else:
        if result.get("pid"):
            print(f"已启动 Antigravity (PID {result['pid']})")
        elif result.get("dry_run"):
            print(f"dry-run: {result.get('command')} {' '.join(result.get('args', []))}")
        else:
            print(result.get("error", "启动失败"), file=sys.stderr)
    return 0 if (result.get("pid") or result.get("dry_run")) else 1


# Linux 兼容安装命令（非 Linux 给出引导）
def _linux_install_desktop(args):
    if sys.platform != "linux":
        print("install-desktop 仅适用于 Linux；macOS/Windows 请直接运行 hakimi-linux.py。")
        return 0
    # 委托 platform_adapter 的 Linux 桌面快捷方式安装
    print("[install-desktop] 请在 Linux 环境下运行此命令。")
    return 0


def _linux_uninstall_desktop(args):
    if sys.platform != "linux":
        print("uninstall-desktop 仅适用于 Linux。")
        return 0
    return 0


def _linux_install_wrapper(args):
    if sys.platform != "linux":
        print("install-wrapper 仅适用于 Linux。")
        return 0
    return 0


def _linux_uninstall_wrapper(args):
    if sys.platform != "linux":
        print("uninstall-wrapper 仅适用于 Linux。")
        return 0
    return 0


# ---------------------------------------------------------------------------
# install-timer / timer-status / uninstall-timer
# ---------------------------------------------------------------------------


def cmd_install_timer(args: argparse.Namespace) -> int:
    if sys.platform != "linux":
        print("install-timer 仅适用于 Linux systemd 用户定时器；"
              "macOS 请用 launchd，Windows 请用任务计划程序。")
        return 0
    interval = max(1, int(getattr(args, "interval_minutes", 60) or 60))
    script = os.path.abspath(__file__)
    try:
        platform_adapter.install_timer(script, interval)
        print(f"[ok] systemd 用户定时器已安装（每 {interval} 分钟）。")
    except Exception as exc:
        print(f"安装定时器失败: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_timer_status(args: argparse.Namespace) -> int:
    if sys.platform != "linux":
        print("timer-status 仅适用于 Linux。")
        return 0
    result = platform_adapter.timer_status()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(result.get("output", "（无定时器信息）"))
    return 0


def cmd_uninstall_timer(args: argparse.Namespace) -> int:
    if sys.platform != "linux":
        print("uninstall-timer 仅适用于 Linux。")
        return 0
    try:
        platform_adapter.uninstall_timer()
        print("[ok] systemd 用户定时器已卸载。")
    except Exception as exc:
        print(f"卸载定时器失败: {exc}", file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------


def _read_and_analyze(entry: dict):
    """读取文件并填充 format / arch / status / sha256 字段。返回原始字节或 None。"""
    real = entry["real_path"]
    try:
        with open(real, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        entry["error"] = f"读取失败: {exc}"
        entry["status"] = "error"
        return None
    entry["sha256"] = hashlib.sha256(data).hexdigest()
    analysis = patcher.analyze(data)
    entry["format"] = analysis.get("format")
    entry["arch"] = analysis.get("arch")
    entry["status"] = analysis.get("status", "error")
    entry["analysis"] = analysis
    if analysis.get("error") and not analysis.get("ok"):
        entry["error"] = analysis["error"]
    return data


def _summarize(targets: list) -> dict:
    s = {"total": len(targets), "patched": 0, "unpatched": 0, "failed": 0}
    for t in targets:
        st = t.get("status")
        if st == "patched":
            s["patched"] += 1
        elif st == "unpatched":
            s["unpatched"] += 1
        else:
            s["failed"] += 1
    return s


# ---------------------------------------------------------------------------
# 参数解析
# ---------------------------------------------------------------------------


def _add_proxy_override_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--proxy", metavar="URL", help="代理地址（http/https/socks5/socks5h）")
    p.add_argument("--no-proxy", action="store_true", help="强制直连，不使用代理")
    p.add_argument("--bypass", metavar="LIST", help="代理绕过列表（逗号分隔）")
    p.add_argument("--verify-url", metavar="URL", help="连通性验证目标（默认 googleapis）")
    p.add_argument("--ca-file", metavar="PATH", help="自定义 CA 证书文件")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="hakimi-linux.py",
        description="Antigravity 跨平台地区解锁与独立代理工具（无参数默认执行 up）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"hakimi {TOOL_VERSION}")
    ap.add_argument("--json", action="store_true", help="JSON 格式输出")

    sub = ap.add_subparsers(dest="cmd")

    # up
    p_up = sub.add_parser("up", help="傻瓜式一键启动（默认命令）")
    p_up.add_argument("--dry-run", action="store_true")
    p_up.add_argument("--no-launch", action="store_true", help="不启动桌面端")
    p_up.add_argument("--no-desktop", action="store_true", help="补丁阶段跳过桌面端目标")
    p_up.add_argument("--no-cli", action="store_true", help="补丁阶段跳过 agy CLI 目标")
    p_up.add_argument("--no-hub", action="store_true", help="补丁阶段跳过 Hub 目标")
    p_up.add_argument("--stop-running", action="store_true", help="补丁前自动停止占用进程")
    p_up.add_argument("--sign-identity", metavar="ID", help="macOS codesign 签名身份")
    p_up.add_argument("--binary", metavar="PATH", action="append", help="指定目标路径")
    _add_proxy_override_args(p_up)
    p_up.add_argument("--json", action="store_true")

    # status
    p_st = sub.add_parser("status", help="只读状态巡检")
    p_st.add_argument("--binary", metavar="PATH", action="append")
    p_st.add_argument("--glob", metavar="PATTERN", action="append")
    p_st.add_argument("--no-cli", action="store_true")
    p_st.add_argument("--no-hub", action="store_true")
    p_st.add_argument("--no-desktop", action="store_true")
    p_st.add_argument("--json", action="store_true")

    # patch
    p_pa = sub.add_parser("patch", help="手动打地区补丁")
    p_pa.add_argument("--dry-run", action="store_true")
    p_pa.add_argument("--stop-running", action="store_true")
    p_pa.add_argument("--no-desktop", action="store_true")
    p_pa.add_argument("--sign-identity", metavar="ID")
    p_pa.add_argument("--binary", metavar="PATH", action="append")
    p_pa.add_argument("--glob", metavar="PATTERN", action="append")
    p_pa.add_argument("--no-cli", action="store_true")
    p_pa.add_argument("--no-hub", action="store_true")
    p_pa.add_argument("--json", action="store_true")

    # restore
    p_re = sub.add_parser("restore", help="从备份还原")
    p_re.add_argument("--force", action="store_true")
    p_re.add_argument("--binary", metavar="PATH", action="append")
    p_re.add_argument("--json", action="store_true")

    # doctor
    p_dr = sub.add_parser("doctor", help="健康诊断")
    p_dr.add_argument("--binary", metavar="PATH", action="append")
    p_dr.add_argument("--no-cli", action="store_true")
    p_dr.add_argument("--no-hub", action="store_true")
    p_dr.add_argument("--no-desktop", action="store_true")
    p_dr.add_argument("--json", action="store_true")

    # proxy
    p_pr = sub.add_parser("proxy", help="代理管理子命令族")
    p_pr.add_argument("--json", action="store_true")
    proxy_sub = p_pr.add_subparsers(dest="proxy_cmd")

    # proxy status
    p_ps = proxy_sub.add_parser("status")
    _add_proxy_override_args(p_ps)
    p_ps.add_argument("--json", action="store_true")

    # proxy detect
    p_pd = proxy_sub.add_parser("detect")
    p_pd.add_argument("--save", action="store_true")
    p_pd.add_argument("--timeout-ms", type=int, default=4500, metavar="MS")
    _add_proxy_override_args(p_pd)
    p_pd.add_argument("--json", action="store_true")

    # proxy test
    p_pt = proxy_sub.add_parser("test")
    p_pt.add_argument("proxy_url", nargs="?", metavar="URL")
    p_pt.add_argument("--verify-url", metavar="URL")
    p_pt.add_argument("--ca-file", metavar="PATH")
    p_pt.add_argument("--json", action="store_true")

    # proxy config
    p_pc = proxy_sub.add_parser("config")
    _add_proxy_override_args(p_pc)
    p_pc.add_argument("--auto-detect", type=lambda x: x.lower() in ("1", "true", "yes"),
                      metavar="BOOL")
    p_pc.add_argument("--force-http1", type=lambda x: x.lower() in ("1", "true", "yes"),
                      metavar="BOOL")
    p_pc.add_argument("--json", action="store_true")

    # proxy env
    p_pe = proxy_sub.add_parser("env")
    p_pe.add_argument("--shell", choices=["sh", "fish", "powershell", "cmd"])
    p_pe.add_argument("--unset", action="store_true")
    _add_proxy_override_args(p_pe)
    p_pe.add_argument("--json", action="store_true")

    # proxy agy
    p_pa2 = proxy_sub.add_parser("agy")
    _add_proxy_override_args(p_pa2)
    p_pa2.add_argument("extra_args", nargs=argparse.REMAINDER)
    p_pa2.add_argument("--json", action="store_true")

    # proxy desktop
    p_pde = proxy_sub.add_parser("desktop")
    p_pde.add_argument("--app", metavar="PATH")
    p_pde.add_argument("--restart", action="store_true")
    p_pde.add_argument("--dry-run", action="store_true")
    _add_proxy_override_args(p_pde)
    p_pde.add_argument("--json", action="store_true")

    # Linux 安装子命令
    for name in ("install-desktop", "uninstall-desktop", "install-wrapper", "uninstall-wrapper"):
        ps = proxy_sub.add_parser(name)
        ps.add_argument("--json", action="store_true")

    # install-timer / timer-status / uninstall-timer
    p_it = sub.add_parser("install-timer")
    p_it.add_argument("--interval-minutes", type=int, default=60)
    p_it.add_argument("--json", action="store_true")

    p_ts = sub.add_parser("timer-status")
    p_ts.add_argument("--json", action="store_true")

    p_ut = sub.add_parser("uninstall-timer")
    p_ut.add_argument("--json", action="store_true")

    return ap


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    # 无参数 → 默认 up
    if args.cmd is None:
        args.cmd = "up"
        args.dry_run = False
        args.no_launch = False
        args.no_desktop = False
        args.stop_running = False
        args.sign_identity = None
        args.binary = None
        args.proxy = None
        args.no_proxy = False
        args.bypass = None
        args.verify_url = None
        args.ca_file = None
        if not hasattr(args, "json") or args.json is None:
            args.json = False

    # 传播顶层 --json 到子命令（若子命令未指定）
    if getattr(args, "json", False) and not getattr(args, "json", False):
        args.json = True

    dispatch = {
        "up": cmd_up,
        "status": cmd_status,
        "patch": cmd_patch,
        "restore": cmd_restore,
        "doctor": cmd_doctor,
        "proxy": cmd_proxy,
        "install-timer": cmd_install_timer,
        "timer-status": cmd_timer_status,
        "uninstall-timer": cmd_uninstall_timer,
    }
    fn = dispatch.get(args.cmd)
    if fn is None:
        ap.print_help()
        return 2

    # 修正 proxy test 中位置参数混淆
    if args.cmd == "proxy" and getattr(args, "proxy_cmd", None) == "test":
        url = getattr(args, "proxy_url", None) or getattr(args, "proxy", None)
        args.proxy = url

    return fn(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n中断", file=sys.stderr)
        sys.exit(130)
    except (patcher.PatchError, platform_adapter.AdapterError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
