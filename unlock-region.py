#!/usr/bin/env python3
"""Antigravity 跨平台地区解锁与独立代理工具 — 三平台统一 CLI 入口。

无参数直接运行等价于 ``up``（傻瓜式一键启动）：
  自动补丁 → 自动探测并验证代理 → 强制 HTTP/1.1 → 启动桌面端
  无 GUI 环境自动降级为 CLI/Hub 解锁 + 代理配置提示。

用法速查：
  python unlock-region.py                        # 一键搞定（默认 up）
  python unlock-region.py up [--dry-run] [--json]
  python unlock-region.py status [--json]
  python unlock-region.py patch [--dry-run] [--stop-running] [--json]
  python unlock-region.py restore [--force] [--binary PATH] [--json]
  python unlock-region.py doctor [--json]
  python unlock-region.py proxy <status|detect|test|config|env|agy|desktop>
  python unlock-region.py install-timer [--interval-minutes N]
  python unlock-region.py timer-status
  python unlock-region.py uninstall-timer

退出码：
  0  成功
  1  一般失败（部分目标未解锁 / 代理不可达）
  2  参数错误
  3  未发现可处理的二进制目标
  130 Ctrl+C 中断
"""

from __future__ import annotations

import argparse
import copy
import glob as glob_module
import hashlib
import json
import os
import shlex
import shutil
import sys
import tempfile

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

# 确保 core/ 包可导入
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
            "ok": bool(targets and summary["unpatched"] == 0 and summary["failed"] == 0),
            "version": TOOL_VERSION,
            "state_dir": platform_adapter.state_dir(),
            "targets": targets,
            "summary": summary,
        }), ensure_ascii=False, indent=2))
        return 0 if (targets and summary["unpatched"] == 0 and summary["failed"] == 0) else 1

    if getattr(args, "quiet", False):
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
    """执行补丁流程,写入时串行化清单事务。"""
    if getattr(args, "dry_run", False):
        return _run_patch_targets_locked(args, quiet=quiet)
    try:
        with platform_adapter.manifest_lock():
            return _run_patch_targets_locked(args, quiet=quiet)
    except (OSError, platform_adapter.AdapterError) as exc:
        message = str(exc) or "补丁事务无法启动"
        return ([{"path": path, "ok": False, "status": "transaction_failed", "error": message}
                 for path in list(getattr(args, "binary", None) or [])] or
                [{"path": "<transaction>", "ok": False, "status": "transaction_failed", "error": message}],
                1, 1)


def _restore_manifest_entry(manifest, key, previous):
    """恢复清单中某个条目的内存快照,供事务失败回滚使用。"""
    entries = manifest.setdefault("entries", {})
    if previous is None:
        entries.pop(key, None)
    else:
        entries[key] = previous


def _run_patch_targets_locked(args, quiet=True):
    """补丁事务实现;调用方必须已经持有 manifest_lock。"""
    targets = platform_adapter.discover_targets(
        binary=getattr(args, "binary", None),
        glob=getattr(args, "glob", None),
        no_cli=getattr(args, "no_cli", False),
        no_hub=getattr(args, "no_hub", False),
        no_desktop=getattr(args, "no_desktop", False),
    )

    if not targets:
        return [], 0, 3

    # 预览不读也不创建清单；损坏清单不应阻断纯计算的 dry-run。
    manifest = (
        {"version": 1, "entries": {}}
        if getattr(args, "dry_run", False)
        else platform_adapter.load_manifest(strict=True)
    )
    results = []
    failed = 0
    manifest_state_uncertain = False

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

        # 检查占用进程：Windows 内核锁定正在运行的 exe，必须停止才能覆盖；
        # Linux/macOS 可直接通过新 inode 原子替换（除非显式传 --stop-running）。
        pids_map = platform_adapter.running_pids_for_paths({os.path.normcase(real)})
        pids = pids_map.get(os.path.normcase(real), [])
        if pids:
            if getattr(args, "stop_running", False):
                try:
                    platform_adapter.stop_processes(pids)
                    import time as _time
                    _time.sleep(0.5)
                    remaining = platform_adapter.running_pids_for_paths({os.path.normcase(real)}).get(os.path.normcase(real), [])
                    if remaining:
                        failed += 1
                        message = f"无法停止占用进程: {','.join(str(pid) for pid in remaining)}"
                        results.append({"path": path, "ok": False, "status": "stop_failed", "error": message})
                        if not quiet:
                            print(f"[failed]  {path}  {message}", file=sys.stderr)
                        continue
                except (OSError, platform_adapter.AdapterError) as exc:
                    failed += 1
                    results.append({"path": path, "ok": False, "status": "stop_failed", "error": str(exc)})
                    continue
            elif os.name == "nt":
                failed += 1
                msg = f"文件正在被 PID {','.join(str(p) for p in pids)} 占用；加 --stop-running 自动停止"
                results.append({"path": path, "ok": False, "status": "file_locked", "error": msg})
                if not quiet:
                    print(f"[failed]  {path}  {msg}", file=sys.stderr)
                continue
            elif not quiet:
                print(f"[info]    {path} 正被 PID {','.join(str(p) for p in pids)} 运行，补丁生效需重启对应进程")

        needs_sign = platform_adapter.needs_codesign(
            entry.get("format"), platform_adapter.detect_platform()
        )
        orig_id = None
        if needs_sign:
            # 必须在替换前读取原始 Identifier；替换后读取会丢失原始签名上下文。
            orig_id = platform_adapter.extract_codesign_identifier(real, os.path.basename(real))

        staged = None
        manifest_key = platform_adapter.norm_path(real)
        previous_entry = copy.deepcopy(manifest.get("entries", {}).get(manifest_key))
        pending_entry = None
        retain_recovery_record = False
        try:
            # 先从当前原始字节创建并验证只读归档，再生成临时 inode。
            # 即使其后的签名或校验失败，目标仍未被触碰。
            platform_adapter.make_backup(real, original_sha)

            # 所有校验与 macOS 重签都在临时 inode 完成，未验证的字节绝不发布。
            staged = platform_adapter._stage_write_file(real, bytes(buf))
            if needs_sign:
                sign_identity = getattr(args, "sign_identity", None)
                platform_adapter.resign_macho(staged, orig_id, sign_identity)

            with open(staged, "rb") as fh:
                final_data = fh.read()
            final_analysis = patcher.analyze(final_data)
            if final_analysis.get("status") != "patched":
                raise platform_adapter.AdapterError("发布前二次校验未达到 patched，拒绝写入")
            patched_sha = hashlib.sha256(final_data).hexdigest()

            pending_entry = platform_adapter.record_backup_entry(
                manifest,
                real,
                original_sha,
                patched_sha,
                meta={"format": final_analysis.get("format"),
                      "arch": final_analysis.get("arch"),
                      "kind": entry.get("kind")},
                save=False,
            )
            try:
                # 先持久化可恢复记录，再发布目标文件。
                platform_adapter.save_manifest(manifest)
            except (OSError, platform_adapter.AdapterError) as save_exc:
                _restore_manifest_entry(manifest, manifest_key, previous_entry)
                # save_manifest 原子替换后仍可能因目录 fsync 报错；尽力把旧记录
                # 写回，确保预登记失败不会悄悄覆盖已有恢复记录。
                try:
                    platform_adapter.save_manifest(manifest)
                except (OSError, platform_adapter.AdapterError):
                    # 不清楚第一次原子替换是否已生效；保留新记录并停止后续清单写入。
                    _restore_manifest_entry(manifest, manifest_key, pending_entry)
                    retain_recovery_record = True
                    manifest_state_uncertain = True
                raise platform_adapter.AdapterError(
                    f"保存备份清单失败，目标未发布: {save_exc}"
                ) from save_exc

            try:
                platform_adapter.commit_staged_write(staged, real, expected_sha=original_sha)
                staged = None
            except Exception as commit_exc:
                # os.replace 通常是全有或全无；即使异常后已替换，也尽力恢复原字节。
                rolled_back = False
                try:
                    current_after = platform_adapter.sha256_file(real) if os.path.exists(real) else None
                    # 只有确认目标已经换成了本次 staged 内容,才允许回滚。
                    # 若摘要既不是原始字节也不是本次补丁,说明外部更新发生了,
                    # 不能为了“回滚”再覆盖外部的新版本。
                    if current_after == patched_sha:
                        platform_adapter.atomic_write(real, data, expected_sha=patched_sha)
                        current_after = platform_adapter.sha256_file(real)
                    rolled_back = current_after == original_sha
                except (OSError, platform_adapter.AdapterError):
                    rolled_back = False
                if rolled_back:
                    _restore_manifest_entry(manifest, manifest_key, previous_entry)
                    try:
                        platform_adapter.save_manifest(manifest)
                    except (OSError, platform_adapter.AdapterError):
                        # 回滚文件成功但旧清单写回失败时,新记录仍可用于校验/恢复。
                        _restore_manifest_entry(manifest, manifest_key, pending_entry)
                        retain_recovery_record = True
                        manifest_state_uncertain = True
                else:
                    # 目标状态不确定时,不能让后续清单保存覆盖掉磁盘上的恢复记录。
                    retain_recovery_record = True
                raise platform_adapter.AdapterError(f"发布补丁失败: {commit_exc}") from commit_exc

            # 清单在发布前已持久化包含最终 patched_sha256 的恢复记录；
            # 不再二次写清单，避免目标写入成功后因元数据提交失败形成失配。
            results.append({"path": path, "ok": True, "status": "patched", "changed": True,
                            "backup": pending_entry["backup"], "before_sha256": original_sha,
                            "after_sha256": patched_sha, "format": final_analysis.get("format"),
                            "arch": final_analysis.get("arch")})
            if not quiet:
                print(f"[patched] {path}  backup={pending_entry['backup']}")
        except (OSError, platform_adapter.AdapterError) as exc:
            failed += 1
            if not retain_recovery_record:
                _restore_manifest_entry(manifest, manifest_key, previous_entry)
            results.append({"path": path, "ok": False, "status": "write_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {path}  {exc}", file=sys.stderr)
            if manifest_state_uncertain:
                break
        finally:
            platform_adapter.discard_staged_write(staged)

    return results, failed, (0 if failed == 0 else 1)


def cmd_patch(args: argparse.Namespace) -> int:
    quiet = bool(args.json or getattr(args, "quiet", False))
    results, failed, exit_code = _run_patch_targets(args, quiet=quiet)
    if not results and exit_code == 3:
        if args.json:
            print(json.dumps({"ok": False, "error": "未发现可处理的目标", "results": []},
                              ensure_ascii=False, indent=2))
        elif not quiet:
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


def _resolve_restore_key(path):
    """Normalize restore paths, resolving supported Homebrew wrappers."""
    expanded = os.path.abspath(os.path.expanduser(path))
    resolved = platform_adapter.resolve_homebrew_agy_wrapper(os.path.realpath(expanded))
    return platform_adapter.norm_path(resolved or expanded)


def _restore_target_scope(entries, args):
    """按 restore 的显式路径、glob 和类别排除项选择清单条目。"""
    binaries = list(getattr(args, "binary", None) or [])
    patterns = list(getattr(args, "glob", None) or [])
    has_filters = bool(
        binaries or patterns or getattr(args, "no_cli", False)
        or getattr(args, "no_hub", False) or getattr(args, "no_desktop", False)
    )

    def is_hub(path):
        return platform_adapter.HUB_DIR_NAME.casefold() in {
            part.casefold() for part in os.path.abspath(path).split(os.sep)
        }

    def is_excluded(path, meta):
        kind = meta.get("kind") or platform_adapter.classify_target(path)
        hub = is_hub(path)
        if getattr(args, "no_cli", False) and kind == "agy":
            return True
        if getattr(args, "no_hub", False) and hub:
            return True
        if getattr(args, "no_desktop", False) and kind == "language_server" and not hub:
            return True
        return False

    if not has_filters:
        return sorted(entries.items())

    positive_filters = bool(binaries or patterns)
    wanted_exact = {
        _resolve_restore_key(p)
        for p in binaries
        if p
    }
    normalized_patterns = [os.path.abspath(os.path.expanduser(p)) for p in patterns if p]
    glob_matches = {
        _resolve_restore_key(path)
        for pattern in normalized_patterns
        for path in glob_module.glob(pattern, recursive=True)
    }
    selected = []
    for real, meta in entries.items():
        key = platform_adapter.norm_path(real)
        # 正向过滤器取并集；仅指定排除项时,默认候选是全部清单。
        matched = (not positive_filters or key in wanted_exact or key in glob_matches)
        if matched and not is_excluded(real, meta):
            selected.append((real, meta))
    selected.sort(key=lambda item: item[0])
    return selected


def cmd_restore(args: argparse.Namespace) -> int:
    quiet = bool(args.json or getattr(args, "quiet", False))
    try:
        with platform_adapter.manifest_lock():
            manifest = platform_adapter.load_manifest(strict=True)
            entries = manifest.get("entries", {})
            selected = _restore_target_scope(entries, args)
            binaries = list(getattr(args, "binary", None) or [])
            missing = []
            for path in binaries:
                key = _resolve_restore_key(path)
                if key not in entries:
                    missing.append(os.path.abspath(os.path.expanduser(path)))

            if not selected:
                error = "指定范围内没有可还原的备份记录" if (binaries or getattr(args, "glob", None)
                                                          or getattr(args, "no_cli", False)
                                                          or getattr(args, "no_hub", False)
                                                          or getattr(args, "no_desktop", False)) else "没有可还原的备份记录"
                resp = {
                    "ok": False,
                    "error": error,
                    "results": [{"path": path, "ok": False, "error": "没有备份记录"} for path in missing],
                }
                if not resp["results"]:
                    resp["results"].append({"path": "<scope>", "ok": False, "error": error})
                if args.json:
                    print(json.dumps(resp, ensure_ascii=False, indent=2))
                elif not quiet:
                    print(error)
                return 1

            failed = 0
            results = []
            selected_keys = {platform_adapter.norm_path(real) for real, _meta in selected}
            for path in missing:
                # binary 是精确范围;缺失路径必须明确报告,不能静默扩大到全部条目。
                if _resolve_restore_key(path) not in selected_keys:
                    failed += 1
                    results.append({"path": path, "ok": False, "error": "没有备份记录"})

            for real, _meta in selected:
                try:
                    restore_result = platform_adapter.restore_from_backup(
                        real, manifest, force=getattr(args, "force", False)
                    )
                except (OSError, platform_adapter.AdapterError) as exc:
                    failed += 1
                    results.append({"path": real, "ok": False, "error": str(exc)})
                    if not quiet:
                        print(f"[failed]  {real}  {exc}", file=sys.stderr)
                    continue

                results.append({"path": real, **restore_result, "ok": True})
                if not quiet:
                    print(f"[restored] {real}  status={restore_result.get('status')}")

            if args.json:
                print(json.dumps(_json_safe({"ok": failed == 0, "results": results}),
                                 ensure_ascii=False, indent=2))
            return 0 if failed == 0 else 1
    except (OSError, platform_adapter.AdapterError) as exc:
        resp = {"ok": False, "error": str(exc), "results": []}
        if args.json:
            print(json.dumps(resp, ensure_ascii=False, indent=2))
        elif not quiet:
            print(str(exc), file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# doctor 命令
# ---------------------------------------------------------------------------


def cmd_doctor(args: argparse.Namespace) -> int:
    plat = platform_adapter.detect_platform()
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

    real_paths = {e["real_path"] for e in targets if e.get("exists")}
    pids = platform_adapter.running_pids_for_paths(real_paths) if real_paths else {}
    summary = _summarize(targets)
    manifest_error = None
    backup_ok = True
    backup_issues = []
    manifest = {"version": 1, "entries": {}}

    try:
        # manifest.json 通过原子替换发布；doctor 只读,不应为了诊断创建锁文件。
        manifest = platform_adapter.load_manifest(strict=True)
        manifest_entries = manifest.get("entries", {})
        scoped_entries = _restore_target_scope(manifest_entries, args)
        # Every discovered patched target must have a matching recovery record.
        # Otherwise doctor would report a healthy state that restore cannot fulfill.
        for target in targets:
            if target.get("status") != "patched":
                continue
            key = platform_adapter.norm_path(target.get("real_path", ""))
            entry = manifest_entries.get(key)
            if not isinstance(entry, dict):
                backup_ok = False
                backup_issues.append(f"{target.get('real_path')}: 缺少备份记录")
                continue
            expected_patched = entry.get("patched_sha256")
            if target.get("sha256") and expected_patched and target["sha256"] != expected_patched:
                backup_ok = False
                backup_issues.append(f"{target.get('real_path')}: 当前文件摘要与备份记录不一致")
        for real, meta in scoped_entries:
            if not isinstance(meta, dict):
                backup_ok = False
                backup_issues.append(f"{real}: 备份清单条目格式错误")
                continue
            bp = meta.get("backup")
            if (not isinstance(bp, str) or os.path.islink(bp)
                    or not os.path.isfile(bp)):
                backup_ok = False
                backup_issues.append(f"{real}: 备份文件不存在或不是常规文件 ({bp})")
                continue
            expected = meta.get("original_sha256")
            try:
                actual = platform_adapter.sha256_file(bp)
                if actual != expected:
                    backup_ok = False
                    backup_issues.append(f"{real}: 备份 SHA-256 不匹配")
            except OSError as exc:
                backup_ok = False
                backup_issues.append(f"{real}: 备份不可读 ({exc})")
    except (OSError, platform_adapter.AdapterError) as exc:
        manifest_error = str(exc)
        backup_ok = False
        backup_issues.append(manifest_error)

    report = {
        "ok": bool(targets) and backup_ok and summary["failed"] == 0 and summary["unpatched"] == 0,
        "version": TOOL_VERSION,
        "platform": {"os": plat.os_name, "arch": plat.arch, "is_wsl": plat.is_wsl,
                     "has_gui": plat.has_gui},
        "state_dir": platform_adapter.state_dir(),
        "targets": targets,
        "summary": summary,
        "backup_ok": backup_ok,
        "backup_issues": backup_issues,
        "manifest_error": manifest_error,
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
    as_json = bool(args.json)
    quiet = bool(args.json or getattr(args, "quiet", False))
    dry_run = bool(getattr(args, "dry_run", False))

    if not quiet:
        print(f"hakimi v{TOOL_VERSION}  up  {plat.os_name}/{plat.arch}")

    proxy_enabled = not getattr(args, "no_proxy", False)
    if proxy_enabled:
        try:
            if getattr(args, "proxy", None) and not proxy_mod.normalize_proxy_url(args.proxy):
                raise proxy_mod.ProxyError("无效的代理地址")
            if getattr(args, "bypass", None) is not None and not proxy_mod.normalize_proxy_bypass(args.bypass):
                raise proxy_mod.ProxyError("无效的 bypass 规则")
            if getattr(args, "verify_url", None) and proxy_mod.valid_https_verify_url(args.verify_url) is None:
                raise proxy_mod.ProxyError("验证地址无效,必须是有效的 https:// URL")
        except (ValueError, proxy_mod.ProxyError) as exc:
            message = _proxy_error_text(exc)
            _emit({"ok": False, "error": message}, as_json, lambda _d: print(message, file=sys.stderr))
            return 2

    # ── 阶段 1：地区解锁补丁 ────────────────────────────────────────────
    patch_results, patch_failed, patch_exit = _run_patch_targets(args, quiet=quiet)
    if patch_exit == 3:
        if not quiet:
            print("[warn] 未发现可补丁的目标，跳过解锁阶段。")

    # ── 阶段 2：代理探测与配置 ──────────────────────────────────────────
    spec = proxy_mod.build_proxy_spec("", enabled=False, direct=True) if not proxy_enabled else None
    proxy_source = "none"
    direct_ok = False
    if proxy_enabled:
        try:
            spec, proxy_source = _resolve_proxy_from_args(args)
        except (ValueError, proxy_mod.ProxyError) as exc:
            # Explicit proxy arguments are configuration errors, not a reason
            # to silently fall back to direct connectivity.
            if (getattr(args, "proxy", None) or getattr(args, "bypass", None) is not None
                    or getattr(args, "verify_url", None)):
                message = _proxy_error_text(exc)
                _emit({"ok": False, "error": message}, as_json, lambda _d: print(message, file=sys.stderr))
                return 2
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
                print('[launch]  无 GUI 环境，请用：eval "$(python unlock-region.py proxy env)"')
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
            try:
                result = proxy_mod.launch_desktop(
                    desktop_bin,
                    spec or proxy_mod.build_proxy_spec("", enabled=False),
                    dry_run=False,
                )
            except OSError as exc:
                result = {"error": f"启动桌面端失败: {exc}"}
            launch["launched"] = bool(result.get("pid"))
            launch["pid"] = result.get("pid")
            if result.get("error"):
                launch["error"] = result["error"]
            if not quiet:
                if result.get("pid"):
                    print(f"[launch]  已启动 Antigravity (PID {result['pid']})")
                else:
                    print(f"[launch]  {result.get('error') or '启动失败'}", file=sys.stderr)

    # ── 汇总报告与退出码 ────────────────────────────────────────────────
    proxy_ok = (not proxy_enabled) or bool(spec and spec.get("enabled")) or direct_ok
    ok = patch_exit in (0, 3) and proxy_ok and not launch.get("error")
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
    if as_json:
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


def _proxy_error_text(exc):
    """返回不携带代理凭据的稳定诊断文本。"""
    message = str(exc) or "代理操作失败"
    # core.proxy 对输入错误已使用固定文本;这里再兜底隐藏任意 URL userinfo。
    return proxy_mod.mask_url_credentials(message)


def _resolve_proxy_from_args(args: argparse.Namespace, default_force_http1=None):
    """把 CLI 代理覆盖参数完整透传给 core.proxy.resolve_effective_proxy。"""
    force_h1 = getattr(args, "force_http1", None)
    if force_h1 is None and default_force_http1 is not None:
        force_h1 = default_force_http1
    return proxy_mod.resolve_effective_proxy(
        proxy=getattr(args, "proxy", None),
        bypass=getattr(args, "bypass", None),
        force_http1=force_h1,
        no_proxy=bool(getattr(args, "no_proxy", False)),
        auto=bool(getattr(args, "auto", False)),
        verify_url=getattr(args, "verify_url", None),
        ca_file=getattr(args, "ca_file", None),
    )


def _proxy_status(args: argparse.Namespace) -> int:
    cfg = proxy_mod.load_config()
    try:
        spec, source = _resolve_proxy_from_args(args)
    except (ValueError, proxy_mod.ProxyError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": _proxy_error_text(exc)}, ensure_ascii=False, indent=2))
        else:
            print(_proxy_error_text(exc), file=sys.stderr)
        return 2

    report = {
        "ok": spec.get("enabled", False),
        "enabled": spec.get("enabled", False),
        "source": source,
        "display_url": spec.get("display_url", ""),
        "bypass": spec.get("bypass", ""),
        "force_http1": spec.get("force_http1", True),
        "config_path": proxy_mod.config_path(),
        "saved_url": proxy_mod.mask_proxy_url(cfg.get("url", "")) if cfg.get("url") else "",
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
    timeout_ms = int(getattr(args, "timeout_ms", None) or getattr(args, "timeout", None) or 4500)
    tunnel_only = bool(getattr(args, "tunnel_only", False))
    ports = proxy_mod.COMMON_PROXY_PORTS
    raw_ports = getattr(args, "ports", None)
    if raw_ports:
        parsed_ports = []
        for tok in str(raw_ports).split(","):
            tok = tok.strip()
            if tok.isdigit():
                parsed_ports.append(int(tok))
        if parsed_ports:
            ports = tuple(parsed_ports)

    if proxy_mod.valid_https_verify_url(verify_url) is None:
        result = {"ok": False, "verify_url": proxy_mod.mask_url_credentials(verify_url),
                  "candidates": [], "recommended": None,
                  "error": "验证地址必须是有效的 https:// URL"}
    else:
        result = proxy_mod.detect_local_proxies(
            verify_url=verify_url,
            ports=ports,
            ca_file=ca_file,
            timeout_ms=timeout_ms,
            tunnel_only=tunnel_only,
        )
    if getattr(args, "save", False) and result.get("recommended"):

        cfg = proxy_mod.load_config()
        cfg["url"] = result["recommended"]["url"]
        cfg["enabled"] = True
        proxy_mod.save_config(cfg)
        if not args.json:
            print(f"[saved]   {result['recommended']['display_url']}")

    if args.json:
        # 原始地址只用于连接和 --save；JSON 使用现有的脱敏显示地址。
        rec = result.get("recommended")
        report = {
            **result,
            "verify_url": proxy_mod.mask_url_credentials(result.get("verify_url", verify_url)),
            "candidates": [{**cand, "url": cand["display_url"]} for cand in result["candidates"]],
            "recommended": {**rec, "url": rec["display_url"]} if rec else None,
        }
        print(json.dumps(_json_safe(report), ensure_ascii=False, indent=2))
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
    verify_url = getattr(args, "verify_url", None) or proxy_mod.DEFAULT_VERIFY_URL
    ca_file = getattr(args, "ca_file", None)
    timeout_ms = int(getattr(args, "timeout", None) or 4500)
    tunnel_only = bool(getattr(args, "tunnel_only", False))

    raw_url = getattr(args, "proxy", None)
    if not raw_url and getattr(args, "auto", False):
        det = proxy_mod.detect_local_proxies(
            verify_url=verify_url, ca_file=ca_file, timeout_ms=timeout_ms, tunnel_only=tunnel_only,
        )
        rec = det.get("recommended")
        raw_url = rec["url"] if rec else ""
    if not raw_url:
        cfg = proxy_mod.load_config()
        raw_url = cfg.get("url", "")
    if not raw_url:
        message = "请指定代理地址：proxy test <URL>"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _d: print(message, file=sys.stderr))
        return 2

    result = proxy_mod.probe_proxy(
        raw_url, verify_url=verify_url, timeout_ms=timeout_ms,
        tunnel_only=tunnel_only, ca_file=ca_file,
    )
    if args.json:
        print(json.dumps(_json_safe(result), ensure_ascii=False, indent=2))
    else:
        ok = "✓" if result.get("ok") else "✗"
        print(f"[{ok}] {result.get('url') or '代理地址无效'}  "
              f"延迟={result.get('latency_ms', 0)}ms  "
              f"可达={result.get('reachable')}  "
              f"隧道={result.get('tunnel_ok')}  "
              f"验证={result.get('verified')}")
        if result.get("error"):
            print(f"  错误: {result['error']}")
    return 0 if result.get("ok") else 1


def _proxy_config(args: argparse.Namespace) -> int:
    def invalid(message):
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _data: print(message, file=sys.stderr))
        return 2

    if getattr(args, "clear", False):
        path = proxy_mod.config_path()
        if os.path.exists(path):
            os.unlink(path)
        cfg = proxy_mod.default_config()
        if args.json:
            print(json.dumps({"ok": True, "cleared": True, "config_path": path, "config": cfg},
                              ensure_ascii=False, indent=2))
        else:
            print(f"[cleared] {path}")
        return 0

    cfg = proxy_mod.load_config()
    changed = False

    raw_url = getattr(args, "proxy", None)
    if raw_url is not None:
        if raw_url.strip() == "":
            cfg["url"] = ""
            changed = True
        else:
            norm = proxy_mod.normalize_proxy_url(raw_url)
            if not norm:
                return invalid("无效的代理地址")
            cfg["url"] = norm
            cfg["enabled"] = True
            changed = True

    if getattr(args, "bypass", None) is not None:
        norm_bp = proxy_mod.normalize_proxy_bypass(args.bypass)
        if not norm_bp:
            return invalid("无效的 bypass 规则")
        cfg["bypass"] = norm_bp
        changed = True

    if getattr(args, "verify_url", None) is not None:
        vurl = str(args.verify_url).strip()
        if proxy_mod.valid_https_verify_url(vurl) is None:
            return invalid("验证地址必须是有效的 https:// URL")
        cfg["verify_url"] = vurl
        changed = True

    enabled_flag = getattr(args, "enabled", None)
    if enabled_flag is not None:
        cfg["enabled"] = bool(enabled_flag)
        changed = True
    elif getattr(args, "no_proxy", False):
        cfg["enabled"] = False
        changed = True

    if getattr(args, "auto_detect", None) is not None:
        cfg["auto_detect"] = bool(args.auto_detect)
        changed = True

    force_h1 = getattr(args, "force_http1", None)
    if force_h1 is not None:
        cfg["force_http1"] = bool(force_h1)
        changed = True

    debug_port = getattr(args, "debug_port", None)
    if debug_port is not None:
        cfg["debug_port"] = bool(debug_port)
        changed = True

    safe_cfg = {**cfg,
                "url": proxy_mod.mask_proxy_url(cfg["url"]) if cfg.get("url") else "",
                "verify_url": proxy_mod.mask_url_credentials(cfg.get("verify_url", ""))}
    if changed:
        path = proxy_mod.save_config(cfg)
        if args.json:
            print(json.dumps({"ok": True, "config_path": path, "config": safe_cfg},
                              ensure_ascii=False, indent=2))
        else:
            print(f"[saved]   {path}")
    else:
        if args.json:
            print(json.dumps({"ok": True, "config": safe_cfg, "config_path": proxy_mod.config_path()},
                              ensure_ascii=False, indent=2))
        else:
            print(f"当前配置: {safe_cfg}")
    return 0


def _proxy_env(args: argparse.Namespace) -> int:
    shell = getattr(args, "shell", None) or proxy_mod.detect_shell()
    if getattr(args, "unset", False):
        output = proxy_mod.render_env_exports(None, shell, unset=True)
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "shell": shell, "commands": output}, ensure_ascii=False, indent=2))
        else:
            print(output)
        return 0
    try:
        spec, _ = _resolve_proxy_from_args(args)
    except (ValueError, proxy_mod.ProxyError) as exc:
        message = _proxy_error_text(exc)
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _data: print(message, file=sys.stderr))
        return 2
    if spec.get("direct"):
        output = proxy_mod.render_env_exports(spec, shell)
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "shell": shell, "commands": output}, ensure_ascii=False, indent=2))
        else:
            print(output)
        return 0
    if not spec.get("enabled"):
        message = "未启用或未检测到可用代理"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _data: print(f"# {message}", file=sys.stderr))
        return 1
    output = proxy_mod.render_env_exports(spec, shell)
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "shell": shell, "commands": output}, ensure_ascii=False, indent=2))
    else:
        print(output)
    return 0


def _proxy_agy(args: argparse.Namespace) -> int:
    try:
        agy_bin = proxy_mod.discover_agy_binary(getattr(args, "binary", None))
    except (FileNotFoundError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)}, bool(getattr(args, "json", False)),
              lambda _d: print(str(exc), file=sys.stderr))
        return 1
    if not agy_bin:
        message = "未找到 agy CLI 二进制（可通过 --binary 或 AGY_CLI_BIN 指定）。"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _d: print(message, file=sys.stderr))
        return 1

    try:
        spec, source = _resolve_proxy_from_args(args)
    except (ValueError, proxy_mod.ProxyError) as exc:
        message = _proxy_error_text(exc)
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _d: print(message, file=sys.stderr))
        return 2

    extra = list(getattr(args, "extra_args", None) or [])
    if extra and extra[0] == "--":
        extra = extra[1:]

    if getattr(args, "dry_run", False):
        proxy_updates = proxy_mod.build_proxy_env_updates(spec, os.environ.get("GODEBUG", ""))
        plan = {
            "ok": True,
            "dry_run": True,
            "command": agy_bin,
            "args": extra,
            "source": source,
            "proxy": {
                "enabled": spec["enabled"],
                "display_url": spec["display_url"],
                "bypass": spec["bypass"],
                "force_http1": spec["force_http1"],
            },
            "proxy_env": proxy_mod.sanitize_proxy_env_for_display(
                proxy_updates, spec["url"], spec["display_url"],
            ),
        }
        _emit(
            plan,
            bool(getattr(args, "json", False)),
            lambda d: print(
                f"命令: {d['command']} {' '.join(shlex.quote(a) for a in d['args'])}\n"
                f"代理: {d['proxy']['display_url'] or '直连'} (来源: {d['source']}, HTTP/1.1: {d['proxy']['force_http1']})"
            ),
        )
        return 0

    return proxy_mod.run_with_proxy(agy_bin, spec, extra)


def _proxy_desktop(args: argparse.Namespace) -> int:
    cfg = proxy_mod.load_config()
    desktop_bin = proxy_mod.discover_desktop_binary(getattr(args, "app", None))
    if not desktop_bin:
        message = "未找到 Antigravity 桌面端二进制。"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _d: print(message, file=sys.stderr))
        return 1
    try:
        spec, source = _resolve_proxy_from_args(args)
    except (ValueError, proxy_mod.ProxyError) as exc:
        message = _proxy_error_text(exc)
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _d: print(message, file=sys.stderr))
        return 2

    extra = list(getattr(args, "extra_args", None) or [])
    if extra and extra[0] == "--":
        extra = extra[1:]
    debug_arg = getattr(args, "debug_port", None)
    use_debug_port = cfg.get("debug_port", False) if debug_arg is None else bool(debug_arg)
    dry_run = bool(getattr(args, "dry_run", False))

    stopped_count = 0
    if not dry_run:
        if getattr(args, "restart", False):
            stopped_count = proxy_mod.stop_running_desktop(desktop_bin)
        else:
            _, running = proxy_mod.find_running_desktop_pids(desktop_bin)
            if running and not args.json:
                print(
                    f"提示：检测到 Antigravity 桌面端已在运行（PID: {', '.join(map(str, running[:4]))}），"
                    "单实例模式下新代理环境变量不会覆盖旧进程；如需立即切换代理请加 --restart。",
                    file=sys.stderr,
                )

    try:
        result = proxy_mod.launch_desktop(
            desktop_bin, spec, extra, dry_run=dry_run, debug_port=use_debug_port,
        )
    except OSError as exc:
        message = f"启动桌面端失败: {exc}"
        _emit({"ok": False, "error": message, "command": desktop_bin},
              bool(getattr(args, "json", False)), lambda _d: print(message, file=sys.stderr))
        return 1
    result["source"] = source
    result["restart"] = bool(getattr(args, "restart", False))
    if not dry_run:
        result["stopped_previous"] = stopped_count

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


# Linux 托管集成（非 Linux 给出引导）
def _linux_install_desktop(args):
    if sys.platform != "linux":
        print("install-desktop 仅适用于 Linux；macOS/Windows 请直接运行 python unlock-region.py。")
        return 0
    cfg = proxy_mod.load_config()
    script_path = os.path.abspath(__file__)
    desktop_bin = proxy_mod.discover_desktop_binary(getattr(args, "app", None)) or ""
    if getattr(args, "app", None) and not desktop_bin:
        message = f"找不到可执行的 Antigravity 桌面程序：{args.app}"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _data: print(message, file=sys.stderr))
        return 1

    icon = getattr(args, "icon", None) or proxy_mod.discover_desktop_icon(desktop_bin)
    debug_arg = getattr(args, "debug_port", None)
    use_debug_port = cfg.get("debug_port", False) if debug_arg is None else bool(debug_arg)
    try:
        content = proxy_mod.build_desktop_entry_content(
            script_path=script_path,
            icon=icon,
            debug_port=use_debug_port,
            desktop_bin=desktop_bin,
        )
    except ValueError as exc:
        message = f"桌面入口参数无效: {exc}"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _data: print(message, file=sys.stderr))
        return 2

    apps_dir = proxy_mod.xdg_applications_dir()
    app_entry = os.path.join(apps_dir, proxy_mod.DESKTOP_ENTRY_NAME)
    destinations = [(app_entry, 0o644)]
    if getattr(args, "desktop_shortcut", False):
        desk_dir = proxy_mod.xdg_desktop_dir()
        destinations.append((os.path.join(desk_dir, proxy_mod.DESKTOP_SHORTCUT_NAME), 0o755))

    conflicts = [path for path, _mode in destinations
                 if os.path.lexists(path)
                 and (os.path.islink(path) or not proxy_mod.is_managed_desktop_file(path))]
    if conflicts:
        message = "目标桌面文件已存在且不由本工具管理，拒绝覆盖: " + ", ".join(conflicts)
        _emit({"ok": False, "error": message, "conflicts": conflicts},
              bool(getattr(args, "json", False)), lambda _d: print(message, file=sys.stderr))
        return 1

    created = []
    try:
        for path, mode in destinations:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".agy-desktop.", dir=os.path.dirname(path))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp, mode)
                os.replace(tmp, path)
                created.append(path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
    except OSError as exc:
        message = f"写入桌面入口失败: {exc}"
        _emit({"ok": False, "error": message, "created": created},
              bool(getattr(args, "json", False)), lambda _d: print(message, file=sys.stderr))
        return 1

    if shutil.which("update-desktop-database"):
        proxy_mod._run_quiet(["update-desktop-database", apps_dir], timeout_s=3.0)

    out = {"ok": True, "created": created, "icon": icon, "desktop_bin": desktop_bin}
    _emit(
        out,
        bool(getattr(args, "json", False)),
        lambda d: print("已安装 Linux 桌面直启入口：\n" + "\n".join(f"  - {p}" for p in d["created"])),
    )
    return 0


def _linux_uninstall_desktop(args):
    if sys.platform != "linux":
        print("uninstall-desktop 仅适用于 Linux。")
        return 0
    targets = [
        os.path.join(proxy_mod.xdg_applications_dir(), proxy_mod.DESKTOP_ENTRY_NAME),
        os.path.join(proxy_mod.xdg_desktop_dir(), proxy_mod.DESKTOP_SHORTCUT_NAME),
    ]
    removed = []
    for path in targets:
        if proxy_mod.is_managed_desktop_file(path):
            os.unlink(path)
            removed.append(path)
    if removed and shutil.which("update-desktop-database"):
        proxy_mod._run_quiet(["update-desktop-database", proxy_mod.xdg_applications_dir()], timeout_s=3.0)

    out = {"ok": True, "removed": removed}
    _emit(
        out,
        bool(getattr(args, "json", False)),
        lambda d: print(
            "已移除桌面直启入口：\n" + "\n".join(f"  - {p}" for p in d["removed"])
            if d["removed"]
            else "未发现由 hakimi 创建的桌面直启入口。"
        ),
    )
    return 0


def _linux_install_wrapper(args):
    if sys.platform != "linux":
        print("install-wrapper 仅适用于 Linux。")
        return 0
    bin_dir = os.path.abspath(
        os.path.expanduser(getattr(args, "bin_dir", None) or os.path.join(os.path.expanduser("~"), ".local", "bin"))
    )
    agy_path = os.path.join(bin_dir, "agy")
    real_path = os.path.join(bin_dir, "agy.real")
    script_path = os.path.abspath(__file__)

    if not os.path.exists(agy_path) and not os.path.exists(real_path):
        message = f"未在 {bin_dir} 找到 agy，请先确认 agy 安装路径或通过 --bin-dir 指定。"
        _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
              lambda _d: print(message, file=sys.stderr))
        return 1

    if proxy_mod.is_our_wrapper(agy_path):
        if not proxy_mod.is_executable_file(real_path):
            message = f"检测到包装器但缺少真实二进制：{real_path}"
            _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
                  lambda _d: print(message, file=sys.stderr))
            return 1
    else:
        if os.path.exists(real_path) and not getattr(args, "force", False):
            message = f"{real_path} 已存在（可能是 agy 更新后的旧备份），确认覆盖请加 --force。"
            _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
                  lambda _d: print(message, file=sys.stderr))
            return 1
        if not proxy_mod.is_executable_file(agy_path):
            message = f"目标不可执行：{agy_path}"
            _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
                  lambda _d: print(message, file=sys.stderr))
            return 1
        # Stage the wrapper before moving the working command.  If publishing
        # the wrapper fails, put the original command back immediately.
        wrapper_content = proxy_mod.build_agy_wrapper_script(script_path, real_path)
        tmp = None
        moved = False
        try:
            fd, tmp = tempfile.mkstemp(prefix=".agy.wrapper.", dir=bin_dir)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(wrapper_content)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o755)
            os.replace(agy_path, real_path)
            moved = True
            try:
                os.replace(tmp, agy_path)
                tmp = None
            except BaseException:
                if moved and not os.path.exists(agy_path):
                    os.replace(real_path, agy_path)
                raise
        except OSError as exc:
            message = f"安装代理包装器失败: {exc}"
            _emit({"ok": False, "error": message}, bool(getattr(args, "json", False)),
                  lambda _d: print(message, file=sys.stderr))
            return 1
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    out = {"ok": True, "wrapper": agy_path, "real_binary": real_path}
    _emit(
        out,
        bool(getattr(args, "json", False)),
        lambda d: print(
            f"已安装 agy 代理包装器：{d['wrapper']} -> {d['real_binary']}\n"
            "现在直接运行 agy 即可自动启用免 TUN 代理（与 unlock-region.py 的 agy.real 补丁扫描兼容）。"
        ),
    )
    return 0


def _linux_uninstall_wrapper(args):
    if sys.platform != "linux":
        print("uninstall-wrapper 仅适用于 Linux。")
        return 0
    bin_dir = os.path.abspath(
        os.path.expanduser(getattr(args, "bin_dir", None) or os.path.join(os.path.expanduser("~"), ".local", "bin"))
    )
    agy_path = os.path.join(bin_dir, "agy")
    real_path = os.path.join(bin_dir, "agy.real")

    if not proxy_mod.is_our_wrapper(agy_path):
        msg = "当前 agy 不是代理包装器（可能已卸载或已被 agy update 替换为新版二进制），未做修改。"
        _emit({"ok": False, "restored": False, "message": msg}, bool(getattr(args, "json", False)),
              lambda d: print(d["message"], file=sys.stderr))
        return 1
    if not proxy_mod.is_executable_file(real_path):
        msg = f"缺少原始二进制 {real_path}，拒绝删除包装器。"
        _emit({"ok": False, "restored": False, "message": msg}, bool(getattr(args, "json", False)),
              lambda d: print(d["message"], file=sys.stderr))
        return 1

    os.replace(real_path, agy_path)
    out = {"ok": True, "restored": True, "binary": agy_path}
    _emit(out, bool(getattr(args, "json", False)), lambda d: print(f"已还原原始 agy 二进制：{d['binary']}"))
    return 0


# ---------------------------------------------------------------------------
# install-timer / timer-status / uninstall-timer
# ---------------------------------------------------------------------------


def cmd_install_timer(args: argparse.Namespace) -> int:
    if sys.platform != "linux":
        message = ("install-timer 仅适用于 Linux systemd 用户定时器；"
                   "macOS 请用 launchd，Windows 请用任务计划程序。")
        _emit({"ok": True, "supported": False, "message": message},
              bool(getattr(args, "json", False)), lambda _d: print(message))
        return 0
    interval = max(1, int(getattr(args, "interval_minutes", 60) or 60))
    script = os.path.abspath(__file__)
    try:
        service, timer = platform_adapter.install_timer(script, interval)
        out = {"ok": True, "supported": True, "interval_minutes": interval,
               "service": service, "timer": timer}
        _emit(out, bool(getattr(args, "json", False)),
              lambda _d: print(f"[ok] systemd 用户定时器已安装（每 {interval} 分钟）。"))
        return 0
    except (OSError, platform_adapter.AdapterError) as exc:
        message = f"安装定时器失败: {exc}"
        _emit({"ok": False, "supported": True, "error": message},
              bool(getattr(args, "json", False)), lambda _d: print(message, file=sys.stderr))
        return 1


def cmd_timer_status(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", False))
    if sys.platform != "linux":
        message = "timer-status 仅适用于 Linux。"
        _emit({"ok": True, "supported": False, "message": message}, as_json,
              lambda _data: print(message))
        return 0
    try:
        result = platform_adapter.timer_status()
    except (OSError, platform_adapter.AdapterError) as exc:
        message = f"查询定时器状态失败: {exc}"
        _emit({"ok": False, "supported": True, "error": message}, as_json,
              lambda _data: print(message, file=sys.stderr))
        return 1

    # systemctl is-active 的 3/4 分别表示 inactive/unknown,属于正常状态查询。
    result["ok"] = result.get("systemctl_exit_code") in (0, 3, 4)
    result["supported"] = True
    if not result["ok"]:
        result["error"] = (
            f"systemctl is-active 失败（退出码 {result.get('systemctl_exit_code')}）"
        )
    _emit(
        result, as_json,
        lambda data: print(
            f"systemd timer: {'active' if data.get('active') == 'active' else 'inactive'}"
            if data.get("installed") else "systemd timer: 未安装"
        ),
    )
    return 0 if result["ok"] else 1


def cmd_uninstall_timer(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", False))
    if sys.platform != "linux":
        message = "uninstall-timer 仅适用于 Linux。"
        _emit({"ok": True, "supported": False, "message": message}, as_json,
              lambda _data: print(message))
        return 0
    try:
        service, timer = platform_adapter.uninstall_timer()
        _emit({"ok": True, "supported": True, "service": service, "timer": timer}, as_json,
              lambda _data: print("[ok] systemd 用户定时器已卸载。"))
    except (OSError, platform_adapter.AdapterError) as exc:
        message = f"卸载定时器失败: {exc}"
        _emit({"ok": False, "supported": True, "error": message}, as_json,
              lambda _data: print(message, file=sys.stderr))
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
    p.add_argument("--auto", action="store_true", help="强制重新自动检测本机可用代理")
    p.add_argument("--bypass", metavar="LIST", help="代理绕过列表（逗号分隔）")
    p.add_argument(
        "--force-http1", dest="force_http1", action="store_true", default=None,
        help="强制 Go 后端使用 HTTP/1.1（注入 GODEBUG=http2client=0）",
    )
    p.add_argument(
        "--no-force-http1", dest="force_http1", action="store_false", default=None,
        help="不注入 GODEBUG=http2client=0",
    )
    p.add_argument("--verify-url", metavar="URL", help="连通性验证目标（默认 googleapis）")
    p.add_argument("--ca-file", metavar="PATH", help=argparse.SUPPRESS)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="unlock-region.py",
        description="Antigravity 跨平台地区解锁与独立代理工具（无参数默认执行 up）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"hakimi {TOOL_VERSION}")
    ap.add_argument("--json", dest="root_json", action="store_true", help="JSON 格式输出")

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
    p_up.add_argument("--glob", metavar="PATTERN", action="append")
    p_up.add_argument("--quiet", "-q", action="store_true")
    _add_proxy_override_args(p_up)
    p_up.add_argument("--json", action="store_true")

    # status
    p_st = sub.add_parser("status", help="只读状态巡检")
    p_st.add_argument("--binary", metavar="PATH", action="append")
    p_st.add_argument("--glob", metavar="PATTERN", action="append")
    p_st.add_argument("--no-cli", action="store_true")
    p_st.add_argument("--no-hub", action="store_true")
    p_st.add_argument("--no-desktop", action="store_true")
    p_st.add_argument("--quiet", "-q", action="store_true")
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
    p_pa.add_argument("--quiet", "-q", action="store_true")
    p_pa.add_argument("--json", action="store_true")

    # restore
    p_re = sub.add_parser("restore", help="从备份还原")
    p_re.add_argument("--force", action="store_true")
    p_re.add_argument("--binary", metavar="PATH", action="append")
    p_re.add_argument("--glob", metavar="PATTERN", action="append")
    p_re.add_argument("--no-cli", action="store_true")
    p_re.add_argument("--no-hub", action="store_true")
    p_re.add_argument("--no-desktop", action="store_true")
    p_re.add_argument("--quiet", "-q", action="store_true")
    p_re.add_argument("--json", action="store_true")

    # doctor
    p_dr = sub.add_parser("doctor", help="健康诊断")
    p_dr.add_argument("--binary", metavar="PATH", action="append")
    p_dr.add_argument("--glob", metavar="PATTERN", action="append")
    p_dr.add_argument("--no-cli", action="store_true")
    p_dr.add_argument("--no-hub", action="store_true")
    p_dr.add_argument("--no-desktop", action="store_true")
    p_dr.add_argument("--json", action="store_true")

    # proxy
    p_pr = sub.add_parser("proxy", help="代理管理子命令族")
    p_pr.add_argument("--json", dest="proxy_root_json", action="store_true")
    proxy_sub = p_pr.add_subparsers(dest="proxy_cmd")

    # proxy status
    p_ps = proxy_sub.add_parser("status")
    _add_proxy_override_args(p_ps)
    p_ps.add_argument("--json", action="store_true")

    # proxy detect
    p_pd = proxy_sub.add_parser("detect")
    p_pd.add_argument("--save", action="store_true")
    p_pd.add_argument("--ports", metavar="PORTS", help="自定义扫描端口列表（逗号分隔）")
    p_pd.add_argument("--timeout", type=int, default=None, metavar="MS")
    p_pd.add_argument("--timeout-ms", type=int, default=None, metavar="MS")
    p_pd.add_argument("--tunnel-only", action="store_true")
    _add_proxy_override_args(p_pd)
    p_pd.add_argument("--json", action="store_true")

    # proxy test
    p_pt = proxy_sub.add_parser("test")
    p_pt.add_argument("proxy_url", nargs="?", metavar="URL")
    p_pt.add_argument("--verify-url", metavar="URL")
    p_pt.add_argument("--timeout", type=int, default=4500, metavar="MS")
    p_pt.add_argument("--tunnel-only", action="store_true")
    p_pt.add_argument("--auto", action="store_true")
    p_pt.add_argument("--ca-file", metavar="PATH", help=argparse.SUPPRESS)
    p_pt.add_argument("--json", action="store_true")

    # proxy config
    p_pc = proxy_sub.add_parser("config")
    p_pc.add_argument("--proxy", metavar="URL", help="设置代理地址（传空字符串清空固定地址）")
    p_pc.add_argument("--no-proxy", action="store_true", help="禁用代理")
    p_pc.add_argument("--bypass", metavar="LIST", help="绕过代理列表（逗号分隔）")
    p_pc.add_argument("--verify-url", metavar="URL", help="自定义连通性验证地址")
    p_pc.add_argument("--enable", dest="enabled", action="store_true", default=None)
    p_pc.add_argument("--disable", dest="enabled", action="store_false", default=None)
    p_pc.add_argument("--auto-detect", dest="auto_detect", action="store_true", default=None)
    p_pc.add_argument("--no-auto-detect", dest="auto_detect", action="store_false", default=None)
    p_pc.add_argument("--force-http1", dest="force_http1", action="store_true", default=None)
    p_pc.add_argument("--no-force-http1", dest="force_http1", action="store_false", default=None)
    p_pc.add_argument("--debug-port", dest="debug_port", action="store_true", default=None)
    p_pc.add_argument("--no-debug-port", dest="debug_port", action="store_false", default=None)
    p_pc.add_argument("--clear", action="store_true", help="删除配置文件恢复默认")
    p_pc.add_argument("--json", action="store_true")

    # proxy env
    p_pe = proxy_sub.add_parser("env")
    p_pe.add_argument("--shell", choices=["sh", "fish", "powershell", "cmd"])
    p_pe.add_argument("--unset", action="store_true")
    _add_proxy_override_args(p_pe)
    p_pe.add_argument("--json", action="store_true")

    # proxy agy（可选参数必须在 REMAINDER 之前定义，兼容 --binary "$REAL_AGY" -- "$@"）
    p_pa2 = proxy_sub.add_parser("agy")
    _add_proxy_override_args(p_pa2)
    p_pa2.add_argument("--binary", metavar="PATH", help="显式指定 agy 二进制路径")
    p_pa2.add_argument("--dry-run", action="store_true", help="仅预览启动计划，不实际执行")
    p_pa2.add_argument("--json", action="store_true")
    p_pa2.add_argument("extra_args", nargs=argparse.REMAINDER, help="透传给 agy 的参数（建议用 -- 分隔）")

    # proxy desktop
    p_pde = proxy_sub.add_parser("desktop")
    _add_proxy_override_args(p_pde)
    p_pde.add_argument("--app", metavar="PATH")
    p_pde.add_argument("--debug-port", dest="debug_port", action="store_true", default=None)
    p_pde.add_argument("--no-debug-port", dest="debug_port", action="store_false", default=None)
    p_pde.add_argument("--restart", action="store_true")
    p_pde.add_argument("--dry-run", action="store_true")
    p_pde.add_argument("--json", action="store_true")
    p_pde.add_argument("extra_args", nargs=argparse.REMAINDER, help="透传给桌面端的额外参数")

    # Linux 托管集成子命令
    p_id = proxy_sub.add_parser("install-desktop")
    p_id.add_argument("--app", metavar="PATH")
    p_id.add_argument("--icon", metavar="ICON")
    p_id.add_argument("--debug-port", dest="debug_port", action="store_true", default=None)
    p_id.add_argument("--no-debug-port", dest="debug_port", action="store_false", default=None)
    p_id.add_argument("--desktop-shortcut", action="store_true")
    p_id.add_argument("--json", action="store_true")

    p_ud = proxy_sub.add_parser("uninstall-desktop")
    p_ud.add_argument("--json", action="store_true")

    p_iw = proxy_sub.add_parser("install-wrapper")
    p_iw.add_argument("--bin-dir", metavar="DIR")
    p_iw.add_argument("--force", action="store_true")
    p_iw.add_argument("--json", action="store_true")

    p_uw = proxy_sub.add_parser("uninstall-wrapper")
    p_uw.add_argument("--bin-dir", metavar="DIR")
    p_uw.add_argument("--json", action="store_true")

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

    # 合并顶层 / proxy 层 / 子命令层 --json
    args.json = bool(
        getattr(args, "json", False)
        or getattr(args, "root_json", False)
        or getattr(args, "proxy_root_json", False)
    )

    # 无参数 → 默认 up
    if args.cmd is None:
        args.cmd = "up"
        args.dry_run = False
        args.no_launch = False
        args.no_desktop = False
        args.no_cli = False
        args.no_hub = False
        args.stop_running = False
        args.sign_identity = None
        args.binary = None
        args.glob = None
        args.quiet = False
        args.proxy = None
        args.no_proxy = False
        args.auto = False
        args.bypass = None
        args.force_http1 = None
        args.verify_url = None
        args.ca_file = None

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
