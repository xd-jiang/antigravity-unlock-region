"""跨平台安全运维适配层。

把全部操作系统差异封装在这一层,让上层 CLI 与代理引擎不必写零散的
``sys.platform`` 分支。本模块只依赖 Python 标准库。

职责边界:

* 平台与环境探测(OS / Arch / WSL / GUI)
* 三平台目标二进制自动发现
* 进程探测与优雅退出
* 原子写入(含 Windows 文件锁退避)
* macOS 代码签名闭环(重签 + 验签 + 失败回滚)
* SHA-256 备份与防降级还原
* Linux systemd 定时任务兼容
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

# 目标二进制的文件名特征（兼容无后缀与带平台/架构后缀的 language_server）
LANGUAGE_SERVER_NAMES = (
    "language_server",
    "language_server_linux",
    "language_server_linux_x64",
    "language_server_linux_arm64",
    "language_server_macos_arm",
    "language_server_macos_x64",
    "language_server.exe",
    "language_server_windows_x64.exe",
    "language_server_windows_arm64.exe",
)
HUB_DIR_NAME = ".antigravity-hub-server"

# 官方 Antigravity 应用包:外层结构不可触碰,备份归档永久只读
OFFICIAL_APP_ROOT = "/Applications/Antigravity.app"
OFFICIAL_BACKUP_ROOTS = ("/Applications/Antigravity.app.orig",)

SERVICE_NAME = "hakimi-linux"

# POSIX 专属能力的可用性探测(Windows 上不存在,必须先探测再调用)
_HAS_KILL = hasattr(os, "kill")
_HAS_CHOWN = hasattr(os, "chown")


class AdapterError(Exception):
    """运维操作无法安全完成时抛出。"""


@dataclass(frozen=True)
class PlatformInfo:
    """当前平台的关键环境信息。"""

    os_name: str        # "linux" | "darwin" | "windows"
    arch: str           # "x86-64" | "arm64"
    is_wsl: bool        # WSL1 / WSL2 环境
    has_gui: bool       # 是否有图形环境
    home_dir: str
    state_dir: str
    config_dir: str


# --------------------------------------------------------------------------
# 平台探测
# --------------------------------------------------------------------------


def detect_platform():
    """探测当前平台与关键目录。"""
    os_name = "linux"
    if os.name == "nt":
        os_name = "windows"
    elif sys.platform == "darwin":
        os_name = "darwin"

    arch = _detect_arch()
    is_wsl = _detect_wsl()
    home = os.path.expanduser("~")
    return PlatformInfo(
        os_name=os_name,
        arch=arch,
        is_wsl=is_wsl,
        has_gui=_detect_gui(os_name),
        home_dir=home,
        state_dir=state_dir(),
        config_dir=config_dir(),
    )


def _detect_arch():
    """归一化 CPU 架构为 x86-64 / arm64。"""
    raw = (os.uname().machine if hasattr(os, "uname") else os.environ.get("PROCESSOR_ARCHITECTURE", "")).lower()
    if raw in ("arm64", "aarch64"):
        return "arm64"
    if raw in ("x86_64", "amd64", "x64"):
        return "x86-64"
    return raw or "unknown"


def _detect_wsl():
    """识别 WSL 环境(含 WSL2)。"""
    if os.name == "nt":
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="ignore") as fh:
            return "microsoft" in fh.read().lower()
    except OSError:
        return False


def _detect_gui(os_name):
    """判断是否存在可用的图形会话。"""
    if os_name == "darwin":
        # launchd/SSH sessions may have no WindowServer.
        return bool(os.environ.get("TERM_SESSION_ID") or os.environ.get("__CFBundleIdentifier")
                    or os.environ.get("DISPLAY"))
    if os_name == "windows":
        # 无窗口会话(服务账户)时无 GUI
        return bool(os.environ.get("SESSIONNAME"))
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def home_dir():
    """用户主目录。"""
    return os.path.expanduser("~")


def state_dir():
    """状态目录(备份与 manifest)。"""
    for var in ("HAKIMI_STATE_DIR", "HAKIMI_LINUX_STATE_DIR"):
        override = os.environ.get(var)
        if override:
            return os.path.abspath(os.path.expanduser(override))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(home_dir(), "AppData", "Local")
        return os.path.join(base, "hakimi-unlock")
    if sys.platform == "darwin":
        return os.path.join(home_dir(), "Library", "Application Support", "hakimi-unlock")
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(home_dir(), ".local", "state")
    return os.path.join(os.path.abspath(os.path.expanduser(base)), "hakimi-linux")


def config_dir():
    """配置目录(代理配置)。"""
    override = os.environ.get("HAKIMI_CONFIG_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(home_dir(), "AppData", "Local")
        return os.path.join(base, "hakimi-unlock")
    if sys.platform == "darwin":
        return os.path.join(home_dir(), "Library", "Application Support", "hakimi-unlock")
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home_dir(), ".config")
    return os.path.join(base, "hakimi-linux")


def backup_dir():
    """备份目录。"""
    return os.path.join(state_dir(), "backups")


def manifest_path():
    """备份清单路径。"""
    return os.path.join(backup_dir(), "manifest.json")


# --------------------------------------------------------------------------
# 路径去重与守卫
# --------------------------------------------------------------------------


def _normcase(path):
    """路径大小写归一化 —— Windows 上大小写不敏感,其它平台保持原样。"""
    if os.name == "nt":
        return path.lower()
    return path


def norm_path(path):
    """归一化路径,作为去重与索引键(Windows 下大小写不敏感)。"""
    if not path:
        return ""
    real = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    return _normcase(real)


def is_backup_path(path):
    """判断路径是否属于备份归档 —— 备份永远只读,禁止写入。

    判定依据:文件名以 ``.orig`` 结尾,或路径落在 ``*.app.orig`` 归档目录内。
    """
    if not path:
        return False
    normalized = os.path.abspath(os.path.expanduser(path))
    return any(part.casefold().endswith(".orig") for candidate in
               (normalized, os.path.realpath(normalized))
               for part in candidate.split(os.sep))


def is_official_app_path(path):
    """判断路径是否指向官方 Antigravity 应用包的**外层**结构。

    外层 ``.app`` 包与其主可执行文件不可修改(会破坏签名与包结构);
    但包**内层**的 ``language_server`` 是合法的地区解锁目标。
    """
    if not path:
        return False
    expanded = os.path.abspath(os.path.expanduser(path))
    for candidate in (expanded, os.path.realpath(expanded)):
        parts = candidate.split(os.sep)
        for index, part in enumerate(parts):
            if not part.casefold().endswith(".app"):
                continue
            inner = parts[index + 1:]
            inner_lower = [item.casefold() for item in inner]
            allowed = (len(inner) >= 4
                       and inner_lower[:2] == ["contents", "resources"]
                       and inner_lower[-1] in {name.casefold() for name in LANGUAGE_SERVER_NAMES})
            if not allowed:
                return True
    return False


def dedupe_paths(paths):
    """按 realpath 去重,保留首次出现的原始路径。"""
    seen = set()
    out = []
    for path in paths:
        if not path:
            continue
        expanded = os.path.abspath(os.path.expanduser(path))
        key = norm_path(expanded)
        if key in seen:
            continue
        seen.add(key)
        out.append(expanded)
    return out


# --------------------------------------------------------------------------
# 目标发现
# --------------------------------------------------------------------------


def _is_executable_file(path):
    """判断是否为受支持的二进制可执行文件(ELF64 / Mach-O / PE,排除 shell wrapper 等文本脚本)。"""
    try:
        if not os.path.isfile(path) or os.path.getsize(path) < 64:
            return False
        with open(path, "rb") as fh:
            head = fh.read(6)
    except OSError:
        return False
    from core import patcher
    return patcher.is_supported_executable_header(head)


def _which(name):
    """安全地查找可执行文件,查不到返回 None。"""
    try:
        return shutil.which(name)
    except OSError:
        return None


def agy_cli_candidates():
    """`agy` CLI 的候选路径(三平台)。"""
    home = home_dir()
    out = []
    env_bin = os.environ.get("AGY_CLI_BIN")
    if env_bin:
        out.append(env_bin)

    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        profile = os.environ.get("USERPROFILE", home)
        out.extend([
            os.path.join(profile, ".local", "bin", "agy.exe"),
            os.path.join(profile, ".local", "bin", "agy.real.exe"),
            os.path.join(profile, ".antigravity", "bin", "agy.exe"),
        ])
        if local:
            out.append(os.path.join(local, "Programs", "antigravity", "bin", "agy.exe"))
        which = _which("agy.exe")
        if which:
            out.append(which)
    else:
        out.extend([
            os.path.join(home, ".local", "bin", "agy"),
            # 代理 wrapper 场景下真实二进制会被改名为 agy.real
            os.path.join(home, ".local", "bin", "agy.real"),
            os.path.join(home, ".antigravity", "antigravity", "bin", "agy"),
            os.path.join(home, ".antigravity", "bin", "agy"),
            os.path.join(home, "bin", "agy"),
            os.path.join(home, ".gemini", "bin", "agy"),
        ])
        if sys.platform == "darwin":
            out.append("/opt/homebrew/bin/agy")
        which = _which("agy")
        if which:
            out.append(which)
        out.extend(["/usr/local/bin/agy", "/usr/bin/agy"])
    return out


def hub_candidates():
    """Hub / Remote SSH 的 language_server 候选路径。"""
    root = os.path.join(home_dir(), HUB_DIR_NAME, "bin")
    if not os.path.isdir(root):
        return []
    out = []
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    for entry in entries:
        for name in LANGUAGE_SERVER_NAMES:
            candidate = os.path.join(root, entry, name)
            if os.path.isfile(candidate):
                out.append(candidate)
    return out


def _desktop_ls_paths_for_root(candidate_path):
    """从桌面端安装根目录推导内层 language_server 路径。"""
    if not candidate_path:
        return []
    expanded = os.path.abspath(os.path.expanduser(candidate_path))
    if os.path.isfile(expanded):
        base = os.path.basename(expanded)
        if base in LANGUAGE_SERVER_NAMES:
            return [expanded]
        app_root = os.path.dirname(os.path.realpath(expanded))
    else:
        app_root = expanded
    if not os.path.isdir(app_root):
        return []
    out = []
    for rel in (("resources", "bin"), ("resources", "app", "extensions", "antigravity", "bin")):
        bin_dir = os.path.join(app_root, *rel)
        for name in LANGUAGE_SERVER_NAMES:
            candidate = os.path.join(bin_dir, name)
            if os.path.isfile(candidate):
                out.append(candidate)
    return out


def _macos_app_language_servers():
    """macOS 默认纳入的 Antigravity.app 内层 language_server。

    只修补内层二进制,不改动 .app 外层结构。
    """
    out = []
    roots = [
        os.path.join(home_dir(), "Applications", "Antigravity.app"),
        "/Applications/Antigravity.app",
    ]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for rel in (
            ("Contents", "Resources", "bin"),
            ("Contents", "Resources", "app", "extensions", "antigravity", "bin"),
        ):
            bin_dir = os.path.join(root, *rel)
            for name in LANGUAGE_SERVER_NAMES:
                candidate = os.path.join(bin_dir, name)
                if os.path.isfile(candidate):
                    out.append(candidate)
    return out


def _desktop_roots_from_xdg_entries():
    """从 XDG .desktop 条目推导桌面端安装根目录。"""
    home = home_dir()
    out = []
    app_dirs = [
        os.path.join(home, ".local", "share", "applications"),
        "/usr/local/share/applications",
        "/usr/share/applications",
    ]
    for app_dir in app_dirs:
        if not os.path.isdir(app_dir):
            continue
        try:
            names = sorted(os.listdir(app_dir))
        except OSError:
            continue
        for fname in names:
            if not fname.endswith(".desktop"):
                continue
            fpath = os.path.join(app_dir, fname)
            try:
                if os.path.getsize(fpath) > 65536:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            if "antigravity" not in text.lower() and "antigravity" not in fname.lower():
                continue
            for line in text.splitlines():
                if not line.startswith("Exec="):
                    continue
                try:
                    tokens = shlex.split(line[5:].strip())
                except ValueError:
                    continue
                exe_tok = next((t for t in tokens if t != "env" and "=" not in t), None)
                if not exe_tok or "antigravity" not in os.path.basename(exe_tok).lower():
                    continue
                exe_path = os.path.expanduser(exe_tok)
                if not os.path.isabs(exe_path):
                    exe_path = _which(exe_path) or ""
                if exe_path and os.path.exists(exe_path):
                    out.append(os.path.dirname(os.path.realpath(exe_path)))
    return out


def _desktop_ls_from_logs():
    """从 Antigravity 日志中提取实际启动的 language_server 路径。"""
    home = home_dir()
    cfg_roots = []
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    if xdg_cfg:
        cfg_roots.append(os.path.abspath(os.path.expanduser(xdg_cfg)))
    cfg_roots.append(os.path.join(home, ".config"))
    if os.name == "nt":
        cfg_roots.append(os.environ.get("APPDATA", ""))
    elif sys.platform == "darwin":
        cfg_roots.append(os.path.join(home, "Library", "Application Support"))

    out = []
    for cfg_root in cfg_roots:
        if not cfg_root:
            continue
        log_path = os.path.join(cfg_root, "Antigravity", "logs", "main.log")
        if not os.path.isfile(log_path):
            continue
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()[-2000:]
        except OSError:
            continue
        for line in reversed(lines):
            idx = line.find("Spawning:")
            if idx < 0:
                continue
            rest = line[idx + len("Spawning:"):].strip()
            if not rest:
                continue
            candidate = rest.split()[0]
            if os.path.basename(candidate) in LANGUAGE_SERVER_NAMES and os.path.isfile(candidate):
                out.append(candidate)
    return out


def _desktop_ls_from_proc():
    """从 /proc 扫描当前用户的 language_server 与桌面端进程。"""
    if os.name == "nt" or not os.path.isdir("/proc"):
        return []
    out = []
    my_uid = _current_uid()
    try:
        pids = os.listdir("/proc")
    except OSError:
        return out
    for pid in pids:
        if not pid.isdigit():
            continue
        pdir = os.path.join("/proc", pid)
        try:
            if my_uid is not None and os.stat(pdir).st_uid != my_uid:
                continue
            exe = os.readlink(os.path.join(pdir, "exe"))
        except OSError:
            continue
        if exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
        base = os.path.basename(exe)
        if base in LANGUAGE_SERVER_NAMES and os.path.isfile(exe):
            parent_dir = os.path.dirname(exe)
            res_dir = os.path.dirname(parent_dir)
            if os.path.basename(parent_dir) == "bin" and os.path.basename(res_dir) == "resources":
                out.append(exe)
        elif base.lower() == "antigravity":
            out.extend(_desktop_ls_paths_for_root(os.path.dirname(exe)))
    return out


def desktop_candidates():
    """桌面端 language_server 的候选路径。"""
    home = home_dir()
    out = []
    roots = [os.environ.get("ANTIGRAVITY_DESKTOP_BIN"), os.environ.get("ANTIGRAVITY_BIN")]

    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        program_files = os.environ.get("PROGRAMFILES", r"C:\Program Files")
        if local:
            roots.extend([
                os.path.join(local, "Programs", "Antigravity"),
                os.path.join(local, "Antigravity"),
            ])
        roots.append(os.path.join(program_files, "Antigravity"))
    elif sys.platform == "darwin":
        roots.extend([
            os.path.join(home, "Applications", "Antigravity.app"),
            "/Applications/Antigravity.app",
        ])
    else:
        roots.extend([
            os.path.join(home, ".local", "share", "antigravity"),
            os.path.join(home, ".local", "opt", "antigravity"),
            os.path.join(home, "Applications", "Antigravity"),
            "/opt/antigravity",
            "/opt/Antigravity",
            "/usr/share/antigravity",
            "/usr/lib/antigravity",
            "/usr/local/lib/antigravity",
        ])

    which_ag = _which("antigravity")
    if which_ag:
        roots.append(os.path.realpath(which_ag))
    roots.extend(_desktop_roots_from_xdg_entries())

    for root in roots:
        out.extend(_desktop_ls_paths_for_root(root))

    if sys.platform == "darwin":
        out.extend(_macos_app_language_servers())
    out.extend(_desktop_ls_from_logs())
    out.extend(_desktop_ls_from_proc())
    return out


def resolve_homebrew_agy_wrapper(wrapper_path):
    """静态解析 Homebrew 命令 wrapper,绝不执行其中的 shell 代码。"""
    wrapper_dir = os.path.dirname(wrapper_path)
    version_dir = os.path.dirname(wrapper_dir)
    cask_dir = os.path.dirname(version_dir)
    if (os.path.basename(wrapper_path) != "agy"
            or os.path.basename(wrapper_dir) != ".homebrew-command-wrappers"
            or os.path.basename(cask_dir) != "antigravity-cli"
            or os.path.basename(os.path.dirname(cask_dir)) != "Caskroom"):
        return None
    try:
        if not os.path.isfile(wrapper_path) or os.stat(wrapper_path).st_size > 4096:
            return None
        with open(wrapper_path, "r", encoding="utf-8", errors="replace") as fh:
            source = fh.read().strip()
    except OSError:
        return None
    match = re.fullmatch(
        r'#!/bin/(?:bash|sh)\n(?:AGY_CLI_DISABLE_AUTO_UPDATE=(?:"true"|\'true\'|true)[ \t]+)?'
        r'exec[ \t]+(?:"([^"$`\\\r\n]+)"|\'([^\'\r\n]+)\')[ \t]+"\$@"[ \t]*',
        source,
    )
    if not match:
        return None
    target = match.group(1) or match.group(2)
    if (not os.path.isabs(target)
            or os.path.basename(target) != "antigravity"
            or os.path.realpath(os.path.dirname(target)) != version_dir
            or not os.path.exists(target)):
        return None
    return os.path.realpath(target)


def classify_target(path):
    """判定目标类别:agy / language_server / binary。"""
    base = os.path.basename(path)
    if "language_server" in base:
        return "language_server"
    if base in ("agy", "agy.exe", "agy.real", "agy.real.exe"):
        return "agy"
    return "binary"


def discover_targets(binary=None, glob=None, no_cli=False, no_hub=False, no_desktop=False):
    """自动发现全部可处理的二进制目标。

    返回条目列表,每项含 ``kind`` / ``path`` / ``real_path`` / ``exists`` / ``error``。
    """
    explicit = list(binary or [])
    patterns = list(glob or [])

    paths = list(explicit)
    for pattern in patterns:
        import glob as _glob
        paths.extend(sorted(_glob.glob(os.path.expanduser(pattern))))
    if not explicit and not patterns:
        if not no_cli:
            paths.extend(agy_cli_candidates())
        if not no_hub:
            paths.extend(hub_candidates())
        if not no_desktop:
            paths.extend(desktop_candidates())

    targets = []
    seen_real = set()
    for path in dedupe_paths(paths):
        real_path = os.path.realpath(path)
        hb_target = resolve_homebrew_agy_wrapper(real_path)
        if hb_target:
            real_path = hb_target
        real_key = _normcase(real_path)
        if real_key in seen_real:
            continue
        seen_real.add(real_key)
        entry = {
            "kind": classify_target(path),
            "path": path,
            "real_path": real_path,
            "exists": os.path.exists(real_path),
        }
        if is_backup_path(path) or is_backup_path(real_path):
            entry["error"] = "拒绝操作备份归档文件"
            targets.append(entry)
            continue
        if is_official_app_path(path) or is_official_app_path(real_path):
            entry["error"] = "拒绝修改官方 Antigravity.app 外层结构"
            targets.append(entry)
            continue
        if not entry["exists"]:
            if explicit:
                entry["error"] = "文件不存在"
                targets.append(entry)
            continue
        if not _is_executable_file(entry["real_path"]):
            if explicit:
                entry["error"] = "不是受支持的可执行文件(ELF64 / Mach-O / PE)"
                targets.append(entry)
            continue
        targets.append(entry)
    return targets


# --------------------------------------------------------------------------
# 进程探测与优雅退出
# --------------------------------------------------------------------------


def running_pids_for_paths(real_paths, proc_root="/proc"):
    """返回 {真实路径: [pid...]} 映射。

    Linux 走 /proc,macOS 走 ps,Windows 走 Get-CimInstance。
    """
    wanted = {os.path.normcase(os.path.realpath(p)) for p in real_paths if p}
    if not wanted:
        return {}
    if os.name == "nt":
        return _running_pids_windows(wanted)
    if sys.platform == "darwin":
        return _running_pids_macos(wanted)
    return _running_pids_proc(wanted, proc_root=proc_root)


def _current_uid():
    """当前进程的用户 ID —— Windows 上不存在此接口,返回 None。"""
    if not hasattr(os, "getuid"):
        return None
    return os.getuid()


def _strip_deleted_suffix(exe):
    """/proc/<pid>/exe 在文件被替换后会带 " (deleted)" 后缀。"""
    if exe.endswith(" (deleted)"):
        return exe[: -len(" (deleted)")]
    return exe


def _running_pids_proc(wanted, proc_root="/proc"):
    """Linux:/proc/<pid>/exe 匹配当前用户进程。"""
    hits = {}
    if not os.path.isdir(proc_root):
        return hits
    my_uid = _current_uid()
    try:
        pids = os.listdir(proc_root)
    except OSError:
        return hits
    for pid in pids:
        if not pid.isdigit():
            continue
        pdir = os.path.join(proc_root, pid)
        try:
            if my_uid is not None and os.stat(pdir).st_uid != my_uid:
                continue
            exe = os.readlink(os.path.join(pdir, "exe"))
        except OSError:
            continue
        exe = _strip_deleted_suffix(exe)
        key = os.path.normcase(os.path.realpath(exe))
        if key in wanted:
            hits.setdefault(key, []).append(int(pid))
    return hits


def _running_pids_macos(wanted):
    """macOS:ps 匹配进程可执行文件路径。"""
    hits = {}
    try:
        result = subprocess.run(
            ["ps", "-eo", "pid=,comm="],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return hits
    for line in (result.stdout or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        pid, comm = int(parts[0]), parts[1].strip()
        key = os.path.normcase(os.path.realpath(comm))
        if key in wanted:
            hits.setdefault(key, []).append(pid)
    return hits


def _running_pids_windows(wanted):
    """Windows:Get-CimInstance Win32_Process 匹配 ExecutablePath。"""
    hits = {}
    script = (
        "Get-CimInstance Win32_Process | "
        "ForEach-Object { \"$($_.ProcessId)`t$($_.ExecutablePath)\" }"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return hits
    for line in (result.stdout or "").splitlines():
        parts = line.strip().split("\t")
        if len(parts) != 2 or not parts[0].strip().isdigit():
            continue
        pid, exe = int(parts[0].strip()), parts[1].strip()
        if not exe:
            continue
        key = os.path.normcase(os.path.realpath(exe))
        if key in wanted:
            hits.setdefault(key, []).append(pid)
    return hits


def stop_processes(pids, timeout=5.0):
    """优雅停止进程:SIGTERM → 等待 → SIGKILL(taskkill /F)。"""
    stopped = []
    for pid in pids:
        if stop_process(pid, timeout):
            stopped.append(pid)
    return stopped


def stop_process(pid, timeout=5.0):
    """停止单个进程,返回是否成功。"""
    if os.name == "nt":
        return _stop_process_windows(pid, timeout)
    return _stop_process_unix(pid, timeout)


def _stop_process_unix(pid, timeout):
    """Unix:先 SIGTERM,超时后 SIGKILL。"""
    if not _HAS_KILL:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except (OSError, AttributeError):
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except (OSError, AttributeError):
        pass
    deadline = time.time() + 2.0
    while time.time() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    return not _pid_alive(pid)


def _stop_process_windows(pid, timeout):
    """Windows:taskkill 先温和后强制。"""
    try:
        subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    time.sleep(0.3)
    return not _pid_alive(pid)


def _pid_alive(pid):
    """判断进程是否仍存活。"""
    if os.name == "nt":
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True, text=True, timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return str(pid) in (result.stdout or "")
    if not _HAS_KILL:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


# --------------------------------------------------------------------------
# 原子写入
# --------------------------------------------------------------------------


def _assert_writable_target(path):
    """校验真实目标路径,拒绝归档、官方应用外层和符号链接。"""
    if not path:
        raise AdapterError("目标路径不能为空")
    expanded = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(expanded):
        raise AdapterError("拒绝通过符号链接写入目标")
    resolved = os.path.realpath(expanded)
    if (is_backup_path(expanded) or is_backup_path(resolved)
            or is_official_app_path(expanded) or is_official_app_path(resolved)):
        raise AdapterError("拒绝写入备份归档或受保护的应用包路径")
    return expanded


def _stage_write_file(path, data, preserve_mode=True):
    """在目标同目录创建已 fsync 的临时文件,但不发布到目标路径。"""
    target = _assert_writable_target(path)
    directory = os.path.dirname(target) or "."
    mode = None
    uid = gid = None
    if preserve_mode:
        try:
            info = os.stat(target)
            mode = stat.S_IMODE(info.st_mode)
            uid, gid = info.st_uid, info.st_gid
        except OSError:
            mode = None

    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(target)}.hakimi.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        if _HAS_CHOWN and uid is not None:
            os.chown(tmp, uid, gid)
        return tmp
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def discard_staged_write(staged_path):
    """删除尚未发布的临时文件。"""
    if staged_path and os.path.lexists(staged_path):
        try:
            os.unlink(staged_path)
        except OSError:
            pass


def commit_staged_write(staged_path, path, expected_sha=None):
    """把已准备好的临时文件原子发布到目标,并在发布前重验目标摘要。"""
    if not staged_path or not os.path.isfile(staged_path) or os.path.islink(staged_path):
        raise AdapterError("临时文件不存在或不是常规文件")
    target = _assert_writable_target(path)
    mode = None
    if os.path.exists(target):
        try:
            mode = stat.S_IMODE(os.stat(target).st_mode)
        except OSError:
            mode = None
    if expected_sha is not None:
        if not os.path.exists(target) or sha256_file(target) != expected_sha:
            raise AdapterError("目标在操作期间被更新或改动,拒绝替换")

    changed_mode = os.name == "nt" and mode is not None and not (mode & stat.S_IWRITE)
    if changed_mode:
        os.chmod(target, mode | stat.S_IWRITE)
    try:
        _replace_with_retry(staged_path, target, expected_sha=expected_sha)
        _sync_directory(os.path.dirname(target) or ".")
    except Exception:
        if changed_mode:
            try:
                os.chmod(target, mode)
            except OSError:
                pass
        raise


def atomic_write(path, data, preserve_mode=True, expected_sha=None):
    """原子写入文件:先 fsync 同目录临时文件,再重验并 ``os.replace``。"""
    staged = _stage_write_file(path, data, preserve_mode=preserve_mode)
    try:
        commit_staged_write(staged, path, expected_sha=expected_sha)
        staged = None
    finally:
        discard_staged_write(staged)


def _replace_with_retry(tmp, path, expected_sha=None):
    """os.replace,Windows 下遇文件锁做有限退避重试。"""
    delays = (0.15, 0.35, 0.7) if os.name == "nt" else ()
    last_error = None
    for attempt, delay in enumerate((None,) + delays):
        if delay:
            time.sleep(delay)
        try:
            if expected_sha is not None and (not os.path.exists(path)
                    or sha256_file(path) != expected_sha):
                raise AdapterError("目标在重试替换期间被更新或改动,拒绝替换")
            os.replace(tmp, path)
            return
        except PermissionError as exc:
            last_error = exc
        except OSError as exc:
            last_error = exc
            break
    raise AdapterError(f"无法替换文件(可能仍被占用): {path} — {last_error}")


# --------------------------------------------------------------------------
# macOS 代码签名
# --------------------------------------------------------------------------


def normalize_codesign_identifier(raw_id, fallback_id=None):
    """归一化 codesign Identifier,剥离随机后缀。"""
    trimmed = (raw_id or "").strip()
    if not trimmed:
        return fallback_id
    stripped = re.sub(r"-[0-9a-fA-F]{40}$", "", trimmed)
    return stripped or fallback_id


def extract_codesign_identifier(path, fallback_id=None):
    """从 Mach-O 文件提取原始 Identifier。"""
    if sys.platform != "darwin":
        return fallback_id
    try:
        result = subprocess.run(
            ["codesign", "-dv", path], capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return fallback_id
    output = (result.stdout or "") + "\n" + (result.stderr or "")
    match = re.search(r"^Identifier=(.+)$", output, re.MULTILINE)
    if match and match.group(1):
        return normalize_codesign_identifier(match.group(1), fallback_id)
    return fallback_id


def resign_macho(path, identifier=None, sign_identity=None):
    """对 Mach-O 重新签名并立即验签。

    签名身份优先级:显式参数 > ``HAKIMI_CODESIGN_IDENTITY`` > ad-hoc。
    任何一步失败都抛 :class:`AdapterError`,由调用方负责回滚。
    """
    identity = sign_identity or os.environ.get("HAKIMI_CODESIGN_IDENTITY") or "-"
    cmd = ["codesign", "--force", "--sign", identity]
    if identity != "-":
        cmd.append("--timestamp=none")
    if identifier:
        cmd.extend(["--identifier", identifier])
    cmd.extend(["--options", "runtime", path])
    try:
        subprocess.run(cmd, check=True, capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise AdapterError(f"代码签名失败: {exc}") from exc
    try:
        subprocess.run(
            ["codesign", "--verify", "--verbose=1", path],
            check=True, capture_output=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AdapterError(f"代码签名校验失败: {exc}") from exc


def needs_codesign(container_format, platform=None):
    """判断目标是否需要走 macOS 重签流程。"""
    plat = platform or detect_platform()
    return plat.os_name == "darwin" and container_format in ("Mach-O", "MultiArch")


# --------------------------------------------------------------------------
# 备份与还原
# --------------------------------------------------------------------------


def load_manifest(strict=False):
    """读取备份清单;损坏时返回空清单(不抛异常)。"""
    path = manifest_path()
    if not os.path.exists(path):
        return {"version": 1, "entries": {}}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if (not isinstance(data, dict) or not isinstance(data.get("entries"), dict)
                or not all(isinstance(entry, dict) for entry in data["entries"].values())):
            raise ValueError("bad manifest shape")
        if strict:
            if type(data.get("version")) is not int or data.get("version") != 1:
                raise ValueError("bad manifest version")
            for key, entry in data["entries"].items():
                backup = entry.get("backup")
                original_sha = entry.get("original_sha256")
                patched_sha = entry.get("patched_sha256")
                if (not isinstance(key, str) or not key or norm_path(key) != key
                        or not isinstance(backup, str) or not os.path.isabs(backup)
                        or not isinstance(original_sha, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", original_sha)
                        or not isinstance(patched_sha, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", patched_sha)):
                    raise ValueError("bad manifest entry")
        return data
    except (OSError, ValueError) as exc:
        if strict:
            raise AdapterError("备份清单不可读或损坏，拒绝修改目标") from exc
        return {"version": 1, "entries": {}}


@contextmanager
def manifest_lock():
    """串行化本工具的写盘和还原操作；进程退出时由系统释放。"""
    os.makedirs(backup_dir(), exist_ok=True)
    path = os.path.join(backup_dir(), ".manifest.lock")
    with open(path, "a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise AdapterError("另一进程正在使用备份清单") from exc
        else:
            import fcntl
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise AdapterError("另一进程正在使用备份清单") from exc
        yield


def save_manifest(manifest):
    """持久化并原子替换清单；失败时不继续写目标。"""
    os.makedirs(backup_dir(), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".manifest.", dir=backup_dir())
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, manifest_path())
        _sync_directory(backup_dir())
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _sync_directory(path):
    if sys.platform != "linux":
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sha256_file(path):
    """计算文件 SHA-256。"""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_backup(real_path, original_sha=None):
    """生成只读备份归档并校验 SHA-256。

    先写入同目录临时文件，再原子发布最终 ``.orig``，避免中断留下
    同名半成品阻塞后续恢复。
    """
    real_path = _assert_writable_target(real_path)
    os.makedirs(backup_dir(), exist_ok=True)
    if original_sha is None:
        original_sha = sha256_file(real_path)
    dest = os.path.join(backup_dir(), f"{os.path.basename(real_path)}.{original_sha[:12]}.orig")
    if os.path.lexists(dest):
        if os.path.islink(dest) or not os.path.isfile(dest) or sha256_file(dest) != original_sha:
            raise AdapterError(f"备份文件已存在但内容不匹配或不是常规文件: {dest}")
        _make_backup_readonly(dest)
        return dest
    fd, tmp = tempfile.mkstemp(prefix=".backup.", dir=backup_dir())
    try:
        with os.fdopen(fd, "wb") as out, open(real_path, "rb") as source:
            shutil.copyfileobj(source, out)
            out.flush()
            os.fsync(out.fileno())
        if sha256_file(tmp) != original_sha:
            raise AdapterError(f"备份校验失败: {dest}")
        os.replace(tmp, dest)
        tmp = None
        _make_backup_readonly(dest)
        _sync_directory(backup_dir())
    except BaseException:
        if os.name == "nt" and os.path.exists(dest):
            try:
                os.chmod(dest, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                pass
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise
    return dest


def _make_backup_readonly(path):
    """把备份归档标记为只读。"""
    current = stat.S_IMODE(os.stat(path).st_mode)
    os.chmod(path, current & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def record_backup_entry(manifest, real_path, original_sha, patched_sha, meta=None, save=True):
    """把一次补丁写入备份清单; ``save=False`` 用于事务预登记。"""
    key = norm_path(real_path)
    entry = {
        "backup": make_backup(real_path, original_sha),
        "original_sha256": original_sha,
        "patched_sha256": patched_sha,
        "patched_at": datetime.now(timezone.utc).isoformat(),
    }
    entry.update(meta or {})
    manifest.setdefault("entries", {})[key] = entry
    if save:
        save_manifest(manifest)
    return entry


def restore_from_backup(real_path, manifest, force=False):
    """从备份还原原始字节。

    * 备份文件必须存在且 SHA-256 匹配;
    * 当前文件必须仍等于 ``patched_sha256``,否则拒绝(防止把官方新版降级),
      ``force=True`` 可强制还原;
    * 还原的是官方原始签名字节,无需额外重签。

    成功时返回 ``{"status": ..., "backup": ..., "original_sha256": ...}``。
    """
    requested_path = os.path.abspath(os.path.expanduser(real_path))
    key = norm_path(requested_path)
    entry = (manifest.get("entries") or {}).get(key)
    if not entry:
        raise AdapterError("没有备份记录")
    if (os.path.islink(requested_path) or is_backup_path(requested_path)
            or is_official_app_path(requested_path)):
        raise AdapterError("拒绝还原到备份归档或受保护的应用包路径")
    resolved_path = os.path.realpath(requested_path)
    if is_backup_path(resolved_path) or is_official_app_path(resolved_path):
        raise AdapterError("拒绝还原到备份归档或受保护的应用包路径")
    backup = entry.get("backup")
    if not isinstance(backup, str) or os.path.islink(backup) or not os.path.isfile(backup):
        raise AdapterError("备份文件不存在")
    if not os.path.exists(requested_path):
        raise AdapterError("目标文件不存在")

    real_path = requested_path
    current_sha = sha256_file(real_path)
    expected = entry.get("patched_sha256")
    if current_sha not in (expected, entry.get("original_sha256")) and not force:
        raise AdapterError("目标已被更新或改动,未还原(可加 --force)")

    with open(backup, "rb") as fh:
        original = fh.read()
    if hashlib.sha256(original).hexdigest() != entry.get("original_sha256"):
        raise AdapterError("备份校验失败")

    if current_sha != entry.get("original_sha256"):
        atomic_write(real_path, original, expected_sha=current_sha)
    return {
        "status": "unpatched",
        "backup": backup,
        "original_sha256": entry.get("original_sha256"),
    }


# --------------------------------------------------------------------------
# Linux systemd 定时任务(其他平台给出引导)
# --------------------------------------------------------------------------


def systemd_user_dir():
    """systemd 用户配置目录。"""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home_dir(), ".config")
    return os.path.join(base, "systemd", "user")


def service_paths():
    """service 与 timer 文件路径。"""
    base = systemd_user_dir()
    return (
        os.path.join(base, f"{SERVICE_NAME}.service"),
        os.path.join(base, f"{SERVICE_NAME}.timer"),
    )


def systemctl(*argv):
    """调用 systemctl --user,失败时返回 127 而不抛异常。"""
    try:
        return subprocess.run(
            ["systemctl", "--user", *argv],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(["systemctl"], 127, "", str(exc))


def _checked_systemctl(*argv):
    result = systemctl(*argv)
    if result.returncode != 0:
        raise AdapterError(f"systemctl {argv[0]} 失败（退出码 {result.returncode}）；请检查 systemd 用户会话")


def escape_systemd_exec_arg(value):
    """转义 systemd ExecStart 参数。"""
    if "\n" in value or "\r" in value or "\x00" in value:
        raise AdapterError("脚本路径包含非法控制字符,无法写入 systemd unit")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def install_timer(script_path, interval_minutes=60):
    """安装 Linux systemd 用户定时任务。非 Linux 平台抛 :class:`AdapterError`。"""
    if detect_platform().os_name != "linux":
        raise AdapterError("定时任务仅支持 Linux;其它平台请直接重新运行主程序完成解锁")
    script = os.path.realpath(os.path.abspath(script_path))
    service, timer = service_paths()
    os.makedirs(os.path.dirname(service), exist_ok=True)
    interval = max(1, int(interval_minutes))

    service_body = f"""[Unit]
Description=Hakimi agy/language_server region unlock auto-repair
After=default.target

[Service]
Type=oneshot
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/usr/bin/env python3 {escape_systemd_exec_arg(script)} patch --quiet
"""
    timer_body = f"""[Unit]
Description=Periodically re-apply Hakimi region unlock after agy updates

[Timer]
OnBootSec=2min
OnUnitActiveSec={interval}min
Persistent=true
Unit={SERVICE_NAME}.service

[Install]
WantedBy=timers.target
"""
    with open(service, "w", encoding="utf-8") as fh:
        fh.write(service_body)
    with open(timer, "w", encoding="utf-8") as fh:
        fh.write(timer_body)
    _checked_systemctl("daemon-reload")
    _checked_systemctl("enable", "--now", f"{SERVICE_NAME}.timer")
    return service, timer


def uninstall_timer():
    """卸载 Linux systemd 用户定时任务。"""
    if detect_platform().os_name != "linux":
        raise AdapterError("定时任务仅支持 Linux;其它平台请直接重新运行主程序完成解锁")
    service, timer = service_paths()
    _checked_systemctl("disable", "--now", f"{SERVICE_NAME}.timer")
    for path in (service, timer):
        if os.path.exists(path):
            os.unlink(path)
    _checked_systemctl("daemon-reload")
    return service, timer


def timer_status():
    """查询定时任务状态。"""
    if detect_platform().os_name != "linux":
        raise AdapterError("定时任务仅支持 Linux;其它平台请直接重新运行主程序完成解锁")
    service, timer = service_paths()
    result = systemctl("is-active", f"{SERVICE_NAME}.timer")
    return {
        "installed": os.path.exists(timer) and os.path.exists(service),
        "service": service,
        "timer": timer,
        "active": (result.stdout or "").strip(),
        "systemctl_exit_code": result.returncode,
    }
