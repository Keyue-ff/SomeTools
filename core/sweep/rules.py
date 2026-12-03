"""清理规则：什么能删、什么锁死。

整个工具的安全底座——判定只在这里做，扫描、界面、删除三处都必须调它，
不允许任何地方各自判断「这个应该没事吧」。

三层结论：
  locked   锁死，界面上不给勾选，删除接口直接拒绝
  risky    能删，但可能是你的资料（AppData\\Roaming、文档、桌面），界面标黄
  ok       普通缓存 / 临时文件
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

IS_WINDOWS = sys.platform.startswith("win")

FILE_ATTRIBUTE_HIDDEN = 0x0002
FILE_ATTRIBUTE_SYSTEM = 0x0004
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

# 工具自身所在目录，连同整个 SomeTools 一起保护：不能被自己或兄弟工具清掉
SELF_DIR = Path(__file__).resolve().parents[2]
# 只有在 SomeTools 的目录结构里才把上一层工作区一起锁上。单独拷到别处时只保护工具本身，
# 否则会把父目录整个锁死（放在一个装了很多东西的目录下时，那整个目录都不能清了）。
_parent = SELF_DIR.parents[1] if len(SELF_DIR.parents) > 1 else SELF_DIR
WORKSPACE = _parent if (_parent / "console.py").is_file() else SELF_DIR

# 无论在哪里出现都不许删的文件名
CORE_FILES = {
    "pagefile.sys": "系统核心文件（虚拟内存）",
    "hiberfil.sys": "系统核心文件（休眠）",
    "swapfile.sys": "系统核心文件（交换文件）",
    "bootmgr": "引导文件",
    "bootnxt": "引导文件",
    "bootsect.bak": "引导扇区备份",
    "ntuser.dat": "用户注册表配置",
    "ntuser.dat.log1": "用户注册表日志",
    "ntuser.dat.log2": "用户注册表日志",
    "ntuser.ini": "用户配置",
    "desktop.ini": "系统托管文件（会自动重建）",
    "thumbs.db": "系统托管文件（会自动重建）",
}


def _env_path(*names: str) -> list[str]:
    out = []
    for name in names:
        value = os.environ.get(name)
        if value:
            out.append(os.path.abspath(value))
    return out


def _build_locked_roots() -> list[tuple[str, str]]:
    """(路径前缀, 说明) —— 这些目录下的文件一律锁死。"""
    drive = os.environ.get("SystemDrive", "C:")
    roots: list[tuple[str, str]] = []

    for path in _env_path("SystemRoot", "windir"):
        roots.append((path, "Windows 系统目录"))
    for path in _env_path("ProgramFiles", "ProgramW6432"):
        roots.append((path, "程序安装目录"))
    for path in _env_path("ProgramFiles(x86)"):
        roots.append((path, "32 位程序安装目录"))
    for path in _env_path("ProgramData"):
        roots.append((path, "系统级应用数据"))

    for name, label in (
        ("$Recycle.Bin", "回收站内部数据"),
        ("System Volume Information", "系统卷影信息"),
        ("Recovery", "系统恢复分区数据"),
        ("Boot", "引导文件"),
        ("EFI", "引导文件"),
        ("PerfLogs", "系统性能日志"),
        ("Config.Msi", "安装事务残留"),
        ("$WinREAgent", "系统更新临时数据"),
        ("$SysReset", "系统重置残留"),
    ):
        roots.append((os.path.join(drive + os.sep, name), label))

    # 自己和整个工作区：绝不允许清理工具本身或兄弟工具
    roots.append((str(WORKSPACE), "SomeTools 自身目录"))
    roots.append((str(SELF_DIR), "本工具自身目录"))
    return roots


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)).replace("/", "\\").rstrip("\\")


LOCKED_ROOTS: list[tuple[str, str]] = [( _norm(p), label) for p, label in _build_locked_roots()]
DRIVE = os.path.abspath(os.sep)


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "\\")


def _attributes(path: str) -> int:
    if not IS_WINDOWS:
        return 0
    try:
        return os.stat(path, follow_symlinks=False).st_file_attributes
    except (OSError, AttributeError):
        return 0


def is_reparse_point(path: str) -> bool:
    return bool(_attributes(path) & FILE_ATTRIBUTE_REPARSE_POINT)


def dir_locked(path: str) -> str | None:
    """遍历时用：这个目录要不要往下走。返回原因表示不进去。"""
    norm = _norm(path)
    for root, label in LOCKED_ROOTS:
        if _under(norm, root):
            return label
    name = os.path.basename(norm)
    if name in (".git", ".svn", ".hg"):
        return "版本库内部"
    if is_reparse_point(path):
        return "符号链接/联接点，不深入"
    return None


def file_signature(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)


def classify(path: str, root: str = "", *, attributes: int | None = None) -> dict:
    """给一个文件下结论。root 是本次扫描的根，用于防止越界。"""
    norm = _norm(path)

    if not os.path.isabs(path):
        return {"locked": True, "reason": "不是本机绝对路径", "risky": False}
    if path.startswith("\\\\"):
        return {"locked": True, "reason": "网络路径，不处理", "risky": False}

    if root:
        root_norm = _norm(root)
        if not _under(norm, root_norm):
            return {"locked": True, "reason": "不在本次扫描范围内", "risky": False}

    for locked, label in LOCKED_ROOTS:
        if _under(norm, locked):
            return {"locked": True, "reason": label, "risky": False}

    name = os.path.basename(norm).lower()
    if name in CORE_FILES:
        return {"locked": True, "reason": CORE_FILES[name], "risky": False}

    if norm == DRIVE.rstrip("\\").lower() or norm == _norm(os.path.join(DRIVE, "")):
        return {"locked": True, "reason": "磁盘根目录", "risky": False}

    # 盘符根目录下的散文件（C:\xxx.txt）：来路不明，不给删
    # 注意 os.path.dirname 返回的是带尾斜杠的 "c:\"，而 DRIVE 是 "c:"，
    # 不去掉尾斜杠的话这条规则永远不会命中。
    parent = os.path.dirname(norm).rstrip("\\")
    if parent == DRIVE.rstrip("\\").lower():
        return {"locked": True, "reason": "位于磁盘根目录", "risky": False}

    attrs = _attributes(path) if attributes is None else attributes
    if attrs & FILE_ATTRIBUTE_SYSTEM:
        return {"locked": True, "reason": "带系统属性的文件", "risky": False}

    parts = norm.split("\\")
    if ".git" in parts or ".svn" in parts or ".hg" in parts:
        return {"locked": True, "reason": "版本库内部文件", "risky": False}

    risky = False
    risky_dirs = ("\\appdata\\roaming\\", "\\documents\\", "\\desktop\\", "\\pictures\\", "\\videos\\")
    lowered = norm + "\\"
    if any(token in lowered for token in risky_dirs):
        risky = True

    return {"locked": False, "reason": "", "risky": risky}


def human_size(value: int | float) -> str:
    size = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit in ("B", "KB") else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
