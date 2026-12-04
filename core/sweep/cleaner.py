"""清理器：只走回收站，不做真正的删除。

原则：
  · 永远用 SHFileOperation + FOF_ALLOWUNDO，文件进回收站，能反悔
  · 一个文件一次调用，失败能精确归因到哪个文件
  · 删前再校验一遍：必须来自本次扫描结果、必须未被锁死、必须是普通文件
  · 深度复核判定为「不该删」的条目，接口层同样拒绝（界面不给勾，接口也不放行）
  · 分批 + 间隔，不把磁盘队列打满
  · 任何失败都原样报告，绝不退化成 os.remove 硬删
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
import time
from ctypes import wintypes

from . import deep, rules

IS_WINDOWS = sys.platform.startswith("win")

FO_DELETE = 0x0003
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400
FOF_WANTNUKEWARNING = 0x4000  # 若因体积过大无法进回收站，让系统先问一句

BATCH_SIZE = 25
BATCH_PAUSE = 0.05


class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def _long_path(path: str) -> str:
    if len(path) < 250:
        return path
    if path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def to_recycle_bin(path: str) -> tuple[bool, str]:
    """把一个文件丢进回收站。返回 (成功, 失败原因)。"""
    if not IS_WINDOWS:
        return False, "当前系统不支持回收站删除"

    target = _long_path(path)
    # 多重字符串：路径 + 两个 \0 结尾
    buf = ctypes.create_unicode_buffer(target, len(target) + 2)
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = ctypes.cast(buf, wintypes.LPCWSTR)
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT | FOF_WANTNUKEWARNING
    op.fAnyOperationsAborted = False

    try:
        rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    except Exception as exc:
        return False, f"调用系统接口失败：{exc}"

    if op.fAnyOperationsAborted:
        return False, "操作被系统中止"
    if rc != 0:
        return False, f"系统拒绝（错误码 0x{rc:04X}，常见原因：文件正被占用）"
    if os.path.exists(path):
        return False, "系统返回成功但文件仍在，未做进一步处理"
    return True, ""


def _check_file(path: str, item: dict) -> str:
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return "文件已不存在"
    except OSError as exc:
        return f"无法复核文件：{exc}"
    attrs = getattr(info, "st_file_attributes", 0)
    if (not stat.S_ISREG(info.st_mode) or attrs & rules.FILE_ATTRIBUTE_REPARSE_POINT
            or rules.file_signature(info) != item.get("signature")):
        return "文件在扫描后已变化，请重新扫描并确认"
    if item.get("tier") == deep.TIER_KEEP:
        # 深度复核判定「不该删」的，接口层也拒绝——界面不给勾，接口同样不放行
        return f"深度复核判定为不该删：{item.get('reason') or '未通过安全复核'}"
    verdict = rules.classify(path, attributes=attrs)
    if verdict["locked"]:
        return f"已锁死：{verdict['reason']}"
    return ""


def clean(paths: list[str], allowed: dict[str, dict], on_progress=None) -> dict:
    """执行清理。

    allowed 是本次扫描得到的「可清理」映射（路径 -> 条目），
    这里会用它对每个待删路径再做一次身份与安全校验。
    """
    results: list[dict] = []
    freed = 0
    deleted = 0

    candidates: list[tuple[str, dict]] = []
    for raw in paths:
        path = os.path.abspath(str(raw))
        item = allowed.get(path) or allowed.get(str(raw))
        if item is None:
            results.append({"path": path, "ok": False, "error": "不在本次扫描结果中，已拒绝"})
            continue
        candidates.append((path, item))

    total = len(candidates)
    attempted = 0
    for index, (path, item) in enumerate(candidates, 1):
        size = int(item.get("size") or 0)
        reason = _check_file(path, item)
        ok = False
        if not reason:
            attempted += 1
            ok, reason = to_recycle_bin(path)
        results.append({"path": path, "ok": ok, "error": reason, "size": size})
        if ok:
            deleted += 1
            freed += size
        if on_progress:
            on_progress(index, total, path)
        if index % BATCH_SIZE == 0:
            time.sleep(BATCH_PAUSE)

    failed = [r for r in results if not r["ok"]]
    return {
        "results": results,
        "summary": {
            "requested": len(paths),
            "attempted": attempted,
            "deleted": deleted,
            "failed": len(failed),
            "freed": freed,
            "freedText": rules.human_size(freed),
        },
    }
