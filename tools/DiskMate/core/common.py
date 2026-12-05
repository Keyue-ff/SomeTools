"""共用的小工具：把整个进程降成后台优先级。

清扫、空间图、重复文件三个扫描器都要干同一件事——
把进程降到后台 I/O 优先级，别抢前台程序的磁盘和 CPU。
放在一处，免得三份拷贝各改各的、改着改着就不一致了。
"""

from __future__ import annotations

import ctypes
import sys

IS_WINDOWS = sys.platform.startswith("win")
PROCESS_MODE_BACKGROUND_BEGIN = 0x00100000
PROCESS_MODE_BACKGROUND_END = 0x00200000


def set_background_priority(begin: bool) -> None:
    """把整个进程降成后台优先级：CPU 和磁盘 I/O 都让路给前台程序。"""
    if not IS_WINDOWS:
        return
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetPriorityClass(
            kernel32.GetCurrentProcess(),
            PROCESS_MODE_BACKGROUND_BEGIN if begin else PROCESS_MODE_BACKGROUND_END,
        )
    except Exception:
        pass
