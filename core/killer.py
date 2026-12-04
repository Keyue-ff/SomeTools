"""结束进程 —— 直接用共用底座。

真正的实现在 `_syskit.py`（母本 `_meta/syskit.py` 的分发副本）。
「动手前核对创建时间」这种要命的逻辑**只有一份**，四个系统类工具共用——
四份各写一遍的话，早晚只有三处被改对。
"""

from __future__ import annotations

from ._syskit import GRACE_SECONDS, PROTECTED_PIDS, alive, end_one, started_of  # noqa: F401
