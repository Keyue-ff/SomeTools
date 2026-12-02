"""管理员权限自提升。

工具的三项核心能力在 Windows 上**必须**管理员权限：

- **Npcap 抓包** —— 驱动级捕获，非管理员拿不到网卡；
- **netsh 防火墙规则** —— 出站截断与入站拉黑都要写防火墙；
- **写系统 hosts** —— 域名级阻断要改 ``drivers\\etc\\hosts``。

与其让这些操作在中途失败、只报一句"权限不足"，不如在启动时把权限要过来：
用户点一次 UAC 同意，之后全程可用。

提权机制
--------
``ShellExecuteExW`` + ``runas`` 动词会弹出**系统自带的 UAC 对话框**，
用户同意即可 —— 这就是本模块所谓的"权限请求"，不需要额外的授权服务器，
也不需要用户自己去找管理员终端。

提权后的进程通过命令行上的 ``--elevated`` 标记自己，避免无限提权。

.. note::
   标记刻意放在**命令行**而不是环境变量：Windows 的提权机制（AppInfo 服务）
   会用用户配置重建环境变量表，**不继承父进程的环境**——环境变量标记传不过去。
   命令行参数是进程自己的 argv，能可靠地传下去。环境变量 ``LTA_ELEVATED``
   只作为次要信号保留。

两种启动形态都要支持
--------------------
- **打包后的 exe**：直接 ``runas`` 自己，参数原样带过去；
- **源码运行**（``python run.py``）：要带上解释器与脚本路径，
  否则提权后的进程根本起不来。

端口交接
--------
提权会拉起**新进程**，而旧进程还占着监听端口。子进程需要重试绑定，
旧进程也需要在提权后尽快退出把端口让出来 —— 两边都要配合，
否则会出现"子进程等端口、旧进程等子进程"的死锁。
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

#: 提权后设置的环境变量标记（次要信号，见 ``ELEVATED_FLAG`` 的说明）
ELEVATION_ENV = "LTA_ELEVATED"
#: 提权后带上的命令行标记
#:
#: 用它而**不只是**环境变量，是因为 Windows 的提权机制（AppInfo 服务）会用
#: 用户配置重建环境变量表，**不继承父进程的环境**——环境变量标记传不过去。
#: 命令行参数是进程自己的 argv，能可靠地传下去。
ELEVATED_FLAG = "--elevated"
#: UAC 对话框被用户拒绝时的错误码
ERROR_CANCELLED = 1223
#: 提权实例等待旧实例释放端口的最长时间（秒）
BIND_GRACE_SECONDS = 15.0
#: 提权模式
ELEVATION_MODES = ("auto", "require", "off")
#: 默认模式：自动请求，被拒绝就降级运行
DEFAULT_MODE = "auto"


def is_admin() -> bool:
    """当前进程是否具备管理员权限。"""
    if sys.platform != "win32":
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except AttributeError:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def already_elevated() -> bool:
    """本进程是不是由提权流程拉起来的。

    两个信号：命令行上的 ``--elevated``（可靠）与环境变量 ``LTA_ELEVATED``
    （**可能传不过去** —— Windows 提权会重建环境变量表）。命令行标记才是
    真正用来防无限提权的那个。
    """
    if ELEVATED_FLAG in sys.argv[1:]:
        return True
    return os.environ.get(ELEVATION_ENV, "") not in ("", "0")


def admin_only_features() -> list[str]:
    """列出必须有管理员权限才能用的功能。

    降级运行时要把这份清单明确告诉用户，不能让人以为"能用"却静默失败。
    """
    return [
        "Npcap 抓包（需要驱动级权限）",
        "防火墙出站截断与入站拉黑（netsh advfirewall）",
        "写系统 hosts 做域名级阻断",
    ]


def elevation_state() -> dict[str, Any]:
    """当前提权状态，供接口与界面展示。"""
    return {
        "is_admin": is_admin(),
        "elevated": already_elevated(),
        "can_elevate": sys.platform == "win32",
        "platform": sys.platform,
        "mode": DEFAULT_MODE,
        "admin_only_features": admin_only_features(),
    }


# ---------------------------------------------------------------------------
# 提权
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    from ctypes import wintypes

    _SEE_MASK_NOCLOSEPROCESS = 0x00000040
    _SW_NORMAL = 1
    _INFINITE = 0xFFFFFFFF

    class _SHELLEXECUTEINFOW(ctypes.Structure):
        """``SHELLEXECUTEINFOW`` 结构，用于拿到提权子进程的句柄。"""

        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", ctypes.c_ulong),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", ctypes.c_void_p),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hKeyClass", ctypes.c_void_p),
            ("dwHotKey", wintypes.DWORD),
            ("hIcon", ctypes.c_void_p),
            ("hProcess", ctypes.c_void_p),
        ]
else:  # pragma: no cover - 非 Windows 平台没有 UAC
    _SHELLEXECUTEINFOW = None  # type: ignore[assignment]


def _entry_script() -> str:
    """源码运行时找到**当前执行的**入口脚本。

    必须用 ``sys.argv[0]``，不能写死去找 ``run.py``：调用提权的可能是
    别的脚本（比如端到端验证脚本），写死会让提权后的进程去跑 run.py ——
    启动的是另一个程序，参数也对不上。
    """
    candidate = sys.argv[0] if sys.argv else ""
    if not candidate:
        return ""
    try:
        path = Path(candidate).resolve()
    except OSError:
        return ""
    if path.is_file() and path.suffix.lower() == ".py":
        return str(path)
    return ""


def build_elevation_command(args: list[str] | None = None) -> tuple[str, str]:
    """算出提权后要执行的命令。

    返回 ``(可执行文件, 参数串)``。打包后的 exe 直接提权自己；源码运行时
    要带上解释器与脚本路径，否则提权后的进程根本起不来。

    参数里会补上 ``--elevated`` 标记：提权后的进程据此知道"已经提过一次"，
    不会在权限异常时再弹一次 UAC。

    单独抽出来是为了能直接单元测试 —— 提权本身要弹 UAC，没法自动化验证。
    """
    argv = list(args if args is not None else sys.argv[1:])
    if ELEVATED_FLAG not in argv:
        argv.append(ELEVATED_FLAG)
    if getattr(sys, "frozen", False):
        return sys.executable, subprocess.list2cmdline(argv)
    script = _entry_script()
    if not script:
        return sys.executable, subprocess.list2cmdline(argv)
    return sys.executable, subprocess.list2cmdline([script, *argv])


def elevate(
    args: list[str] | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """请求管理员权限：以管理员身份重新启动本程序。

    会弹出系统 UAC 对话框，用户点"是"即完成授权。

    :param args: 提权后要带的参数，默认沿用当前命令行。
    :param wait: 是否等待提权实例结束。**默认不等** —— 旧进程还占着
        监听端口，等它退出会造成"子进程等端口、旧进程等子进程"的死锁。
    :return: ``{"ok", "declined", "exit_code", "detail"}``
    """
    if sys.platform != "win32":
        return {
            "ok": False, "declined": False, "exit_code": -1,
            "detail": "只有 Windows 支持 UAC 提权",
        }
    if is_admin():
        return {
            "ok": True, "declined": False, "exit_code": 0,
            "detail": "当前已是管理员权限，无需提权",
        }

    exe, params = build_elevation_command(args)
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except Exception as exc:
        return {
            "ok": False, "declined": False, "exit_code": -1,
            "detail": f"无法加载系统调用：{exc}",
        }

    info = _SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = _SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile = exe
    info.lpParameters = params or None
    info.nShow = _SW_NORMAL

    # 子进程靠这个环境变量知道自己已经提过权，不会再弹一次 UAC
    os.environ[ELEVATION_ENV] = "1"
    try:
        ok = shell32.ShellExecuteExW(ctypes.byref(info))
    except Exception as exc:
        return {
            "ok": False, "declined": False, "exit_code": -1,
            "detail": f"提权失败：{exc}",
        }
    if not ok:
        code = ctypes.get_last_error()
        declined = code == ERROR_CANCELLED
        return {
            "ok": False,
            "declined": declined,
            "exit_code": -1,
            "detail": (
                "用户取消了管理员授权" if declined
                else f"提权失败（系统错误码 {code}）"
            ),
        }

    handle = info.hProcess
    if not wait:
        try:
            kernel32.CloseHandle(handle)
        except Exception:
            pass
        return {
            "ok": True, "declined": False, "exit_code": 0,
            "detail": "已启动管理员实例",
        }

    try:
        kernel32.WaitForSingleObject(handle, _INFINITE)
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        exit_code = int(code.value)
    finally:
        try:
            kernel32.CloseHandle(handle)
        except Exception:
            pass
    return {
        "ok": True, "declined": False, "exit_code": exit_code,
        "detail": "管理员实例已结束",
    }


# ---------------------------------------------------------------------------
# 端口交接
# ---------------------------------------------------------------------------

def wait_for_port_free(port: int, timeout: float = BIND_GRACE_SECONDS) -> bool:
    """等旧实例把监听端口让出来。

    提权实例和旧实例之间靠这个交接：旧实例退出后端口才释放，
    提权实例在此之前一直等。
    """
    if port <= 0:
        return True
    import socket

    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # 故意**不**设 SO_REUSEADDR：Windows 上带这个选项的 bind
            # 可能把别人正在监听的端口抢过来，探测反而成了事故。
            probe.bind(("127.0.0.1", port))
            return True
        except OSError:
            pass
        finally:
            try:
                probe.close()
            except OSError:
                pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def retry_bind(
    factory: Any,
    port: int,
    timeout: float = BIND_GRACE_SECONDS,
) -> Any:
    """绑定端口失败时重试一小会儿。

    提权实例启动时旧实例可能还没退干净，端口会被占着。
    """
    deadline = time.monotonic() + max(0.0, float(timeout))
    last: Exception | None = None
    while True:
        try:
            return factory()
        except OSError as exc:
            last = exc
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.3)
    raise last if last else OSError("绑定失败")
