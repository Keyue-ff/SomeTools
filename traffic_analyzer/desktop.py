"""Windows 独立应用窗口启动。

优先使用 Edge/Chrome 的 app 模式，获得无地址栏的桌面窗口；
若系统没有 Chromium 浏览器，则回退到默认浏览器标签页。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Callable


def _browser_candidates() -> list[Path]:
    if sys.platform != "win32":
        return []
    roots = [
        os.environ.get("PROGRAMFILES(X86)"),
        os.environ.get("PROGRAMFILES"),
        os.environ.get("LOCALAPPDATA"),
    ]
    paths = [
        ("Microsoft", "Edge", "Application", "msedge.exe"),
        ("Google", "Chrome", "Application", "chrome.exe"),
    ]
    candidates: list[Path] = []
    for root in roots:
        if not root:
            continue
        for parts in paths:
            candidate = Path(root).joinpath(*parts)
            if candidate.is_file() and candidate not in candidates:
                candidates.append(candidate)
    return candidates


def open_app_window(url: str) -> tuple[subprocess.Popen | None, str]:
    """打开 app 模式窗口，返回进程和临时 profile 路径。"""
    browser = next(iter(_browser_candidates()), None)
    if browser is None:
        return None, ""
    profile = tempfile.mkdtemp(prefix="LocalTrafficAnalyse-")
    args = [
        str(browser),
        f"--app={url}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=Translate",
        "--window-size=1440,1000",
        "--disable-session-crashed-bubble",
    ]
    try:
        process = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        shutil.rmtree(profile, ignore_errors=True)
        return None, ""
    return process, profile


def launch_desktop(
    url: str,
    shutdown: Callable[[], None],
) -> tuple[subprocess.Popen | None, str]:
    """启动桌面窗口并在关闭时触发服务退出；无浏览器时返回 (None, "")。"""
    process, profile = open_app_window(url)
    if process is None:
        return None, ""

    def monitor() -> None:
        try:
            process.wait()
        finally:
            try:
                shutdown()
            finally:
                shutil.rmtree(profile, ignore_errors=True)

    threading.Thread(target=monitor, name="desktop-window-monitor", daemon=True).start()
    return process, profile


def cleanup_desktop(process: subprocess.Popen | None, profile: str) -> None:
    if process is not None and process.poll() is None:
        try:
            process.terminate()
            process.wait(timeout=4)
        except Exception:
            try:
                process.kill()
            except Exception:
                pass
    if profile:
        shutil.rmtree(profile, ignore_errors=True)
