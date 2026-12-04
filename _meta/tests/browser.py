"""用本机 Chrome / Edge 的 headless 模式打开一个本地页面，把 DOM 吐回来。

为什么需要它：
    样式表里的无效规则会被浏览器**静默丢弃**——页面上看不出来，
    也没有报错，只有把 CSSOM 里的规则条数数出来才知道少了什么。
    截图当不了证据，DOM 里的数字才算。

用法（给同目录的检查脚本用）：
    dom = run_chrome(Path("xxx.html"), width=1440, height=900)

注意：
    headless 必须配一个独立的 profile 目录，不然会跟用户正在用的
    Chrome 抢同一个用户数据目录（Windows 上会直接起不来）。
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

# 两条路都留着：装没装 Chrome 都不至于卡住。
BROWSERS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
]

OUT_RE = re.compile(
    r'<pre id="out"[^>]*>(.*?)</pre>',
    re.S,
)


def find_browser() -> str | None:
    for path in BROWSERS:
        if Path(path).is_file():
            return path
    return None


def run_chrome(page: Path, width: int = 1280, height: int = 900,
               timeout: float = 90, exact: bool = False) -> str:
    """打开本地页面，返回 Chrome 吐回来的 DOM 文本。

    exact=True 时会**校准视口**：headless 的窗口尺寸和页面视口对不上
    （本机差 22×98 像素），先量一次实际视口，差多少补多少再来一遍。
    页面里需要有 <pre id="out"> 且内容是探针 JSON（探针要报 innerWidth）。
    """
    dom = _launch(page, width, height, timeout)
    if not exact:
        return dom
    data = read_probe(dom)
    actual_w = data.get("innerWidth")
    actual_h = data.get("innerHeight")
    if not actual_w or not actual_h:
        return dom
    if actual_w == width and actual_h == height:
        return dom
    return _launch(page, width + (width - actual_w),
                   height + (height - actual_h), timeout)


def _launch(page: Path, width: int, height: int, timeout: float) -> str:
    exe = find_browser()
    if not exe:
        raise RuntimeError(
            "找不到 Chrome / Edge：\n  " + "\n  ".join(BROWSERS)
        )
    profile = tempfile.mkdtemp(prefix="css-check-")
    try:
        url = page.resolve().as_uri()
        cmd = [
            exe,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            # file:// 下的样式表默认按跨源处理，读 cssRules 会抛 SecurityError
            "--allow-file-access-from-files",
            "--force-device-scale-factor=1",
            f"--user-data-dir={profile}",
            f"--window-size={width},{height}",
            "--virtual-time-budget=4000",
            "--dump-dom",
            url,
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if not proc.stdout.strip():
            raise RuntimeError(
                "Chrome 什么都没吐出来：\n" + (proc.stderr or "")[-800:]
            )
        return proc.stdout
    finally:
        shutil.rmtree(profile, ignore_errors=True)


def read_probe(dom: str) -> dict:
    """把页面里 <pre id="out"> 的 JSON 抠出来。"""
    match = OUT_RE.search(dom)
    if not match:
        raise RuntimeError(
            "页面里没有 <pre id=\"out\">，或者脚本没跑起来。\n"
            "（前 500 字）" + dom[:500]
        )
    text = match.group(1)
    # 页面里的 < > & 会被转义回来
    for old, new in (("&quot;", '"'), ("&#39;", "'"), ("&lt;", "<"),
                     ("&gt;", ">"), ("&amp;", "&")):
        text = text.replace(old, new)
    return json.loads(text)
