"""前端布局升级的验收：量**每个工具的真实页面**在三个宽度下的布局。

为什么要这么麻烦：
    母本那套探针页只引母本 CSS，量的是「外壳长什么样」；
    但真正要回答的问题是「**这个工具的页面**有没有被母本改坏」。
    工具自己的 style.css 会盖住母本，只有真页面才说得清。

做法：同源代理 + 探针
    1. 起工具的真服务
    2. 起一个代理，把工具的页面、静态文件、接口原样转发，
       只做两件事：把 app-base 改成代理自己的地址（接口就同源了），
       再注入一个 /probe.js（写成独立文件，绕开 script-src 'self'）
    3. 用 headless Chrome 打开代理地址，探针把量到的数字写进 <pre id="out">
    4. --dump-dom 把结果吐回来

硬指标：
    页面级横向滚动   —— 必须没有。横向滚动只该发生在表格容器内部
    操作栏压住内容   —— 必须没有

用法：
    python _meta/tests/check_tool_layout.py            # 全测
    python _meta/tests/check_tool_layout.py ZombieSweep
"""
from __future__ import annotations

import http.server
import json
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

from browser import find_browser, read_probe  # noqa: E402

TOOLS = [
    ("DevDoctor", 8910, "doctor.py"),
    ("DiskMate", 8950, "diskmate.py"),
    ("FileUnlock", 8980, "fileunlock.py"),
    ("SnippetBox", 8920, "snippetbox.py"),
    ("StartupAudit", 8970, "startupaudit.py"),
    ("ZombieSweep", 8960, "zombiesweep.py"),
]

WIDTHS = [1440, 1024, 768]

探针 = r"""
(function () {
  function rect(sel) {
    var n = document.querySelector(sel);
    if (!n) return null;
    var r = n.getBoundingClientRect();
    return {top: Math.round(r.top), bottom: Math.round(r.bottom),
            left: Math.round(r.left), right: Math.round(r.right),
            w: Math.round(r.width), h: Math.round(r.height)};
  }
  function sc(sel) {
    var n = document.querySelector(sel);
    if (!n) return null;
    return {sw: n.scrollWidth, cw: n.clientWidth, sh: n.scrollHeight, ch: n.clientHeight};
  }
  function 量() {
    var de = document.documentElement;
    var res = {
      innerWidth: window.innerWidth,
      innerHeight: window.innerHeight,
      doc: {sw: de.scrollWidth, cw: de.clientWidth},
      main: sc('.main'),
      tablewrap: sc('.tablewrap'),
      bar: rect('.bar'),
      actionbar: rect('.actionbar'),
      lastRow: rect('tbody tr:last-child'),
      rows: document.querySelectorAll('tbody tr').length,
      statsCols: (function () {
        var g = document.querySelector('.stats');
        if (!g) return null;
        return getComputedStyle(g).gridTemplateColumns.split(' ').filter(Boolean).length;
      })(),
    };
    res.pageHScroll = de.scrollWidth > de.clientWidth + 1;
    res.mainHScroll = res.main ? (res.main.sw > res.main.cw + 1) : null;
    res.tableHScroll = res.tablewrap ? (res.tablewrap.sw > res.tablewrap.cw + 1) : null;
    res.actionbarCovers = !!(res.actionbar && res.lastRow &&
                             res.lastRow.bottom > res.actionbar.top + 1 &&
                             res.lastRow.top < res.actionbar.bottom - 1);
    var pre = document.createElement('pre');
    pre.id = 'out';
    pre.textContent = JSON.stringify(res);
    document.body.appendChild(pre);
  }

  /* 等页面自己的数据到了再量。
   * 不等的话量到的是「还在加载」的骨架：表格是空的，
   * 表格内部滚不滚、操作栏压不压最后一行，全都量不出来。 */
  var 开始 = Date.now();
  var 计时 = setInterval(function () {
    var 有数据 = document.querySelectorAll('tbody tr').length > 0;
    var 超时 = Date.now() - 开始 > 9000;
    if (有数据 || 超时) {
      clearInterval(计时);
      量();
    }
  }, 60);
})();
"""


def 空闲端口() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class 代理:
    """同源代理：页面 / 静态 / 接口都转发到工具，只改 app-base 和注入探针。"""

    def __init__(self, 工具端口: int):
        self.工具端口 = 工具端口
        self.端口 = 空闲端口()
        self.基址 = f"http://127.0.0.1:{self.端口}"
        外 = self

        class 处理(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _转发(self, 方法: str, body: bytes | None = None):
                头 = {k: v for k, v in self.headers.items()
                      if k.lower() in ("x-auth-token", "content-type")}
                req = urllib.request.Request(
                    f"http://127.0.0.1:{外.工具端口}{self.path}",
                    data=body, method=方法, headers=头)
                try:
                    with urllib.request.urlopen(req, timeout=60) as r:
                        return r.status, r.read(), r.headers.get("Content-Type", "")
                except urllib.error.HTTPError as e:
                    return e.code, e.read(), "application/json"

            def _回(self, 状态: int, 数据: bytes, 类型: str, 头=None):
                self.send_response(状态)
                self.send_header("Content-Type", 类型)
                self.send_header("Content-Length", str(len(数据)))
                for k, v in (头 or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(数据)

            def do_GET(self):  # noqa: N802
                if self.path == "/probe.js":
                    self._回(200, 探针.encode("utf-8"), "application/javascript")
                    return
                if self.path in ("/", "/index.html"):
                    状态, 数据, _ = self._转发("GET")
                    html = 数据.decode("utf-8", "replace")
                    # 接口地址改成代理自己的，页面里的 fetch 才同源
                    html = re.sub(r'(<meta name="app-base" content=")[^"]*(")',
                                  rf"\g<1>{外.基址}\g<2>", html)
                    # 探针写成独立文件，绕开 script-src 'self' 对内联脚本的限制
                    html = html.replace("</body>", '<script src="/probe.js"></script></body>')
                    # 不发 CSP：代理自己的页面不受工具的 CSP 约束
                    self._回(状态, html.encode("utf-8"), "text/html; charset=utf-8")
                    return
                状态, 数据, 类型 = self._转发("GET")
                self._回(状态, 数据, 类型)

            def do_POST(self):  # noqa: N802
                长度 = int(self.headers.get("Content-Length") or 0)
                体 = self.rfile.read(长度) if 长度 else b""
                状态, 数据, 类型 = self._转发("POST", 体)
                self._回(状态, 数据, 类型)

        self.服务 = http.server.ThreadingHTTPServer(("127.0.0.1", self.端口), 处理)
        self.线程 = threading.Thread(target=self.服务.serve_forever, daemon=True)
        self.线程.start()

    def 关(self):
        self.服务.shutdown()
        self.服务.server_close()


def 起工具(工具: str, 端口: int, 入口: str) -> subprocess.Popen:
    目录 = ROOT / "tools" / 工具
    进程 = subprocess.Popen(
        [sys.executable, 入口, "--no-browser", "--port", str(端口)],
        cwd=str(目录), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=0x08000000)
    for _ in range(60):
        if 进程.poll() is not None:
            raise RuntimeError(f"{工具} 启动就退了（端口 {端口} 可能被占）")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{端口}/", timeout=1).read()
            return 进程
        except Exception:
            time.sleep(0.25)
    进程.kill()
    raise RuntimeError(f"{工具} 没起来")


def 量(代理地址: str, 宽: int) -> dict:
    exe = find_browser()
    if not exe:
        raise RuntimeError("没装 Chrome / Edge")
    import shutil
    import tempfile
    临时 = tempfile.mkdtemp(prefix="tool-layout-")
    try:
        out = subprocess.run(
            [exe, "--headless=new", "--disable-gpu", "--no-first-run",
             "--no-default-browser-check", "--allow-file-access-from-files",
             "--force-device-scale-factor=1",
             f"--user-data-dir={临时}",
             f"--window-size={宽},900", "--virtual-time-budget=15000",
             "--dump-dom", f"{代理地址}/"],
            capture_output=True, text=True, timeout=120,
            encoding="utf-8", errors="replace")
        return read_probe(out.stdout)
    finally:
        shutil.rmtree(临时, ignore_errors=True)


def 主() -> int:
    只测 = sys.argv[1:]
    exe = find_browser()
    if not exe:
        print("没装 Chrome / Edge，这项测不了（跳过）")
        return 0
    if not (ROOT / "tools" / "ZombieSweep" / "core").is_dir():
        print("tools/ 不在，跳过")
        return 0

    出问题 = 0
    跳过 = 0
    for 工具, 端口, 入口 in TOOLS:
        if 只测 and 工具 not in 只测:
            continue
        print(f"\n=== {工具} ===")
        try:
            进程 = 起工具(工具, 端口, 入口)
        except Exception as exc:
            print(f"  起不来，跳过：{exc}")
            跳过 += 1
            continue
        中转 = 代理(端口)
        try:
            print("  宽度   页面 scrollW/clientW   表格容器 scrollW/clientW   "
                  "页面横向滚动  表格内部横滚  操作栏压内容  顶栏高  行数")
            for 宽 in WIDTHS:
                try:
                    d = 量(中转.基址, 宽)
                except Exception as exc:
                    print(f"  {宽:<5}  量不了：{exc}")
                    出问题 += 1
                    continue
                页 = d.get("doc") or {}
                表 = d.get("tablewrap") or {}

                def 数(值) -> str:
                    """没有这一项的工具（首页没有表格）显示成 -，别让格式错炸了。"""
                    return "-" if 值 is None else str(值)

                print(f"  {宽:<5}  {数(页.get('sw'))}/{数(页.get('cw')):<14}  "
                      f"{数(表.get('sw'))}/{数(表.get('cw')):<16}  "
                      f"{'有' if d.get('pageHScroll') else '无':<10}  "
                      f"{'有' if d.get('tableHScroll') else '无':<10}  "
                      f"{'有' if d.get('actionbarCovers') else '无':<10}  "
                      f"{(d.get('bar') or {}).get('h')}px  {d.get('rows')}")
                if d.get("pageHScroll"):
                    print(f"       [x] 页面级横向滚动：scrollWidth={页.get('sw')} "
                          f"> clientWidth={页.get('cw')}")
                    出问题 += 1
                if d.get("actionbarCovers"):
                    print(f"       [x] 操作栏压住内容：lastRow.bottom="
                          f"{(d.get('lastRow') or {}).get('bottom')} "
                          f"actionbar.top={(d.get('actionbar') or {}).get('top')}")
                    出问题 += 1
        finally:
            中转.关()
            进程.kill()
            time.sleep(0.4)

    print()
    print(f"发现 {出问题} 处问题" + (f"，跳过 {跳过} 个工具" if 跳过 else ""))
    return 1 if 出问题 else 0


if __name__ == "__main__":
    sys.exit(主())
