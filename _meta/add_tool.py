#!/usr/bin/env python
"""工具脚手架：一条命令生成一个能跑的工具目录，并注册进控制台清单。

    python _meta/add_tool.py MyTool --name "我的工具" --port 9100 --summary "一句话说明"
    python _meta/add_tool.py MyTool --dry        # 只看会做什么，一个文件都不写

为什么要有它：

以前加一个工具要手抄七八个文件——入口、core/_kit.py、web 三个文件、tests、
.gitignore、README，再去 config/tools.json 里加一条记录。抄错一处就出
「界面起不来」「母本漂移」「清单字段缺了」这类问题，而且每次都得从头
回忆那几个文件的正确长相。

现在样板都收在这个脚本里。而且母本（`_meta/kit.py`、`webkit.js`、`webkit.css`）
是**逐字节复制**过去的，不是重新生成的——所以生成出来的工具天然没有母本漂移，
`python _meta/sync_kit.py --check` 直接就是过的。

两条硬规矩：

1. **不覆盖**：同名目录已存在就直接报错退出。脚手架写坏别人的东西，
   比什么都不干糟糕得多。
2. **不越界**：只动 `tools/<名字>/` 和 `config/tools.json` 两处，别的文件一个不碰。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

META = Path(__file__).resolve().parent
ROOT = META.parent

# 母本 → 分发副本。工具必须能单独拷走运行，所以是复制不是共享导入。
母本 = {
    "_kit.py": META / "kit.py",
    "webkit.js": META / "webkit.js",
    "webkit.css": META / "webkit.css",
}

# 目录名只允许 ASCII 字母数字和下划线：
# 它同时是目录名、入口文件名（转小写）和清单 id 的来源，宽松一点就容易出怪事。
名字规矩 = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

# 端口候选段。现有工具占着 8765 / 8910 / 8920 / 8950 / 8960 / 8970 / 8980，
# 这里从 9100 起挑，躲开它们。
端口起点 = 9100
端口终点 = 9200

# 本地回环要走直连：这台机器上可能配了代理，不绕开的话请求会先问代理，
# 结果是「连不上自己的服务」。
打开器 = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class 脚手架错误(Exception):
    """可以直接展示给用户的失败原因。"""


# --------------------------------------------------------------------------
# 参数
# --------------------------------------------------------------------------
def 解析参数(argv: list[str] | None = None) -> argparse.Namespace:
    解析器 = argparse.ArgumentParser(
        description="生成一个工具目录，并注册进 config/tools.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "例子：\n"
            "  python _meta/add_tool.py MyTool --name \"我的工具\" --port 9100 "
            "--summary \"一句话说明\"\n"
        ),
    )
    解析器.add_argument("工具", help="工具目录名，例如 MyTool")
    解析器.add_argument("--name", default="", help="界面上的名字（中文），默认跟目录名一样")
    解析器.add_argument("--port", type=int, default=0, help="端口，不给就自己挑一个空闲的")
    解析器.add_argument("--summary", default="", help="一句话说明，显示在卡片和页面上")
    解析器.add_argument("--tags", default="", help="标签，逗号分隔，最多 4 个")
    解析器.add_argument("--color", default="", help="卡片强调色，不给就按 id 稳定分配")
    解析器.add_argument("--root", default=str(ROOT), help="生成到哪个仓库根，默认当前仓库")
    解析器.add_argument("--dry", action="store_true", help="只打印会做什么，一个文件都不写")
    解析器.add_argument("--no-smoke", action="store_true", help="生成完不做冒烟验证")
    return 解析器.parse_args(argv)


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------
def 说(文本: str = "") -> None:
    try:
        print(文本, flush=True)
    except Exception:
        pass


def 空闲端口() -> int:
    """找一个当前没人用的端口。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def 端口被占(端口: int) -> bool:
    """这个端口现在有人听着吗。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", 端口))
        except OSError:
            return True
    return False


def 转义HTML(文本: str) -> str:
    """塞进 HTML 文本节点前先转义——说明文字是用户自己写的。"""
    return (文本.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def 转义注释(文本: str) -> str:
    """塞进 JS 注释前先掐掉注释的结束符。"""
    return 文本.replace("*/", "* /")


def 徽标(工具id: str) -> str:
    """页面左上角那两个字。

    驼峰取首字母（MyTool -> MT），全小写就取前两个字母（mytool -> MY）。
    """
    大写 = [字 for 字 in 工具id if 字.isupper()]
    if 大写:
        return "".join(大写[:2])
    return 工具id[:2].upper()


def 写文件(路径: Path, 内容: str) -> None:
    """一律写 LF。

    仓库的 .gitattributes 定了 `*.py text eol=lf` 等，写 CRLF 的话
    提交前 git 会再转一遍，diff 里全是噪声。
    """
    路径.parent.mkdir(parents=True, exist_ok=True)
    路径.write_text(内容, encoding="utf-8", newline="\n")


# --------------------------------------------------------------------------
# 模板
# --------------------------------------------------------------------------
入口模板 = r'''#!/usr/bin/env python
"""{{TOOL_ID}} · {{TOOL_NAME}} —— 启动入口。

    python {{ENTRY}}                  # 起服务并打开页面
    python {{ENTRY}} --no-browser     # 只起服务
    python {{ENTRY}} --port {{PORT}}      # 换端口

服务外壳（令牌鉴权、Host/Origin 校验、静态页、端口顺延）在 `core/_kit.py`，
那是 `_meta/kit.py` 的分发副本——**别在这儿改它**，要改就改母本再同步：

    python _meta/sync_kit.py

这个文件里放路由和业务。新增接口就在 `Handler.route_get` / `route_post`
里加分支，返回用 `self._ok(...)` / `self._fail(...)`。
"""

from __future__ import annotations

import argparse
import os
import platform
import secrets
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from core._kit import BaseHandler, create_server

WEB_DIR = Path(__file__).resolve().parent / "web"
VERSION = "1.0"

# @@URL@@ 是占位符而不是 {url}：用户自己写的名字和说明里可能带花括号，
# 用 str.format 会被当成字段名炸掉。
BANNER = """
  {{TOOL_ID}} · {{TOOL_NAME}}
  ────────────────────────────────────────────
  界面地址   @@URL@@
  说明       {{TOOL_SUMMARY}}
  按 Ctrl+C 退出
"""


def _out(text: str = "") -> None:
    try:
        print(text, flush=True)
    except Exception:
        pass


def _already_running(host: str, port: int) -> bool:
    """这个端口上已经有一个我了，就别再起一个。"""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://{host}:{port}/", timeout=0.8) as resp:
            body = resp.read(4096).decode("utf-8", "replace")
            return resp.status == 200 and "{{TOOL_ID}}" in body
    except Exception:
        return False


class App:
    """服务自己的一份状态：令牌、地址、启动时间。

    令牌每次启动都换——它是本地服务的唯一钥匙。
    """

    def __init__(self, host: str = "127.0.0.1", port: int = {{PORT}}):
        self.host = host
        self.port = port
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.started = time.time()
        self.server = None

    def status(self) -> dict:
        """控制台拿它当健康检查，也拿它认「这个端口上跑的是谁」。"""
        return {
            "name": "{{TOOL_ID}} {{TOOL_NAME}}",
            "version": VERSION,
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "host": platform.node(),
        }


class Handler(BaseHandler):
    server_version = "{{TOOL_ID}}/" + VERSION

    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())
        else:
            self._fail("未找到该接口", 404)

    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()
        else:
            self._fail("未找到该接口", 404)


def main(argv: list[str] | None = None) -> int:
    try:
        for stream in (sys.stdout, sys.stderr):
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="{{TOOL_ID}} {{TOOL_NAME}}")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default={{PORT}})
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    if _already_running(args.host, args.port):
        url = f"http://{args.host}:{args.port}/"
        _out(f"{{TOOL_ID}} 已经在运行：{url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0

    app = App(host=args.host, port=args.port)
    try:
        server = create_server(app, args.host, args.port, Handler, WEB_DIR)
    except RuntimeError as exc:
        _out(str(exc))
        return 2

    url = f"http://{app.host}:{app.port}/"
    _out(BANNER.replace("@@URL@@", url))
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        _out("\n已退出。")
    finally:
        try:
            server.server_close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

包说明模板 = r'''"""{{TOOL_ID}} {{TOOL_NAME}} —— 后端包。

  _kit.py   服务外壳（由 _meta/kit.py 分发，别单独改）
"""

'''

页面模板 = r'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="app-token" content="{{APP_TOKEN}}">
<meta name="app-name" content="{{TOOL_ID}}">
<meta name="app-base" content="{{APP_BASE}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{TOOL_ID}} · {{TOOL_NAME}}</title>
<link rel="stylesheet" href="/static/webkit.css">
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<header class="bar">
  <div class="brand">
    <div class="logo">{{LOGO}}</div>
    <div class="brand-text">
      <strong>{{TOOL_ID}}</strong>
      <em>{{TOOL_NAME}}</em>
    </div>
  </div>

  <div class="bar-right">
    <button class="btn btn-primary" id="btnRefresh">刷新状态</button>
  </div>
</header>

<main class="main" id="main">
  <!-- 状态：数字全部来自 /api/status -->
  <section class="stats" id="stats">
    <div class="stat"><span class="stat-label">状态</span><b id="stState">—</b></div>
    <div class="stat"><span class="stat-label">端口</span><b id="stPort">—</b></div>
    <div class="stat"><span class="stat-label">已运行</span><b id="stUptime">—</b></div>
    <div class="stat"><span class="stat-label">进程号</span><b id="stPid">—</b></div>
  </section>

  <!-- 说明：写清楚这个工具是干什么的、接口在哪、代码在哪 -->
  <section class="explain" id="explain">
    <div class="explain-item">
      <span class="tag tag-info">说明</span>
      <span>{{TOOL_SUMMARY}}</span>
    </div>
    <div class="explain-item">
      <span class="tag tag-info">接口</span>
      <span><b>GET /api/status</b> 返回服务自己的状态，页面上的数字都是它给的。</span>
    </div>
    <div class="explain-item">
      <span class="tag tag-info">代码</span>
      <span>入口是 <b>{{ENTRY}}</b>（路由和业务在同一个文件里）；服务外壳在 <b>core/_kit.py</b>。</span>
    </div>
  </section>
</main>

<div class="toasts" id="toasts"></div>
<script src="/static/webkit.js"></script>
<script src="/static/app.js"></script>
</body>
</html>
'''

前端模板 = r'''/* {{TOOL_ID}} · {{TOOL_NAME}} —— 前端
 *
 * 整个界面裹在一个 IIFE 里：webkit.js 已经在全局声明了 const $ / el / api / toast，
 * 这里再来一次同名声明整个页面就白屏（Classic script 重复 const 是语法错误，
 * 而且控制台里可能什么都看不到）。所以模块内的变量一律关进作用域。
 *
 * webkit.js 已经给了：$ / el / esc / setText / debounce / toast / api /
 * download / fmtBytes / fmtTime / fmtTimeShort / fmtUptime。
 * 这里只写这个工具自己的业务。
 */

(async function boot() {
  const 节点 = (id) => document.getElementById(id);

  async function 刷新状态() {
    const btn = 节点('btnRefresh');
    if (btn) btn.disabled = true;
    try {
      // api(path, body, method)：body 给 null 就是不带请求体的 GET
      const st = await api('/api/status', null, 'GET');
      setText(节点('stState'), st.name || '运行中');
      setText(节点('stPort'), st.port || '—');
      setText(节点('stUptime'), fmtUptime(st.uptime));
      setText(节点('stPid'), st.pid || '—');
    } catch (err) {
      toast(err.message || '读取状态失败', 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function bind() {
    const btn = 节点('btnRefresh');
    if (btn) btn.addEventListener('click', 刷新状态);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { bind(); 刷新状态(); });
  } else {
    bind();
    刷新状态();
  }
})();
'''

样式模板 = r'''/* {{TOOL_ID}} · {{TOOL_NAME}} —— 样式
 *
 * 中性的颜色 / 圆角 / 阴影 / 按钮 / 表格 / 页面外壳全部来自 webkit.css（母本），
 * 这里只写这个工具自己的东西：品牌色和专属零件。
 */

/* 品牌色必须自己定 —— 母本 webkit.css 只「引用」var(--accent)（主按钮底色、
 * 焦点环、复选框选中色），从不定义它。漏了这一段，主按钮就是透明底、
 * 键盘焦点环也看不见。
 *
 * 只在 :root 里写，别在深色模式块里覆盖：母本深色块的选择器特异性更高，
 * 在那里写会被母本抢走。 */
:root {
  --accent: #3b5bdb;
  --accent-soft: #edf0ff;
}

html, body {
  margin: 0;
  height: 100%;
}

body {
  background: var(--bg);
  color: var(--text);
  font: 14px/1.55 "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
  display: flex;
  flex-direction: column;
}

.logo {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  display: grid;
  place-items: center;
  background: linear-gradient(140deg, var(--accent), #6b8afd);
  color: #fff;
  font-weight: 700;
  font-size: 13px;
  letter-spacing: .5px;
}

/* 说明区里的标签 */
.tag {
  flex: 0 0 auto;
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  white-space: nowrap;
}

.tag-info { background: var(--info-soft); color: var(--info); }

.explain-item b { color: var(--text-strong); }
'''

测试模板 = r'''"""最小冒烟测试：真的起服务，走真的 HTTP。

脚手架在工具箱仓库的 `_meta/tests/harness.py`——工具现在是仓库的一部分，
所以这里的路径是 <仓库根>/_meta/tests。工具被单独拷走时那个目录不在，
那就跳过（别让一个拷贝走的工具在自己的新家里红一片）。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# <root>/tools/<Tool>/tests/test_server.py  ->  <root>/_meta/tests
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "_meta" / "tests"))

try:
    from harness import free_port, tool_client
except Exception:      # 工具被单独拷走时没有脚手架
    free_port = None
    tool_client = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

pytestmark = pytest.mark.skipif(tool_client is None, reason="没有测试脚手架")


@pytest.fixture
def 客户端():
    工具目录 = Path(__file__).resolve().parents[1]
    with tool_client(工具目录, entry="{{ENTRY}}", port=free_port()) as client:
        yield client


# ---------------------------------------------------------------- 基本
def test_状态(客户端):
    st = 客户端.data("/api/status")
    assert st["name"] == "{{TOOL_ID}} {{TOOL_NAME}}"
    assert st["port"] > 0


def test_没这个接口(客户端):
    assert 客户端.get_any("/api/nope")["ok"] is False
'''

忽略模板 = r'''# Python 缓存
__pycache__/
*.pyc

# pytest
.pytest_cache/

# 运行时数据（本工具自己产生的）
data/
*.log

.DS_Store
'''

说明模板 = r'''# {{TOOL_ID}} · {{TOOL_NAME}}

{{TOOL_SUMMARY}}

## 跑起来

```bat
python {{ENTRY}}                    # 起服务并打开页面
python {{ENTRY}} --no-browser       # 只起服务
python {{ENTRY}} --port {{PORT}}        # 换端口
```

界面地址：<http://127.0.0.1:{{PORT}}/>

零依赖，纯标准库，Python 3.10+ 即可。
单独把这个目录拷到别处也能跑——它不依赖仓库里的任何东西。

## 代码结构

```
{{ENTRY}}      启动入口 + HTTP 路由
core/
  _kit.py      服务外壳（由 _meta/kit.py 分发，别单独改）
web/           界面（原生 HTML/CSS/JS，无构建步骤）
tests/         pytest
```

## 接口

| 接口 | 方法 | 说明 |
|---|---|---|
| `/api/status` | GET | 服务自己的状态（名字、端口、进程号、已运行时间） |
| `/api/quit` | POST | 让服务退出（控制台的「停止」走这条） |

## 测试

```bat
python -m pytest tests -q
```
'''


# --------------------------------------------------------------------------
# 清单
# --------------------------------------------------------------------------
def 读清单(路径: Path) -> dict:
    """读清单。文件不在就当空清单——第一次用脚手架时它可能还没有。"""
    if not 路径.is_file():
        return {
            "version": 1,
            "console": {"port": 7788, "host": "127.0.0.1", "openBrowser": True},
            "tools": [],
        }
    try:
        数据 = json.loads(路径.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise 脚手架错误(f"清单解析失败（第 {exc.lineno} 行）：{exc.msg}")
    except OSError as exc:
        raise 脚手架错误(f"读不到清单：{exc}")
    if not isinstance(数据, dict):
        raise 脚手架错误("清单内容不是一个对象")
    if not isinstance(数据.get("tools"), list):
        数据["tools"] = []
    return 数据


def 写清单(路径: Path, 数据: dict) -> None:
    """原子写回：先写临时文件再 os.replace。

    Windows 上直接覆写有时候会被杀毒或索引器撞到（PermissionError），
    中途失败会留下半个 JSON——那比写不进去糟糕得多。
    """
    路径.parent.mkdir(parents=True, exist_ok=True)
    文本 = json.dumps(数据, ensure_ascii=False, indent=2) + "\n"
    临时 = 路径.with_suffix(".json.tmp")
    临时.write_text(文本, encoding="utf-8", newline="\n")
    os.replace(临时, 路径)


# 清单里一条记录的字段顺序。跟 config/tools.json 里现有的写法保持一致，
# 追加进去才不像「别人手写的」。
字段顺序 = ("id", "name", "summary", "kind", "dir", "command", "open", "port",
            "health", "detect", "stop", "readyTimeout", "tags", "color",
            "enabled", "autoStart", "order", "origin")


def 造记录(工具id: str, 显示名: str, 摘要: str, 端口: int, 入口名: str,
            标签: list[str], 颜色: str, 顺序: int) -> dict:
    """拼一条清单记录。

    字段的默认值交给 `core/manifest.py` 的 normalize_tool 算——那是控制台
    读清单时的唯一真相来源。自己抄一份格式，两边迟早漂移。
    """
    原始 = {
        "id": 工具id,
        "name": 显示名,
        "summary": 摘要,
        "kind": "web",
        "dir": f"tools/{工具id}",
        "command": ["python", 入口名, "--no-browser", "--port", str(端口)],
        "open": f"http://127.0.0.1:{端口}/",
        "port": 端口,
        "health": f"http://127.0.0.1:{端口}/api/status",
        # 按路径识别对 Python 工具没用（大家共用解释器），
        # 跟其它工具一样：空路径 + 进程名 + 命令行里的入口文件名。
        "detect": {"path": "", "image": ["python.exe", "pythonw.exe"], "cmdline": 入口名},
        "stop": {"mode": "quit", "endpoint": "/api/quit", "meta": "app-token", "timeout": 10},
        "readyTimeout": 10,
        "tags": 标签,
        "color": 颜色,
        "origin": "builtin",
        "enabled": True,
        "autoStart": False,
    }

    try:
        sys.path.insert(0, str(ROOT))
        from core.manifest import normalize_tool
    except Exception as exc:
        raise 脚手架错误(f"读不到控制台的清单规则（core/manifest.py）：{exc}")

    try:
        记录 = normalize_tool(原始, 顺序)
    except Exception as exc:
        raise 脚手架错误(f"这条工具记录不合法：{exc}")

    # normalize_tool 会把 dir / detect.path 解成绝对路径（它不知道脚手架的
    # --root 指到哪），这里换回相对写法——清单里存的是能随仓库移动的相对路径。
    记录["dir"] = f"tools/{工具id}"
    记录["detect"]["path"] = ""
    return {键: 记录[键] for 键 in 字段顺序 if 键 in 记录}


# --------------------------------------------------------------------------
# 冒烟验证
# --------------------------------------------------------------------------
def 取令牌(页面: str) -> str:
    匹配 = re.search(r'<meta name="app-token" content="([^"]+)"', 页面)
    return 匹配.group(1) if 匹配 else ""


def 请求(地址: str, 令牌: str, 方法: str = "GET", 载荷: dict | None = None) -> dict:
    数据 = None
    头 = {"X-Auth-Token": 令牌}
    if 载荷 is not None:
        数据 = json.dumps(载荷).encode("utf-8")
        头["Content-Type"] = "application/json"
    请求对象 = urllib.request.Request(地址, data=数据, method=方法, headers=头)
    try:
        with 打开器.open(请求对象, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        体 = exc.read().decode("utf-8", "replace")
        try:
            return json.loads(体)
        except json.JSONDecodeError:
            return {"ok": False, "error": 体}


def 冒烟验证(工具目录: Path, 入口名: str) -> tuple[bool, str]:
    """起服务 → 打一次 /api/status → 确认返回 ok → 停掉。

    端口用现找一个空闲的：不能拿清单里那个端口去试——那个端口可能正被
    别人（或者正在跑的这个工具）占着。
    """
    端口 = 空闲端口()
    地址 = f"http://127.0.0.1:{端口}"
    进程 = subprocess.Popen(
        [sys.executable, 入口名, "--no-browser", "--port", str(端口)],
        cwd=str(工具目录),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=0x08000000 if sys.platform.startswith("win") else 0,
    )
    令牌 = ""
    try:
        截止 = time.time() + 20
        while time.time() < 截止:
            if 进程.poll() is not None:
                输出 = (进程.stdout.read() or b"").decode("utf-8", "replace")
                return False, f"服务起不来：\n{输出[-600:]}"
            try:
                with 打开器.open(地址 + "/", timeout=1) as resp:
                    页面 = resp.read().decode("utf-8", "replace")
                令牌 = 取令牌(页面)
                if 令牌:
                    break
            except Exception:
                time.sleep(0.2)
        if not 令牌:
            return False, "等不到服务起来（20 秒）"

        回包 = 请求(地址 + "/api/status", 令牌)
        if not 回包.get("ok"):
            return False, f"/api/status 没返回 ok：{回包}"
        数据 = 回包.get("data") or {}
        if not 数据.get("name"):
            return False, f"/api/status 的 data 里没有 name：{数据}"
        return True, (f"HTTP 200，ok=true，data.name={数据.get('name')!r}，"
                      f"port={数据.get('port')}")
    finally:
        if 进程.poll() is None and 令牌:
            try:
                请求(地址 + "/api/quit", 令牌, "POST", {})
            except Exception:
                pass
        if 进程.poll() is None:
            try:
                进程.terminate()
                进程.wait(timeout=6)
            except Exception:
                pass
        if 进程.poll() is None:
            try:
                进程.kill()
                进程.wait(timeout=3)
            except Exception:
                pass


# --------------------------------------------------------------------------
# 生成
# --------------------------------------------------------------------------
def 造文件(工具id: str, 显示名: str, 摘要: str, 端口: int) -> list[tuple[str, str]]:
    """返回 [(相对路径, 内容)]。母本那三份单独处理——它们是复制过去的。"""
    入口名 = f"{工具id.lower()}.py"
    标识 = f"{工具id} {显示名}"
    变量 = {
        "TOOL_ID": 工具id,
        "TOOL_NAME": 转义注释(显示名),
        "TOOL_SUMMARY": 转义注释(摘要),
        "ENTRY": 入口名,
        "PORT": str(端口),
        "LOGO": 徽标(工具id),
    }
    return [
        (入口名, 填充(入口模板, 变量)),
        ("core/__init__.py", 填充(包说明模板, 变量)),
        ("web/index.html", 填充(页面模板, {**变量, "TOOL_SUMMARY": 转义HTML(摘要)})),
        ("web/app.js", 填充(前端模板, 变量)),
        ("web/style.css", 填充(样式模板, 变量)),
        ("tests/test_server.py", 填充(测试模板, 变量)),
        (".gitignore", 填充(忽略模板, 变量)),
        ("README.md", 填充(说明模板, {**变量, "TOOL_SUMMARY": 摘要})),
    ]


def 填充(模板: str, 变量: dict) -> str:
    """按 {{键}} 替换。

    不用 str.format：模板里有大量 CSS/JS 的花括号，format 会把它们
    当成字段名，一炸就是一片。
    """
    结果 = 模板
    for 键, 值 in 变量.items():
        结果 = 结果.replace("{{" + 键 + "}}", 值)
    return 结果


def 写工具(工具目录: Path, 文件: list[tuple[str, str]]) -> None:
    """把文件写进工具目录。母本那三份是逐字节复制。"""
    for 相对, 内容 in 文件:
        写文件(工具目录 / 相对, 内容)
    for 目标名, 母本路径 in 母本.items():
        目标 = 工具目录 / ("core" if 目标名 == "_kit.py" else "web") / 目标名
        目标.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(母本路径, 目标)


def 校验母本(工具目录: Path) -> list[str]:
    """确认分发副本跟母本逐字节一致。

    这是 sync_kit.py --check 会查的东西，这里先自查一遍：
    脚手架生成出来的东西当场就该是「没有漂移」的。
    """
    import hashlib

    出问题: list[str] = []
    for 目标名, 母本路径 in 母本.items():
        目标 = 工具目录 / ("core" if 目标名 == "_kit.py" else "web") / 目标名
        母本摘要 = hashlib.sha256(母本路径.read_bytes()).hexdigest()
        目标摘要 = hashlib.sha256(目标.read_bytes()).hexdigest() if 目标.is_file() else ""
        if 母本摘要 != 目标摘要:
            出问题.append(f"{目标名} 与母本不一致")
    return 出问题


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def 干活(参数: argparse.Namespace) -> int:
    工具id = (参数.工具 or "").strip()
    if not 名字规矩.match(工具id):
        raise 脚手架错误(
            f"工具名「{工具id}」不合法：只能用 ASCII 字母开头，后面跟字母、数字或下划线"
        )

    显示名 = (参数.name or "").strip() or 工具id
    摘要 = (参数.summary or "").strip()
    根目录 = Path(参数.root).resolve()
    工具目录 = 根目录 / "tools" / 工具id
    清单路径 = 根目录 / "config" / "tools.json"
    入口名 = f"{工具id.lower()}.py"

    # 端口：给了就用，没给就自己挑一个空闲的、也没被清单里别的工具占着的
    清单 = 读清单(清单路径)
    已有端口 = {int(t.get("port") or 0) for t in 清单.get("tools") or []}
    if 参数.port:
        端口 = int(参数.port)
        if not 0 < 端口 < 65536:
            raise 脚手架错误(f"端口 {端口} 超出范围")
    else:
        端口 = 0
        for 候选 in range(端口起点, 端口终点):
            if 候选 in 已有端口 or 端口被占(候选):
                continue
            端口 = 候选
            break
        if not 端口:
            raise 脚手架错误(f"{端口起点}-{端口终点} 之间没有空闲端口了，请用 --port 指定")

    标签 = [t.strip() for t in re.split(r"[,，/]", 参数.tags or "") if t.strip()][:4]
    颜色 = (参数.color or "").strip()

    # 端口跟别人撞了要说一句：工具自己会顺延到相邻端口，
    # 但清单里写的还是这个端口，不提醒的话用户会以为界面打不开。
    撞端口 = [t.get("name") for t in 清单.get("tools") or []
              if int(t.get("port") or 0) == 端口]

    # -- 幂等：目录在、清单里有，都不覆盖 ----------------------------------
    if 工具目录.exists():
        raise 脚手架错误(
            f"tools/{工具id} 已经存在，不覆盖。换个名字，或者先把那个目录处理掉。"
        )
    记录id = re.sub(r"[^a-z0-9]+", "-", 工具id.lower()).strip("-")
    for 旧 in 清单.get("tools") or []:
        if 旧.get("id") == 记录id:
            raise 脚手架错误(f"清单里已经有 id 为「{记录id}」的工具了")
        if str(旧.get("name") or "").strip().lower() == 显示名.lower():
            raise 脚手架错误(f"清单里已经有一个叫「{显示名}」的工具了")

    文件 = 造文件(工具id, 显示名, 摘要, 端口)
    记录 = 造记录(工具id, 显示名, 摘要, 端口, 入口名, 标签, 颜色, len(清单.get("tools") or []))

    # -- 计划 --------------------------------------------------------------
    说("")
    说(f"  工具       {工具id}（{显示名}）")
    说(f"  目录       tools/{工具id}")
    说(f"  端口       {端口}")
    if 撞端口:
        说(f"               [!] 清单里「{撞端口[0]}」已经占着这个端口了，"
            f"新工具起的时候会自己顺延到相邻端口")
    说(f"  入口       tools/{工具id}/{入口名}")
    说(f"  清单       {清单路径.name}（新增一条 {记录id}）")
    说("")
    说(f"  生成 {len(文件) + len(母本)} 个文件")
    for 相对, _ in 文件:
        说(f"    + tools/{工具id}/{相对}")
    for 目标名 in 母本:
        夹 = "core" if 目标名 == "_kit.py" else "web"
        说(f"    + tools/{工具id}/{夹}/{目标名}      ← 母本副本（逐字节）")

    if 参数.dry:
        说("")
        说("  --dry：什么也没写。去掉它就会真的生成。")
        return 0

    # -- 写文件 ------------------------------------------------------------
    try:
        写工具(工具目录, 文件)
    except Exception as exc:
        # 写一半失败就把自己刚建的目录撤掉，别留半个工具在那里
        shutil.rmtree(工具目录, ignore_errors=True)
        raise 脚手架错误(f"写工具目录失败：{exc}")

    问题 = 校验母本(工具目录)
    if 问题:
        shutil.rmtree(工具目录, ignore_errors=True)
        raise 脚手架错误("母本副本校验不过：" + "；".join(问题))

    # -- 注册清单 ----------------------------------------------------------
    清单.setdefault("tools", []).append(记录)
    try:
        写清单(清单路径, 清单)
    except Exception as exc:
        raise 脚手架错误(
            f"清单写不进去（{exc}）。工具目录已经生成好了，手工往 {清单路径} 里加一条即可：\n"
            f"    {json.dumps(记录, ensure_ascii=False)}"
        )

    说("")
    说(f"  清单       已写入 {清单路径}")

    # -- 冒烟验证 ----------------------------------------------------------
    if 参数.no_smoke:
        说("  冒烟       跳过（--no-smoke）")
    else:
        通过, 说明 = 冒烟验证(工具目录, 入口名)
        if not 通过:
            raise 脚手架错误(f"冒烟验证没过：{说明}")
        说(f"  冒烟       通过 —— {说明}")

    说("")
    说("  接下来：")
    说(f"    - 把 tools/{工具id}/ 提交进本仓库（工具目录现在纳入版本管理）")
    说(f"    - 在 _meta/tests/frontend_smoke.mjs 的 TARGETS 里加上 "
        f"['{工具id}', path.join(ROOT, 'tools', '{工具id}', 'web')]")
    说("    - python _meta/sync_kit.py --check   确认没有母本漂移")
    说("    - 写业务：改 " + 入口名 + " 里的 route_get / route_post，"
        "再加 web/app.js 里的界面")
    说("")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        参数 = 解析参数(argv)
        return 干活(参数)
    except 脚手架错误 as exc:
        print(f"[x] {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
