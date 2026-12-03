"""工具清单：config/tools.json 的读取、校验与写回。

清单是控制台唯一的真相来源——界面上每一张卡片都来自这里。
新增一个工具只要往 JSON 里加一条，或者走 `POST /api/tools`，
不需要改控制台代码。
"""

from __future__ import annotations

import json
import os
import re
import hashlib
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
DATA_DIR = ROOT / "data"
LOG_DIR = ROOT / "logs"
WEB_DIR = ROOT / "web"

MANIFEST_PATH = CONFIG_DIR / "tools.json"
STATE_PATH = DATA_DIR / "state.json"

# 卡片强调色，按 id 稳定分配；前端只认这几个名字
PALETTE = ("indigo", "teal", "amber", "rose", "violet", "cyan", "lime")

KINDS = ("web", "app")
STOP_MODES = ("quit", "close", "kill")

DEFAULT_CONSOLE = {
    "port": 7788,
    "host": "127.0.0.1",
    "openBrowser": True,
}

DEFAULT_TOOLS = [
    {
        "id": "local-traffic-analyse",
        "name": "本地流量分析",
        "summary": "抓包 · TCP 流重组 · 访客溯源 · 代理合规防护",
        "kind": "web",
        "dir": "tools/LocalTrafficAnalyse",
        "command": [".venv/Scripts/python.exe", "run_desktop.py", "--port", "8765"],
        "open": "http://127.0.0.1:8765/",
        "port": 8765,
        "health": "http://127.0.0.1:8765/api/status",
        "stop": {"mode": "quit", "endpoint": "/api/quit", "meta": "app-token"},
        "readyTimeout": 25,
        "tags": ["网络", "安全"],
        "color": "indigo",
    },
    {
        "id": "watch-progress",
        "name": "WatchProgress",
        "summary": "轻量进程 / 服务 / 端口管理器，常驻约 20 MB",
        "kind": "app",
        "dir": "tools/WatchProgress",
        "command": ["dist/WatchProgress.exe"],
        "open": "",
        "port": None,
        "health": "",
        "stop": {"mode": "close"},
        "readyTimeout": 8,
        "tags": ["系统", "进程"],
        "color": "teal",
    },
]


class ManifestError(ValueError):
    """清单内容不合法，消息直接给用户看。"""


def slugify(text: str) -> str:
    """id 只用 ASCII：它同时是 URL 片段、日志文件名和 state.json 的键。
    纯中文名字退回 tool-<hash>，读起来不好看但绝不会出编码问题。"""
    slug = (text or "").strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", slug)
    slug = re.sub(r"-{2,}", "-", slug).strip("-")
    if slug:
        return slug
    digest = hashlib.md5((text or "tool").encode("utf-8")).hexdigest()[:6]
    return f"tool-{digest}"


def pick_color(tid: str) -> str:
    total = sum(ord(ch) for ch in tid)
    return PALETTE[total % len(PALETTE)]


def _as_str(value, default: str = "") -> str:
    if value is None:
        return default
    return str(value).strip()


def _as_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "是")


def project_path(value: str) -> Path:
    """相对路径以控制台目录为基准。"""
    return Path(os.path.abspath(ROOT / Path(value).expanduser()))


def project_relative(path: Path) -> str:
    """项目内路径可随工具箱一起移动，外部路径保留原有位置。"""
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.as_posix()


def _tool_for_disk(tool: dict) -> dict:
    folder = Path(tool["dir"])
    detect = dict(tool["detect"])
    if detect["path"]:
        detect["path"] = project_relative(Path(detect["path"]))
    command = list(tool["command"])
    executable = Path(command[0])
    if executable.is_absolute() and executable.is_relative_to(ROOT) and folder.is_relative_to(ROOT):
        command[0] = Path(os.path.relpath(executable, folder)).as_posix()
    return {**tool, "dir": project_relative(folder), "detect": detect, "command": command}


def normalize_tool(raw: dict, order: int = 0) -> dict:
    """把用户/JSON 给的东西收敛成完整、可执行的一条工具记录。"""
    if not isinstance(raw, dict):
        raise ManifestError("工具配置必须是一个对象")

    name = _as_str(raw.get("name"))
    if not name:
        raise ManifestError("工具名称不能为空")

    tid = slugify(_as_str(raw.get("id")) or name)

    workdir = _as_str(raw.get("dir"))
    if not workdir:
        raise ManifestError(f"「{name}」缺少工作目录 dir")
    workdir = project_path(workdir).as_posix()

    command = raw.get("command") or []
    if isinstance(command, str):
        command = [command]
    if not isinstance(command, (list, tuple)) or not command:
        raise ManifestError(f"「{name}」缺少启动命令 command")
    command = [str(part) for part in command if str(part).strip() != ""]
    if not command:
        raise ManifestError(f"「{name}」的启动命令是空的")

    port = raw.get("port")
    if port in ("", None):
        port = None
    else:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ManifestError(f"「{name}」的端口不是数字")
        if not 0 < port < 65536:
            raise ManifestError(f"「{name}」的端口超出范围")

    open_url = _as_str(raw.get("open"))
    kind = _as_str(raw.get("kind")).lower()
    if kind not in KINDS:
        kind = "web" if open_url else "app"

    stop_raw = raw.get("stop") or {}
    if not isinstance(stop_raw, dict):
        stop_raw = {}
    stop_mode = _as_str(stop_raw.get("mode")).lower()
    if not stop_mode:
        stop_mode = "quit" if kind == "web" else "close"
    if stop_mode not in STOP_MODES:
        raise ManifestError(f"「{name}」的停止方式只能是 quit / close / kill")
    stop = {
        "mode": stop_mode,
        "endpoint": _as_str(stop_raw.get("endpoint")) or "/api/quit",
        "meta": _as_str(stop_raw.get("meta")) or "app-token",
        "timeout": int(stop_raw.get("timeout") or (10 if stop_mode == "quit" else 6)),
    }

    detect_raw = raw.get("detect") or {}
    if not isinstance(detect_raw, dict):
        detect_raw = {}
    images = detect_raw.get("image") or []
    if isinstance(images, str):
        images = [images]
    # 显式给空字符串表示「不按路径识别」，用于 python 这类共用解释器的工具
    raw_detect_path = _as_str(detect_raw.get("path"), workdir)
    detect = {
        "path": project_path(raw_detect_path).as_posix() if raw_detect_path else "",
        "image": [_as_str(item).lower() for item in images if _as_str(item)],
        "cmdline": _as_str(detect_raw.get("cmdline")),
    }

    tags = raw.get("tags") or []
    if isinstance(tags, str):
        tags = [item.strip() for item in re.split(r"[,，/]", tags)]
    tags = [_as_str(item) for item in tags if _as_str(item)][:4]

    ready = raw.get("readyTimeout")
    try:
        ready_timeout = max(2, min(120, int(ready if ready is not None else 15)))
    except (TypeError, ValueError):
        ready_timeout = 15

    return {
        "id": tid,
        "name": name,
        "summary": _as_str(raw.get("summary")),
        "kind": kind,
        "dir": workdir,
        "command": command,
        "open": open_url,
        "port": port,
        "health": _as_str(raw.get("health")),
        "detect": detect,
        "stop": stop,
        "readyTimeout": ready_timeout,
        "tags": tags,
        "color": _as_str(raw.get("color")) if _as_str(raw.get("color")) in PALETTE else pick_color(tid),
        # builtin = 工具箱自研；external = 收纳进来的既有项目
        "origin": "external" if _as_str(raw.get("origin")).lower() == "external" else "builtin",
        "enabled": _as_bool(raw.get("enabled"), True),
        "autoStart": _as_bool(raw.get("autoStart"), False),
        "order": int(raw.get("order") if raw.get("order") is not None else order),
    }


def _原子替换(tmp: Path, 目标: Path, 重试: int = 6) -> None:
    """Windows 上 os.replace 偶尔会失败：目标文件正被杀毒或索引器占着。

    这不是理论问题——写配置这种事正好撞上扫描是会发生的。
    重试几次就好，实在不行再报错。
    """
    import os
    import time

    for 次 in range(重试):
        try:
            os.replace(tmp, 目标)
            return
        except PermissionError:
            if 次 == 重试 - 1:
                raise
            time.sleep(0.05 * (次 + 1))

class Manifest:
    """清单 store。所有写操作都落盘，读操作走内存副本。"""

    def __init__(self, path: Path = MANIFEST_PATH):
        self.path = path
        self._lock = threading.RLock()
        self.console = dict(DEFAULT_CONSOLE)
        self.tools: list[dict] = []
        self.load()

    # -- 读写 ---------------------------------------------------------
    def load(self) -> None:
        with self._lock:
            if not self.path.exists():
                self.console = dict(DEFAULT_CONSOLE)
                self.tools = [normalize_tool(item, i) for i, item in enumerate(DEFAULT_TOOLS)]
                self.save()
                return
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ManifestError(f"tools.json 解析失败（第 {exc.lineno} 行）：{exc.msg}")
            except OSError as exc:
                raise ManifestError(f"读不到 tools.json：{exc}")

            console = data.get("console") or {}
            self.console = {
                "port": int(console.get("port") or DEFAULT_CONSOLE["port"]),
                "host": _as_str(console.get("host")) or DEFAULT_CONSOLE["host"],
                "openBrowser": _as_bool(console.get("openBrowser"), True),
            }
            self.tools = []
            for i, item in enumerate(data.get("tools") or []):
                try:
                    self.tools.append(normalize_tool(item, i))
                except ManifestError:
                    # 单条坏掉不拖垮整个控制台，跳过即可
                    continue
            self.tools.sort(key=lambda t: (t["order"], t["name"]))

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": 1,
                "console": self.console,
                "tools": [_tool_for_disk(tool) for tool in self.tools],
            }
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            _原子替换(tmp, self.path)

    # -- 查询 ---------------------------------------------------------
    def get(self, tid: str) -> dict | None:
        with self._lock:
            for tool in self.tools:
                if tool["id"] == tid:
                    return tool
        return None

    def require(self, tid: str) -> dict:
        tool = self.get(tid)
        if tool is None:
            raise ManifestError(f"没有这个工具：{tid}")
        return tool

    # -- 修改 ---------------------------------------------------------
    def upsert(self, raw: dict, tid: str | None = None) -> dict:
        with self._lock:
            existing = self.get(tid) if tid else None
            if existing:
                merged = dict(existing)
                merged.update({k: v for k, v in raw.items() if v is not None})
                merged["id"] = existing["id"]
                tool = normalize_tool(merged, existing["order"])
            else:
                tool = normalize_tool(raw, len(self.tools))

            if tid and self.get(tool["id"]) and not existing and tool["id"] != tid:
                raise ManifestError(f"工具 id 已存在：{tool['id']}")
            # 新建时避免 id 撞车
            if not existing:
                for item in self.tools:
                    if item["name"].lower() == tool["name"].lower():
                        raise ManifestError(
                            f"已经有一个叫「{tool['name']}」的工具了，换个名字，或直接编辑那一个"
                        )
                base, n = tool["id"], 2
                while self.get(tool["id"]):
                    tool["id"] = f"{base}-{n}"
                    tool["color"] = pick_color(tool["id"])
                    n += 1

            if existing:
                self.tools = [tool if item["id"] == tool["id"] else item for item in self.tools]
            else:
                self.tools.append(tool)
            self.tools.sort(key=lambda t: (t["order"], t["name"]))
            self.save()
            return tool

    def delete(self, tid: str) -> bool:
        with self._lock:
            before = len(self.tools)
            self.tools = [item for item in self.tools if item["id"] != tid]
            if len(self.tools) == before:
                return False
            self.save()
            return True

    def reorder(self, ids: list[str]) -> None:
        with self._lock:
            index = {tid: i for i, tid in enumerate(ids)}
            for tool in self.tools:
                if tool["id"] in index:
                    tool["order"] = index[tool["id"]]
            self.tools.sort(key=lambda t: (t["order"], t["name"]))
            self.save()


def read_state() -> dict:
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def write_state(state: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    _原子替换(tmp, STATE_PATH)


def ensure_dirs() -> None:
    for path in (CONFIG_DIR, DATA_DIR, LOG_DIR):
        path.mkdir(parents=True, exist_ok=True)
