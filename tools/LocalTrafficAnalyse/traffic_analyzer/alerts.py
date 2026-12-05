"""告警推送：把安全事件主动推送到外部渠道。

为什么需要这个模块
------------------
本工具的其它模块都只做"本地判定"：判定结果留在界面、事件记录和本地日志里。
一旦用户没有盯着窗口，**绕过代理被截断、访客被拉黑、关联到攻击组**这些
关键事件就变成"发生过了，但没人知道"。

这个模块补上"最后一公里"，并且必须满足下面几条硬约束：

1. **绝不阻塞抓包线程**。:meth:`AlertCenter.notify` 只做一次入队就立刻返回，
   真正的 HTTP 投递在后台线程里完成。抓包回调一次可能只有几毫秒的预算，
   在那里等一次 8 秒超时的 HTTP 会把整条管线拖死。
2. **绝不抛异常**。告警是"锦上添花"的旁路功能，它自己出问题不能反过来
   影响主流程；所有异常都被吞掉并记成"投递失败"。
3. **绝不刷屏**。同一个事件在去重窗口内只推一次，其余只计数。
4. **渠道之间互不影响**。钉钉挂了不影响本地 JSONL 落盘。

内置渠道：

``WebhookChannel``
    POST 一段 JSON 到外部地址，钉钉 / 企业微信 / Slack 的机器人地址都能用。
``FileChannel``
    每条告警追加一行 JSON（JSONL），适合事后审计。
``ConsoleChannel``
    写到 ``stderr``。**绝不能写 stdout**——stdout 专供 MCP 协议输出，
    往里写一行告警就会破坏 JSON-RPC 帧。

全部使用 Python 标准库（HTTP 走 ``urllib.request``），不引入任何第三方依赖。
"""

from __future__ import annotations

import json
import queue
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

#: 告警级别（非法级别一律按 info 处理）
LEVELS = ("info", "warning", "critical")

#: 告警级别对应的中文标签，用于终端输出
LEVEL_LABELS = {
    "info": "提示",
    "warning": "警告",
    "critical": "严重",
}

#: 告警种类：守护策略 / 访客 / 攻击组关联 / 主机 / 系统
KINDS = ("guard", "visitor", "cluster", "hosts", "system")

#: 各类告警的默认规则开关（默认全部开启，由总开关统一控制）
DEFAULT_RULES: dict[str, bool] = {kind: True for kind in KINDS}

#: 默认去重窗口（秒）
DEFAULT_DEDUP_SECONDS = 60.0
#: 默认历史保留条数
DEFAULT_MAX_HISTORY = 500
#: 待投递队列容量；满了就丢弃并计数，绝不阻塞调用方
QUEUE_MAXSIZE = 256
#: 关闭时等待 worker 线程退出的超时（秒）
WORKER_JOIN_TIMEOUT = 3.0

_USER_AGENT = "LocalTrafficAnalyse/1.7 (+local desktop tool)"


def _mask_url(url: str) -> str:
    """遮蔽 webhook 地址里的 token 段。

    钉钉 / 企业微信的机器人地址把 access_token 放在最后一段路径里，
    而通道描述会经由 API 返回给前端，不能原样暴露。
    """
    try:
        parts = urlsplit(str(url or ""))
    except Exception:
        return ""
    segments = parts.path.split("/")
    if len(segments) > 1 and segments[-1]:
        segments[-1] = "***"
    # 查询参数可能也带 token，整体丢弃
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), "", ""))


@dataclass
class Alert:
    """一条告警。

    字段保持扁平，方便直接序列化成 JSON 推给外部渠道；
    放不下的上下文放进 ``meta``。
    """

    id: str
    ts: float
    level: str
    kind: str
    title: str
    detail: str = ""
    ip: str = ""
    target: str = ""
    source: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "level": self.level,
            "kind": self.kind,
            "title": self.title,
            "detail": self.detail,
            "ip": self.ip,
            "target": self.target,
            "source": self.source,
            "meta": dict(self.meta or {}),
        }


class AlertChannel:
    """告警渠道基类。

    子类只需要实现 :meth:`send`，返回 ``True`` 表示投递成功；
    失败原因写进 :attr:`last_error`，由 :class:`AlertCenter` 记录到历史里。
    """

    #: 渠道显示名
    name: str = "channel"
    #: 渠道类型（webhook / file / console）
    type: str = "channel"

    def __init__(self) -> None:
        self.last_error: str = ""

    def send(self, alert: Alert) -> bool:
        """投递一条告警，返回是否成功。"""
        raise NotImplementedError

    def describe(self) -> dict[str, Any]:
        """返回给前端的渠道描述（不含敏感信息）。"""
        return {"name": self.name, "type": self.type, "target": ""}


class WebhookChannel(AlertChannel):
    """Webhook 渠道：POST 一段 JSON 到外部地址。

    ``opener`` 可以注入，测试用假响应替换真实 HTTP 请求；
    默认走 ``urllib.request.urlopen``。
    """

    type = "webhook"

    def __init__(
        self,
        url: str,
        name: str = "webhook",
        timeout: float = 8.0,
        headers: dict[str, str] | None = None,
        opener: Any = None,
    ) -> None:
        super().__init__()
        self.url = str(url or "").strip()
        self.name = str(name or "webhook")
        self.timeout = max(0.5, float(timeout or 8.0))
        self.headers = {str(key): str(value) for key, value in (headers or {}).items()}
        self._opener = opener or urllib.request.urlopen

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "type": self.type, "target": _mask_url(self.url)}

    def send(self, alert: Alert) -> bool:
        self.last_error = ""
        if not self.url:
            self.last_error = "webhook 地址为空"
            return False
        try:
            body = json.dumps(alert.to_dict(), ensure_ascii=False).encode("utf-8")
        except Exception as exc:
            self.last_error = f"序列化告警失败：{exc}"
            return False
        try:
            request = urllib.request.Request(self.url, data=body, method="POST")
            request.add_header("Content-Type", "application/json")
            request.add_header("User-Agent", _USER_AGENT)
            for key, value in self.headers.items():
                request.add_header(key, value)
        except Exception as exc:
            self.last_error = f"构造请求失败：{exc}"
            return False

        try:
            response = self._opener(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            self.last_error = f"HTTP {getattr(exc, 'code', '?')}"
            return False
        except Exception as exc:
            # 超时、DNS 失败、连接被拒……一律记成失败，不往上抛
            self.last_error = f"投递失败：{exc}"
            return False

        status = 0
        payload = b""
        try:
            status = int(getattr(response, "status", 0) or 0)
        except Exception:
            status = 0
        try:
            payload = response.read() or b""
        except Exception:
            payload = b""
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

        if not status:
            self.last_error = "响应缺少状态码"
            return False
        if not 200 <= status < 300:
            snippet = ""
            try:
                snippet = payload.decode("utf-8", "replace")[:120].strip()
            except Exception:
                snippet = ""
            self.last_error = f"HTTP {status}" + (f"：{snippet}" if snippet else "")
            return False
        return True


class FileChannel(AlertChannel):
    """本地文件渠道：每条告警追加一行 JSON（JSONL）。

    JSONL 适合长时间追加写入，也方便用 ``jq`` 之类的工具事后审计。
    """

    type = "file"

    def __init__(self, path: Path | str, name: str = "file") -> None:
        super().__init__()
        self.path = Path(path)
        self.name = str(name or "file")

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "type": self.type, "target": str(self.path)}

    def send(self, alert: Alert) -> bool:
        self.last_error = ""
        try:
            line = json.dumps(alert.to_dict(), ensure_ascii=False)
        except Exception as exc:
            self.last_error = f"序列化告警失败：{exc}"
            return False
        try:
            parent = self.path.parent
            if str(parent) and not parent.exists():
                parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except Exception as exc:
            self.last_error = f"写入文件失败：{exc}"
            return False
        return True


class ConsoleChannel(AlertChannel):
    """终端渠道。

    **只写 stderr**：stdout 专供 MCP 协议输出，写进去会破坏 JSON-RPC 帧。
    ``stream`` 可以注入（测试用 ``io.StringIO``）。
    """

    type = "console"

    def __init__(self, name: str = "console", stream: Any = None) -> None:
        super().__init__()
        self.name = str(name or "console")
        self._stream = stream

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "type": self.type, "target": "stderr"}

    def send(self, alert: Alert) -> bool:
        self.last_error = ""
        # stream 允许为空：延迟到发送时再取 sys.stderr，方便测试重定向
        stream = self._stream if self._stream is not None else sys.stderr
        label = LEVEL_LABELS.get(alert.level, alert.level)
        text = f"[告警][{label}][{alert.kind}] {alert.title}"
        if alert.ip:
            text += f" | IP={alert.ip}"
        if alert.target:
            text += f" | 目标={alert.target}"
        if alert.detail:
            text += f" | {alert.detail}"
        try:
            stream.write(text + "\n")
            flush = getattr(stream, "flush", None)
            if callable(flush):
                flush()
        except Exception as exc:
            self.last_error = f"写入终端失败：{exc}"
            return False
        return True


class AlertCenter:
    """告警中心：去重 → 入队 → 后台投递 → 记录历史。

    线程模型：

    - 调用方（抓包线程）只调用 :meth:`notify`，它做一次 ``put_nowait`` 就返回；
    - 后台 worker 线程逐条取出告警，依次投递给所有渠道；
    - 共享状态由 ``RLock`` 保护。
    """

    def __init__(
        self,
        channels: list[AlertChannel] | None = None,
        dedup_seconds: float = 60.0,
        max_history: int = 500,
    ) -> None:
        self._lock = threading.RLock()
        self._channels: list[AlertChannel] = list(channels or [])
        self._dedup_seconds = max(0.0, float(dedup_seconds))
        self._max_history = max(1, int(max_history))
        self._enabled = True
        self._rules: dict[str, bool] = dict(DEFAULT_RULES)
        self._queue: queue.Queue = queue.Queue(maxsize=QUEUE_MAXSIZE)
        self._stop = threading.Event()
        self._closed = False
        self._thread: threading.Thread | None = None
        self._inflight = 0
        self._history: list[dict[str, Any]] = []
        self._index: dict[str, dict[str, Any]] = {}
        self._dedup: dict[str, dict[str, Any]] = {}
        self._counters = {"sent": 0, "failed": 0, "deduped": 0, "dropped": 0}
        self._start_worker()

    # -- 生命周期 -----------------------------------------------------------
    def _start_worker(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._worker_loop, name="alert-center", daemon=True
            )
            self._thread.start()

    @property
    def worker_alive(self) -> bool:
        """后台投递线程是否还在运行。"""
        with self._lock:
            thread = self._thread
        return bool(thread is not None and thread.is_alive())

    def shutdown(self) -> None:
        """停止后台线程。join 超时也不阻塞调用方（线程是 daemon）。"""
        with self._lock:
            self._closed = True
            self._stop.set()
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=WORKER_JOIN_TIMEOUT)

    # -- 配置 ---------------------------------------------------------------
    def configure(self, config: dict[str, Any]) -> dict[str, Any]:
        """按配置字典重建告警设置。

        配置形状::

            {
              "enabled": True,
              "dedup_seconds": 60,
              "channels": [
                {"type": "webhook", "name": "钉钉", "url": "https://..."},
                {"type": "file", "name": "本地日志", "path": "logs/alerts.jsonl"},
                {"type": "console", "name": "终端"}
              ],
              "rules": {"guard": True, "visitor": True}
            }

        非法条目会被忽略并写进 ``detail``，**其它条目照常生效**。
        返回 ``{"ok", "channels", "rules", "detail"}``；``ok`` 为 False 表示
        有条目被忽略（合法条目此时已经生效）。
        """
        config = config if isinstance(config, dict) else {}
        problems: list[str] = []
        with self._lock:
            if "enabled" in config:
                self._enabled = bool(config.get("enabled"))
            if "dedup_seconds" in config:
                try:
                    self._dedup_seconds = max(0.0, float(config.get("dedup_seconds")))
                except (TypeError, ValueError):
                    problems.append("dedup_seconds 不是数字，已忽略")
            if "rules" in config:
                self._apply_rules(config.get("rules"))
            if "channels" in config:
                channels, issues = self._build_channels(config.get("channels"))
                self._channels = channels
                problems.extend(issues)
            channels_desc = self._describe_channels()
            rules = dict(self._rules)
            enabled = self._enabled

        detail = f"已应用告警配置：{len(channels_desc)} 个渠道（总开关 {'开' if enabled else '关'}）"
        if problems:
            detail += "；" + "；".join(problems)
        return {
            "ok": not problems,
            "channels": channels_desc,
            "rules": rules,
            "detail": detail,
        }

    def _apply_rules(self, rules: Any) -> None:
        """按字典更新规则开关（部分更新，缺省的种类保持原值）。"""
        if not isinstance(rules, dict):
            return
        for kind, value in rules.items():
            key = str(kind or "").strip().lower()
            if not key:
                continue
            self._rules[key] = bool(value)
        for kind in KINDS:
            self._rules.setdefault(kind, True)

    def _build_channels(self, specs: Any) -> tuple[list[AlertChannel], list[str]]:
        """把配置里的渠道描述变成渠道对象，返回 (渠道列表, 问题列表)。"""
        channels: list[AlertChannel] = []
        problems: list[str] = []
        if not isinstance(specs, (list, tuple)):
            return channels, ["channels 必须是列表，已整体忽略"]
        for index, spec in enumerate(specs):
            if not isinstance(spec, dict):
                problems.append(f"第 {index + 1} 个渠道配置不是字典，已忽略")
                continue
            kind = str(spec.get("type") or "").strip().lower()
            name = str(spec.get("name") or "").strip()
            try:
                if kind == "webhook":
                    url = str(spec.get("url") or "").strip()
                    if not url:
                        problems.append("webhook 渠道缺少 url，已忽略")
                        continue
                    scheme = urlsplit(url).scheme.lower()
                    if scheme not in ("http", "https"):
                        problems.append(f"webhook 地址协议不支持（{scheme or '空'}），已忽略")
                        continue
                    try:
                        timeout = float(spec.get("timeout", 8.0))
                    except (TypeError, ValueError):
                        timeout = 8.0
                    raw_headers = spec.get("headers")
                    headers = raw_headers if isinstance(raw_headers, dict) else {}
                    channels.append(WebhookChannel(
                        url=url, name=name or "webhook", timeout=timeout, headers=headers,
                    ))
                elif kind == "file":
                    path = str(spec.get("path") or "").strip()
                    if not path:
                        problems.append("file 渠道缺少 path，已忽略")
                        continue
                    channels.append(FileChannel(path=path, name=name or "file"))
                elif kind == "console":
                    channels.append(ConsoleChannel(name=name or "console"))
                else:
                    problems.append(
                        f"不支持的渠道类型：{kind or '空'}"
                        "（仅支持 webhook / file / console），已忽略"
                    )
            except Exception as exc:
                problems.append(f"第 {index + 1} 个渠道创建失败：{exc}")
        return channels, problems

    def _describe_channels(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for channel in self._channels:
            try:
                desc = channel.describe()
            except Exception:
                desc = None
            if not isinstance(desc, dict):
                desc = {
                    "name": str(getattr(channel, "name", "channel")),
                    "type": str(getattr(channel, "type", "channel")),
                    "target": "",
                }
            result.append(desc)
        return result

    def channels(self) -> list[dict[str, Any]]:
        """当前所有渠道的描述。"""
        with self._lock:
            return self._describe_channels()

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)

    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def set_rules(self, rules: dict[str, Any]) -> None:
        """按字典更新规则开关（部分更新）。"""
        with self._lock:
            self._apply_rules(rules)

    def should_notify(self, kind: str) -> bool:
        """总开关打开、且该种类的规则为真时才返回 True。"""
        with self._lock:
            if not self._enabled:
                return False
            key = str(kind or "system").strip().lower() or "system"
            return bool(self._rules.get(key, True))

    # -- 通知 ---------------------------------------------------------------
    def notify(
        self,
        level: str,
        kind: str,
        title: str,
        detail: str = "",
        ip: str = "",
        target: str = "",
        source: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """登记一条告警。

        **只入队，不等待投递**，因此调用方（抓包线程）不会被网络阻塞。
        本方法**永不抛异常**：任何意外都被转成 ``ok=False`` 的返回字典。

        返回字典里：

        - ``sent``：是否已受理并进入投递队列；
        - ``deduped``：是否被去重窗口合并（首次为 False）；
        - ``count``：该去重键在窗口内的累计触发次数；
        - ``reason``：未投递时的原因说明。
        """
        try:
            return self._notify(level, kind, title, detail, ip, target, source, meta)
        except Exception as exc:  # 兜底：告警功能绝不能拖垮主流程
            return {
                "ok": False,
                "sent": False,
                "queued": False,
                "deduped": False,
                "count": 0,
                "id": "",
                "reason": f"告警内部错误：{exc}",
                "alert": {},
            }

    def _notify(
        self,
        level: Any,
        kind: Any,
        title: Any,
        detail: Any,
        ip: Any,
        target: Any,
        source: Any,
        meta: Any,
    ) -> dict[str, Any]:
        level_text = str(level or "info").strip().lower()
        if level_text not in LEVELS:
            # 非法级别按 info 处理，不抛异常
            level_text = "info"
        kind_text = str(kind or "system").strip().lower() or "system"
        title_text = str(title or "")
        detail_text = str(detail or "")
        ip_text = str(ip or "")
        target_text = str(target or "")
        source_text = str(source or "")
        meta_dict = dict(meta) if isinstance(meta, dict) else {}

        if not self.should_notify(kind_text):
            return {
                "ok": True,
                "sent": False,
                "queued": False,
                "deduped": False,
                "count": 0,
                "id": "",
                "level": level_text,
                "kind": kind_text,
                "title": title_text,
                "reason": "规则未启用",
                "alert": {},
            }
        if self._closed:
            return {
                "ok": True,
                "sent": False,
                "queued": False,
                "deduped": False,
                "count": 0,
                "id": "",
                "level": level_text,
                "kind": kind_text,
                "title": title_text,
                "reason": "告警中心已关闭",
                "alert": {},
            }

        now = time.time()
        # 去重键：同类 + 同一对象（IP 优先，其次目标地址，最后退回标题）
        dedup_key = f"{kind_text}|{ip_text or target_text or title_text}"

        with self._lock:
            entry = self._dedup.get(dedup_key)
            if entry and (now - float(entry.get("last") or 0.0)) < self._dedup_seconds:
                entry["count"] = int(entry.get("count") or 0) + 1
                entry["last"] = now
                count = int(entry["count"])
                self._counters["deduped"] += 1
                alert_id = str(entry.get("id") or "")
                original = entry.get("alert")
                record = self._index.get(alert_id)
                if record is not None:
                    record["count"] = count
                    record["last_ts"] = now
                return {
                    "ok": True,
                    "sent": False,
                    "queued": False,
                    "deduped": True,
                    "count": count,
                    "id": alert_id,
                    "level": level_text,
                    "kind": kind_text,
                    "title": title_text,
                    "reason": "去重窗口内重复触发，已合并",
                    "alert": original.to_dict() if isinstance(original, Alert) else {},
                }

            count = 1
            alert = Alert(
                id=secrets.token_hex(6),
                ts=now,
                level=level_text,
                kind=kind_text,
                title=title_text,
                detail=detail_text,
                ip=ip_text,
                target=target_text,
                source=source_text,
                meta=meta_dict,
            )
            self._dedup[dedup_key] = {
                "last": now,
                "count": count,
                "id": alert.id,
                "alert": alert,
            }
            self._prune_dedup(now)

            record = {
                "id": alert.id,
                "ts": now,
                "last_ts": now,
                "level": alert.level,
                "kind": alert.kind,
                "title": alert.title,
                "detail": alert.detail,
                "ip": alert.ip,
                "target": alert.target,
                "source": alert.source,
                "meta": dict(alert.meta),
                "count": count,
                "status": "pending",
                "ok": None,
                "delivered_at": 0.0,
                "channels": [],
                "errors": [],
            }
            self._history.insert(0, record)
            self._index[alert.id] = record
            self._trim_history()

            queued = self._enqueue(alert, record)

        return {
            "ok": True,
            "sent": queued,
            "queued": queued,
            "deduped": False,
            "count": count,
            "id": alert.id,
            "level": level_text,
            "kind": kind_text,
            "title": title_text,
            "reason": "" if queued else "告警队列已满，已丢弃",
            "alert": alert.to_dict(),
        }

    def _enqueue(self, alert: Alert, record: dict[str, Any]) -> bool:
        """入队；队列满时丢弃并计数，绝不阻塞调用方。"""
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            record["status"] = "dropped"
            record["ok"] = False
            record["errors"].append({"channel": "queue", "error": "告警队列已满，已丢弃"})
            with self._lock:
                self._counters["dropped"] += 1
            return False
        except Exception as exc:
            record["status"] = "dropped"
            record["ok"] = False
            record["errors"].append({"channel": "queue", "error": f"入队失败：{exc}"})
            return False
        return True

    def _prune_dedup(self, now: float) -> None:
        """定期清掉过期且过多的去重记录，避免长期运行内存膨胀。"""
        if len(self._dedup) < 512:
            return
        cutoff = now - max(self._dedup_seconds * 2.0, 60.0)
        for key in [
            key for key, value in self._dedup.items()
            if float(value.get("last") or 0.0) < cutoff
        ]:
            self._dedup.pop(key, None)

    def _trim_history(self) -> None:
        while len(self._history) > self._max_history:
            old = self._history.pop()
            self._index.pop(str(old.get("id") or ""), None)

    # -- 后台投递 -----------------------------------------------------------
    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                alert = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            with self._lock:
                self._inflight += 1
            try:
                self._deliver(alert)
            except Exception:
                # 单条告警的异常绝不能让投递线程退出
                pass
            finally:
                with self._lock:
                    self._inflight -= 1
                try:
                    self._queue.task_done()
                except Exception:
                    pass

    def _deliver(self, alert: Alert) -> None:
        with self._lock:
            channels = list(self._channels)
            record = self._index.get(alert.id)

        results: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        ok_any = False
        for channel in channels:
            channel_name = str(getattr(channel, "name", "channel"))
            channel_type = str(getattr(channel, "type", "channel"))
            ok = False
            error = ""
            try:
                ok = bool(channel.send(alert))
            except Exception as exc:
                ok = False
                error = f"投递异常：{exc}"
            if not ok and not error:
                error = str(getattr(channel, "last_error", "") or "投递失败")
            results.append({"name": channel_name, "type": channel_type, "ok": ok, "error": error})
            with self._lock:
                if ok:
                    self._counters["sent"] += 1
                else:
                    self._counters["failed"] += 1
            if ok:
                ok_any = True
            else:
                errors.append({"channel": channel_name, "error": error})

        with self._lock:
            if record is not None:
                record["channels"] = results
                record["errors"] = errors
                record["delivered_at"] = time.time()
                record["ok"] = ok_any
                if not channels:
                    record["status"] = "no_channel"
                elif ok_any and not errors:
                    record["status"] = "sent"
                elif ok_any:
                    record["status"] = "partial"
                else:
                    record["status"] = "failed"

    def wait_idle(self, timeout: float = 5.0) -> bool:
        """等待队列里的告警全部投递完毕。

        测试与界面刷新用；返回是否在超时前清空。
        """
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            with self._lock:
                pending = self._queue.qsize() + self._inflight
            if pending <= 0:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)

    # -- 历史与统计 ---------------------------------------------------------
    @staticmethod
    def _copy_record(record: dict[str, Any]) -> dict[str, Any]:
        copied = dict(record)
        copied["meta"] = dict(record.get("meta") or {})
        copied["channels"] = [dict(item) for item in record.get("channels") or []]
        copied["errors"] = [dict(item) for item in record.get("errors") or []]
        return copied

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        """返回最近的告警记录（新的在前）。"""
        with self._lock:
            try:
                count = int(limit)
            except (TypeError, ValueError):
                count = 100
            count = max(0, count)
            return [self._copy_record(item) for item in self._history[:count]]

    def stats(self) -> dict[str, Any]:
        """统计信息。

        ``sent`` / ``failed`` 按**渠道投递次数**统计（一条告警投给两个渠道
        最多贡献 2 次），``deduped`` 是被去重合并掉的触发次数。
        """
        with self._lock:
            return {
                "enabled": self._enabled,
                "queued": self._queue.qsize(),
                "sent": int(self._counters["sent"]),
                "failed": int(self._counters["failed"]),
                "deduped": int(self._counters["deduped"]),
                "channels": self._describe_channels(),
                "history": len(self._history),
                "rules": dict(self._rules),
            }
