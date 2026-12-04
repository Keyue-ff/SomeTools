"""本地 HTTP 服务：扫描 / 搜索 / 禁用 / 恢复 API + 单页界面。

一条硬规矩：**只允许动本次扫描结果里出现过的启动项，而且必须能还原**。

禁用接口要带 scanId——扫描到用户点「禁用」之间隔了几秒到几分钟，
原来的启动项可能已经被程序自己写回去了，或者值已经变了。
所以 scanId 对不上就整批拒绝；scanId 对上了，每一条都在服务器自己记着的
扫描结果里核对，对不上的**跳过那一个**，其余照做。

搜索接口（/api/search）只在**已扫到的结果里**过滤，不重新扫——
搜索是「看已经扫到的东西」，不是「再扫一遍」。

「原值是什么」记不清的条目在扫描时就被标成 canDisable=false，界面上不给勾选，
接口这边再挡一道——两道都不让它过。

鉴权与静态服务在 `_kit.py`（由 _meta/kit.py 分发），这里只管路由和业务。
"""

from __future__ import annotations

import os
import platform
import secrets
import socket
import threading
import time
import uuid
from pathlib import Path

from ._kit import BaseHandler, create_server as _create_server
from . import audit, search

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
VERSION = "1.0"

MAX_TARGETS = 200


def _first(value) -> str:
    """query 里的参数值：可能是 list（parse_qs 的形状），也可能就是字符串。"""
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else ""
    return str(value or "")


class AuditApp:
    def __init__(self, port: int = 8970, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.started = time.time()
        self.server = None
        self.lock = threading.RLock()
        # 最近一次扫描的结果。禁用 / 恢复只认这里面的条目。
        self.result: dict = {}
        self.scan_id = ""

    def status(self) -> dict:
        with self.lock:
            result = dict(self.result or {})
            scan_id = self.scan_id
        return {
            "name": "StartupAudit 启动项审计",
            "version": VERSION,
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "home": os.environ.get("USERPROFILE") or "",
            "scannedAt": result.get("scannedAt") or 0,
            "total": result.get("total") or 0,
            "counts": result.get("counts") or {},
            "scanId": scan_id,
            "ledger": str(audit.LEDGER_PATH),
        }

    def do_scan(self) -> dict:
        result = audit.scan()
        with self.lock:
            self.scan_id = uuid.uuid4().hex
            self.result = result
        result["scanId"] = self.scan_id
        return result

    def lookup(self, item_id: str) -> dict | None:
        """本次扫描里有没有这条。"""
        with self.lock:
            for item in (self.result or {}).get("items") or []:
                if str(item.get("id") or "") == item_id:
                    return item
        return None

    def search(self, query: dict) -> dict:
        """在**已扫到的结果里**过滤——搜索不重新扫。

        扫一次要好几秒，每敲一个字就重扫一次既慢，又可能扫出和上一次
        不一样的结果。所以这里只拿最近一次扫描的结果来筛。

        来源筛选和「只看已启用」也一并在这儿算：三个条件叠在一起，
        界面上的条数跟这里返回的 shown 一致。
        """
        with self.lock:
            result = dict(self.result or {})

        items = result.get("items") or []
        total = result.get("total") or len(items)
        scanned = bool(result)

        text = _first(query.get("q"))
        source = _first(query.get("source")) or search.ALL
        enabled_only = _first(query.get("enabledOnly")).casefold() in ("1", "true", "yes", "on")

        matched = search.filter_items(items, text, source, enabled_only)
        return {
            "query": text,
            "keywords": search.keywords(text),
            "source": source,
            "enabledOnly": enabled_only,
            "scanned": scanned,
            "total": total,
            "shown": len(matched),
            "items": matched,
            "message": search.empty_message(text, source, enabled_only, total, scanned),
            "hint": search.HINT,
        }


class Handler(BaseHandler):
    server_version = "StartupAudit/" + VERSION

    # -- GET ----------------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())
        elif path == "/api/scan":
            # 结果和它的 scanId 必须一起读——分两次读会拿到「A 的结果 + B 的 id」，
            # 拿这个组合去禁用会认错人
            with self.app.lock:
                result = dict(self.app.result or {})
                scan_id = self.app.scan_id
            if result:
                result["scanId"] = scan_id
            self._ok(result)
        elif path == "/api/search":
            # 搜索只过滤已扫到的结果，不会重新扫
            self._ok(self.app.search(query))
        else:
            self._fail("未找到该接口", 404)

    # -- POST ---------------------------------------------------------
    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/scan":
            try:
                self._ok(self.app.do_scan())
            except Exception as exc:
                self._fail(f"扫描失败：{exc}")
        elif path == "/api/disable":
            self._do_disable(payload)
        elif path == "/api/restore":
            self._do_restore(payload)
        elif path == "/api/reveal":
            self._do_reveal(payload)
        elif path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()
        else:
            self._fail("未找到该接口", 404)

    # -- 禁用 ---------------------------------------------------------
    def _do_disable(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("必须带上明确确认（confirm=true）才会禁用")
            return
        if not self._scan_id_ok(payload):
            return

        ids = payload.get("ids")
        if not isinstance(ids, list) or not ids:
            self._fail("没有选择任何启动项")
            return
        if len(ids) > MAX_TARGETS:
            self._fail(f"一次最多处理 {MAX_TARGETS} 个启动项")
            return

        ledger = audit.load_ledger()
        results = []
        disabled = 0
        for raw in ids:
            item_id = str(raw or "")
            item = self.app.lookup(item_id)
            if item is None:
                results.append({"ok": False, "id": item_id, "message": "不在本次扫描结果里，跳过"})
                continue
            if not item.get("canDisable"):
                results.append({"ok": False, "id": item_id,
                                "message": item.get("note") or "这条不能禁用，跳过"})
                continue

            outcome = audit.disable_one(item)
            results.append(outcome)
            if not outcome.get("ok"):
                continue
            # 只有真的改成功了才记账：账上不能有一笔没发生的改动
            ledger["items"][item_id] = {
                "id": item_id,
                "source": item["source"],
                "name": item["name"],
                "command": item["command"],
                "trigger": item["trigger"],
                "scope": item["scope"],
                "location": item.get("location", ""),
                "detail": item.get("detail", ""),
                "disabledAt": time.time(),
                "action": outcome.get("action") or item.get("action") or {},
            }
            audit.save_ledger(ledger)
            disabled += 1

        self._ok({"disabled": disabled, "total": len(results), "results": results})

    # -- 恢复 ---------------------------------------------------------
    def _do_restore(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("必须带上明确确认（confirm=true）才会恢复")
            return
        if not self._scan_id_ok(payload):
            return

        ids = payload.get("ids")
        if not isinstance(ids, list) or not ids:
            self._fail("没有选择任何启动项")
            return
        if len(ids) > MAX_TARGETS:
            self._fail(f"一次最多处理 {MAX_TARGETS} 个启动项")
            return

        ledger = audit.load_ledger()
        results = []
        restored = 0
        for raw in ids:
            item_id = str(raw or "")
            item = self.app.lookup(item_id)
            if item is None:
                results.append({"ok": False, "id": item_id, "message": "不在本次扫描结果里，跳过"})
                continue
            record = ledger["items"].get(item_id)
            if not record:
                results.append({"ok": False, "id": item_id,
                                "message": "账本里没有这条的备份记录，不是本工具禁用的，跳过"})
                continue

            outcome = audit.restore_one(item, record)
            results.append(outcome)
            if outcome.get("ok"):
                ledger["items"].pop(item_id, None)
                audit.save_ledger(ledger)
                restored += 1

        self._ok({"restored": restored, "total": len(results), "results": results})

    # -- 杂项 ---------------------------------------------------------
    def _scan_id_ok(self, payload: dict) -> bool:
        scan_id = str(payload.get("scanId") or "")
        if not scan_id or scan_id != self.app.scan_id:
            self._fail("扫描结果已经变了，请重新扫描再确认")
            return False
        return True

    def _do_reveal(self, payload: dict) -> None:
        target = str(payload.get("path") or "")
        if not target or not os.path.exists(target):
            self._fail("路径不存在")
            return
        try:
            if os.path.isdir(target):
                os.startfile(target)  # noqa: S606
            else:
                os.startfile(os.path.dirname(target))  # noqa: S606
            self._ok({"path": target})
        except Exception as exc:
            self._fail(f"打开失败：{exc}")


def create_server(app: AuditApp, host: str, port: int, retries: int = 8):
    return _create_server(app, host, port, Handler, WEB_DIR, retries=retries)
