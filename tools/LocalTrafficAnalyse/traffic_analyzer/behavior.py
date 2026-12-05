"""把连接流量映射为可读行为。

只依据进程名与已识别的域名后缀做保守判断：HTTPS 无法解密，因此域名命中
与进程命中分开计权，进程单独出现不构成行为结论。
"""

from __future__ import annotations

import datetime
import time
from dataclasses import dataclass, field
from typing import Any, Iterable


@dataclass(frozen=True)
class BehaviorRule:
    """一条行为规则：进程与域名均使用小写、不含 .exe 的形式。"""

    id: str
    label: str
    description: str
    processes: tuple[str, ...] = field(default_factory=tuple)
    domains: tuple[str, ...] = field(default_factory=tuple)
    category: str = ""


BEHAVIOR_RULES: tuple[BehaviorRule, ...] = (
    BehaviorRule(
        id="wps-cloud",
        label="WPS 云文档同步",
        description="WPS Office 或金山文档客户端访问云文档、云盘与 CDN 服务",
        processes=("wps", "et", "wpp", "wpspdf", "kso", "wpscloudsvr"),
        domains=(
            "wps.cn", "wps.com", "kdocs.cn", "kdocsapi.cn",
            "wpscdn.cn", "kingsoft.com", "ksyun.com",
        ),
        category="cloud",
    ),
    BehaviorRule(
        id="huawei-cloud",
        label="华为云访问",
        description="访问华为云 API、控制台或对象存储域名",
        domains=("huaweicloud.com", "myhuaweicloud.com", "huaweicloud.cn"),
        category="cloud",
    ),
    BehaviorRule(
        id="tencent-cloud",
        label="腾讯云访问",
        description="访问腾讯云 API、控制台或对象存储域名",
        domains=("qcloud.com", "myqcloud.com", "tencentcs.com", "tencentcloud.com"),
        category="cloud",
    ),
    BehaviorRule(
        id="windows-update",
        label="Windows 自动更新",
        description="Windows 更新组件连接微软更新与分发服务下载补丁",
        processes=(
            "svchost", "trustedinstaller", "usoclient",
            "mousocoreworker", "backgroundtransferhost",
        ),
        domains=(
            "windowsupdate.com", "update.microsoft.com",
            "delivery.mp.microsoft.com", "windows.com",
        ),
        category="update",
    ),
    BehaviorRule(
        id="onedrive-sync",
        label="OneDrive 同步",
        description="OneDrive 客户端同步个人或企业云盘文件",
        processes=("onedrive",),
        domains=("onedrive.com", "onedrive.live.com", "1drv.com", "1drv.ms", "sharepoint.com"),
        category="cloud",
    ),
    BehaviorRule(
        id="cloud-drive",
        label="云盘同步",
        description="百度网盘、阿里云盘、夸克网盘或 Dropbox 等客户端同步文件",
        processes=("baidunetdisk", "aliyundrive", "quark", "dropbox"),
        domains=(
            "pan.baidu.com", "baidupcs.com", "aliyundrive.com",
            "alipan.com", "quark.cn", "dropbox.com", "dropboxapi.com",
        ),
        category="file",
    ),
    BehaviorRule(
        id="google-drive",
        label="Google Drive",
        description="Google Drive 客户端或网页访问云端文件",
        processes=("googledrive", "googledrivefs"),
        domains=("drive.google.com", "docs.google.com"),
        category="file",
    ),
    BehaviorRule(
        id="system-update",
        label="应用商店/组件更新",
        description="应用安装器或商店通过微软更新服务分发组件",
        processes=("winget", "microsoftstore", "appinstaller"),
        domains=(
            "update.microsoft.com", "delivery.mp.microsoft.com", "windowsupdate.com",
        ),
        category="update",
    ),
)

_ACTIVE_WINDOW = 60.0
_RECENT_WINDOW = 600.0
_PROCESS_LIMIT = 8
_DOMAIN_LIMIT = 8
_FLOW_ID_LIMIT = 200


def _normalize_domain(value: Any) -> str:
    try:
        text = str(value or "").strip().lower()
    except Exception:
        return ""
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    text = text.rstrip(".")
    if ":" in text and text.rsplit(":", 1)[1].isdigit():
        text = text.rsplit(":", 1)[0]
    if not text or " " in text or "@" in text:
        return ""
    return text


def _normalize_process(value: Any) -> str:
    try:
        text = str(value or "").strip().lower().replace("\\", "/")
    except Exception:
        return ""
    text = text.rsplit("/", 1)[-1]
    if text.endswith(".exe"):
        text = text[:-4]
    return text


def _domain_matches(domain: str, suffix: str) -> bool:
    return domain == suffix or domain.endswith("." + suffix)


def _flow_domains(flow: dict[str, Any]) -> set[str]:
    domains: set[str] = set()

    raw = flow.get("domains")
    if isinstance(raw, (list, tuple, set, frozenset)):
        for item in raw:
            text = _normalize_domain(item)
            if text:
                domains.add(text)
    elif raw:
        text = _normalize_domain(raw)
        if text:
            domains.add(text)

    for key in ("server_domain", "client_domain"):
        text = _normalize_domain(flow.get(key))
        if text:
            domains.add(text)

    for key in ("server", "client"):
        nested = flow.get(key)
        if isinstance(nested, dict):
            text = _normalize_domain(nested.get("domain"))
            if text:
                domains.add(text)
    return domains


def _flow_processes(flow: dict[str, Any]) -> set[str]:
    processes: set[str] = set()
    for key in ("process_key", "process"):
        text = _normalize_process(flow.get(key))
        if text:
            processes.add(text)
    return processes


def _timestamp(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except (TypeError, ValueError, OverflowError):
            return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S").timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _flow_times(flow: dict[str, Any]) -> tuple[float | None, float | None]:
    first = _timestamp(flow.get("first_ts"))
    last = _timestamp(flow.get("last_ts"))
    if first is None:
        first = _timestamp(flow.get("first_time"))
    if last is None:
        last = _timestamp(flow.get("last_time"))
    return first, last


def _as_int(value: Any) -> int:
    try:
        number = int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0
    return number if number > 0 else 0


def _status_for(last_ts: float | None, now: float) -> str:
    if last_ts is None:
        return "idle"
    age = now - last_ts
    if age <= _ACTIVE_WINDOW:
        return "active"
    if age <= _RECENT_WINDOW:
        return "recent"
    return "seen"


def _pick_rule(
    processes: set[str], domains: set[str]
) -> tuple[BehaviorRule, list[str], str] | None:
    """返回 (规则, 命中域名, 命中方式)。高置信度优先，其次最长域名后缀。"""
    high: list[tuple[int, BehaviorRule, list[str]]] = []
    medium: list[tuple[int, int, BehaviorRule, list[str]]] = []
    for index, rule in enumerate(BEHAVIOR_RULES):
        if not rule.domains:
            continue
        matched = [
            domain for domain in domains
            if any(_domain_matches(domain, suffix) for suffix in rule.domains)
        ]
        if not matched:
            continue
        if processes.intersection(rule.processes):
            high.append((index, rule, matched))
        else:
            longest = max(len(domain) for domain in matched)
            medium.append((longest, index, rule, matched))
    if high:
        _, rule, matched = min(high, key=lambda item: item[0])
        return rule, matched, "process+domain"
    if medium:
        _, _, rule, matched = min(medium, key=lambda item: (-item[0], item[1]))
        return rule, matched, "domain"
    return None


def _empty_result(rule: BehaviorRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "label": rule.label,
        "description": rule.description,
        "category": rule.category,
        "status": "idle",
        "confidence": "",
        "flows": 0,
        "packets": 0,
        "bytes": 0,
        "processes": [],
        "domains": [],
        "first_ts": 0.0,
        "last_ts": 0.0,
        "flow_ids": [],
        "matched_by": "",
    }


def analyze_behaviors(
    flows: Iterable[dict[str, Any]] | None, now: float | None = None
) -> list[dict[str, Any]]:
    """按规则汇总行为；始终返回全部规则（未命中为 idle），不抛异常。"""
    if now is None:
        now = time.time()
    try:
        now = float(now)
    except (TypeError, ValueError, OverflowError):
        now = time.time()

    aggregates: dict[str, dict[str, Any]] = {}
    processes: dict[str, set[str]] = {}
    domains: dict[str, set[str]] = {}
    flow_ids: dict[str, set[int]] = {}

    for flow in flows or ():
        if not isinstance(flow, dict):
            continue
        try:
            flow_processes = _flow_processes(flow)
            flow_domains = _flow_domains(flow)
            if not flow_domains:
                continue
            picked = _pick_rule(flow_processes, flow_domains)
            if picked is None:
                continue
            rule, matched_domains, matched_by = picked

            item = aggregates.get(rule.id)
            if item is None:
                item = aggregates[rule.id] = {
                    "flows": 0,
                    "packets": 0,
                    "bytes": 0,
                    "first_ts": None,
                    "last_ts": None,
                }
                processes[rule.id] = set()
                domains[rule.id] = set()
                flow_ids[rule.id] = set()

            item["flows"] += 1
            item["packets"] += _as_int(flow.get("packets"))
            item["bytes"] += _as_int(flow.get("bytes"))
            first, last = _flow_times(flow)
            if first is not None:
                item["first_ts"] = first if item["first_ts"] is None else min(item["first_ts"], first)
            if last is not None:
                item["last_ts"] = last if item["last_ts"] is None else max(item["last_ts"], last)

            processes[rule.id].update(flow_processes.intersection(rule.processes))
            domains[rule.id].update(matched_domains)
            flow_id = _as_int(flow.get("id"))
            if flow_id:
                flow_ids[rule.id].add(flow_id)
            if matched_by == "process+domain":
                item["matched_by"] = matched_by
            elif not item.get("matched_by"):
                item["matched_by"] = matched_by
        except Exception:
            # 单条连接字段异常不应影响整体分析。
            continue

    results: list[dict[str, Any]] = []
    for rule in BEHAVIOR_RULES:
        result = _empty_result(rule)
        item = aggregates.get(rule.id)
        if item is None:
            results.append(result)
            continue
        last_ts = item["last_ts"]
        result.update({
            "status": "seen" if last_ts is None else _status_for(last_ts, now),
            "confidence": "high" if item["matched_by"] == "process+domain" else "medium",
            "flows": item["flows"],
            "packets": item["packets"],
            "bytes": item["bytes"],
            "processes": sorted(processes[rule.id])[:_PROCESS_LIMIT],
            "domains": sorted(domains[rule.id])[:_DOMAIN_LIMIT],
            "first_ts": round(item["first_ts"], 3) if item["first_ts"] is not None else 0.0,
            "last_ts": round(last_ts, 3) if last_ts is not None else 0.0,
            "flow_ids": sorted(flow_ids[rule.id])[:_FLOW_ID_LIMIT],
            "matched_by": item.get("matched_by") or "domain",
        })
        results.append(result)
    return results
