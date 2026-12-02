"""IP 归属查询：RDAP + PTR + ipapi.is。

这是**唯一会主动出网**的模块，也是整个反查链路里唯一有外部依赖的部分。
它的设计目标是"可控"：

- 默认不查。只有显式触发（手动反查）或打开了自动反查才会出网。
- 每个 provider 独立失败，互不影响；RDAP 挂了不影响 ipapi.is。
- 有磁盘缓存与日配额，重复查询不会重复消耗额度。
- **429 绝不重试**——ipapi.is 官方说明重试会被防火墙封 24 小时。
- key 只从本地文件或环境变量读取，**永远不会出现在任何 API 响应里**。

数据源与各自能给的东西
----------------------
RDAP（``https://rdap.org/ip/<ip>``）
    免费、无需 key、标准协议。给出注册组织、国家、网段、分配日期，
    以及**滥用投诉邮箱/电话**——这是唯一能给出"可执行举报落点"的数据源。
PTR 反查
    很多 VPS 的 PTR 会直接暴露供应商与客户名，例如
    ``vps-12345.provider-host.com``。免费，但可能超时或没有记录。
ipapi.is（``https://api.ipapi.is``）
    免费账号 1000 次/天。给出**是否机房 / VPN / 代理 / Tor / 滥用源**以及
    滥用评分和联系方式。**检测标志必须带 key**，匿名档只有归属与地理。
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .config import BASE_DIR, CACHE_DIR, CONFIG_DIR

#: 项目内的缓存与密钥目录（统一在 config.py 里定义，这里只做兼容导出）
__all__ = ["BASE_DIR", "CACHE_DIR", "CONFIG_DIR"]

#: ipapi.is 匿名档每天每 IP 的限额
ANONYMOUS_DAILY_LIMIT = 30
#: ipapi.is 免费账号每天的限额
KEY_DAILY_LIMIT = 1000
#: 缓存有效期（秒）——注册信息与地理都很稳定
CACHE_TTL = 24 * 3600
#: 配额告警阈值
QUOTA_WARN_THRESHOLD = 50

IPAPI_ENDPOINT = "https://api.ipapi.is"
RDAP_ENDPOINT = "https://rdap.org/ip/{ip}"

_USER_AGENT = "LocalTrafficAnalyse/1.8 (+local desktop tool)"


class AttributionError(Exception):
    """归属查询失败。"""


def _utc_date() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def is_public_ip(value: Any) -> bool:
    text = str(value or "").split("%", 1)[0].strip()
    if not text:
        return False
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if (address.is_private or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_unspecified):
        return False
    return True


def _read_key_file() -> str:
    """从本地文件读取 ipapi.is key（也可用环境变量 LTA_IPAPI_KEY）。"""
    env = os.environ.get("LTA_IPAPI_KEY", "").strip()
    if env:
        return env
    try:
        path = CONFIG_DIR / "ipapi.key"
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    return ""


def _write_key_file(key: str) -> bool:
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        path = CONFIG_DIR / "ipapi.key"
        path.write_text(str(key).strip() + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


class AttributionResolver:
    """把多个 provider 的结果合并成一份归属档案。"""

    def __init__(
        self,
        api_key: str = "",
        cache_dir: Path | None = None,
        timeout: float = 8.0,
        min_interval: float = 0.35,
        daily_limit: int = KEY_DAILY_LIMIT,
        auto_lookup: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._api_key = (api_key or "").strip()
        self._cache_dir = Path(cache_dir) if cache_dir else CACHE_DIR
        self._timeout = max(2.0, float(timeout))
        self._min_interval = max(0.0, float(min_interval))
        self._daily_limit = max(1, int(daily_limit))
        self._auto_lookup = bool(auto_lookup)
        self._cache: dict[str, dict[str, Any]] = {}
        self._last_call: dict[str, float] = {}
        self._quota: dict[str, Any] = {"date": _utc_date(), "used": 0}
        self._exhausted: dict[str, str] = {}
        self._load_cache()
        self._load_quota()

    # -- 配置 ---------------------------------------------------------------
    @property
    def auto_lookup(self) -> bool:
        with self._lock:
            return self._auto_lookup

    def set_auto_lookup(self, enabled: bool) -> None:
        with self._lock:
            self._auto_lookup = bool(enabled)

    def key_configured(self) -> bool:
        with self._lock:
            return bool(self._api_key)

    def set_key(self, key: str) -> bool:
        """设置 ipapi.is key。返回是否成功写入本地文件。"""
        value = str(key or "").strip()
        with self._lock:
            self._api_key = value
        if not value:
            try:
                path = CONFIG_DIR / "ipapi.key"
                if path.is_file():
                    path.unlink()
                    return True
            except OSError:
                return False
            return True
        return _write_key_file(value)

    # -- 磁盘缓存 -----------------------------------------------------------
    def _cache_path(self) -> Path:
        return self._cache_dir / "attribution.json"

    def _load_cache(self) -> None:
        path = self._cache_path()
        try:
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._cache = {
                        str(key): value for key, value in data.items()
                        if isinstance(value, dict)
                    }
        except (OSError, json.JSONDecodeError, ValueError):
            self._cache = {}

    def _save_cache(self) -> None:
        try:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                key: value for key, value in self._cache.items()
                if float(value.get("ts") or 0) > time.time() - CACHE_TTL
            }
            self._cache = payload
            self._cache_path().write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8"
            )
        except OSError:
            pass

    def _load_quota(self) -> None:
        path = self._cache_dir / "quota.json"
        try:
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("date") == _utc_date():
                    self._quota = {"date": data["date"], "used": int(data.get("used") or 0)}
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass

    def _save_quota(self) -> None:
        try:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            (self._cache_dir / "quota.json").write_text(
                json.dumps(self._quota), encoding="utf-8"
            )
        except OSError:
            pass

    # -- 限流 ---------------------------------------------------------------
    def _throttle(self, provider: str, interval: float) -> None:
        gap = max(interval, self._min_interval)
        with self._lock:
            last = self._last_call.get(provider, 0.0)
            wait = gap - (time.monotonic() - last)
            if wait > 0:
                time.sleep(wait)
            self._last_call[provider] = time.monotonic()

    def _http(
        self,
        url: str,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        request = urllib.request.Request(url, data=data, method="POST" if data else "GET")
        request.add_header("User-Agent", _USER_AGENT)
        request.add_header("Accept", "application/json")
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                return int(response.status), response.read()
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read()
            except Exception:
                body = b""
            return int(exc.code), body
        except Exception as exc:
            return 0, str(exc).encode("utf-8", "replace")

    # -- provider：ipapi.is -------------------------------------------------
    def _query_ipapi(self, ip: str) -> tuple[dict[str, Any], str]:
        """返回 (数据, 错误)。错误非空表示该 provider 不可用。"""
        with self._lock:
            key = self._api_key
            exhausted = self._exhausted.get("ipapi.is")
        if exhausted and exhausted >= _utc_date():
            return {}, "今日额度已用尽，已停止请求"
        limit = self._daily_limit if key else ANONYMOUS_DAILY_LIMIT
        with self._lock:
            used = int(self._quota.get("used") or 0)
        if used >= limit:
            with self._lock:
                self._exhausted["ipapi.is"] = _utc_date()
            return {}, f"今日额度已用尽（{used}/{limit}）"

        self._throttle("ipapi.is", 0.35)
        if key:
            # key 走请求体，避免出现在 URL 与访问日志里
            body = json.dumps({"q": ip, "key": key}).encode("utf-8")
            status, payload = self._http(
                IPAPI_ENDPOINT, data=body,
                headers={"Content-Type": "application/json"},
            )
        else:
            status, payload = self._http(f"{IPAPI_ENDPOINT}/?q={ip}")

        with self._lock:
            self._quota["used"] = int(self._quota.get("used") or 0) + 1
            self._quota["date"] = _utc_date()
            self._save_quota()

        if status == 429:
            with self._lock:
                self._exhausted["ipapi.is"] = _utc_date()
            return {}, "429 触发限额，已停止今日请求"
        if status != 200:
            return {}, f"HTTP {status}"
        try:
            data = json.loads(payload.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return {}, "响应不是合法 JSON"
        if not isinstance(data, dict):
            return {}, "响应格式异常"
        if data.get("message") and not data.get("ip"):
            return {}, str(data.get("message"))[:120]
        return data, ""

    # -- provider：RDAP -----------------------------------------------------
    def _query_rdap(self, ip: str) -> tuple[dict[str, Any], str]:
        self._throttle("rdap", 1.0)
        status, payload = self._http(RDAP_ENDPOINT.format(ip=ip))
        if status != 200:
            return {}, f"HTTP {status}"
        try:
            data = json.loads(payload.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return {}, "响应不是合法 JSON"
        if not isinstance(data, dict):
            return {}, "响应格式异常"
        return data, ""

    # -- provider：PTR ------------------------------------------------------
    def _query_ptr(self, ip: str) -> tuple[str, str]:
        """反向 DNS 查询，2 秒超时（独立线程，不改全局 socket 超时）。"""
        self._throttle("ptr", 0.2)
        result: list[str] = []

        def worker() -> None:
            try:
                result.append(socket.gethostbyaddr(ip)[0])
            except Exception:
                pass

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        thread.join(timeout=2.0)
        if not result:
            return "", ""
        return result[0], ""

    # -- 合并 ---------------------------------------------------------------
    @staticmethod
    def _vcard_value(entity: dict[str, Any], key: str) -> str:
        """从 RDAP 实体的 vcard 里取一个字段。"""
        vcards = entity.get("vcardArray")
        if not isinstance(vcards, list) or len(vcards) < 2:
            return ""
        for entry in vcards[1] if isinstance(vcards[1], list) else []:
            if not isinstance(entry, list) or len(entry) < 4:
                continue
            name = str(entry[0]).lower()
            if name != key:
                continue
            value = entry[3]
            if isinstance(value, list):
                return str(value[0]) if value else ""
            return str(value)
        return ""

    @staticmethod
    def _rdap_abuse(data: dict[str, Any]) -> tuple[str, str, str, str]:
        """从 RDAP 响应里提取 (滥用邮箱, 滥用电话, 注册组织, 网段)。"""
        abuse_email = ""
        abuse_phone = ""
        org = ""
        for entity in data.get("entities") or []:
            if not isinstance(entity, dict):
                continue
            roles = [str(role).lower() for role in (entity.get("roles") or [])]
            vcard_org = AttributionResolver._vcard_value(entity, "org")
            if "abuse" in roles:
                email = AttributionResolver._vcard_value(entity, "email")
                phone = AttributionResolver._vcard_value(entity, "tel")
                if email and not abuse_email:
                    abuse_email = email
                if phone and not abuse_phone:
                    abuse_phone = phone
                if vcard_org and not org:
                    org = vcard_org
            elif "registrant" in roles and vcard_org and not org:
                org = vcard_org
        if not org:
            org = str(data.get("name") or "")
        start = str(data.get("startAddress") or "")
        end = str(data.get("endAddress") or "")
        network = ""
        if start and end:
            network = f"{start} - {end}"
        return abuse_email, abuse_phone, org, network

    @staticmethod
    def _rdap_allocated(data: dict[str, Any]) -> str:
        for event in data.get("events") or []:
            if isinstance(event, dict) and str(event.get("eventAction")) == "registration":
                return str(event.get("eventDate") or "")[:10]
        return ""

    def _merge(
        self,
        ip: str,
        ipapi: dict[str, Any],
        rdap: dict[str, Any],
        ptr: str,
        errors: dict[str, str],
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ip": ip,
            "queried_at": time.time(),
            "sources": [],
            "provider_errors": errors,
        }

        if ipapi:
            result["sources"].append("ipapi.is")
            result["country"] = str(ipapi.get("country") or "")
            result["region"] = str(ipapi.get("region") or "")
            result["city"] = str(ipapi.get("city") or "")
            result["timezone"] = str(ipapi.get("timezone") or "")
            result["lat"] = ipapi.get("lat")
            result["lon"] = ipapi.get("lon")
            asn = ipapi.get("asn")
            if isinstance(asn, dict):
                result["asn"] = str(asn.get("asn") or "")
                result["asn_descr"] = str(asn.get("descr") or "")
            else:
                result["asn"] = str(asn or "")
            company = ipapi.get("company")
            if isinstance(company, dict):
                result["org"] = str(company.get("name") or "")
                result["company_type"] = str(company.get("type") or "")
                result["company_domain"] = str(company.get("domain") or "")
                result["company_network"] = str(company.get("network") or "")
                result["allocated"] = str(company.get("allocated") or "")
            else:
                result["org"] = str(company or "")
            datacenter = ipapi.get("datacenter")
            if isinstance(datacenter, dict):
                result["datacenter"] = str(datacenter.get("datacenter") or "")
                result["datacenter_domain"] = str(datacenter.get("domain") or "")
            else:
                result["datacenter"] = ""
            abuse = ipapi.get("abuse")
            if isinstance(abuse, dict):
                result["abuse_email"] = str(abuse.get("email") or "")
                result["abuse_phone"] = str(abuse.get("phone") or "")
                result["abuse_name"] = str(abuse.get("name") or "")
                result["abuse_address"] = str(abuse.get("address") or "")
            # 检测标志：无 key 时这些字段根本不存在
            for flag in ("is_datacenter", "is_vpn", "is_proxy", "is_tor",
                         "is_abuser", "is_mobile", "is_anycast", "is_crawler"):
                if flag in ipapi:
                    result[flag] = bool(ipapi.get(flag))
            if "abuser_score" in ipapi:
                try:
                    result["abuser_score"] = float(ipapi.get("abuser_score"))
                except (TypeError, ValueError):
                    pass
            if not result.get("ptr") and ipapi.get("hostname"):
                result["ptr"] = str(ipapi.get("hostname"))

        if rdap:
            result["sources"].append("rdap")
            email, phone, org, network = self._rdap_abuse(rdap)
            result["abuse_email"] = result.get("abuse_email") or email
            result["abuse_phone"] = result.get("abuse_phone") or phone
            result["org"] = result.get("org") or org
            result["network"] = result.get("network") or network
            allocated = self._rdap_allocated(rdap)
            if allocated:
                result["allocated"] = result.get("allocated") or allocated
            result["registry"] = str(rdap.get("port43") or "")
            remarks = rdap.get("remarks") or []
            if remarks and isinstance(remarks[0], dict):
                result["rdap_type"] = str(rdap.get("type") or "")
        if ptr:
            result["sources"].append("ptr")
            result["ptr"] = ptr

        result.setdefault("is_datacenter", False)
        result.setdefault("is_vpn", False)
        result.setdefault("is_proxy", False)
        result.setdefault("is_tor", False)
        result.setdefault("is_abuser", False)
        # 没有 key 时 ipapi.is 不返回检测标志，必须明确告知调用方
        result["detection_available"] = "is_datacenter" in ipapi
        if ipapi and "is_datacenter" not in ipapi:
            result["note"] = (
                "未配置 ipapi.is key，只拿到归属与地理，缺少机房 / VPN / Tor / 滥用判定"
            )
        return result

    # -- 对外接口 -----------------------------------------------------------
    def cached(self, ip: str) -> dict[str, Any] | None:
        key = str(ip or "").strip()
        with self._lock:
            entry = self._cache.get(key)
        if not entry:
            return None
        if time.time() - float(entry.get("ts") or 0) > CACHE_TTL:
            return None
        return entry.get("result")

    def resolve(self, ip: str) -> dict[str, Any]:
        """查询一个 IP 的归属（会出网）。"""
        key = str(ip or "").strip()
        if not is_public_ip(key):
            return {"ip": key, "error": "不是可查询的公网地址"}

        cached = self.cached(key)
        if cached is not None:
            return cached

        errors: dict[str, str] = {}
        ipapi: dict[str, Any] = {}
        rdap: dict[str, Any] = {}
        ptr = ""

        data, error = self._query_ipapi(key)
        if error:
            errors["ipapi.is"] = error
        else:
            ipapi = data

        data, error = self._query_rdap(key)
        if error:
            errors["rdap"] = error
        else:
            rdap = data

        hostname, error = self._query_ptr(key)
        if error:
            errors["ptr"] = error
        else:
            ptr = hostname

        result = self._merge(key, ipapi, rdap, ptr, errors)
        if not result["sources"]:
            result["error"] = "所有归属数据源都不可用"

        with self._lock:
            self._cache[key] = {"ts": time.time(), "result": result}
            self._save_cache()
        return result

    def quota_status(self) -> dict[str, Any]:
        with self._lock:
            key = bool(self._api_key)
            limit = self._daily_limit if key else ANONYMOUS_DAILY_LIMIT
            used = int(self._quota.get("used") or 0)
            exhausted = self._exhausted.get("ipapi.is", "")
        return {
            "date": _utc_date(),
            "used": used,
            "limit": limit,
            "remaining": max(0, limit - used),
            "key_configured": key,
            "exhausted": bool(exhausted and exhausted >= _utc_date()),
            "low": (limit - used) <= QUOTA_WARN_THRESHOLD,
        }

    def status(self) -> dict[str, Any]:
        return {
            "key_configured": self.key_configured(),
            "auto_lookup": self.auto_lookup,
            "quota": self.quota_status(),
            "cached": len(self._cache),
            "providers": ["ipapi.is", "rdap", "ptr"],
            "cache_dir": str(self._cache_dir),
        }


class AttributionQueue:
    """后台执行归属查询；抓包线程只投递不等待。"""

    def __init__(
        self,
        resolver: AttributionResolver,
        maxsize: int = 256,
        on_result: Any = None,
    ) -> None:
        self._resolver = resolver
        self._maxsize = max(1, int(maxsize))
        self._on_result = on_result
        self._queue: list[str] = []
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = False
        self._thread: threading.Thread | None = None
        self.completed = 0
        self.failed = 0
        self.dropped = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop = False
        self._thread = threading.Thread(
            target=self._run, name="attribution-resolver", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        self._wake.set()

    def submit(self, ip: str) -> bool:
        key = str(ip or "").strip()
        if not key:
            return False
        with self._lock:
            if key in self._queue:
                return True
            if len(self._queue) >= self._maxsize:
                self.dropped += 1
                return False
            self._queue.append(key)
        self._wake.set()
        return True

    def pending(self) -> int:
        with self._lock:
            return len(self._queue)

    def _run(self) -> None:
        while not self._stop:
            self._wake.wait(timeout=0.5)
            self._wake.clear()
            while True:
                with self._lock:
                    if not self._queue:
                        break
                    ip = self._queue.pop(0)
                try:
                    result = self._resolver.resolve(ip)
                except Exception:
                    self.failed += 1
                    continue
                if result.get("error"):
                    self.failed += 1
                else:
                    self.completed += 1
                if callable(self._on_result):
                    try:
                        self._on_result(ip, result)
                    except Exception:
                        pass

    def stats(self) -> dict[str, int]:
        return {
            "completed": self.completed,
            "failed": self.failed,
            "dropped": self.dropped,
            "pending": self.pending(),
        }


def build_resolver(auto_lookup: bool = False) -> AttributionResolver:
    """按当前配置构造 resolver（自动读取本地 key 文件）。"""
    return AttributionResolver(
        api_key=_read_key_file(),
        auto_lookup=auto_lookup,
    )
