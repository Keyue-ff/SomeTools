"""软件源：看清现在生效的是哪个源，测通不通，一键换掉。

pip 和 npm 都不是「只有一个地方能配」：
  pip  PIP_INDEX_URL 环境变量 > PIP_CONFIG_FILE > 用户 pip.ini > 全局 pip.ini
  npm  项目 .npmrc > 用户 ~/.npmrc > 全局 npmrc
多层同时设了、值又不一样时，最终只有优先级最高的那个生效——
这正是「我明明换源了怎么还是慢」的根源。所以这里不猜，逐层读出来给人看。

**先测后用**：候选源必须先通过一次真实探测，才允许写进 pip.ini / .npmrc。

探测不是「HTTP 200 就算通」——
  pip  走两步，跟 pip 自己做的事一样：
         1 根索引 .../simple/ 得真的列包（pip 装包前先拉它）
         2 某个包 .../simple/requests/ 得有能下载的发行文件
  npm  请求 .../<包名>，确认回来的是 JSON 包元数据（里面有 versions）
只测「能不能连上」会漏掉两类坑：返回 404 页面冒充索引、被重定向到别的站点。

测试记录由服务端持有（带时间戳），超过有效期（TEST_TTL）就得重测——
免得用户拿一小时前的结果当新的。测不通的源、没测过的源，应用按钮一律禁用。
"""

from __future__ import annotations

import configparser
import json
import os
import re
import shutil
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

PROBE_TIMEOUT = 8.0        # 单个源的总预算（秒）
SOCKET_TIMEOUT = 5.0       # 单次收发最多等多久（秒）
TEST_TTL = 1800            # 测试结果的有效期（秒），超了必须重测
PIP_PROBE_PACKAGE = "requests"   # 探针包：页面上得有能下载的发行文件
NPM_PROBE_PACKAGE = "left-pad"   # 探针包：元数据里得能看出它有哪几个版本
MAX_BODY = 512 * 1024     # 最多读 512KB——PyPI 索引有几十兆，但不能整页拉下来

PIP_CANDIDATES = [
    {"id": "tuna", "name": "清华 TUNA", "url": "https://pypi.tuna.tsinghua.edu.cn/simple",
     "use": "高校镜像，国内 pip 装包最常用", "official": False},
    {"id": "aliyun", "name": "阿里云", "url": "https://mirrors.aliyun.com/pypi/simple/",
     "use": "云厂商镜像，覆盖常见包", "official": False},
    {"id": "ustc", "name": "中科大", "url": "https://mirrors.ustc.edu.cn/pypi/simple",
     "use": "高校镜像，TUNA 的备选", "official": False},
    {"id": "tencent", "name": "腾讯云", "url": "https://mirrors.cloud.tencent.com/pypi/simple",
     "use": "云厂商镜像", "official": False},
    {"id": "huawei", "name": "华为云", "url": "https://repo.huaweicloud.com/repository/pypi/simple",
     "use": "云厂商镜像，常被限流", "official": False},
    {"id": "pypi", "name": "官方 PyPI", "url": "https://pypi.org/simple",
     "use": "Python 官方源，包最全最权威；国内直连可能偏慢", "official": True},
]

NPM_CANDIDATES = [
    {"id": "npmmirror", "name": "npmmirror（淘宝）", "url": "https://registry.npmmirror.com",
     "use": "国内最常用的 npm 镜像", "official": False},
    {"id": "tencent", "name": "腾讯云", "url": "https://mirrors.cloud.tencent.com/npm/",
     "use": "云厂商镜像", "official": False},
    {"id": "cnpmjs", "name": "cnpmjs", "url": "https://registry.npmjs.eu",
     "use": "老牌镜像，早年已停用较多", "official": False},
    {"id": "official", "name": "官方 npm", "url": "https://registry.npmjs.org",
     "use": "npm 官方源，包最全；国内直连可能偏慢", "official": True},
]

DEFAULT_PIP = "https://pypi.org/simple"
DEFAULT_NPM = "https://registry.npmjs.org"


def _appdata() -> Path:
    return Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")


def _programdata() -> Path | None:
    value = os.environ.get("PROGRAMDATA")
    return Path(value) if value else None


def pip_ini_path() -> Path:
    return _appdata() / "pip" / "pip.ini"


def npmrc_path() -> Path:
    return Path.home() / ".npmrc"


def _norm(url: str) -> str:
    return (url or "").strip().rstrip("/")


def _host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


# --------------------------------------------------------------------------
# 读配置
# --------------------------------------------------------------------------
def _read_ini(path: Path) -> dict:
    """pip.ini 可能是 UTF-8 也可能是 GBK，两种都试一遍。"""
    try:
        raw = path.read_bytes()
    except OSError:
        return {}
    text = None
    for enc in ("utf-8-sig", "utf-8", "gbk"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = raw.decode("utf-8", "ignore")

    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return {}
    if not parser.has_section("global"):
        return {}
    section = parser["global"]
    return {
        "index": (section.get("index-url") or "").strip(),
        "extra": (section.get("extra-index-url") or "").strip(),
        "trusted": (section.get("trusted-host") or "").strip(),
    }


def pip_layers() -> list[dict]:
    layers = []

    env_url = (os.environ.get("PIP_INDEX_URL") or "").strip()
    if env_url:
        layers.append({
            "layer": "环境变量 PIP_INDEX_URL",
            "path": "(env)",
            "index": env_url,
            "extra": (os.environ.get("PIP_EXTRA_INDEX_URL") or "").strip(),
            "trusted": "",
        })

    cfg_file = (os.environ.get("PIP_CONFIG_FILE") or "").strip()
    if cfg_file and Path(cfg_file).is_file():
        data = _read_ini(Path(cfg_file))
        if data.get("index"):
            layers.append({"layer": "环境变量 PIP_CONFIG_FILE", "path": cfg_file, **data})

    user_ini = pip_ini_path()
    if user_ini.is_file():
        data = _read_ini(user_ini)
        if data.get("index"):
            layers.append({"layer": "用户级 pip.ini", "path": str(user_ini), **data})

    programdata = _programdata()
    if programdata:
        global_ini = programdata / "pip" / "pip.ini"
        if global_ini.is_file():
            data = _read_ini(global_ini)
            if data.get("index"):
                layers.append({"layer": "全局 pip.ini", "path": str(global_ini), **data})

    return layers


def npm_layers() -> list[dict]:
    layers = []
    path = npmrc_path()
    if path.is_file():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("registry=") or line.startswith("registry ="):
                value = line.split("=", 1)[1].strip()
                if value:
                    layers.append({"layer": "用户 ~/.npmrc", "path": str(path), "index": value})
                break
    return layers


# --------------------------------------------------------------------------
# 现状
# --------------------------------------------------------------------------
def _summarize(kind: str, layers: list[dict], default: str, candidates: list[dict]) -> dict:
    effective = layers[0]["index"] if layers else default
    source = layers[0]["layer"] if layers else "默认（未配置）"

    conflicts = []
    for item in layers[1:]:
        if item["index"].rstrip("/") != effective.rstrip("/"):
            conflicts.append({
                "shadowedBy": layers[0]["layer"],
                "layer": item["layer"],
                "path": item["path"],
                "value": item["index"],
            })

    extra = next((i.get("extra") for i in layers if i.get("extra")), "")
    match = next((c for c in candidates if c["url"].rstrip("/") == effective.rstrip("/")), None)

    return {
        "kind": kind,
        "effective": effective,
        "label": match["name"] if match else "自定义源",
        "source": source,
        "layers": layers,
        "conflicts": conflicts,
        "extra": extra,
        "candidates": candidates,
        "default": default,
        "configPath": str(pip_ini_path() if kind == "pip" else npmrc_path()),
        "test": test_state(kind, effective),
    }


def current() -> dict:
    return {
        "pip": _summarize("pip", pip_layers(), DEFAULT_PIP, PIP_CANDIDATES),
        "npm": _summarize("npm", npm_layers(), DEFAULT_NPM, NPM_CANDIDATES),
    }


# --------------------------------------------------------------------------
# 探测
# --------------------------------------------------------------------------
def _reason(exc: Exception, timeout: float) -> str:
    """把异常翻译成一句人话。"""
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return f"超时（{timeout:g} 秒内没响应）"
    if isinstance(exc, urllib.error.URLError):
        inner = exc.reason
        if isinstance(inner, (socket.timeout, TimeoutError)):
            return f"超时（{timeout:g} 秒内没响应）"
        if isinstance(inner, ConnectionRefusedError):
            return "连接被拒绝（地址那边没在监听）"
        if isinstance(inner, socket.gaierror):
            return f"域名解析失败（{inner}）"
        return f"连不上：{inner}"
    if isinstance(exc, ssl.SSLError):
        return f"证书/握手失败：{exc}"[:120]
    return (str(exc) or exc.__class__.__name__)[:120]


def _http_reason(code: int) -> str:
    if code == 404:
        return "HTTP 404（地址不存在，多半不是包索引的路径）"
    if code == 403:
        return "HTTP 403（被拒绝访问）"
    if code == 429:
        return "HTTP 429（被限流，等一会儿再试）"
    if code >= 500:
        return f"HTTP {code}（源站自己出问题了）"
    return f"HTTP {code}"


def _read_capped(resp, deadline: float, limit: int) -> tuple[bytes, bool]:
    """按块读，最多读 limit 字节；到了 deadline 就停。

    urllib 的 timeout 是「单次 socket 操作」的，不是「整个请求」的——
    源站要是慢吞吞地一点点吐数据，read(512KB) 能耗掉 47 秒。
    所以这里自己掐总时间：每读一块先看还剩多少预算。
    """
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        if time.time() > deadline:
            return b"".join(chunks), True
        try:
            chunk = resp.read1(min(65536, limit - total))
        except AttributeError:
            chunk = resp.read(min(65536, limit - total))
        except Exception:
            return b"".join(chunks), True
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), False


def _http_get(url: str, timeout: float, accept: str = "*/*") -> dict:
    """发一次真实的 GET 请求。返回状态、耗时和正文。"""
    started = time.time()
    deadline = started + timeout
    req = urllib.request.Request(url, method="GET", headers={
        "User-Agent": "DevDoctor/1.0",
        "Accept": accept,
    })
    try:
        with OPENER.open(req, timeout=min(timeout, SOCKET_TIMEOUT)) as resp:
            body, 截断 = _read_capped(resp, deadline, MAX_BODY)
            if 截断:
                return {"status": resp.status, "body": body, "finalUrl": resp.geturl(),
                        "ms": int((time.time() - started) * 1000),
                        "error": f"超时（{timeout:g} 秒内没传完）"}
            return {"status": resp.status, "body": body, "finalUrl": resp.geturl(),
                    "ms": int((time.time() - started) * 1000), "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536)
        except Exception:
            body = b""
        return {"status": exc.code, "body": body,
                "finalUrl": getattr(exc, "url", "") or url,
                "ms": int((time.time() - started) * 1000),
                "error": _http_reason(exc.code)}
    except Exception as exc:
        return {"status": 0, "body": b"", "finalUrl": url,
                "ms": int((time.time() - started) * 1000),
                "error": _reason(exc, timeout)}


def _check_pip_index(body: bytes, status: int) -> tuple[bool, str]:
    """确认根索引真的是包索引，不是一个 404 页面。"""
    if status != 200:
        return False, _http_reason(status)
    text = body.decode("utf-8", "replace")
    links = re.findall(r"<a\s[^>]*href\s*=", text, re.I)
    if len(links) < 20:
        return False, f"回来的不像包索引（只找到 {len(links)} 个包链接）"
    return True, f"根索引正常（前 {len(links)} 个包链接）"


def _check_pip_package(body: bytes, status: int, package: str) -> tuple[bool, str]:
    """确认这个包真的取得到——页面上得有能下载的发行文件。"""
    if status != 200:
        return False, _http_reason(status)
    text = body.decode("utf-8", "replace")
    files = re.findall(r'href=["\']([^"\']+\.(?:whl|tar\.gz|zip|egg))(?:#[^"\']*)?["\']', text, re.I)
    if not files:
        return False, f"{package} 的页面里没有能下载的文件"
    return True, f"{package} 有 {len(files)} 个可下载版本"


def _check_npm_meta(body: bytes, status: int, package: str) -> tuple[bool, str]:
    """确认回来的真是包元数据，不是一个 404 页面。"""
    if status != 200:
        return False, _http_reason(status)
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return False, "回来的不是 JSON（不是 npm registry）"
    if not isinstance(data, dict) or "versions" not in data:
        return False, "JSON 里没有 versions，不是包元数据"
    name = str(data.get("name") or "")
    if name and name.lower() != package.lower():
        return False, f"返回的是别的包（{name}），不是 {package}"
    versions = data.get("versions") or {}
    return True, f"包元数据正常（{name or package}，{len(versions)} 个版本）"


def _finish(kind: str, candidate: dict, url: str, ok: bool, error: str, detail: str,
            status: int, target: str, final_url: str, ms: int) -> dict:
    record = {
        "id": candidate.get("id") or "",
        "name": candidate.get("name") or url,
        "url": url,
        "use": candidate.get("use") or "",
        "official": bool(candidate.get("official")),
        "ok": bool(ok),
        "ms": int(ms),
        "status": status,
        "error": "" if ok else error,
        "detail": detail,
        "target": target,
        "finalUrl": final_url,
        "checkedAt": time.time(),
    }
    _remember(kind, record)
    return record


def _probe_pip(candidate: dict, url: str, timeout: float, started: float) -> dict:
    """pip 源要过两关，跟 pip 自己做的事一样：

    1 根索引 .../simple/ 得真的列包（pip 装包前先拉它）
    2 某个包的页面 .../simple/requests/ 得有能下载的文件

    只测第 1 关会漏掉「根索引能开、但包里没东西」的半吊子镜像；
    只测第 2 关会漏掉「包页能开、但根索引 429」的源——pip 照样装不了。
    """
    deadline = started + timeout
    索引 = url + "/"
    包页 = url + "/" + PIP_PROBE_PACKAGE + "/"

    根 = _http_get(索引, max(1.0, deadline - time.time()), "text/html")
    if 根["error"]:
        return _finish("pip", candidate, url, False, 根["error"], "", 根["status"], 索引,
                       根["finalUrl"], int((time.time() - started) * 1000))
    if _host_of(根["finalUrl"]) != _host_of(索引):
        return _finish("pip", candidate, url, False,
                       f"被重定向到 {_host_of(根['finalUrl'])}，不是这个源", "",
                       根["status"], 索引, 根["finalUrl"],
                       int((time.time() - started) * 1000))
    好, 原因 = _check_pip_index(根["body"], 根["status"])
    if not 好:
        return _finish("pip", candidate, url, False, 原因, "", 根["status"], 索引,
                       根["finalUrl"], int((time.time() - started) * 1000))

    包 = _http_get(包页, max(1.0, deadline - time.time()), "text/html")
    if 包["error"]:
        return _finish("pip", candidate, url, False, 包["error"], "", 包["status"], 包页,
                       包["finalUrl"], int((time.time() - started) * 1000))
    好, 细节 = _check_pip_package(包["body"], 包["status"], PIP_PROBE_PACKAGE)
    if not 好:
        return _finish("pip", candidate, url, False, 细节, "", 包["status"], 包页,
                       包["finalUrl"], int((time.time() - started) * 1000))
    return _finish("pip", candidate, url, True, "", f"{原因}；{细节}", 包["status"], 包页,
                   包["finalUrl"], int((time.time() - started) * 1000))


def _probe_npm(candidate: dict, url: str, timeout: float, started: float) -> dict:
    """npm 源要拿到真的包元数据（JSON、里面有 versions）。"""
    目标 = url + "/" + NPM_PROBE_PACKAGE
    resp = _http_get(目标, timeout, "application/json")
    if resp["error"]:
        return _finish("npm", candidate, url, False, resp["error"], "", resp["status"], 目标,
                       resp["finalUrl"], resp["ms"])
    if _host_of(resp["finalUrl"]) != _host_of(目标):
        return _finish("npm", candidate, url, False,
                       f"被重定向到 {_host_of(resp['finalUrl'])}，不是这个源", "",
                       resp["status"], 目标, resp["finalUrl"], resp["ms"])
    好, 原因 = _check_npm_meta(resp["body"], resp["status"], NPM_PROBE_PACKAGE)
    if 好:
        return _finish("npm", candidate, url, True, "", 原因, resp["status"], 目标,
                       resp["finalUrl"], resp["ms"])
    return _finish("npm", candidate, url, False, 原因, "", resp["status"], 目标,
                   resp["finalUrl"], resp["ms"])


def probe_candidate(kind: str, candidate: dict, timeout: float = PROBE_TIMEOUT) -> dict:
    """真的去请求一次，确认拿回来的是能用的包索引 / 包元数据。

    只发请求，不写任何文件。
    """
    url = _norm(candidate.get("url") or "")
    started = time.time()
    if kind == "pip":
        return _probe_pip(candidate, url, timeout, started)
    return _probe_npm(candidate, url, timeout, started)


def probe_all(kind: str, only: list[str] | None = None,
              extra: list[dict] | None = None) -> list[dict]:
    """并发测候选源（也可以只测其中几个，或附带几个自定义地址）。"""
    candidates = list(PIP_CANDIDATES if kind == "pip" else NPM_CANDIDATES)
    if only is not None:
        wanted = {str(i) for i in only}
        candidates = [c for c in candidates if c["id"] in wanted]
    for row in extra or []:
        url = _norm(row.get("url") or "")
        if not url:
            continue
        candidates.append({
            "id": row.get("id") or url,
            "name": row.get("name") or url,
            "url": url,
            "use": row.get("use") or "",
            "official": False,
        })
    if not candidates:
        return []
    with ThreadPoolExecutor(max_workers=min(6, len(candidates))) as pool:
        results = list(pool.map(lambda c: probe_candidate(kind, c), candidates))
    return sorted(results, key=lambda r: (not r["ok"], r["ms"]))


# --------------------------------------------------------------------------
# 测试记录（服务端持有）
# --------------------------------------------------------------------------
_TESTS: dict[str, dict[str, dict]] = {}


def _remember(kind: str, record: dict) -> None:
    _TESTS.setdefault(kind, {})[_norm(record.get("url") or "")] = record


def test_state(kind: str, url: str) -> dict:
    """这个源测过没有？测出来的结果还算不算数？"""
    record = _TESTS.get(kind, {}).get(_norm(url))
    if not record:
        return {"tested": False, "fresh": False, "age": 0, "record": None,
                "reason": "还没测过——先点「测试」"}
    age = max(0.0, time.time() - float(record.get("checkedAt") or 0))
    if age > TEST_TTL:
        return {"tested": True, "fresh": False, "age": age, "record": record,
                "reason": f"测试已过期（{int(age // 60)} 分钟前测的），重新测一下"}
    return {"tested": True, "fresh": True, "age": age, "record": record, "reason": ""}


def _require_passed(kind: str, url: str) -> dict:
    """没测过 / 测失败 / 测过期——都不许用。"""
    state = test_state(kind, url)
    if not state["tested"]:
        raise RuntimeError("这个源还没测试过——先点「测试」，测通了才能用")
    if not state["fresh"]:
        raise RuntimeError(state["reason"])
    record = state.get("record") or {}
    if not record.get("ok"):
        raise RuntimeError(f"这个源没测通（{record.get('error') or '原因不明'}），不能拿来用")
    return record


# --------------------------------------------------------------------------
# 写入
# --------------------------------------------------------------------------
def _backup_path(path: Path) -> Path:
    return path.with_name(path.name + ".bak")


def _backup(path: Path) -> str:
    if not path.is_file():
        return ""
    backup = _backup_path(path)
    try:
        shutil.copy2(path, backup)
        return str(backup)
    except OSError:
        return ""


def apply_pip(url: str, path: Path | None = None) -> dict:
    """把 pip 源换成 url。前提：这个源刚测通过。"""
    _require_passed("pip", url)
    target = Path(path) if path else pip_ini_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    backup = _backup(target)

    parser = configparser.ConfigParser(interpolation=None)
    if target.is_file():
        text = None
        for enc in ("utf-8-sig", "utf-8", "gbk"):
            try:
                text = target.read_bytes().decode(enc)
                break
            except (UnicodeDecodeError, OSError):
                continue
        try:
            parser.read_string(text or "")
        except configparser.Error:
            parser = configparser.ConfigParser(interpolation=None)

    if not parser.has_section("global"):
        parser.add_section("global")
    parser.set("global", "index-url", url)

    # 顺手把 host 加进 trusted-host，避免少数环境 https 证书链出问题时整条命令失败
    host = url.split("://", 1)[-1].split("/")[0]
    if host:
        existing = (parser.get("global", "trusted-host", fallback="") or "").strip()
        hosts = [h.strip() for h in existing.replace(",", " ").split() if h.strip()]
        if host not in hosts:
            hosts.append(host)
        parser.set("global", "trusted-host", " ".join(hosts))

    with target.open("w", encoding="utf-8", newline="\n") as fh:
        parser.write(fh)

    # 回读确认真的写进去了——写完不复读等于没写
    written = _read_ini(target)
    if _norm(written.get("index") or "") != _norm(url):
        raise RuntimeError(f"写入后回读不到新值：{target}")
    return {"ok": True, "path": str(target), "backup": backup, "url": url,
            "verified": True, "trusted": written.get("trusted", "")}


def apply_npm(url: str, path: Path | None = None) -> dict:
    """把 npm registry 换成 url。前提：这个源刚测通过。"""
    _require_passed("npm", url)
    target = Path(path) if path else npmrc_path()
    backup = _backup(target)
    lines = []
    if target.is_file():
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()

    replaced = False
    for i, line in enumerate(lines):
        if line.strip().startswith("registry=") or line.strip().startswith("registry ="):
            lines[i] = f"registry={url}"
            replaced = True
            break
    if not replaced:
        lines.append(f"registry={url}")

    target.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    # 回读确认
    text = target.read_text(encoding="utf-8", errors="ignore")
    got = ""
    for line in text.splitlines():
        if line.strip().startswith("registry=") or line.strip().startswith("registry ="):
            got = line.split("=", 1)[1].strip()
            break
    if _norm(got) != _norm(url):
        raise RuntimeError(f"写入后回读不到新值：{target}")
    return {"ok": True, "path": str(target), "backup": backup, "url": url,
            "verified": True}


def restore_backup(kind: str, path: Path | None = None) -> dict:
    """把 .bak 备份还原回去。写坏了还能退回来。"""
    if kind == "pip":
        target = Path(path) if path else pip_ini_path()
    elif kind == "npm":
        target = Path(path) if path else npmrc_path()
    else:
        raise RuntimeError("kind 只能是 pip 或 npm")

    backup = _backup_path(target)
    if not backup.is_file():
        raise RuntimeError(f"没有可用的备份：{backup}")
    shutil.copy2(backup, target)
    if target.read_bytes() != backup.read_bytes():
        raise RuntimeError(f"还原后校验不一致：{target}")
    return {"ok": True, "path": str(target), "restoredFrom": str(backup)}
