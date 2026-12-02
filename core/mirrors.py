"""软件源：看清现在生效的是哪个源，测通不通，一键换掉。

pip 和 npm 都不是「只有一个地方能配」：
  pip  PIP_INDEX_URL 环境变量 > PIP_CONFIG_FILE > 用户 pip.ini > 全局 pip.ini
  npm  项目 .npmrc > 用户 ~/.npmrc > 全局 npmrc
多层同时设了、值又不一样时，最终只有优先级最高的那个生效——
这正是「我明明换源了怎么还是慢」的根源。所以这里不猜，逐层读出来给人看。
"""

from __future__ import annotations

import configparser
import json
import os
import shutil
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

PIP_CANDIDATES = [
    {"id": "tuna", "name": "清华 TUNA", "url": "https://pypi.tuna.tsinghua.edu.cn/simple"},
    {"id": "aliyun", "name": "阿里云", "url": "https://mirrors.aliyun.com/pypi/simple/"},
    {"id": "ustc", "name": "中科大", "url": "https://mirrors.ustc.edu.cn/pypi/simple"},
    {"id": "tencent", "name": "腾讯云", "url": "https://mirrors.cloud.tencent.com/pypi/simple"},
    {"id": "huawei", "name": "华为云", "url": "https://repo.huaweicloud.com/repository/pypi/simple"},
    {"id": "pypi", "name": "官方 PyPI", "url": "https://pypi.org/simple"},
]

NPM_CANDIDATES = [
    {"id": "npmmirror", "name": "npmmirror（淘宝）", "url": "https://registry.npmmirror.com"},
    {"id": "tencent", "name": "腾讯云", "url": "https://mirrors.cloud.tencent.com/npm/"},
    {"id": "cnpmjs", "name": "cnpmjs", "url": "https://registry.npmjs.eu"},
    {"id": "official", "name": "官方 npm", "url": "https://registry.npmjs.org"},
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
    }


def current() -> dict:
    return {
        "pip": _summarize("pip", pip_layers(), DEFAULT_PIP, PIP_CANDIDATES),
        "npm": _summarize("npm", npm_layers(), DEFAULT_NPM, NPM_CANDIDATES),
    }


# --------------------------------------------------------------------------
# 连通性
# --------------------------------------------------------------------------
def probe(url: str, timeout: float = 5.0) -> dict:
    started = time.time()
    target = url if url.endswith("/") else url + "/"
    try:
        req = urllib.request.Request(target, method="GET", headers={"User-Agent": "DevDoctor/1.0"})
        with OPENER.open(req, timeout=timeout) as resp:
            resp.read(2048)
            return {"ok": True, "ms": int((time.time() - started) * 1000), "status": resp.status, "error": ""}
    except urllib.error.HTTPError as exc:
        # 403/404 也算「连得上」，只是路径不对
        return {"ok": exc.code < 500, "ms": int((time.time() - started) * 1000),
                "status": exc.code, "error": "" if exc.code < 500 else f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "ms": int((time.time() - started) * 1000), "status": 0, "error": str(exc)[:120]}


def probe_all(kind: str) -> list[dict]:
    candidates = PIP_CANDIDATES if kind == "pip" else NPM_CANDIDATES
    urls = [c["url"] for c in candidates]
    with ThreadPoolExecutor(max_workers=min(6, len(urls))) as pool:
        results = list(pool.map(probe, urls))
    out = []
    for candidate, result in zip(candidates, results):
        out.append({**candidate, **result})
    return sorted(out, key=lambda x: (not x["ok"], x["ms"]))


# --------------------------------------------------------------------------
# 写入
# --------------------------------------------------------------------------
def _backup(path: Path) -> str:
    if not path.is_file():
        return ""
    backup = path.with_suffix(path.suffix + ".bak")
    try:
        shutil.copy2(path, backup)
        return str(backup)
    except OSError:
        return ""


def apply_pip(url: str) -> dict:
    path = pip_ini_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = _backup(path)

    parser = configparser.ConfigParser(interpolation=None)
    if path.is_file():
        text = None
        for enc in ("utf-8-sig", "utf-8", "gbk"):
            try:
                text = path.read_bytes().decode(enc)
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

    with path.open("w", encoding="utf-8", newline="\n") as fh:
        parser.write(fh)
    return {"ok": True, "path": str(path), "backup": backup, "url": url}


def apply_npm(url: str) -> dict:
    path = npmrc_path()
    backup = _backup(path)
    lines = []
    if path.is_file():
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()

    replaced = False
    for i, line in enumerate(lines):
        if line.strip().startswith("registry=") or line.strip().startswith("registry ="):
            lines[i] = f"registry={url}"
            replaced = True
            break
    if not replaced:
        lines.append(f"registry={url}")

    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return {"ok": True, "path": str(path), "backup": backup, "url": url}
