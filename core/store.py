"""snippets.json 的读写。数据就是一张表，不引数据库。"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

SELF = Path(__file__).resolve().parents[1]
DATA_PATH = SELF / "snippets.json"
WORKSPACE = SELF.parents[1] if len(SELF.parents) > 1 else SELF

_LOCK = threading.RLock()


def resolve_cwd(value: str | None = None) -> Path:
    return Path(os.path.abspath(SELF / Path(value or WORKSPACE).expanduser()))


def _portable_cwd(value: str) -> str:
    path = resolve_cwd(value)
    if path.is_relative_to(WORKSPACE):
        return Path(os.path.relpath(path, SELF)).as_posix()
    return path.as_posix()


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").strip().lower()).strip("-")
    if slug:
        return slug
    import hashlib

    return "s-" + hashlib.md5((text or "s").encode("utf-8")).hexdigest()[:6]


def _defaults() -> dict:
    root = _portable_cwd(str(WORKSPACE))
    return {
        "version": 1,
        "snippets": [
            {
                "id": "git-status",
                "name": "看仓库状态",
                "group": "Git",
                "cmd": ["git", "status", "-sb"],
                "cwd": root,
                "mode": "argv",
                "timeout": 20,
                "params": [],
                "danger": False,
                "note": "短格式，一行一个文件",
            },
            {
                "id": "git-log",
                "name": "最近提交",
                "group": "Git",
                "cmd": ["git", "log", "--oneline", "-{n}"],
                "cwd": root,
                "mode": "argv",
                "timeout": 20,
                "params": [{"key": "n", "label": "条数", "default": "10"}],
                "danger": False,
                "note": "",
            },
            {
                "id": "disk-free",
                "name": "看磁盘剩余",
                "group": "系统",
                "cmd": [
                    "powershell", "-NoProfile", "-Command",
                    "Get-PSDrive -PSProvider FileSystem | Select-Object Name, "
                    "@{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}, "
                    "@{n='UsedGB';e={[math]::Round($_.Used/1GB,1)}}",
                ],
                "cwd": root,
                "mode": "argv",
                "timeout": 25,
                "params": [],
                "danger": False,
                "note": "",
            },
        ],
        "history": [],
    }


def load() -> dict:
    with _LOCK:
        if not DATA_PATH.is_file():
            data = _defaults()
            save(data)
            return data
        try:
            data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = _defaults()
        if not isinstance(data.get("snippets"), list):
            data["snippets"] = []
        if not isinstance(data.get("history"), list):
            data["history"] = []
        return data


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


def save(data: dict) -> None:
    with _LOCK:
        snippets = [
            {**snippet, "cwd": _portable_cwd(snippet["cwd"])}
            if isinstance(snippet, dict) and snippet.get("cwd") else snippet
            for snippet in data["snippets"]
        ]
        tmp = DATA_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({**data, "snippets": snippets}, ensure_ascii=False, indent=2), encoding="utf-8")
        _原子替换(tmp, DATA_PATH)

def normalize(raw: dict, existing: dict | None = None) -> dict:
    base = dict(existing or {})
    name = str(raw.get("name") or base.get("name") or "未命名").strip()

    cmd = raw.get("cmd")
    if isinstance(cmd, str):
        cmd = [cmd]
    if not isinstance(cmd, list) or not cmd:
        raise ValueError("命令不能为空")
    cmd = [str(c).strip() for c in cmd if str(c).strip()]
    if not cmd:
        raise ValueError("命令不能为空")

    mode = str(raw.get("mode") or base.get("mode") or "argv")
    if mode not in ("argv", "shell"):
        mode = "argv"

    cwd = str(raw.get("cwd") or base.get("cwd") or WORKSPACE)
    cwd = _portable_cwd(cwd)

    timeout = raw.get("timeout", base.get("timeout", 30))
    try:
        timeout = max(3, min(1800, int(timeout)))
    except (TypeError, ValueError):
        timeout = 30

    params = raw.get("params", base.get("params", [])) or []
    clean_params = []
    for item in params:
        if isinstance(item, str) and "=" in item:
            key, _, rest = item.partition("=")
            label, _, default = rest.partition(":")
            item = {"key": key, "label": label or key, "default": default}
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        clean_params.append({
            "key": key,
            "label": str(item.get("label") or key),
            "default": str(item.get("default") or ""),
        })

    from .runner import is_dangerous

    snippet = {
        "id": base.get("id") or slugify(name),
        "name": name,
        "group": str(raw.get("group") or base.get("group") or "未分组").strip() or "未分组",
        "cmd": cmd,
        "cwd": cwd,
        "mode": mode,
        "timeout": timeout,
        "params": clean_params,
        "note": str(raw.get("note") or base.get("note") or "").strip(),
        "danger": bool(raw.get("danger", is_dangerous(cmd))),
    }
    return snippet


def upsert(raw: dict) -> dict:
    with _LOCK:
        data = load()
        target = None
        if raw.get("id"):
            target = next((s for s in data["snippets"] if s["id"] == raw["id"]), None)
        snippet = normalize(raw, target)

        if target is None:
            base, n = snippet["id"], 2
            while any(s["id"] == snippet["id"] for s in data["snippets"]):
                snippet["id"] = f"{base}-{n}"
                n += 1
            data["snippets"].append(snippet)
        else:
            for i, s in enumerate(data["snippets"]):
                if s["id"] == target["id"]:
                    data["snippets"][i] = snippet
                    break
        save(data)
        return snippet


def delete(tid: str) -> bool:
    with _LOCK:
        data = load()
        before = len(data["snippets"])
        data["snippets"] = [s for s in data["snippets"] if s["id"] != tid]
        if len(data["snippets"]) == before:
            return False
        save(data)
        return True


def get(tid: str) -> dict | None:
    return next((s for s in load()["snippets"] if s["id"] == tid), None)


def remember(tid: str, code: int, duration: float) -> None:
    with _LOCK:
        data = load()
        data["history"].insert(0, {
            "id": tid,
            "at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "code": code,
            "duration": round(duration, 1),
        })
        data["history"] = data["history"][:30]
        save(data)
