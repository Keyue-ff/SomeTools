"""snippets.json 的读写。数据就是一张表，不引数据库。

**两层，不是一层**：

- **内置层**：`core/builtin.py` 里的清单，随工具分发，跟 git 走；
- **用户层**：`snippets.json`，用户自己新建的、改过的命令。

面板上看到的是两层合并的结果，规则见 `merge()`：

1. 同 id 以**用户那份**为准——用户改过的内置命令不会被新版本覆盖；
2. 清单里新增的命令自动补进来；
3. 用户在界面上删掉的内置命令记进 `removed`，不再回来。

`load()` 返回的是**磁盘上的数据**（用户层），`cards()` 才是面板上真正显示的合并结果。
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

from .builtin import BUILTIN_IDS, BUILTIN_SNIPPETS

SELF = Path(__file__).resolve().parents[1]
# 数据文件默认在工具目录里；测试可以用环境变量把它指到别处（别去动真数据）。
DATA_PATH = Path(os.environ.get("SNIPPETBOX_DATA") or (SELF / "snippets.json"))
WORKSPACE = SELF.parents[1] if len(SELF.parents) > 1 else SELF

_LOCK = threading.RLock()


def resolve_cwd(value: str | None = None) -> Path:
    """相对路径是相对**工具自己的目录**算的。

    所以 "../.." = 工具的上一级的上一级（工具箱仓库里就是仓库根），
    "." = 工具目录本身。
    """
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


def builtin_defaults() -> list[dict]:
    """内置清单，套上运行时才算出来的默认工作目录。

    不写 cwd 的条目用工具箱根目录，工具被拷到别的盘也不用改清单。
    """
    root = _portable_cwd(str(WORKSPACE))
    out = []
    for raw in BUILTIN_SNIPPETS:
        item = dict(raw)
        item["cwd"] = _portable_cwd(item["cwd"]) if item.get("cwd") else root
        item["builtin"] = True
        out.append(item)
    return out


def merge(persisted: list[dict], removed: list[str] | None = None) -> list[dict]:
    """内置命令 + 用户命令 = 面板上真正显示的卡片。

    规则就这三条：
    1. 同 id 以用户那份为准——用户改过的内置命令不会被新版本覆盖；
    2. 用户层里没有的内置命令自动补进来（清单新增的命令会出现在面板上）；
    3. `removed` 里的 id 不再补回来（用户在界面上删过）。
    """
    gone = set(removed or [])
    out: list[dict] = []
    seen: set[str] = set()

    for raw in persisted:
        if not isinstance(raw, dict):
            continue
        tid = str(raw.get("id") or "")
        if not tid or tid in seen:
            continue
        seen.add(tid)
        out.append({**raw, "builtin": tid in BUILTIN_IDS})

    for item in builtin_defaults():
        if item["id"] in seen or item["id"] in gone:
            continue
        seen.add(item["id"])
        out.append(item)

    return out


def _defaults() -> dict:
    return {
        "version": 2,
        "snippets": builtin_defaults(),
        "removed": [],
        "history": [],
    }


def load() -> dict:
    """读盘。返回磁盘上的数据：用户层（snippets）+ 已删清单（removed）+ 历史。"""
    with _LOCK:
        if not DATA_PATH.is_file():
            data = _defaults()
            save(data)
            return data
        try:
            data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = _defaults()
        if not isinstance(data, dict):
            data = _defaults()
        if not isinstance(data.get("snippets"), list):
            data["snippets"] = []
        if not isinstance(data.get("history"), list):
            data["history"] = []
        if not isinstance(data.get("removed"), list):
            data["removed"] = []
        return data


def cards(data: dict | None = None) -> list[dict]:
    """面板上真正显示的卡片 = 内置层 + 用户层（按 merge 的规则）。"""
    data = data if data is not None else load()
    return merge(data.get("snippets") or [], data.get("removed") or [])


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
        payload = {
            **data,
            "version": 2,
            "snippets": snippets,
            "removed": [str(x) for x in (data.get("removed") or [])],
        }
        tmp = DATA_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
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
        "builtin": bool(base.get("builtin")),
    }
    return snippet


def _put(data: dict, tid: str, snippet: dict) -> None:
    """把一条写回用户层。

    内置命令被改了 = 在用户层落一份覆盖（id 一样，merge 时用户这份优先）。
    """
    for i, s in enumerate(data["snippets"]):
        if isinstance(s, dict) and s.get("id") == tid:
            data["snippets"][i] = snippet
            return
    data["snippets"].append(snippet)


def upsert(raw: dict) -> dict:
    with _LOCK:
        data = load()
        tid = str(raw.get("id") or "")
        merged = cards(data)
        target = next((s for s in merged if s["id"] == tid), None) if tid else None
        snippet = normalize(raw, target)

        if target is None:
            base, n = snippet["id"], 2
            while any(s["id"] == snippet["id"] for s in merged):
                snippet["id"] = f"{base}-{n}"
                n += 1
            data["snippets"].append(snippet)
        else:
            _put(data, target["id"], snippet)
        save(data)
        return snippet


def delete(tid: str) -> bool:
    with _LOCK:
        data = load()
        existed = any(s.get("id") == tid for s in cards(data))
        data["snippets"] = [
            s for s in data["snippets"]
            if not (isinstance(s, dict) and s.get("id") == tid)
        ]
        if tid in BUILTIN_IDS:
            removed = [x for x in (data.get("removed") or []) if x != tid]
            removed.append(tid)
            data["removed"] = removed
        if not existed:
            return False
        save(data)
        return True


def get(tid: str) -> dict | None:
    return next((s for s in cards() if s["id"] == tid), None)


def set_cwd(tid: str, cwd: str) -> dict:
    """只改工作目录。

    卡片上点一下就能改，不用进「编辑」弹窗——改完立刻生效。
    相对路径按工具目录算（和别处一样）。
    """
    with _LOCK:
        data = load()
        target = next((s for s in cards(data) if s["id"] == tid), None)
        if target is None:
            raise KeyError(tid)
        resolved = resolve_cwd(cwd)
        if not resolved.is_dir():
            raise ValueError(f"目录不存在：{resolved}")
        snippet = {**target, "cwd": _portable_cwd(str(resolved))}
        _put(data, tid, snippet)
        save(data)
        return snippet


def sync_builtins() -> int:
    """把清单里新增的内置命令写进 snippets.json，返回补进去的条数。

    用户改过的内置命令原样保留（规则见 merge）。
    """
    with _LOCK:
        data = load()
        merged = cards(data)
        known = {s.get("id") for s in data["snippets"] if isinstance(s, dict)}
        added = [s for s in merged if s["id"] not in known]
        if not added:
            return 0
        data["snippets"] = merged
        save(data)
        return len(added)


def remember(tid: str, code: int, duration: float, cwd: str = "") -> None:
    with _LOCK:
        data = load()
        data["history"].insert(0, {
            "id": tid,
            "at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "code": code,
            "duration": round(duration, 1),
            "cwd": cwd,
        })
        data["history"] = data["history"][:30]
        save(data)
