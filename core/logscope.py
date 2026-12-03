"""日志聚合：把各处的日志合成一条时间线。

控制台现在的日志抽屉一次只看一个工具的日志。可实际排查时最常问的是
「这几个东西刚才是不是一起报错了」——那需要把多个来源摆到同一条时间线上看。

这里做的是聚合，不做分析：

  来源  工具箱各工具的日志 + 用户自己指定的文件或目录
  时间  优先从行内抽时间戳；抽不到就沿用该文件上一个已知时间；
        再抽不到就用文件的修改时间
  高亮  ERROR / WARN / Traceback 之类的关键词，或者自己写的正则
  跟随  多个文件一起 tail
  导出  把筛选结果导成一份文本

聚合只读文件，不改任何东西。
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime
from pathlib import Path

from .manifest import DATA_DIR, LOG_DIR, project_path, project_relative

SOURCES_FILE = DATA_DIR / "logsources.json"
MAX_LINES = 800
MAX_TAIL_BYTES = 400_000
MAX_USER_SOURCES = 20

# 行内时间戳：尽量多认几种，省得聚合出来全是「不知道什么时候」
ZONE_SUFFIX = r"(?:[Zz]|[+-]\d{2}:?\d{2})(?!\w)"
TIME_PATTERNS = (
    re.compile(r"(\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}"
               rf"(?:[.,]\d+)?(?:[ \t]*{ZONE_SUFFIX})?)"),
    re.compile(r"(\d{2}:\d{2}:\d{2})"),
)

# 级别规则：命中第一条就算那个级别
LEVEL_RULES = (
    ("错误", re.compile(r"\b(ERROR|CRITICAL|FATAL)\b|Traceback|Exception|错误|失败|崩溃", re.I)),
    ("警告", re.compile(r"\bWARN(?:ING)?\b|警告", re.I)),
)


class LogScopeError(RuntimeError):
    """可以直接展示给用户的失败原因。"""


# --------------------------------------------------------------------------
# 用户自定义来源
# --------------------------------------------------------------------------
def _read_user_sources() -> list[dict]:
    try:
        data = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    return [
        {**row, "path": str(project_path(row["path"]))}
        for row in data if isinstance(row, dict) and isinstance(row.get("path"), str) and row["path"]
    ]


def _write_user_sources(rows: list[dict]) -> None:
    SOURCES_FILE.parent.mkdir(parents=True, exist_ok=True)
    rows = [{**row, "path": project_relative(Path(row["path"]))} for row in rows]
    tmp = SOURCES_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(SOURCES_FILE)


def add_source(path: str) -> dict:
    """加一个自己指定的日志来源（文件或目录）。"""
    raw = str(path or "").strip()
    if not raw:
        raise LogScopeError("路径不能为空")
    target = project_path(raw).resolve()
    if not target.exists():
        raise LogScopeError(f"路径不存在：{raw}")
    if not (target.is_file() or target.is_dir()):
        raise LogScopeError(f"不支持的路径类型：{raw}")

    rows = _read_user_sources()
    key = str(target).lower()
    for row in rows:
        if str(row.get("path", "")).lower() == key:
            return row
    if len(rows) >= MAX_USER_SOURCES:
        raise LogScopeError(f"自定义来源最多 {MAX_USER_SOURCES} 个")

    row = {
        "id": f"user-{abs(hash(key)) % 100000}",
        "name": target.name or str(target),
        "path": str(target),
        "kind": "dir" if target.is_dir() else "file",
    }
    rows.append(row)
    _write_user_sources(rows)
    return row


def remove_source(source_id: str) -> bool:
    rows = _read_user_sources()
    keep = [row for row in rows if row.get("id") != source_id]
    if len(keep) == len(rows):
        return False
    _write_user_sources(keep)
    return True


# --------------------------------------------------------------------------
# 来源清单
# --------------------------------------------------------------------------
def sources(manifest) -> list[dict]:
    """所有可看的来源：工具箱各工具的日志 + 用户自定义的。"""
    rows: list[dict] = []
    for tool in manifest.tools:
        path = LOG_DIR / f"{tool['id']}.log"
        rows.append({
            "id": f"tool-{tool['id']}",
            "kind": "tool",
            "name": tool["name"],
            "path": str(path),
            "exists": path.is_file(),
            "size": path.stat().st_size if path.is_file() else 0,
            "mtime": int(path.stat().st_mtime) if path.is_file() else 0,
            "toolId": tool["id"],
            "removable": False,
        })
    for row in _read_user_sources():
        path = Path(str(row.get("path") or ""))
        rows.append({
            "id": str(row.get("id") or ""),
            "kind": str(row.get("kind") or "file"),
            "name": str(row.get("name") or path.name),
            "path": str(path),
            "exists": path.exists(),
            "size": path.stat().st_size if path.is_file() else 0,
            "mtime": int(path.stat().st_mtime) if path.is_file() else 0,
            "removable": True,
        })
    return rows


def _files_of(source: dict) -> list[Path]:
    """一个来源展开成具体要读的文件。目录来源取里面的文本文件。"""
    path = Path(str(source.get("path") or ""))
    if not path.exists():
        return []
    if path.is_file():
        return [path]
    if source.get("kind") != "dir":
        return []
    out: list[Path] = []
    try:
        for child in sorted(path.rglob("*")):
            if not child.is_file():
                continue
            if child.suffix.lower() not in (".log", ".txt", ".out", ".err"):
                continue
            try:
                if child.stat().st_size > MAX_TAIL_BYTES:
                    continue
            except OSError:
                continue
            out.append(child)
            if len(out) >= 200:
                break
    except OSError:
        return out
    return out


# --------------------------------------------------------------------------
# 时间与级别
# --------------------------------------------------------------------------
def _to_epoch(text: str) -> float | None:
    """带偏移的时间换算为绝对时间，无偏移的时间按本地时区解析。"""
    text = text.strip().replace("/", "-")
    if len(text) == 8:  # 只有时分秒
        today = time.strftime("%Y-%m-%d")
        text = f"{today} {text}"
    # 兼容 Python 3.10 的 fromisoformat 输入格式。
    text = re.sub(rf"[ \t]+(?={ZONE_SUFFIX}$)", "", text)
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    text = re.sub(r"[.,](\d+)", lambda match: "." + match[1][:6].ljust(6, "0"), text)
    try:
        return datetime.fromisoformat(text).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _level(text: str) -> str:
    for name, pattern in LEVEL_RULES:
        if pattern.search(text):
            return name
    return ""


def _tail_lines(path: Path, max_bytes: int = MAX_TAIL_BYTES) -> list[str]:
    """读文件末尾的一段，按行切开。"""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                fh.readline()      # 丢掉被截断的半行
            data = fh.read()
    except OSError:
        return []
    text = data.decode("utf-8", "replace")
    lines = text.splitlines()
    return lines[-2000:]


# --------------------------------------------------------------------------
# 聚合
# --------------------------------------------------------------------------
def collect(manifest, selected: list[str] | None = None, pattern: str = "",
            limit: int = MAX_LINES) -> dict:
    """把选中的来源合成一条时间线。

    selected 为空表示全要。pattern 是额外的筛选正则（大小写不敏感）。
    """
    all_sources = sources(manifest)
    if selected:
        wanted = set(str(x) for x in selected)
        all_sources = [row for row in all_sources if row["id"] in wanted]

    rows: list[dict] = []
    for source in all_sources:
        for path in _files_of(source):
            try:
                fallback = path.stat().st_mtime
            except OSError:
                continue
            last = fallback
            source_time = ""
            for raw in _tail_lines(path):
                text = raw.rstrip()
                if not text:
                    continue
                stamp = None
                for pattern_re in TIME_PATTERNS:
                    match = pattern_re.search(text)
                    if match:
                        stamp = _to_epoch(match.group(1))
                        if stamp is not None:
                            captured = match.group(1)
                            source_time = captured[11:] if re.search(rf"{ZONE_SUFFIX}$", captured) else ""
                            break
                if stamp is None:
                    stamp = last
                else:
                    last = stamp
                rows.append({
                    "source": source["id"],
                    "sourceName": source["name"],
                    "file": path.name,
                    "stamp": stamp,
                    "time": source_time or time.strftime("%H:%M:%S", time.localtime(stamp)),
                    "level": _level(text),
                    "text": text,
                })

    rows.sort(key=lambda row: row["stamp"])

    matched = rows
    if pattern:
        try:
            regex = re.compile(pattern, re.I)
        except re.error as exc:
            raise LogScopeError(f"筛选用的正则不合法：{exc}")
        matched = [row for row in rows if regex.search(row["text"])]

    limit = max(20, min(MAX_LINES, int(limit or MAX_LINES)))
    return {
        "lines": matched[-limit:],
        "total": len(rows),
        "matched": len(matched),
        "truncated": len(matched) > limit,
        "levels": {
            "错误": sum(1 for row in matched if row["level"] == "错误"),
            "警告": sum(1 for row in matched if row["level"] == "警告"),
        },
        "sources": [row["id"] for row in all_sources],
    }


def export(manifest, selected: list[str] | None = None, pattern: str = "") -> str:
    """把聚合结果导出成一份纯文本。"""
    data = collect(manifest, selected, pattern, limit=MAX_LINES)
    lines = [
        f"# SomeTools 日志聚合  {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"# 共 {data['total']} 行，命中 {data['matched']} 行",
        "",
    ]
    for row in data["lines"]:
        lines.append(f"{row['time']}  [{row['sourceName']}]  {row['text']}")
    return "\n".join(lines) + "\n"
