"""隔离区：把判定为多余的文件**挪走**，而不是删掉。

挪到一个批次目录里，并写一份 manifest 记录「它原来在哪」。
之后可以整批还原。

这是它和「删除」的根本区别：删掉就回不来了，挪走还能还原。
所以这里的每个操作都留着退路：
  · 挪之前记录原路径、大小、修改时间
  · 还原时按原路径放回去，父目录不存在就建
  · 原位置已经有文件了不动它，报告出来让你自己处理
  · 每一批都独立，互不影响
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

QUARANTINE_NAME = "quarantine"
MAX_BATCHES = 50


def quarantine_root(base: Path) -> Path:
    return Path(base) / QUARANTINE_NAME


def _index_path(root: Path) -> Path:
    return root / "index.json"


def _read_index(root: Path) -> list[dict]:
    try:
        data = json.loads(_index_path(root).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def _write_index(root: Path, rows: list[dict]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    tmp = _index_path(root).with_suffix(".json.tmp")
    tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(_index_path(root))


def batches(base: Path) -> list[dict]:
    """历史批次，新的在前。批次目录没了就顺手清掉索引。"""
    root = quarantine_root(base)
    rows = _read_index(root)
    alive = []
    for row in rows:
        if isinstance(row, dict) and (root / str(row.get("dir") or "")).is_dir():
            alive.append(row)
    if len(alive) != len(rows):
        _write_index(root, alive)
    return alive


def _unique_name(root: Path, stamp: str) -> str:
    name = f"batch-{stamp}"
    suffix = 1
    while (root / name).is_dir():
        name = f"batch-{stamp}-{suffix}"
        suffix += 1
    return name


def move(base: Path, paths: list[str]) -> dict:
    """把一批文件挪进隔离区。

    挪不动的（不存在、不是文件、被占用）原样返回，不会中断整批。
    """
    if not paths:
        raise RuntimeError("没有选中任何文件")

    root = quarantine_root(base)
    root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    name = _unique_name(root, stamp)
    batch_dir = root / name
    (batch_dir / "files").mkdir(parents=True, exist_ok=True)

    moved: list[dict] = []
    failed: list[dict] = []

    for index, raw in enumerate(paths):
        source = Path(raw)
        try:
            stat = source.stat()
        except OSError as exc:
            failed.append({"path": raw, "reason": f"取不到文件信息：{exc}"})
            continue
        if not source.is_file():
            failed.append({"path": raw, "reason": "不是普通文件"})
            continue

        stored = f"files/{index:05d}_{source.name}"
        target = batch_dir / stored
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.move(str(source), str(target))
        except OSError as exc:
            failed.append({"path": raw, "reason": f"挪动失败：{exc}"})
            continue
        moved.append({
            "original": str(source),
            "stored": stored,
            "size": stat.st_size,
            "mtime": int(stat.st_mtime),
        })

    record = {
        "id": name,
        "dir": name,
        "createdAt": time.time(),
        "createdText": time.strftime("%Y-%m-%d %H:%M:%S"),
        "count": len(moved),
        "bytes": sum(item["size"] for item in moved),
        "entries": moved,
    }
    if moved:
        (batch_dir / "manifest.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    rows = _read_index(root)
    rows.insert(0, record)
    for old in rows[MAX_BATCHES:]:
        shutil.rmtree(root / str(old.get("dir") or ""), ignore_errors=True)
    _write_index(root, rows[:MAX_BATCHES])

    return {"batch": record, "moved": len(moved), "failed": failed}


def undo(base: Path, batch_id: str) -> dict:
    """把一批文件按原路径放回去。"""
    root = quarantine_root(base)
    rows = _read_index(root)
    record = next((r for r in rows if r.get("id") == batch_id), None)
    if record is None:
        raise RuntimeError(f"找不到这个批次：{batch_id}")

    batch_dir = root / str(record.get("dir") or "")
    restored: list[dict] = []
    skipped: list[dict] = []

    for entry in record.get("entries") or []:
        source = batch_dir / str(entry.get("stored") or "")
        target = Path(str(entry.get("original") or ""))
        if not source.is_file():
            skipped.append({"path": str(target), "reason": "隔离区里找不到这个文件"})
            continue
        if target.exists():
            skipped.append({"path": str(target), "reason": "原位置已经有文件了，没有覆盖"})
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(source), str(target))
        except OSError as exc:
            skipped.append({"path": str(target), "reason": f"放回去失败：{exc}"})
            continue
        restored.append({"path": str(target), "size": entry.get("size") or 0})

    # 全放回去了就把批次目录清掉
    if not skipped:
        shutil.rmtree(batch_dir, ignore_errors=True)
        _write_index(root, [r for r in rows if r.get("id") != batch_id])

    return {
        "batch": batch_id,
        "restored": restored,
        "skipped": skipped,
    }


def clear(base: Path, batch_id: str) -> dict:
    """彻底删掉一个批次（连同里面的文件）。这一步不可撤销。"""
    root = quarantine_root(base)
    rows = _read_index(root)
    record = next((r for r in rows if r.get("id") == batch_id), None)
    if record is None:
        raise RuntimeError(f"找不到这个批次：{batch_id}")
    batch_dir = root / str(record.get("dir") or "")
    size = int(record.get("bytes") or 0)
    shutil.rmtree(batch_dir, ignore_errors=True)
    _write_index(root, [r for r in rows if r.get("id") != batch_id])
    return {"batch": batch_id, "freed": size}


def stats(base: Path) -> dict:
    """隔离区现在占了多少地方。

    只统计真正被挪走的文件（都在各批次的 `files/` 子目录下），
    索引与清单这类记账文件不算进去。
    """
    root = quarantine_root(base)
    if not root.is_dir():
        return {"batches": 0, "files": 0, "bytes": 0, "dir": str(root)}
    total_bytes = 0
    total_files = 0
    for current, _dirs, names in os.walk(root):
        if Path(current).name != "files":
            continue
        for name in names:
            path = Path(current) / name
            try:
                total_bytes += path.stat().st_size
                total_files += 1
            except OSError:
                continue
    return {
        "batches": len(batches(base)),
        "files": total_files,
        "bytes": total_bytes,
        "dir": str(root),
    }
