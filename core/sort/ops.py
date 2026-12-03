"""预览与执行。

三条红线写死在这里：
  1. 只移动文件，绝不覆盖同名（冲突自动改名为 "名字 (1).ext"）
  2. 不碰还在下载的文件（临时后缀 + 两次采样体积变化）
  3. 每次执行都留可逆记录，撤销能把文件原样搬回去
"""

from __future__ import annotations

import os
import shutil
import stat
import time
from pathlib import Path

from . import config


def _file_identity(path: str) -> list[int] | None:
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    birth = getattr(info, "st_birthtime_ns", info.st_ctime_ns if os.name == "nt" else 0)
    if info.st_ino:
        return [info.st_dev, info.st_ino, birth]
    return [info.st_dev, info.st_size, info.st_mtime_ns, birth]


def plan(cfg: dict | None = None) -> dict:
    """只读扫描，产出「将要把 A 移到 B」的清单，不动任何文件。"""
    cfg = cfg or config.load()
    watch = os.path.abspath(cfg.get("watch") or "")
    if not os.path.isdir(watch):
        raise RuntimeError(f"下载目录不存在：{watch}")

    rules = cfg.get("rules") or []
    default_dir = str(cfg.get("default") or "其它").strip("/")
    min_age = float(cfg.get("minAgeMinutes") or 0) * 60
    now = time.time()

    try:
        entries = list(os.scandir(watch))
    except OSError as exc:
        raise RuntimeError(f"读不了下载目录：{exc}")

    files = [e for e in entries if e.is_file(follow_symlinks=False)]

    # 两次采样看体积有没有变化：变了就是还在写
    sizes_first = {}
    for entry in files:
        try:
            sizes_first[entry.path] = entry.stat().st_size
        except OSError:
            pass
    time.sleep(0.35)
    changed = set()
    for path, old_size in sizes_first.items():
        try:
            if os.stat(path).st_size != old_size:
                changed.add(path)
        except OSError:
            changed.add(path)

    items = []
    for entry in files:
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue

        age = now - st.st_mtime
        rule = config.match_rule(rules, entry.name)
        target_dir = config.expand_target(rule["to"] if rule else default_dir, st.st_mtime)
        dest_dir = os.path.join(watch, target_dir)

        status = "ready"
        note = ""
        if config.is_partial(entry.name):
            status, note = "writing", "临时后缀，可能还在下载"
        elif entry.path in changed:
            status, note = "writing", "扫描期间体积在变，可能正在下载"
        elif min_age and age < min_age:
            status, note = "young", f"刚下载 {int(age / 60)} 分钟，未到最小年龄"

        dest = os.path.join(dest_dir, entry.name)
        if status == "ready":
            try:
                dest = str(config.unique_path(Path(dest)))
            except RuntimeError as exc:
                status, note = "conflict", str(exc)

        items.append({
            "src": entry.path,
            "name": entry.name,
            "size": st.st_size,
            "modified": st.st_mtime,
            "ruleId": rule["id"] if rule else "",
            "ruleName": rule["name"] if rule else "其它",
            "target": target_dir,
            "dest": dest,
            "status": status,
            "note": note,
        })

    items.sort(key=lambda x: -x["size"])
    ready = [i for i in items if i["status"] == "ready"]
    return {
        "watch": watch,
        "items": items,
        "summary": {
            "total": len(items),
            "ready": len(ready),
            "readyBytes": sum(i["size"] for i in ready),
            "skipped": len(items) - len(ready),
        },
    }


def apply(paths: list[str], cfg: dict | None = None) -> dict:
    """真正移动。只处理明确勾选的、状态为 ready 的顶层文件。"""
    with config.LOCK:
        return _apply(paths, cfg)


def _apply(paths: list[str], cfg: dict | None) -> dict:
    cfg = cfg or config.load()
    watch = os.path.abspath(cfg.get("watch") or "")
    rules = cfg.get("rules") or []
    default_dir = str(cfg.get("default") or "其它").strip("/")

    # 重新算一遍计划，避免用旧清单移动已经变化的文件
    fresh = {item["src"]: item for item in plan(cfg)["items"]}
    wanted = [os.path.abspath(p) for p in paths]

    moved = []
    results = []
    for src in wanted:
        item = fresh.get(src)
        if not item:
            results.append({"src": src, "ok": False, "error": "不在当前预览里，已跳过"})
            continue
        if item["status"] != "ready":
            results.append({"src": src, "ok": False, "error": item["note"] or "状态不允许移动"})
            continue
        if not config.inside(watch, src):
            results.append({"src": src, "ok": False, "error": "不在下载目录内，已拒绝"})
            continue
        if os.path.isdir(src) or not os.path.isfile(src):
            results.append({"src": src, "ok": False, "error": "不是普通文件"})
            continue

        dest = item["dest"]
        try:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if os.path.exists(dest):
                dest = str(config.unique_path(Path(dest)))   # 双保险：执行时再避一次重名
            shutil.move(src, dest)
            moved.append({"from": src, "to": dest, "size": item["size"], "identity": _file_identity(dest)})
            results.append({"src": src, "ok": True, "dest": dest, "size": item["size"], "rule": item["ruleName"]})
        except OSError as exc:
            results.append({"src": src, "ok": False, "error": f"移动失败：{exc}"})

    freed = sum(m["size"] for m in moved)
    # 运行号按秒算会撞：同一秒里归档两次，两条记录就成了一条，
    # 先归档的那次就再也撤不回来了。补一个后缀保证唯一。
    run = None
    if moved:
        data = config.load()
        base_id = f"run-{int(time.time())}"
        run_id = base_id
        known_ids = {row.get("id") for row in data["runs"]}
        suffix = 2
        while run_id in known_ids:
            run_id = f"{base_id}-{suffix}"
            suffix += 1
        run = {
            "id": run_id,
            "at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "watch": watch,
            "moved": len(moved),
            "bytes": freed,
            "entries": moved,
            "undone": False,
        }
        data["runs"].insert(0, run)
        data["runs"] = data["runs"][:20]
        config.save(data)

    return {
        "run": run,
        "results": results,
        "summary": {
            "moved": len(moved),
            "failed": len(results) - len(moved),
            "bytes": freed,
        },
    }


def _path_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _was_restored(entry: dict, run: dict, newer_paths: set[str]) -> bool:
    if entry.get("restored"):
        return True
    if run.get("undoStarted") and entry.get("identity"):
        return not os.path.lexists(entry["to"]) and _file_identity(entry["from"]) == entry["identity"]
    # 旧版可能把部分还原的批次标为完成。归档处还存在的文件仍可撤销。
    return (bool(run.get("undone")) and _path_key(entry["to"]) not in newer_paths
            and not os.path.lexists(entry["to"]) and os.path.isfile(entry["from"]))


def history() -> list[dict]:
    rows = []
    newer_paths: set[str] = set()
    for run in config.load()["runs"]:
        restored = sum(_was_restored(entry, run, newer_paths) for entry in run["entries"])
        rows.append({**run, "restoredCount": restored, "undone": restored == len(run["entries"])})
        newer_paths.update(_path_key(entry["to"]) for entry in run["entries"])
    return rows


def undo(run_id: str) -> dict:
    """逐文件记录还原结果，原位置冲突的条目可再次撤销。"""
    with config.LOCK:
        data = config.load()
        index = next((i for i, row in enumerate(data["runs"]) if row["id"] == run_id), None)
        if index is None:
            raise RuntimeError("找不到这次归档记录")
        run = data["runs"][index]
        newer_paths = {_path_key(entry["to"]) for row in data["runs"][:index] for entry in row["entries"]}
        entries = [(entry, _was_restored(entry, run, newer_paths)) for entry in reversed(run["entries"])]
        already = sum(restored for _, restored in entries)
        if already == len(run["entries"]):
            raise RuntimeError("这次归档已经撤销过了")

        # 先保存待恢复文件的身份。即使移动后写入状态失败，也可以用原位置的身份补认结果。
        for entry, restored in entries:
            if restored:
                entry["restored"] = True
            elif not entry.get("identity") and _path_key(entry["to"]) not in newer_paths:
                entry["identity"] = _file_identity(entry["to"])
        run["undoStarted"] = True
        config.save(data)

        back = 0
        results = []
        for entry, restored in entries:
            src, dest = entry["to"], entry["from"]
            result = {"path": dest, "original": dest, "archived": src}
            if restored:
                results.append({**result, "ok": True, "state": "already-restored"})
                continue
            identity = _file_identity(src)
            if _path_key(src) in newer_paths:
                error = "这个归档位置已被较新的批次使用"
            elif identity is None:
                error = "文件已不在归档位置"
            elif identity != entry["identity"]:
                error = "归档位置的文件已发生变化"
            elif os.path.lexists(dest):
                error = "原位置已被新文件占用"
            else:
                try:
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    shutil.move(src, dest)
                except OSError as exc:
                    error = f"移回失败：{exc}"
                else:
                    entry["restored"] = True
                    back += 1
                    results.append({**result, "ok": True, "state": "restored"})
                    continue
            results.append({**result, "path": src, "ok": False, "state": "pending", "error": error})

        remaining = len(run["entries"]) - already - back
        run["undone"] = remaining == 0
        response = {"restored": back, "alreadyRestored": already, "remaining": remaining, "results": results}
        try:
            config.save(data)
        except OSError:
            response["warning"] = "恢复完成后写入历史失败，重新打开历史时将按文件位置核对。"
        return response
