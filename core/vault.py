"""配置中心：把散在各处的配置收拢成「可快照、可对比、可还原」的一份东西。

现状：配置散在好几个文件里——工具清单在 `config/tools.json`，
SnippetBox 有 `snippets.json`，DownloadSorter 有 `sorter.json`，
DevDoctor 和 SpaceMap 各有 `config.json`。控制台的「导出配置」能把它们
打包成一个 zip 发到浏览器，但发出去之后就只是你硬盘上一个文件：
没有历史、不能对比、也不能一键还原。

这里补上缺的三件事：

  快照  每次打包存进 `data/vault/`，留一份可回溯的历史
  对比  两个快照之间逐文件比对，文本文件给出行级差异
  还原  按快照还原单个文件（还原前自动把当前版本备份成 .bak）

只管工具箱自研组件的配置。收纳进来的外部项目（LocalTrafficAnalyse 等）
不碰——它们目录里可能有密钥和抓包缓存，不该被顺手打包带走。
"""

from __future__ import annotations

import difflib
import hashlib
import json
import shutil
import time
import zipfile
from pathlib import Path

from .manifest import CONFIG_DIR, DATA_DIR

VAULT_DIR = DATA_DIR / "vault"
INDEX_PATH = VAULT_DIR / "index.json"

# 工具箱自研组件里值得备份的配置文件
CONFIG_FILES = ("config.json", "snippets.json", "sorter.json")

MAX_SNAPSHOTS = 30
MAX_TEXT_DIFF = 200_000
DIFF_CONTEXT = 3


class VaultError(RuntimeError):
    """可以直接展示给用户的失败原因。"""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_index() -> list[dict]:
    try:
        data = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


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

def _write_index(rows: list[dict]) -> None:
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = INDEX_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _原子替换(tmp, INDEX_PATH)


# --------------------------------------------------------------------------
# 采集
# --------------------------------------------------------------------------
def collect(manifest) -> list[dict]:
    """当前有哪些配置文件归配置中心管。"""
    rows: list[dict] = []
    for tool in manifest.tools:
        if tool.get("origin") == "external":
            continue
        folder = Path(tool["dir"])
        if not folder.is_dir():
            continue
        for name in CONFIG_FILES:
            path = folder / name
            if not path.is_file():
                continue
            try:
                data = path.read_bytes()
                stat = path.stat()
            except OSError:
                continue
            rows.append({
                "tool": tool["id"],
                "toolName": tool["name"],
                "name": name,
                "path": str(path),
                "size": stat.st_size,
                "mtime": int(stat.st_mtime),
                "sha256": _sha256(data),
            })
    return rows


# --------------------------------------------------------------------------
# 快照
# --------------------------------------------------------------------------
def snapshot(manifest) -> dict:
    """把当前配置打包存一份，返回这条快照的记录。"""
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    files = collect(manifest)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    name = f"config-{stamp}.zip"
    target = VAULT_DIR / name
    # 同一秒内连点两次会撞名，加个序号避开
    suffix = 1
    while target.exists():
        target = VAULT_DIR / f"config-{stamp}-{suffix}.zip"
        suffix += 1

    entries: list[dict] = []
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        # 工具清单也存一份：它是最重要的配置，但还原后需要重启控制台才生效
        manifest_path = CONFIG_DIR / "tools.json"
        if manifest_path.is_file():
            try:
                data = manifest_path.read_bytes()
                zf.writestr("tools.json", data)
                entries.append({
                    "arc": "tools.json",
                    "tool": "",
                    "toolName": "控制台清单",
                    "name": "tools.json",
                    "size": len(data),
                    "sha256": _sha256(data),
                    "needsRestart": True,
                })
            except OSError:
                pass

        for row in files:
            path = Path(row["path"])
            try:
                data = path.read_bytes()
            except OSError:
                continue
            arc = f"{row['tool']}/{row['name']}"
            zf.writestr(arc, data)
            entries.append({
                "arc": arc,
                "tool": row["tool"],
                "toolName": row["toolName"],
                "name": row["name"],
                "size": row["size"],
                "sha256": row["sha256"],
                "needsRestart": False,
            })

    record = {
        "id": target.stem,
        "file": target.name,
        "createdAt": time.time(),
        "createdText": time.strftime("%Y-%m-%d %H:%M:%S"),
        "size": target.stat().st_size,
        "count": len(entries),
        "entries": entries,
    }

    rows = _read_index()
    rows.insert(0, record)
    # 只留最近的若干份，旧的删掉，别把磁盘塞满
    for old in rows[MAX_SNAPSHOTS:]:
        try:
            (VAULT_DIR / old["file"]).unlink()
        except OSError:
            pass
    _write_index(rows[:MAX_SNAPSHOTS])
    return record


def snapshots() -> list[dict]:
    """快照历史，新的在前。索引里的文件没了就顺手清掉。"""
    rows = _read_index()
    alive: list[dict] = []
    changed = False
    for row in rows:
        if not isinstance(row, dict):
            changed = True
            continue
        if not (VAULT_DIR / str(row.get("file") or "")).is_file():
            changed = True
            continue
        alive.append(row)
    if changed:
        _write_index(alive)
    return alive


def _snapshot_path(snapshot_id: str) -> Path:
    for row in _read_index():
        if row.get("id") == snapshot_id:
            path = VAULT_DIR / str(row.get("file") or "")
            if path.is_file():
                return path
            break
    raise VaultError(f"找不到这个快照：{snapshot_id}")


def _entries_of(snapshot_id: str) -> dict[str, dict]:
    for row in _read_index():
        if row.get("id") == snapshot_id:
            out: dict[str, dict] = {}
            for entry in row.get("entries") or []:
                if isinstance(entry, dict) and entry.get("arc"):
                    out[str(entry["arc"])] = entry
            return out
    raise VaultError(f"找不到这个快照：{snapshot_id}")


# --------------------------------------------------------------------------
# 对比
# --------------------------------------------------------------------------
def _read_arc(zip_path: Path, arc: str) -> bytes:
    with zipfile.ZipFile(zip_path) as zf:
        try:
            return zf.read(arc)
        except KeyError:
            raise VaultError(f"快照里没有这个文件：{arc}")


def _text_diff(old: bytes, new: bytes, label: str) -> list[str]:
    """文本文件的行级差异。"""
    try:
        old_text = old.decode("utf-8")
        new_text = new.decode("utf-8")
    except UnicodeDecodeError:
        return ["（二进制文件，不做逐行对比）"]
    diff = difflib.unified_diff(
        old_text.splitlines(),
        new_text.splitlines(),
        fromfile=f"{label} · 旧",
        tofile=f"{label} · 新",
        lineterm="",
        n=DIFF_CONTEXT,
    )
    return list(diff)[:MAX_TEXT_DIFF]


def diff(a: str, b: str) -> dict:
    """两个快照之间的差异。a 是旧的，b 是新的。"""
    path_a = _snapshot_path(a)
    path_b = _snapshot_path(b)
    entries_a = _entries_of(a)
    entries_b = _entries_of(b)

    rows: list[dict] = []
    for arc in sorted(set(entries_a) | set(entries_b)):
        in_a = arc in entries_a
        in_b = arc in entries_b
        if in_a and not in_b:
            rows.append({"arc": arc, "status": "removed",
                         "label": entries_a[arc].get("toolName") or arc})
            continue
        if in_b and not in_a:
            rows.append({"arc": arc, "status": "added",
                         "label": entries_b[arc].get("toolName") or arc})
            continue
        sha_a = entries_a[arc].get("sha256")
        sha_b = entries_b[arc].get("sha256")
        if sha_a == sha_b:
            rows.append({"arc": arc, "status": "same",
                         "label": entries_b[arc].get("toolName") or arc})
            continue
        try:
            old = _read_arc(path_a, arc)
            new = _read_arc(path_b, arc)
        except VaultError:
            continue
        rows.append({
            "arc": arc,
            "status": "changed",
            "label": entries_b[arc].get("toolName") or arc,
            "diff": _text_diff(old, new, arc),
        })

    counts = {"added": 0, "removed": 0, "changed": 0, "same": 0}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {"a": a, "b": b, "rows": rows, "counts": counts}


# --------------------------------------------------------------------------
# 还原
# --------------------------------------------------------------------------
def _target_for(arc: str, manifest) -> Path:
    """快照里的相对路径 -> 磁盘上的实际路径。"""
    if arc == "tools.json":
        return CONFIG_DIR / "tools.json"
    parts = arc.replace("\\", "/").split("/")
    if len(parts) != 2 or parts[1] not in CONFIG_FILES:
        raise VaultError(f"不在还原范围内的路径：{arc}")
    known = {t["id"]: t for t in manifest.tools if t.get("origin") != "external"}
    tool = known.get(parts[0])
    if tool is None:
        raise VaultError(f"找不到对应的工具：{parts[0]}")
    return Path(tool["dir"]) / parts[1]


def restore(snapshot_id: str, arc: str, manifest) -> dict:
    """按快照还原一个文件。还原前把当前版本备份成 .bak。"""
    zip_path = _snapshot_path(snapshot_id)
    entries = _entries_of(snapshot_id)
    if arc not in entries:
        raise VaultError(f"这个快照里没有 {arc}")

    target = _target_for(arc, manifest)
    data = _read_arc(zip_path, arc)

    # 先校验内容像不像 JSON——别拿一份坏文件把现有配置顶掉
    if arc.endswith(".json"):
        try:
            json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError(f"快照里的 {arc} 不是合法 JSON，已放弃还原：{exc}")

    backup = ""
    if target.is_file():
        backup = str(target.with_suffix(target.suffix + ".bak"))
        try:
            shutil.copy2(target, backup)
        except OSError as exc:
            raise VaultError(f"备份当前文件失败，已放弃还原：{exc}")

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    except OSError as exc:
        raise VaultError(f"写回失败：{exc}")

    return {
        "arc": arc,
        "path": str(target),
        "backup": backup,
        "needsRestart": arc == "tools.json",
    }
