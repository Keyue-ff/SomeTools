"""配置与规则匹配。

归档规则很朴素：按扩展名把文件分到某个子目录，仅此而已。
不递归、不做内容识别、不猜意图——越简单越不会伤到人。
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

SELF = Path(__file__).resolve().parents[2]
CONFIG_PATH = SELF / "sorter.json"
LOCK = threading.RLock()

# 浏览器和下载工具留下的临时后缀：这些还在写，绝不碰
PARTIAL_SUFFIX = (
    ".crdownload", ".part", ".partial", ".download", ".opdownload",
    ".tmp", ".!ut", ".td", ".aria2", ".___",
)


def default_watch() -> str:
    home = os.environ.get("USERPROFILE") or str(Path.home())
    downloads = Path(home) / "Downloads"
    return str(downloads if downloads.is_dir() else Path(home))


def defaults() -> dict:
    return {
        "version": 1,
        "watch": default_watch().replace("\\", "/"),
        "minAgeMinutes": 10,
        "default": "其它",
        "rules": [
            {"id": "setup", "name": "安装包", "ext": [".exe", ".msi", ".msix", ".appx"], "to": "软件/安装包"},
            {"id": "archive", "name": "压缩包", "ext": [".zip", ".7z", ".rar", ".tar", ".gz", ".xz"], "to": "软件/压缩包"},
            {"id": "doc", "name": "文档", "ext": [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".md", ".csv"], "to": "文档/{yyyy}-{MM}"},
            {"id": "image", "name": "图片", "ext": [".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico"], "to": "图片"},
            {"id": "media", "name": "音视频", "ext": [".mp4", ".mkv", ".avi", ".mov", ".mp3", ".flac", ".wav", ".m4a"], "to": "媒体"},
            {"id": "code", "name": "代码与配置", "ext": [".py", ".js", ".ts", ".json", ".yaml", ".yml", ".ini", ".bat", ".ps1"], "to": "代码"},
        ],
        "runs": [],
    }


def load() -> dict:
    with LOCK:
        if not CONFIG_PATH.is_file():
            data = defaults()
            save(data)
            return data
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = defaults()
        if not isinstance(data.get("rules"), list):
            data["rules"] = defaults()["rules"]
        if not isinstance(data.get("runs"), list):
            data["runs"] = []
        if not data.get("watch"):
            data["watch"] = defaults()["watch"]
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
    with LOCK:
        tmp = CONFIG_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        _原子替换(tmp, CONFIG_PATH)


# --------------------------------------------------------------------------
# 规则
# --------------------------------------------------------------------------
def normalize_rule(raw: dict) -> dict:
    name = str(raw.get("name") or "").strip() or "未命名规则"
    ext = raw.get("ext") or []
    if isinstance(ext, str):
        ext = [e for e in re.split(r"[,\s]+", ext) if e]
    clean = []
    for item in ext:
        item = str(item).strip().lower()
        if not item:
            continue
        if not item.startswith("."):
            item = "." + item
        clean.append(item)
    to = str(raw.get("to") or "").strip()
    if not to:
        raise ValueError("规则的目标目录不能为空")
    return {
        "id": str(raw.get("id") or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or f"r{int(time.time())}"),
        "name": name,
        "ext": clean,
        "to": to.replace("\\", "/").strip("/"),
    }


def expand_target(template: str, mtime: float) -> str:
    """支持 {yyyy} {MM} {dd} 三种时间占位。"""
    stamp = time.localtime(mtime)
    return (template
            .replace("{yyyy}", f"{stamp.tm_year:04d}")
            .replace("{MM}", f"{stamp.tm_mon:02d}")
            .replace("{dd}", f"{stamp.tm_mday:02d}"))


def match_rule(rules: list[dict], filename: str) -> dict | None:
    ext = os.path.splitext(filename)[1].lower()
    for rule in rules:
        if ext and ext in rule.get("ext", []):
            return rule
    return None


def is_partial(filename: str) -> bool:
    lowered = filename.lower()
    return any(lowered.endswith(suffix) for suffix in PARTIAL_SUFFIX)


def unique_path(target: Path) -> Path:
    """同名绝不覆盖：改成「名字 (1).扩展名」。"""
    if not target.exists():
        return target
    stem, suffix = target.stem, target.suffix
    for i in range(1, 1000):
        candidate = target.with_name(f"{stem} ({i}){suffix}")
        if not candidate.exists():
            return candidate
    raise RuntimeError(f"同名文件太多：{target.name}")


def inside(root: str, path: str) -> bool:
    try:
        root_abs = os.path.abspath(root)
        path_abs = os.path.abspath(path)
        return os.path.commonpath([root_abs, path_abs]) == root_abs
    except ValueError:
        return False
