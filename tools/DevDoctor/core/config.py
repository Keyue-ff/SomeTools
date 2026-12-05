"""配置：默认值、每个键的说明、现成的模板。

用户怕的不是「配置项多」，是「不知道这个键填什么」。
所以这里把每个键的用途、类型、默认值、例子都摊在明面上，
再给几套可以直接套用的模板——套用之前先预览会检查什么，别让人盲套。

模板**不动 roots**：项目目录是用户自己的东西，套模板不该把它冲掉。
"""

from __future__ import annotations

import json
from pathlib import Path

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.json"

DEFAULTS: dict = {
    "roots": [],
    "groups": [],
    "venvScanDepth": 4,
    "venvScanBudgetSeconds": 20,
    "autoDetectRoots": True,
}

SCHEMA: list[dict] = [
    {
        "key": "roots",
        "type": "字符串数组",
        "default": "[]",
        "desc": "要体检的项目目录。体检时在这些目录里找虚拟环境。"
                "相对路径按本工具所在目录算（\"../../..\" 就是工具箱的上一层）。",
        "example": '["D:\\\\work\\\\myproj", "../../.."]',
    },
    {
        "key": "groups",
        "type": "字符串数组",
        "default": "[]（全查）",
        "desc": "只跑哪几组检查。空数组 = 全部都跑；填了 id 就只跑填的那些。"
                "可用的 id：python、venv、mirror、node、network、git、path、system。",
        "example": '["python", "path", "git"]',
    },
    {
        "key": "venvScanDepth",
        "type": "整数",
        "default": "4",
        "desc": "找虚拟环境时往下翻几层。目录越深越慢，0 = 不找虚拟环境。",
        "example": "4",
    },
    {
        "key": "venvScanBudgetSeconds",
        "type": "整数",
        "default": "20",
        "desc": "找虚拟环境的时间预算（秒）。超时就返回已经找到的部分，不算失败。",
        "example": "20",
    },
    {
        "key": "autoDetectRoots",
        "type": "布尔",
        "default": "true",
        "desc": "roots 为空时，是否自动用默认目录（本工具所在的项目根 + 用户目录）。",
        "example": "true",
    },
]

TEMPLATES: list[dict] = [
    {
        "id": "quick",
        "name": "最小检查",
        "desc": "最快的自检：解释器、PATH、Git 三项。不扫虚拟环境，一两秒出结果，"
                "适合刚装完系统先扫一眼。",
        "config": {
            "groups": ["python", "path", "git"],
            "venvScanDepth": 0,
            "venvScanBudgetSeconds": 5,
            "autoDetectRoots": False,
        },
    },
    {
        "id": "full",
        "name": "开发环境全查",
        "desc": "全部八组都查，含虚拟环境扫描（4 层 / 20 秒预算）。这是默认那套。",
        "config": {
            "groups": [],
            "venvScanDepth": 4,
            "venvScanBudgetSeconds": 20,
            "autoDetectRoots": True,
        },
    },
    {
        "id": "network",
        "name": "只看网络与镜像",
        "desc": "只查代理与网络、软件源与镜像两项。装包慢、连不上的时候用这个。",
        "config": {
            "groups": ["network", "mirror"],
            "venvScanDepth": 0,
            "venvScanBudgetSeconds": 5,
            "autoDetectRoots": False,
        },
    },
    {
        "id": "python",
        "name": "Python 专查",
        "desc": "只看解释器和虚拟环境：版本、PATH 里的先后、venv 有没有搬过家。",
        "config": {
            "groups": ["python", "venv"],
            "venvScanDepth": 4,
            "venvScanBudgetSeconds": 20,
            "autoDetectRoots": True,
        },
    },
]


# --------------------------------------------------------------------------
# 读写
# --------------------------------------------------------------------------
def _as_bool(value, fallback: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    if isinstance(value, (int, float)):
        return bool(value)
    return fallback


def _as_int(value, fallback: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def normalize(data: dict) -> dict:
    """把配置收拾成规规矩矩的一份：类型对、值在合理范围内。"""
    raw = data if isinstance(data, dict) else {}
    out = dict(DEFAULTS)

    roots = raw.get("roots")
    if isinstance(roots, list):
        out["roots"] = [str(r).strip() for r in roots if isinstance(r, str) and r.strip()]

    groups = raw.get("groups")
    if isinstance(groups, list):
        out["groups"] = [str(g).strip() for g in groups if isinstance(g, str) and g.strip()]

    out["venvScanDepth"] = max(0, _as_int(raw.get("venvScanDepth"), DEFAULTS["venvScanDepth"]))
    out["venvScanBudgetSeconds"] = max(
        0, _as_int(raw.get("venvScanBudgetSeconds"), DEFAULTS["venvScanBudgetSeconds"])
    )
    out["autoDetectRoots"] = _as_bool(raw.get("autoDetectRoots"), DEFAULTS["autoDetectRoots"])
    return out


def load(path: Path | None = None) -> dict:
    target = Path(path) if path else CONFIG_PATH
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        data = {}
    return normalize(data if isinstance(data, dict) else {})


def save(data: dict, path: Path | None = None) -> dict:
    target = Path(path) if path else CONFIG_PATH
    cfg = normalize(data)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass
    return cfg


# --------------------------------------------------------------------------
# 模板
# --------------------------------------------------------------------------
def find_template(template_id: str) -> dict:
    for tpl in TEMPLATES:
        if tpl["id"] == template_id:
            return tpl
    raise RuntimeError(f"没有这套模板：{template_id}")


def _split_groups(groups: list[str], known: list[tuple[str, str]]) -> tuple[list[str], list[str]]:
    """按配置把分组拆成「会查的」和「不查的」。空 = 全查。"""
    wanted = {str(g) for g in groups or []}
    included = [name for gid, name in known if not wanted or gid in wanted]
    excluded = [name for gid, name in known if wanted and gid not in wanted]
    return included, excluded


def preview(template_id: str, current: dict, known: list[tuple[str, str]]) -> dict:
    """套用之前先看看会检查什么。"""
    tpl = find_template(template_id)
    groups = tpl["config"].get("groups") or []
    included, excluded = _split_groups(groups, known)
    return {
        "id": tpl["id"],
        "name": tpl["name"],
        "description": tpl["desc"],
        "groups": groups,
        "included": included,
        "excluded": excluded,
        "venvScan": bool(tpl["config"].get("venvScanDepth")),
        "rootsKept": list(current.get("roots") or []),
        "config": dict(tpl["config"]),
    }


def apply_template(template_id: str, current: dict) -> dict:
    """套模板：只改模板管的那些键，roots 原样留着。"""
    tpl = find_template(template_id)
    merged = dict(current)
    merged.update(tpl["config"])
    merged["roots"] = list(current.get("roots") or [])
    return normalize(merged)


def active_summary(cfg: dict, known: list[tuple[str, str]]) -> dict:
    """当前这份配置实际会查什么。"""
    included, excluded = _split_groups(cfg.get("groups") or [], known)
    return {
        "included": included,
        "excluded": excluded,
        "groups": list(cfg.get("groups") or []),
        "venvScan": bool(cfg.get("venvScanDepth")),
        "roots": list(cfg.get("roots") or []),
    }
