"""按关键词 / 来源 / 启用状态过滤启动项。

搜索有三条硬规矩：

1. **只在已扫到的结果里过滤**，不重新扫。搜索是「看已经扫到的东西」，
   不是「再扫一遍」——扫一次要好几秒，每敲一个字就重扫一次既慢，
   又可能扫出和上一次不一样的结果。
2. **按普通文本匹配**：搜索词原样当字符串比大小写，不拼正则。
   用户输入 `.*` 就是在找名字里真有一串 `.*` 的东西，不是「匹配一切」。
3. **空格分隔按「与」**：`docker desktop` 要求两段都命中才算。
"""

from __future__ import annotations

SOURCE_LABEL = {
    "registry": "注册表",
    "folder": "启动文件夹",
    "task": "计划任务",
    "service": "服务",
}

# 搜索范围：只搜这四个字段
SEARCH_FIELDS = ("name", "command", "location", "note")

# 界面上那句小字——前端和这里的空态文案用的是同一句，免得两边说的不是一回事
HINT = "按名称 / 命令 / 位置 / 说明搜"

ALL = "all"


def keywords(query: str) -> list[str]:
    """把搜索词拆成关键词：空白分隔、全部小写。

    空串、纯空白都算「没搜」。
    """
    if not query:
        return []
    return [word.casefold() for word in str(query).split() if word]


def haystack(item: dict) -> str:
    """条目里参与搜索的文本，拼成一段再比。"""
    parts = []
    for field in SEARCH_FIELDS:
        value = item.get(field)
        if value:
            parts.append(str(value))
    return "\n".join(parts).casefold()


def matches(item: dict, words: list[str]) -> bool:
    """所有关键词都要命中（与）。没有关键词时一律命中。"""
    if not words:
        return True
    text = haystack(item)
    return all(word in text for word in words)


def filter_items(items, query: str = "", source: str = ALL,
                 enabled_only: bool = False) -> list[dict]:
    """搜索 + 来源 + 只看已启用，三个条件同时成立才算命中。"""
    words = keywords(query)
    out: list[dict] = []
    for item in items or []:
        if source and source != ALL and item.get("source") != source:
            continue
        if enabled_only and not item.get("enabled"):
            continue
        if not matches(item, words):
            continue
        out.append(item)
    return out


def empty_message(query: str = "", source: str = ALL, enabled_only: bool = False,
                  total: int = 0, scanned: bool = True) -> str:
    """空态文案：让人一眼看出是「搜错了」还是「这一类本来就没有」。

    搜的时候一定要带上当前搜索词——不然用户分不清是自己搜错了，
    还是这东西真的没有。
    """
    if not scanned:
        return "还没扫描。点右上角「开始扫描」先扫一遍。"

    words = keywords(query)
    label = SOURCE_LABEL.get(source, source)

    if words:
        原样 = " ".join(str(query).split())
        parts = [f"没有匹配「{原样}」的启动项。"]
        if total:
            parts.append(f"一共扫到 {total} 条。")
        parts.append(f"搜索范围：{HINT}（不区分大小写，空格分隔按「与」）。")
        if source and source != ALL:
            parts.append(f"当前只看{label}。")
        if enabled_only:
            parts.append("当前只看已启用的。")
        parts.append("换个词试试，或者按 Esc 清空搜索框。")
        return "".join(parts)

    if source and source != ALL:
        if enabled_only:
            return f"{label}里没有已启用的。"
        return f"{label}这一类一条都没采到。"
    if enabled_only:
        return "没有已启用的启动项。"
    return "一条启动项都没扫到。"
