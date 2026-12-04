"""前端布局升级的第二步：分发母本后，把各工具里重复的外壳规则清掉。

**只删「母本已经完全覆盖」的本地规则**——同��选择器，逐条声明比对，
值一样才算覆盖。只差一个值就是有意为之的覆盖，留着。

用法：
    python _meta/tests/clean_shell_rules.py            # 只报告，不改
    python _meta/tests/clean_shell_rules.py --apply    # 真删

为什么要有这一步：
母本里有外壳布局了，各工具再抄一遍，抄的那份迟早和母本长歪。
留着 = 两份实现，两套 bug。
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MOTHER = ROOT / "_meta" / "webkit.css"

# 这些是「外壳」：布局层面的，不该各工具各抄一份。
# 复合选择器（.ptable th）只要含有其中之一就算。
SHELL = {
    ".bar", ".brand", ".logo", ".brand-text", ".bar-right",
    ".main", ".empty", ".grow", ".stats", ".stat", ".stat-label",
    ".filters", ".chip", ".filter-meta", ".tablewrap", ".ptable",
    ".actionbar", ".pick-info", ".explain", ".explain-item",
    ".modal", ".scan-chip", ".toasts",
}

规则 = re.compile(r"([^{}]+)\{([^{}]*)\}", re.S)


def 拆声明(体: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for 一条 in 去注释(体).split(";"):
        一条 = 一条.strip()
        if not 一条 or ":" not in 一条:
            continue
        名, _, 值 = 一条.partition(":")
        out[名.strip().lower()] = 值.strip()
    return out


注释 = re.compile(r"/\*.*?\*/", re.S)


def 去注释(文本: str) -> str:
    return 注释.sub(" ", 文本)


def 顶层规则(css: str) -> list[tuple[str, str, str, int, int]]:
    """返回 (选择器, 体, 整块, 起, 止)。**只取顶层**——@media / @keyframes 里的不算。

    不能用正则一把梭：`@media { .bar { ... } }` 这种嵌套，
    正则分不清内外，会把媒体查询里的规则当成顶层的。
    所以自己扫，记括号深度。

    选择器和声明体里的注释都要去掉：
    上面那段 `/* ---- 顶栏 ---- */` 会被算进选择器，
    `width: 100px; /* 说明 */ min-width: 0` 里的说明会被算进声明名。
    """
    出 = []
    i = 0
    n = len(css)
    while i < n:
        块起 = css.find("{", i)
        if 块起 < 0:
            break
        选择器 = 去注释(css[i:块起]).strip()
        # 找到这个块自己的配对右括号
        深度 = 1
        j = 块起 + 1
        while j < n and 深度:
            if css[j] == "{":
                深度 += 1
            elif css[j] == "}":
                深度 -= 1
            j += 1
        体 = css[块起 + 1: j - 1]
        if 选择器 and not 选择器.startswith("@") and "," not in 选择器:
            出.append((选择器, 体, css[i:j], i, j))
        i = j
    return 出


def 是外壳选择器(选择器: str) -> bool:
    return any(类 in 选择器.split() or 类 in 选择器 for 类 in SHELL)


def 建母本表(css: str) -> dict[str, dict[str, str]]:
    表: dict[str, dict[str, str]] = {}
    for 头, 体, _, 起, 止 in 顶层规则(css):
        表.setdefault(头, {}).update(拆声明(体))
    return 表


def 删规则(css: str, 要删: list[tuple[int, int]]) -> str:
    """按 (起, 止) 区间删除规则块。

    **从后往前删**。一条一条从头删会互相依赖：删掉第 1 条时带走了它后面的
    换行，第 2 条原本的整块文本就找不到了，于是「没删掉」——
    实际表现是文件里留下一堆本该清掉的重复规则。

    删掉的连带它自己的标题注释（`/* ---- 顶栏 ---- */` 那种），
    留下的是空行，不是 `}.logo {` 这种断行。
    """
    for 起, 止 in sorted(要删, key=lambda x: -x[0]):
        # 往前吃掉紧挨着的那条注释（多半是这一段的标题）
        前 = css[:起].rstrip()
        注释起 = 前.rfind("/*")
        if 注释起 >= 0 and 前.endswith("*/") and "*/" not in 前[注释起 + 2:]:
            起 = 注释起
        # 紧挨着的空白也吃掉，删完留一个空行
        while 起 > 0 and css[起 - 1] in " \t\n":
            起 -= 1
        后 = 止
        while 后 < len(css) and css[后] in " \t\n":
            后 += 1
        css = css[:起] + "\n\n" + css[后:]
    return css


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="真删；默认只报告")
    args = ap.parse_args()

    母本文本 = MOTHER.read_text(encoding="utf-8")
    母本表 = 建母本表(母本文本)
    print(f"母本顶层规则：{len(母本表)} 条选择器")

    总删 = 0
    for 工具 in sorted(p.name for p in (ROOT / "tools").iterdir() if p.is_dir()):
        p = ROOT / "tools" / 工具 / "web" / "style.css"
        if not p.is_file():
            continue
        文本 = p.read_text(encoding="utf-8")
        要删 = []
        for 头, 体, _, 起, 止 in 顶层规则(文本):
            if not 是外壳选择器(头):
                continue
            本地 = 拆声明(体)
            if not 本地:
                continue
            母 = 母本表.get(头)
            if not 母:
                continue
            # 本地每一条声明都要在母本里有一样的值，才算被完全覆盖
            没被覆盖 = {k: v for k, v in 本地.items() if 母.get(k) != v}
            if not 没被覆盖:
                要删.append((头, 体, 起, 止))

        if not 要删:
            print(f"\n{工具:20} 没有可删的重复规则")
            continue

        print(f"\n{工具:20} 可删 {len(要删)} 条：")
        for 头, 体, _, _ in 要删:
            print(f"    {头} {{ {' '.join(体.split())} }}")
        总删 += len(要删)

        if args.apply:
            新 = 删规则(文本, [(起, 止) for _, _, 起, 止 in 要删])
            p.write_text(新, encoding="utf-8")
            print(f"    → 已写入 {p}")

    print()
    print(f"合计可删 {总删} 条")
    if 总删 and not args.apply:
        print("（这是报告，没动文件。加 --apply 才真删）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
