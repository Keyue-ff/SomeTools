"""CSS 解析检查：母本在 Chrome 里到底解析出多少条规则，丢了哪几条。

为什么需要它：
    样式表里的无效规则会被浏览器**静默丢弃**——不报错、页面上也看不出来。
    只看源码数选择器没用，得让真浏览器解析一遍，再跟源码对账。

做法：
    1. Python 侧把母本拆成块树，数出「应该有多少条规则」。
    2. headless Chrome 加载母本 + 一个最小页面，读 CSSOM 里的真实条数。
    3. 两边对账：数量对不上，或者某条选择器没进 CSSOM，就是被丢了。
    4. 变量对账：源码里 var() 引用到的每个变量，去浏览器问根元素上
       到底有没有值——没有值就是「引用了但没定义」。

用法：
    python _meta/tests/check_css_parse.py

退出码：解析条数对不上 / 有未定义变量 = 1。
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from browser import find_browser, read_probe, run_chrome  # noqa: E402
from check_css_vars import parse_blocks, strip_comments  # noqa: E402

MASTER = HERE.parent / "webkit.css"
HARNESS = HERE / "css_parse_harness.html"

VAR_RE = re.compile(r"var\(\s*(--[A-Za-z0-9_-]+)")


def norm(text: str) -> str:
    """选择器归一化。

    Chrome 解析完以后会把选择器**规范化**，源码和 CSSOM 对不上号的时候
    有两种常见原因，这里都抹平：
      * 开头的通配符 `*` 会被省掉（`*::-webkit-scrollbar` → `::-webkit-scrollbar`）
      * 逗号后面不留空格
    """
    text = re.sub(r"\s+", " ", (text or "").strip())
    parts = []
    for part in text.split(","):
        part = re.sub(r"\s+", " ", part).strip()
        if part.startswith("*") and len(part) > 1:
            part = part[1:].lstrip()
        parts.append(part)
    return ",".join(parts)


def norm_key(text: str) -> str:
    """keyframes 的关键帧名归一化：Chrome 把 from/to 写成 0%/100%。"""
    text = norm(text)
    return {"from": "0%", "to": "100%"}.get(text, text)


def source_rules(text: str):
    """源码里「应该存在」的规则。

    返回 (规则列表, 变量引用列表)
      规则列表:   [(kind, 选择器, 行号)]
      变量引用列表: [(变量, 行号, 选择器)]
    """
    clean = strip_comments(text)
    root = parse_blocks(clean)
    rules: list[tuple[str, str, int]] = []
    vars_: list[tuple[str, int, str]] = []

    def add_vars(body: str, selector: str, line: int) -> None:
        for match in VAR_RE.finditer(body):
            at = clean.count("\n", 0, match.start()) + 1
            vars_.append((match.group(1), at, selector))

    def walk(node) -> None:
        for child in node.children:
            prelude = child.prelude.strip()
            line = child.line
            if prelude.startswith("@media"):
                rules.append(("media", norm(prelude[len("@media"):]), line))
            elif prelude.startswith("@supports"):
                rules.append(("supports", norm(prelude[len("@supports"):]), line))
            elif prelude.startswith("@keyframes") or prelude.startswith("@-webkit-keyframes"):
                name = norm(prelude.split(None, 1)[1]) if " " in prelude else ""
                rules.append(("keyframes", name, line))
                # 关键帧本身也是规则，但不再往里递归（里面没有子块）
                for sub in child.children:
                    rules.append(("keyframe", norm_key(sub.prelude), sub.line))
                    add_vars(sub.body, norm_key(sub.prelude), sub.line)
                continue
            elif prelude.startswith("@"):
                rules.append(("at", norm(prelude), line))
            else:
                rules.append(("style", norm(prelude), line))
            add_vars(child.body, norm(prelude), line)
            walk(child)

    walk(root)
    return rules, vars_


def main() -> int:
    if not MASTER.is_file():
        print(f"[x] 找不到母本：{MASTER}")
        return 2

    if not find_browser():
        print("没装 Chrome / Edge，这项测不了（跳过）")
        return 0

    text = MASTER.read_text(encoding="utf-8")
    expected, var_uses = source_rules(text)
    print(f"母本 {MASTER.as_posix()}")
    print(f"  源码里应该解析出 {len(expected)} 条规则")
    print(f"  文件 {len(text.splitlines())} 行，var() 引用 {len(var_uses)} 处")

    dom = run_chrome(HARNESS)
    data = read_probe(dom)

    if data.get("error"):
        print(f"  [x] Chrome 读不到样式表：{data['error']}")
        return 1

    actual = data.get("rules", [])
    print(f"  Chrome 实际解析出 {data.get('ruleCount')} 条规则")
    print(f"  根元素上真正有值的自定义属性 {len(data.get('definedVars', []))} 个")
    print(f"  主按钮探针 background-color = {data.get('probeBackground')}")

    # ---------------- 规则对账 ----------------
    problems = 0
    exp_counts: dict[tuple[str, str], int] = {}
    act_counts: dict[tuple[str, str], int] = {}
    exp_lines: dict[tuple[str, str], int] = {}
    for kind, sel, line in expected:
        key = (kind, sel)
        exp_counts[key] = exp_counts.get(key, 0) + 1
        exp_lines.setdefault(key, line)
    for item in actual:
        kind = item.get("kind", "?")
        sel = item.get("sel", "")
        if kind == "keyframe":
            sel = norm_key(sel)
        key = (kind, norm(sel))
        act_counts[key] = act_counts.get(key, 0) + 1

    dropped = []
    for key, count in exp_counts.items():
        got = act_counts.get(key, 0)
        if got < count:
            dropped.append((key, exp_lines[key], count - got))
    extra = []
    for key, count in act_counts.items():
        got = exp_counts.get(key, 0)
        if got < count:
            extra.append((key, count - got))

    if dropped:
        problems += len(dropped)
        print(f"  [x] 被 Chrome 丢掉的规则 {len(dropped)} 条：")
        for (kind, sel), line, miss in dropped:
            print(f"      第 {line} 行  {kind} {sel}  （少 {miss} 条）")
    else:
        print("  [ok] 没有规则被 Chrome 丢掉")

    if extra:
        problems += len(extra)
        print(f"  [!] Chrome 多解析出来的规则 {len(extra)} 条：")
        for (kind, sel), miss in extra:
            print(f"      {kind} {sel}  （多 {miss} 条）")

    # ---------------- 变量对账 ----------------
    defined = set(data.get("definedVars", []))
    missing: dict[str, list[tuple[int, str]]] = {}
    for name, line, selector in var_uses:
        if name not in defined:
            missing.setdefault(name, []).append((line, selector))
    if missing:
        problems += len(missing)
        print(f"  [x] 引用了未定义变量的规则 {len(missing)} 个变量：")
        for name, hits in sorted(missing.items()):
            where = "、".join(f"第 {ln} 行 {sel}" for ln, sel in hits[:3])
            more = f"（共 {len(hits)} 处）" if len(hits) > 3 else ""
            print(f"      {name}  {where}{more}")
    else:
        print("  [ok] 规则里的 var() 全都有定义")

    # 浏览器自己扫出来的那份（规则文本里出现 var() 的）
    undefined = data.get("undefinedVars", [])
    if undefined:
        problems += len(undefined)
        print(f"  [x] Chrome 侧也报出了未定义变量 {len(undefined)} 条：")
        for item in undefined:
            print(f"      {item['var']}  在 {item['sel']} 里")

    if problems:
        print(f"\n发现 {problems} 处问题。")
        return 1
    print("\n解析检查通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
