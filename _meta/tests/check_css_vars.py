"""母本变量自洽检查。

两个方向：

1. **母本自己**：凡是 `var(--xxx)` 引用到的变量，`:root`（含深色模式块）
   里必须有定义。以前母本到处用 `var(--accent)` / `var(--accent-soft)`，
   却从来不定义——全靠各工具在自己的 style.css 里补齐。哪个工具忘了补，
   主按钮就变白、键盘焦点环直接看不见（ZombieSweep 踩过这个坑）。

2. **各工具**：`web/style.css` 里引用的变量，要么工具自己在**全局作用域**
   （`:root` / `html` 块）里定义，要么母本里有。两者都没有 =
   ZombieSweep 那类 bug 的通用探测器。只在某个子树里定义（比如 DiskMate 的
   `#view-map`）不算数——那个变量出了那个子树就没了。

用法：
    python _meta/tests/check_css_vars.py

退出码：发现��题 = 1，没问题 = 0。

注意：
    本检查按**母本**算。母本分发到各工具之前，各工具里的 `web/webkit.css`
    还是旧副本，运行时行为和这里算出来的不一样——先
    `python _meta/sync_kit.py` 再跑这个检查才准。
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
MASTER = ROOT / "_meta" / "webkit.css"

VAR_USE_RE = re.compile(r"var\(\s*(--[A-Za-z0-9_-]+)")
DEF_RE = re.compile(r"(^|[;{\s])(--[A-Za-z0-9_-]+)\s*:")


# --------------------------------------------------------------------------
# 一点点 CSS 结构解析
# --------------------------------------------------------------------------
def strip_comments(text: str) -> str:
    """去掉注释，但**保留行数**（注释换成等长的空格/换行）。"""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("".join("\n" if c == "\n" else " " for c in text[i:end]))
            i = end
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


class Block:
    __slots__ = ("prelude", "line", "start", "end", "children", "body")

    def __init__(self, prelude: str, line: int):
        self.prelude = prelude
        self.line = line
        self.start = line
        self.end = line
        self.body = ""
        self.children: list[Block] = []


def parse_blocks(text: str) -> Block:
    """把 CSS 拆成块树。只要结构，声明的语义交给正则。"""
    root = Block("", 1)
    root.start = 1
    root.end = text.count("\n") + 1
    stack = [root]
    buf: list[str] = []
    line = 1
    prelude_line = 1

    for ch in text:
        if ch == "\n":
            line += 1
        if ch == "{":
            block = Block(_clean_ws("".join(buf)), prelude_line)
            block.start = line
            stack[-1].children.append(block)
            stack.append(block)
            buf = []
            prelude_line = line
            continue
        if ch == "}":
            if len(stack) > 1:
                stack[-1].end = line
                stack[-1].body = "".join(buf)
                stack.pop()
            buf = []
            prelude_line = line
            continue
        if ch == ";":
            # 只在顶层清空（@import 这类以分号结尾的语句）；
            # 块里的分号是声明的分隔符，块体还要留着
            if len(stack) == 1:
                buf = []
                prelude_line = line
            continue
        if ch not in " \t\r\n" and not buf:
            prelude_line = line
        buf.append(ch)

    for block in stack[1:]:
        block.end = line
    return root


def _clean_ws(text: str) -> str:
    """空白压成一个空格，两头去掉。"""
    return re.sub(r"\s+", " ", text).strip()


def is_global_scope(prelude: str) -> bool:
    """这个块是不是「全局变量作用域」（:root / html ...）。"""
    p = _clean_ws(prelude)
    if p.startswith("@"):
        return False
    for part in p.split(","):
        base = re.sub(r":where\(([^)]*)\)", r"\1", _clean_ws(part))
        if base.startswith(":root") or base.startswith("html"):
            return True
    return False


def enclosing(root: Block, line: int) -> Block:
    """找一个定义所在的最内层块。"""
    node = root
    changed = True
    while changed:
        changed = False
        for child in node.children:
            if child.start <= line <= child.end:
                node = child
                changed = True
                break
    return node


# --------------------------------------------------------------------------
# 收集
# --------------------------------------------------------------------------
def collect(text: str) -> tuple[dict[str, int], dict[str, int], dict[str, int], list[tuple[str, int]]]:
    """返回 (`:root` 定义, 深色块定义, 局部定义, [(变量, 行号)])。"""
    clean = strip_comments(text)
    root = parse_blocks(clean)

    root_defs: dict[str, int] = {}
    html_defs: dict[str, int] = {}
    locals_: dict[str, int] = {}
    for match in DEF_RE.finditer(clean):
        name = match.group(2)
        line = clean.count("\n", 0, match.start()) + 1
        block = enclosing(root, line)
        prelude = _clean_ws(block.prelude)
        if prelude.startswith(":root"):
            root_defs.setdefault(name, line)
        elif prelude.startswith("html"):
            # 深色模式块（html:not([data-theme="light"]) / html[data-theme="dark"]）
            html_defs.setdefault(name, line)
        else:
            locals_.setdefault(name, line)

    uses: list[tuple[str, int]] = []
    for match in VAR_USE_RE.finditer(clean):
        line = clean.count("\n", 0, match.start()) + 1
        uses.append((match.group(1), line))
    return root_defs, html_defs, locals_, uses


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def tool_targets() -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for path in sorted((ROOT / "tools").glob("*/web/style.css")):
        out.append((f"tools/{path.parent.parent.name}", path))
    console = ROOT / "web" / "style.css"
    if console.is_file():
        out.append(("控制台", console))
    return out


def main() -> int:
    if not MASTER.is_file():
        print(f"[x] 找不到母本：{MASTER}")
        return 2

    problems = 0

    # ---------------- 母本 ----------------
    master_text = MASTER.read_text(encoding="utf-8")
    m_root, m_dark, m_locals, m_uses = collect(master_text)
    m_globals = {**m_root, **m_dark}
    print(f"母本 {_meta_rel(MASTER)}")
    print(f"  :root 定义 {len(m_root)} 个变量，深色块覆盖 {len(m_dark)} 个，"
          f"局部 {len(m_locals)} 个")
    print(f"  引用 {len(m_uses)} 处 var()，涉及 {len({v for v, _ in m_uses})} 个变量")

    missing: dict[str, list[int]] = {}
    for name, line in m_uses:
        if name not in m_globals:
            missing.setdefault(name, []).append(line)
    if missing:
        problems += len(missing)
        print("  [x] 引用了但母本没定义：")
        for name, lines in sorted(missing.items()):
            print(f"      {name}  第 {', '.join(str(x) for x in lines)} 行")
    else:
        print("  [ok] 母本里所有 var() 都有定义")

    # 深色块不许覆盖品牌色：深色块的选择器特异性 (0,1,1) 比各工具 :root 的
    # (0,1,0) 高，只要母本在这里写品牌色，工具的品牌色就被抢走了。
    for name in ("--accent", "--accent-soft"):
        if name in m_dark:
            problems += 1
            print(f"  [x] 深色块里定义了 {name}（第 {m_dark[name]} 行）："
                  f"会把各工具在 :root 里定义的品牌色抢走")

    if m_locals:
        print("  [!] 母本里这几个变量不是全局作用域定义的：")
        for name, line in sorted(m_locals.items()):
            print(f"      {name}  第 {line} 行")

    # ---------------- 各工具 ----------------
    print("")
    for label, path in tool_targets():
        text = path.read_text(encoding="utf-8")
        t_root, t_dark, t_locals, t_uses = collect(text)
        t_globals = {**t_root, **t_dark}
        names = sorted({v for v, _ in t_uses})
        print(f"{label} / web/style.css")
        print(f"  引用 {len(t_uses)} 处 var()，涉及 {len(names)} 个变量；"
              f"本地全局定义 {len(t_globals)} 个")

        tool_problems = 0
        for name in names:
            lines = [ln for v, ln in t_uses if v == name]
            if name in t_globals or name in m_globals:
                continue
            if name in t_locals:
                tool_problems += 1
                print(f"  [!] {name}  第 {', '.join(str(x) for x in lines)} 行："
                      f"只在局部作用域里定义（第 {t_locals[name]} 行），"
                      f"出了那个子树就没了")
            else:
                tool_problems += 1
                print(f"  [x] {name}  第 {', '.join(str(x) for x in lines)} 行："
                      f"既没有本地定义，母本也没有")
        if tool_problems:
            problems += tool_problems
        else:
            print("  [ok] 引用的变量都有着落")
        print("")

    if problems:
        print(f"发现 {problems} 处问题。")
        return 1
    print("没有发现问题。")
    return 0


def _meta_rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


if __name__ == "__main__":
    sys.exit(main())
