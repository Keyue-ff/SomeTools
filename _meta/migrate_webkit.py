"""把各工具的前端迁到 webkit 母本上。

    python _meta/migrate_webkit.py            # 迁移全部
    python _meta/migrate_webkit.py --dry      # 只看会改什么
    python _meta/migrate_webkit.py --check    # 只查有没有迁干净（没迁干净退出码 1）

做三件事：

1. **app.js** 删掉各工具自己抄的那几份公共代码
   （取令牌、发请求、弹提示、建元素、数字格式化），改用 webkit.js 里的。
2. **index.html** 挂上 webkit 的 js / css，并补一个 `app-name` 的 meta
   （报错时要用它说人话：「连不上 FileSweep」）。
3. **style.css** 把中性的颜色变量换成 webkit 提供的，
   自己那份 `:root` 只留品牌色（`--accent` 之类），布局与组件保持原样。

幂等：已经迁过的再跑一次不会重复改。
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
META = ROOT / "_meta"
WEBKIT_JS = META / "webkit.js"
WEBKIT_CSS = META / "webkit.css"

# 要参与迁移的工具（含 DupFinder）。LocalTrafficAnalyse / WatchProgress 不在其中：
# 它们是收纳进来的既有项目，界面风格跟工具箱不是一套，不动。
TOOLS = ["DevDoctor", "DownloadSorter", "DupFinder", "FileSweep", "SnippetBox", "SpaceMap"]

# 控制台自己也用 webkit.js（它的界面是自己一套设计，CSS 只借零件，不换配色）
CONSOLE = ROOT

# app.js 里要从各工具删掉的公共定义
# 注意：改名之后的名字也要在列表里——否则改了名的函数会留下来，
# 虽然不会报错，但它会盖掉 webkit 里的同名实现。
JS_FUNCTIONS = ["el", "toast", "api", "fmtBytes", "fmtSize", "fmtTime", "fmtTimeShort", "fmtUptime"]
# const 声明必须删：两个经典脚本都声明同一个 const，第二个会直接抛
# "Identifier has already been declared"，整个页面就废了
JS_CONSTS = ["TOKEN", "BASE", "$"]

# 格式化函数的改名：各工具历史上叫法不统一，统一到 webkit 的名字
JS_RENAMES = {
    "DownloadSorter": {"fmtSize": "fmtBytes", "fmtTime": "fmtTimeShort"},
    "FileSweep": {"fmtSize": "fmtBytes"},
    "SpaceMap": {"fmtSize": "fmtBytes"},
}

# 控制台的界面是自己一套设计，只借 webkit 的零件，不换配色。
# 它多定义了两个同名的东西，一并清掉。
CONSOLE_FUNCTIONS = ["toast", "api", "fmtUptime", "setText", "el"]
CONSOLE_CONSTS = ["TOKEN", "BASE", "$", "esc"]
CONSOLE_RENAMES = {"vnode": "el"}

# style.css 里要从各工具删掉的公共规则（webkit 提供了）
CSS_SELECTORS = [
    ".btn", ".btn:hover", ".btn:active", ".btn:disabled",
    ".btn-primary", ".btn-primary:hover", ".btn-sm",
    ".icon-btn", ".icon-btn:hover",
    ".toasts", ".toast", ".toast.ok", ".toast.err",
    ".field", ".field > span", ".field input", ".field select", ".field textarea",
    ".field input:focus", ".field select:focus",
    ".input-row", ".check", ".check input",
    ".brand", ".brand-text", ".brand-text strong", ".brand-text em",
    "*", "[hidden]", "html", "body", "html, body",
]

# webkit 已经提供的中性变量，各工具自己的 :root 里不必再留
CSS_NEUTRAL_VARS = {
    "bg", "surface", "surface-2", "surface-3", "line", "line-2", "line-strong",
    "line-soft", "text", "text-2", "text-3", "text-strong",
    "ok", "ok-soft", "warn", "warn-soft", "bad", "bad-soft",
    "danger", "danger-soft", "error", "error-soft", "info", "info-soft",
    "radius", "radius-sm", "shadow-sm", "shadow-md", "mono", "ease",
}

APP_NAMES = {
    "DevDoctor": "DevDoctor",
    "DownloadSorter": "DownloadSorter",
    "DupFinder": "DupFinder",
    "FileSweep": "FileSweep",
    "SnippetBox": "SnippetBox",
    "SpaceMap": "SpaceMap",
}


# --------------------------------------------------------------------------
# 文本处理
# --------------------------------------------------------------------------
def strip_js_function(text: str, name: str) -> tuple[str, bool]:
    """删掉一个顶层函数定义（含它的注释）。返回 (新文本, 有没有删)。"""
    pattern = re.compile(
        r"(?:^/\*\*(?:[^*]|\*(?!/))*\*/\s*\n)?"
        r"^(?:async\s+)?function\s+" + re.escape(name) + r"\s*\(",
        re.M,
    )
    match = pattern.search(text)
    if not match:
        return text, False

    start = match.start()
    # 找到函数体的大括号
    brace = text.find("{", match.end())
    if brace < 0:
        return text, False
    depth = 0
    end = brace
    for index in range(brace, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index
                break
    else:
        return text, False

    # 连着后面的空行一起吃掉
    tail = end + 1
    while tail < len(text) and text[tail] in "\r\n":
        tail += 1
    return text[:start] + text[tail:], True


def strip_js_const(text: str, name: str) -> tuple[str, bool]:
    """删掉一个顶层 const 声明（可能是跨多行的箭头函数）。"""
    match = re.search(r"^const\s+" + re.escape(name) + r"\s*=", text, re.M)
    if not match:
        return text, False

    start = match.start()
    # 从 '=' 往后扫，找到语句结束的那个分号：
    # 括号深度归零、且不在字符串里的分号才算
    index = match.end()
    depth = 0
    quote = ""
    limit = min(len(text), index + 4000)
    while index < limit:
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == ";" and depth == 0:
            index += 1
            break
        index += 1
    else:
        # 找不到明确的结尾就放弃删——宁可留着，也不能把半个文件吞掉
        # （声明里带正则字面量时，字符串判断会看走眼）
        return text, False

    while index < len(text) and text[index] in "\r\n":
        index += 1
    return text[:start] + text[index:], True


def css_blocks(text: str) -> list[tuple[str, str, int, int]]:
    """把 CSS 拆成 (选择器, 声明体, 起点, 终点)。注释会被剥掉再算位置。"""
    out = []
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", text):
        selector = " ".join(match.group(1).split())
        body = match.group(2)
        out.append((selector, body, match.start(), match.end()))
    return out


def strip_css_rules(text: str, selectors: list[str]) -> tuple[str, list[str]]:
    """删掉指定选择器的规则。返回 (新文本, 实际删掉的)。"""
    wanted = set(selectors)
    removed: list[str] = []
    # 从后往前删，位置才不会乱
    for selector, _body, start, end in reversed(css_blocks(text)):
        parts = [s.strip() for s in selector.split(",")]
        if any(p in wanted for p in parts):
            # 连带删掉规则前面紧挨着的注释
            head = text.rfind("/*", 0, start)
            tail = text.find("*/", 0, start)
            if head >= 0 and tail >= 0 and tail < start and text[tail + 2:start].strip() == "":
                start = head
            removed.append(selector)
            text = text[:start] + text[end:]
    return text, removed


def trim_root_vars(text: str) -> tuple[str, list[str]]:
    """把 :root 里的中性变量去掉，只留品牌色等自己的东西。"""
    keep: list[str] = []
    for selector, body, start, end in css_blocks(text):
        if selector != ":root":
            continue
        lines = []
        for line in body.splitlines():
            match = re.match(r"\s*--([a-z0-9-]+)\s*:", line)
            if match and match.group(1) in CSS_NEUTRAL_VARS:
                continue
            lines.append(line)
        rest = "\n".join(lines)
        rest = re.sub(r"\n{3,}", "\n\n", rest)
        if rest.strip().strip("{}").strip():
            keep.append(rest.strip().strip("{}").strip())
        else:
            # 全是中性变量就整块删掉
            text = text[:start] + text[end:]
    return text, keep


# --------------------------------------------------------------------------
# 迁移
# --------------------------------------------------------------------------
def migrate_app_js(path: Path, tool: str, dry: bool,
                   functions: list[str] | None = None,
                   consts: list[str] | None = None,
                   renames: dict[str, str] | None = None) -> list[str]:
    original = path.read_text(encoding="utf-8")
    text = original
    notes: list[str] = []

    functions = functions if functions is not None else JS_FUNCTIONS
    consts = consts if consts is not None else JS_CONSTS
    renames = renames if renames is not None else JS_RENAMES.get(tool, {})

    for old, new in renames.items():
        if re.search(r"function\s+" + re.escape(old) + r"\s*\(", text):
            text = text.replace(old + "(", new + "(")
            notes.append(f"{old}() -> {new}()")

    for name in functions:
        text, hit = strip_js_function(text, name)
        if hit:
            notes.append(f"删掉 function {name}()")

    for name in consts:
        text, hit = strip_js_const(text, name)
        if hit:
            notes.append(f"删掉 const {name}")

    if text != original:
        if not dry:
            path.write_text(text, encoding="utf-8")
    return notes


def migrate_index_html(path: Path, app_name: str, dry: bool) -> list[str]:
    original = path.read_text(encoding="utf-8")
    text = original
    notes: list[str] = []

    if 'name="app-name"' not in text:
        text = text.replace(
            '<meta name="app-base"',
            f'<meta name="app-name" content="{app_name}">\n<meta name="app-base"',
            1,
        )
        notes.append("加 app-name")

    if "/static/webkit.css" not in text:
        text = text.replace(
            '<link rel="stylesheet" href="/static/style.css">',
            '<link rel="stylesheet" href="/static/webkit.css">\n'
            '<link rel="stylesheet" href="/static/style.css">',
            1,
        )
        notes.append("挂 webkit.css")

    if "/static/webkit.js" not in text:
        text = text.replace(
            '<script src="/static/app.js"></script>',
            '<script src="/static/webkit.js"></script>\n'
            '<script src="/static/app.js"></script>',
            1,
        )
        notes.append("挂 webkit.js")

    if text != original:
        if not dry:
            path.write_text(text, encoding="utf-8")
    return notes


def migrate_style_css(path: Path, dry: bool) -> list[str]:
    original = path.read_text(encoding="utf-8")
    text = original
    notes: list[str] = []

    text, keep = trim_root_vars(text)
    if keep:
        block = ":root {\n" + "\n".join(
            "  " + line.strip() for line in keep[0].splitlines() if line.strip()
        ) + "\n}\n"
        # 插到文件开头（注释之后）
        head = re.match(r"\s*/\*.*?\*/\s*", text, re.S)
        pos = head.end() if head else 0
        text = text[:pos] + "\n" + block + text[pos:]
        notes.append("中性变量交给 webkit，:root 只留品牌色")
    elif ":root" not in text:
        notes.append("中性变量交给 webkit")

    text, removed = strip_css_rules(text, CSS_SELECTORS)
    if removed:
        notes.append(f"删掉 {len(removed)} 条公共规则")

    if text != original:
        if not dry:
            path.write_text(text, encoding="utf-8")
    return notes


def copy_webkit(web_dir: Path, dry: bool) -> list[str]:
    notes = []
    for src, name in ((WEBKIT_JS, "webkit.js"), (WEBKIT_CSS, "webkit.css")):
        target = web_dir / name
        if not target.is_file() or target.read_bytes() != src.read_bytes():
            notes.append(f"分发 {name}")
            if not dry:
                shutil.copy2(src, target)
    return notes


# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="把前端迁到 webkit 母本")
    parser.add_argument("--dry", action="store_true", help="只看会改什么")
    parser.add_argument("--check", action="store_true", help="只查有没有迁干净")
    args = parser.parse_args(argv)

    if args.check:
        dirty = []
        targets = [(ROOT / "tools" / tool / "web", tool) for tool in TOOLS]
        targets.append((CONSOLE / "web", "控制台"))
        for web, name in targets:
            app = web / "app.js"
            text = app.read_text(encoding="utf-8")
            for fn in JS_FUNCTIONS + (CONSOLE_FUNCTIONS if name == "控制台" else []):
                if re.search(r"^(?:async\s+)?function\s+" + re.escape(fn) + r"\s*\(", text, re.M):
                    dirty.append(f"{name}/web/app.js 仍有 function {fn}()")
            for cst in JS_CONSTS + (CONSOLE_CONSTS if name == "控制台" else []):
                if re.search(r"^const\s+" + re.escape(cst) + r"\s*=", text, re.M):
                    dirty.append(f"{name}/web/app.js 仍有 const {cst}")
            index = (web / "index.html").read_text(encoding="utf-8")
            for needle in ("/static/webkit.js", "/static/webkit.css", 'name="app-name"'):
                if needle not in index:
                    dirty.append(f"{name}/web/index.html 缺 {needle}")
            for asset in ("webkit.js", "webkit.css"):
                target = web / asset
                source = META / asset
                if not target.is_file() or target.read_bytes() != source.read_bytes():
                    dirty.append(f"{name}/web/{asset} 与母本不一致")
        if dirty:
            print("还没迁干净：")
            for row in dirty:
                print("  -", row)
            return 1
        print("全部已迁到 webkit 母本。")
        return 0

    for tool in TOOLS:
        web = ROOT / "tools" / tool / "web"
        print(f"\n=== {tool} ===")
        for note in migrate_app_js(web / "app.js", tool, args.dry):
            print("  js  :", note)
        for note in migrate_index_html(web / "index.html", APP_NAMES[tool], args.dry):
            print("  html:", note)
        for note in migrate_style_css(web / "style.css", args.dry):
            print("  css :", note)
        for note in copy_webkit(web, args.dry):
            print("  资产:", note)

    # 控制台：只借 webkit 的零件，配色与布局保持自己那套
    print("\n=== 控制台 ===")
    console_web = CONSOLE / "web"
    for note in migrate_app_js(
        console_web / "app.js", "控制台", args.dry,
        functions=CONSOLE_FUNCTIONS, consts=CONSOLE_CONSTS, renames=CONSOLE_RENAMES,
    ):
        print("  js  :", note)
    for note in migrate_index_html(console_web / "index.html", "控制台服务", args.dry):
        print("  html:", note)
    for note in copy_webkit(console_web, args.dry):
        print("  资产:", note)

    if args.dry:
        print("\n（--dry：没有真的改文件）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
