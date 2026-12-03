"""检查各前端有没有和 webkit 撞名的顶层声明。

两个经典脚本里都写 `const $ = ...`，第二个会直接抛
"Identifier '$' has already been declared"——整个页面当场变白，
而且控制台可能什么都看不到（脚本在解析阶段就挂了）。

所以这个检查很值：扫一遍所有前端，列出 webkit.js 与 app.js 之间的
同名顶层声明。

    python _meta/check_dup_decls.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEBKIT_JS = ROOT / "_meta" / "webkit.js"

FUNC_RE = re.compile(r"^(?:async\s+)?function\s+(\w+)", re.M)
VAR_RE = re.compile(r"^(?:const|let|var)\s+(\w+)", re.M)


def declarations(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for match in FUNC_RE.finditer(text):
        out.setdefault(match.group(1), "function")
    for match in VAR_RE.finditer(text):
        out.setdefault(match.group(1), match.group(0).split()[0])
    return out


def main() -> int:
    webkit = declarations(WEBKIT_JS.read_text(encoding="utf-8"))

    targets = sorted((ROOT / "tools").glob("*/web/app.js"))
    targets.append(ROOT / "web" / "app.js")

    problems: list[str] = []
    for app in targets:
        name = app.parent.parent.name if app.parent.parent.name != "web" else "控制台"
        app_decls = declarations(app.read_text(encoding="utf-8"))
        for key, kind in app_decls.items():
            if key in webkit:
                problems.append(
                    f"{name}/web/app.js 的顶层 {kind} {key} 与 webkit.js 撞名"
                )

    if problems:
        print("顶层声明撞名（会导致整个页面白屏）：")
        for row in problems:
            print("  -", row)
        return 1

    print(f"检查了 {len(targets)} 个前端，没有和 webkit 撞名的顶层声明。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
