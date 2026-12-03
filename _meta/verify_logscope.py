"""日志聚合回归验证。

跑法：python _meta/verify_logscope.py
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import logscope                       # noqa: E402
from core.manifest import Manifest              # noqa: E402

failures: list[str] = []


def check(label: str, passed: bool, detail: str = "") -> None:
    print(("  [OK] " if passed else "  [!!] ") + label + (f"  -- {detail}" if detail else ""))
    if not passed:
        failures.append(label)


class FakeManifest:
    def __init__(self, tools):
        self.tools = tools


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="logscope-test-"))

    # 把用户来源与工具日志目录都指到临时目录，别污染真仓库
    logscope.SOURCES_FILE = tmp / "logsources.json"
    logscope.LOG_DIR = tmp

    tool_log = tmp / "demo.log"
    tool_log.write_text(
        "2026-12-03 10:00:01 控制台启动\n"
        "2026-12-03 10:00:02 一切正常\n"
        "2026-12-03 10:00:03 ERROR 出了点问题\n"
        "2026-12-03 10:00:04 WARNING 有点悬\n",
        encoding="utf-8",
    )
    other_log = tmp / "other.log"
    other_log.write_text(
        "2026-12-03 09:59:58 另一个来源的 ERROR 早一点发生\n",
        encoding="utf-8",
    )

    manifest = FakeManifest([
        {"id": "demo", "name": "演示工具"},
    ])

    print("\n--- 来源 ---")
    logscope.add_source(str(other_log))
    rows = logscope.sources(manifest)
    check("工具日志来源已列出", any(r["id"] == "tool-demo" for r in rows),
          str([r["id"] for r in rows]))
    check("用户来源已列出", any(r["name"] == "other.log" for r in rows),
          str([(r["id"], r["name"]) for r in rows]))
    check("重复添加同一个来源不会重复登记",
          len(logscope.add_source(str(other_log)) and logscope.sources(manifest)) == len(rows))

    print("\n--- 聚合 ---")
    data = logscope.collect(manifest, [r["id"] for r in rows])
    check("聚合出了多行", data["total"] >= 5, f"total={data['total']}")
    check("按时间排好了",
          [row["stamp"] for row in data["lines"]] == sorted(row["stamp"] for row in data["lines"]))
    check("识别出错误行", data["levels"]["错误"] >= 2, json.dumps(data["levels"], ensure_ascii=False))
    check("识别出警告行", data["levels"]["警告"] >= 1, json.dumps(data["levels"], ensure_ascii=False))
    check("每行都带来源名",
          all(row["sourceName"] for row in data["lines"]))

    print("\n--- 筛选 ---")
    filtered = logscope.collect(manifest, [r["id"] for r in rows], pattern="ERROR")
    check("正则筛选生效", filtered["matched"] == 2, f"matched={filtered['matched']}")
    check("筛选结果只剩含关键字的行",
          all("ERROR" in row["text"] for row in filtered["lines"]))

    print("\n--- 坏正则 ---")
    try:
        logscope.collect(manifest, None, pattern="[unclosed")
        blocked = False
    except logscope.LogScopeError:
        blocked = True
    check("不合法正则被挡下并给出提示", blocked)

    print("\n--- 导出 ---")
    text = logscope.export(manifest, [r["id"] for r in rows], "")
    check("导出有内容", "ERROR" in text and "演示工具" in text, text[:120].replace("\n", " | "))
    check("导出带时间线", "09:59:58" in text or "10:00:01" in text)

    print("\n--- 移除来源 ---")
    user_row = next(r for r in logscope.sources(manifest) if r["removable"])
    check("移除成功", logscope.remove_source(user_row["id"]) is True)
    check("移除后不见了",
          not any(r["id"] == user_row["id"] for r in logscope.sources(manifest)))
    check("移除不存在的来源返回 False", logscope.remove_source("nope") is False)

    shutil.rmtree(tmp, ignore_errors=True)
    print()
    if failures:
        print(f"[FAIL] {len(failures)} 项未通过：" + " / ".join(failures))
        return 1
    print("[PASS] 日志聚合全部通过：来源 / 时间线 / 高亮 / 筛选 / 导出 / 移除")
    return 0


if __name__ == "__main__":
    sys.exit(main())
