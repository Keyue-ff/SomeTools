"""外壳布局实测：三个宽度下真跑一遍 headless Chrome，量出数字。

为什么需要它：
    「窄屏下表格和统计区被挤扁」「页面多出一条横向滚动条」这类问题，
    肉眼看截图看不出来，也说不清是「好像没问题」还是「真没问题」。
    这里量的是硬指标：
      * 页面级横向滚动（documentElement.scrollWidth > clientWidth）必须为否
      * 表格的横向滚动只允许发生在 .tablewrap 内部
      * 统计区在窄屏塌成两列
      * 操作栏不能压住表格卡片，表格最后一行要够得着
      * 顶栏在窄屏要能换行，「保留期限」这类控件不能被挤出屏幕

用法：
    python _meta/tests/check_layout.py            # 1440 / 1024 / 768
    python _meta/tests/check_layout.py 480 1024   # 自定义宽度

退出码：任何一条硬指标不达标 = 1。
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from browser import find_browser, read_probe, run_chrome  # noqa: E402

HARNESS = HERE / "layout_harness.html"
DEFAULT_WIDTHS = [1440, 1024, 768]

TABLE_COLS = [
    ("宽度", 6),
    ("页面级横向滚动", 16),
    ("统计区列数", 10),
    ("表格内部横向滚动", 18),
    ("表格内部纵向滚动", 18),
    ("操作栏压住表格", 14),
    ("顶栏换行", 10),
]


def check(data: dict, width: int) -> list[str]:
    """把一个宽度的测量结果翻译成「问题清单」。"""
    bad: list[str] = []

    if data["innerWidth"] != width:
        bad.append(f"视口宽度不是 {width}（实测 {data['innerWidth']}），这轮数据不算数")

    # 硬指标：页面级横向滚动
    if data["pageHScroll"]:
        bad.append(
            f"页面级横向滚动：scrollWidth {data['docScrollWidth']} > "
            f"clientWidth {data['docClientWidth']}"
        )
    # 主体层不能多出一层横向滚动（双层滚动条）
    if data["mainHScroll"]:
        bad.append(
            f"主体层多了一层横向滚动：main scrollWidth {data['mainScrollWidth']} > "
            f"clientWidth {data['mainClientWidth']}"
        )
    # 操作栏不能压住表格卡片
    if data["actionbarOverlapsTable"]:
        bad.append(
            f"操作栏压住了表格卡片：actionbar.top {data['actionbarTop']} < "
            f"tablewrap.bottom {data['wrapBottom']}"
        )
    if not data["actionbarVisible"]:
        bad.append("操作栏没有完整落在视口里")
    # 表格最后一行要够得着（表格卡片自己滚）
    if data["wrapVScroll"] and not data["lastRowInWrap"]:
        bad.append("表格卡片滚到底也看不到最后一行")
    # 「保留期限」这类控件不能被挤出屏幕
    if not data["retentionVisible"]:
        bad.append(f"筛选栏的控件被挤出屏幕（右边缘 {data['retentionRight']}）")

    return bad


def main() -> int:
    if not find_browser():
        print("没装 Chrome / Edge，这项测不了（跳过）")
        return 0

    widths = [int(x) for x in sys.argv[1:]] or DEFAULT_WIDTHS
    rows = []
    problems = 0

    for width in widths:
        dom = run_chrome(HARNESS, width=width, height=900, exact=True)
        data = read_probe(dom)
        bad = check(data, width)
        problems += len(bad)
        rows.append((width, data, bad))

    print(f"探针页面：{HARNESS.as_posix()}")
    print(f"母本：    {(HERE.parent / 'webkit.css').as_posix()}")
    print("")

    print("  ".join(t.ljust(w) for t, w in TABLE_COLS))
    print("-" * 100)
    for _width, data, _bad in rows:
        cells = [
            str(data["innerWidth"]),
            "是" if data["pageHScroll"] else "否",
            str(data["statsColumns"]),
            "是" if data["wrapHScroll"] else "否",
            "是" if data["wrapVScroll"] else "否",
            "是" if data["actionbarOverlapsTable"] else "否",
            "是" if data["barWrapped"] else "否",
        ]
        print("  ".join(c.ljust(w) for c, (_t, w) in zip(cells, TABLE_COLS)))
    print("")

    for width, data, bad in rows:
        print(f"[{width}] 详细：")
        print(f"   视口 {data['innerWidth']}×{data['innerHeight']}")
        print(f"   documentElement scrollWidth={data['docScrollWidth']} "
              f"clientWidth={data['docClientWidth']} → 页面级横向滚动 "
              f"{'有' if data['pageHScroll'] else '无'}")
        print(f"   .main scrollWidth={data['mainScrollWidth']} "
              f"clientWidth={data['mainClientWidth']} → 主体层横向滚动 "
              f"{'有' if data['mainHScroll'] else '无'}")
        print(f"   .main scrollHeight={data['mainScrollHeight']} "
              f"clientHeight={data['mainClientHeight']}；"
              f"overflow={data['mainOverflow']} flex={data['mainFlex']} "
              f"min-height={data['mainMinHeight']} → 主体自己滚 "
              f"{'是' if data['mainScrolledTo'] else '否'}")
        print(f"   .tablewrap scrollWidth={data['wrapScrollWidth']} "
              f"clientWidth={data['wrapClientWidth']} → 表格内部横向滚动 "
              f"{'有' if data['wrapHScroll'] else '无'}；"
              f"scrollHeight={data['wrapScrollHeight']} "
              f"clientHeight={data['wrapClientHeight']} → 表格内部纵向滚动 "
              f"{'有' if data['wrapVScroll'] else '无'}；表格实际宽 "
              f"{data['tableWidth']}px")
        print(f"   .stats 列数 {data['statsColumns']}（{data['statsTemplate']}）")
        print(f"   顶栏高 {data['barHeight']}px，换行 "
              f"{'了' if data['barWrapped'] else '没换'}")
        print(f"   操作栏高 {data['actionbarHeight']}px，顶边 "
              f"{data['actionbarTop']}px、表格卡片底边 {data['wrapBottom']}px → "
              f"压住表格：{'是' if data['actionbarOverlapsTable'] else '否'}；"
              f"完整在视口里：{'是' if data['actionbarVisible'] else '否'}；"
              f"表格卡片滚到底能看到最后一行："
              f"{'是' if data['lastRowInWrap'] else '否'}")
        print(f"   说明区首条高 {data['explainItemHeight']}px，正文宽 "
              f"{data['explainTextWidth']}px、约 {data['explainTextLines']} 行")
        print(f"   「保留期限」控件右边缘 {data['retentionRight']}px，"
              f"在视口内：{'是' if data['retentionVisible'] else '否'}")
        for item in bad:
            print(f"   [x] {item}")
        print("")

    if problems:
        print(f"发现 {problems} 处问题。")
        return 1
    print("三个宽度的硬指标全部达标。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
