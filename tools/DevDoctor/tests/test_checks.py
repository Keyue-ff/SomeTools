"""环境体检的诊断逻辑。

体检是只读的：它只报告，不改。所以这些测试也不碰任何配置——
真要改（换源、建 venv）必须有明确的二次确认，那部分单独测。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import checks  # noqa: E402


# --------------------------------------------------------------------------
# PATH
# --------------------------------------------------------------------------
def test_check_path_给出结论():
    结果 = checks.check_path()
    assert isinstance(结果, list) and 结果
    for 条 in 结果:
        assert "severity" in 条 and "title" in 条
        assert 条["severity"] in ("ok", "warn", "error")


def test_check_path_路径不存在要报出来(monkeypatch, tmp_path):
    好的 = str(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([好的, str(tmp_path / "根本不存在的")]))
    结果 = checks.check_path()
    标题 = " ".join(str(条.get("title", "")) for 条 in 结果)
    assert "不存在" in 标题, 结果


def test_check_path_重复项要报出来(monkeypatch, tmp_path):
    好的 = str(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([好的, 好的]))
    结果 = checks.check_path()
    标题 = " ".join(str(条.get("title", "")) for 条 in 结果)
    assert "重复" in 标题, 结果


def test_check_path_干净时说是正常的(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    结果 = checks.check_path()
    assert 结果[0]["severity"] == "ok", 结果


# --------------------------------------------------------------------------
# 找可执行文件
# --------------------------------------------------------------------------
def test_which_all_找得到系统里的东西():
    结果 = checks.which_all("cmd")
    assert isinstance(结果, list)


def test_which_all_不存在的返回空():
    assert checks.which_all("绝对不存在的命令xyzzy") == []


def test_which_all_保持顺序(monkeypatch, tmp_path):
    """PATH 里的顺序是有意义的（前面的优先），不能被排序打乱。"""
    甲 = tmp_path / "甲"
    乙 = tmp_path / "乙"
    甲.mkdir()
    乙.mkdir()
    for 目录 in (甲, 乙):
        (目录 / "cmd").write_text("", encoding="utf-8")
    monkeypatch.setenv("PATH", os.pathsep.join([str(甲), str(乙)]))
    结果 = checks.which_all("cmd")
    assert 结果, 结果
    assert str(甲) in 结果[0], 结果


# --------------------------------------------------------------------------
# WindowsApps 里的商店占位符
# --------------------------------------------------------------------------
@pytest.mark.parametrize("路径,期望", [
    (r"C:\Program Files\WindowsApps\某个包\python.exe", True),
    (r"D:\apps\WindowsApps\foo\python.exe", True),
    (r"C:\Python311\python.exe", False),
    (r"C:\Users\某人\AppData\Local\Programs\Python\python.exe", False),
])
def test_is_store_stub(路径, 期望):
    assert checks.is_store_stub(路径) is 期望


# --------------------------------------------------------------------------
# 报告
# --------------------------------------------------------------------------
def test_默认体检目录能列出来():
    目录 = checks.default_roots()
    assert isinstance(目录, list)


def test_build_report_能出报告(tmp_path):
    报告 = checks.build_report([str(tmp_path)])
    assert isinstance(报告, dict)
    assert 报告


# --------------------------------------------------------------------------
# 按配置挑要查哪几组
# --------------------------------------------------------------------------
def test_分组能挑出要查的组():
    全部 = checks.group_list()
    assert len(全部) >= 8
    挑 = checks.select_groups(["path", "git"])
    assert [gid for gid, _name, _fn in 挑] == ["git", "path"], "分组顺序要跟着 GROUPS 走"


def test_分组为空就是全查():
    assert len(checks.select_groups([])) == len(checks.select_groups(None))
    assert len(checks.select_groups([])) == len(checks.GROUPS)


def test_写错的分组id直接丢掉():
    assert checks.select_groups(["根本没这个组"]) == []


def test_报告里只会出现选中的组(tmp_path):
    报告 = checks.build_report([str(tmp_path)], groups=["path"])
    assert [组["id"] for 组 in 报告["groups"]] == ["path"]
    assert 报告["groups"][0]["items"]


def test_不扫虚拟环境那套就查不到虚拟环境(tmp_path):
    报告 = checks.build_report([str(tmp_path)], groups=["python", "venv"], venv_depth=0)
    venv组 = [组 for 组 in 报告["groups"] if 组["id"] == "venv"][0]
    标题 = " ".join(str(条.get("title", "")) for 条 in venv组["items"])
    assert "没有扫描虚拟环境" in 标题, venv组
