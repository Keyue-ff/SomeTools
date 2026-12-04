"""搜索：怎么算命中。

纯函数，不碰系统也不碰网络——这里只管「匹配语义」：
哪些字段参与匹配、大小写怎么处理、多个关键词怎么组合、
正则元字符按什么理解。接口层的往返在 test_server.py 里。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import search  # noqa: E402

注册表项 = {
    "id": "reg|HKCU|64|Run|Docker Desktop",
    "name": "Docker Desktop",
    "source": "registry",
    "command": r'"C:\Program Files\Docker\Docker Desktop\Docker Desktop.exe" --autostart',
    "location": r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "note": "",
    "enabled": True,
}

服务项 = {
    "id": "svc|Docker Desktop Service",
    "name": "Docker Desktop Service",
    "source": "service",
    "command": r'"C:\Program Files\Docker\Docker\Docker Desktop.exe"',
    "location": r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Docker Desktop Service",
    "note": "系统关键服务，不许禁用",
    "enabled": False,
}

全部 = [注册表项, 服务项]


# ---------------------------------------------------------------- 匹配范围
def test_按名称命中():
    assert search.filter_items(全部, "docker desktop") == [注册表项, 服务项]


def test_按命令命中():
    命中 = search.filter_items(全部, "--autostart")
    assert 命中 == [注册表项]


def test_按位置命中():
    命中 = search.filter_items(全部, "CurrentVersion\\Run")
    assert 命中 == [注册表项]


def test_按说明命中():
    """note 也算——「系统关键服务」这类原因说明能搜到。"""
    命中 = search.filter_items(全部, "不许禁用")
    assert 命中 == [服务项]


def test_不搜别的字段():
    """source / scope 不在搜索范围里——来源有按钮筛，搜它们只会让人困惑。"""
    assert search.SEARCH_FIELDS == ("name", "command", "location", "note")
    assert search.filter_items(全部, "registry") == []
    assert search.filter_items(全部, "当前用户") == []


# ---------------------------------------------------------------- 大小写
def test_大小写不敏感():
    assert search.filter_items(全部, "DOCKER") == [注册表项, 服务项]
    assert search.filter_items(全部, "docker") == [注册表项, 服务项]
    assert search.filter_items(全部, "DoCkEr DeSkToP") == [注册表项, 服务项]


# ---------------------------------------------------------------- 多个关键词
def test_空格分隔按与():
    """两个词都要命中才算。"""
    assert search.filter_items(全部, "docker desktop") == [注册表项, 服务项]
    assert search.filter_items(全部, "docker autostart") == [注册表项]
    assert search.filter_items(全部, "docker 不存在") == []


def test_多余的空白不算关键词():
    assert search.keywords("  docker   desktop  ") == ["docker", "desktop"]
    assert search.keywords("") == []
    assert search.keywords("   ") == []


def test_空搜索词等于全过():
    assert search.filter_items(全部, "") == 全部
    assert search.filter_items(全部, "  ") == 全部


# ---------------------------------------------------------------- 特殊字符
def test_正则元字符按普通文本():
    """`.*` 是「找名字里真有这三个字符」，不是「匹配一切」。"""
    assert search.filter_items(全部, ".*") == []
    assert search.filter_items(全部, "(") == []
    assert search.filter_items(全部, "[") == []
    assert search.filter_items(全部, "+") == []
    assert search.filter_items(全部, "docker|desktop") == []


def test_正则元字符原样能搜到():
    条目 = dict(注册表项, name="a.*b")
    assert search.filter_items([条目], "a.*b") == [条目]
    assert search.filter_items([条目], ".*") == [条目]
    # 反斜杠就是普通字符：路径里本来就有一堆
    assert search.filter_items(全部, "\\") == 全部


# ---------------------------------------------------------------- 叠加筛选
def test_来源筛选():
    assert search.filter_items(全部, "", source="service") == [服务项]
    assert search.filter_items(全部, "", source="registry") == [注册表项]
    assert search.filter_items(全部, "", source="all") == 全部


def test_只看已启用():
    assert search.filter_items(全部, "", enabled_only=True) == [注册表项]
    assert search.filter_items(全部, "", enabled_only=False) == 全部


def test_三个条件同时成立():
    """搜索 + 来源 + 只看已启用，叠在一起。"""
    assert search.filter_items(全部, "docker", source="service", enabled_only=True) == []
    assert search.filter_items(全部, "docker", source="service") == [服务项]
    assert search.filter_items(全部, "docker", source="registry", enabled_only=True) == [注册表项]
    assert search.filter_items(全部, "docker", source="task", enabled_only=True) == []


def test_不改动原列表():
    原样 = [dict(item) for item in 全部]
    search.filter_items(全部, "docker")
    assert 全部 == 原样


# ---------------------------------------------------------------- 空态文案
def test_空态文案带搜索词():
    文案 = search.empty_message("docker", total=12)
    assert "docker" in 文案
    assert "12" in 文案


def test_空态文案_搜不到和这一类没有_不是一回事():
    搜不到 = search.empty_message("docker", total=12)
    这一类 = search.empty_message("", source="task", total=12)
    assert "docker" in 搜不到
    assert "docker" not in 这一类
    assert "计划任务" in 这一类


def test_空态文案_还没扫描():
    assert "还没扫描" in search.empty_message("", scanned=False)
    assert "还没扫描" in search.empty_message("docker", scanned=False)


def test_空态文案_只看已启用():
    assert "已启用" in search.empty_message("", enabled_only=True)
    assert "已启用" in search.empty_message("", source="task", enabled_only=True)


def test_空态文案_一条都没扫到():
    assert "一条启动项都没扫到" in search.empty_message("", total=0)


@pytest.mark.parametrize("查询", ["", "  ", "docker", "a.*b", "注册表"])
def test_空态文案_永远不是空字符串(查询):
    assert search.empty_message(查询, total=3).strip()
