"""工具清单的校验与归一。

清单是界面和执行器的唯一真相来源——用户可以在界面上直接改它，
所以校验必须挡住乱来的输入。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import manifest  # noqa: E402
from core.manifest import ManifestError, normalize_tool, slugify  # noqa: E402


def 一条(**改) -> dict:
    底 = {
        "id": "demo",
        "name": "演示工具",
        "dir": "tools/Demo",
        "command": ["python", "run.py", "--port", "9000"],
        "open": "http://127.0.0.1:9000/",
        "port": 9000,
    }
    底.update(改)
    return 底


# --------------------------------------------------------------------------
# 必填项
# --------------------------------------------------------------------------
def test_正常配置能归一():
    工具 = normalize_tool(一条())
    assert 工具["id"] == "demo"
    assert 工具["name"] == "演示工具"
    assert 工具["port"] == 9000
    assert 工具["enabled"] is True


def test_没名字要报错():
    with pytest.raises(ManifestError):
        normalize_tool(一条(name=""))


def test_没目录要报错():
    with pytest.raises(ManifestError):
        normalize_tool(一条(dir=""))


def test_没命令要报错():
    with pytest.raises(ManifestError):
        normalize_tool(一条(command=[]))


def test_端口不是数字要报错():
    with pytest.raises(ManifestError):
        normalize_tool(一条(port="不是数字"))


def test_端口超范围要报错():
    with pytest.raises(ManifestError):
        normalize_tool(一条(port=70000))


# --------------------------------------------------------------------------
# 归一
# --------------------------------------------------------------------------
def test_相对目录变成绝对路径():
    工具 = normalize_tool(一条(dir="tools/Demo"))
    assert Path(工具["dir"]).is_absolute()


def test_项目内路径保存为相对路径并能从其他工作目录读取(sandbox, monkeypatch):
    项目 = sandbox / "project"
    路径 = 项目 / "config" / "tools.json"
    工具目录 = 项目 / "tools" / "Demo"
    monkeypatch.setattr(manifest, "ROOT", 项目)
    monkeypatch.chdir(sandbox)
    清单 = manifest.Manifest(路径)
    清单.upsert(一条(dir=str(工具目录), detect={"path": str(工具目录)},
                      command=[str(工具目录 / "run.exe")]))
    保存项 = json.loads(路径.read_text(encoding="utf-8"))["tools"][-1]
    assert 保存项["dir"] == 保存项["detect"]["path"] == "tools/Demo"
    assert 保存项["command"] == ["run.exe"]
    重读 = manifest.Manifest(路径).require("demo")
    assert Path(重读["dir"]) == Path(重读["detect"]["path"]) == 工具目录


def test_目录统一用正斜杠():
    工具 = normalize_tool(一条(dir="F:\\Tools\\Demo"))
    assert "\\" not in 工具["dir"]


def test_命令是字符串也认():
    工具 = normalize_tool(一条(command="python run.py"))
    assert 工具["command"] == ["python run.py"]


def test_命令里空白的丢掉():
    工具 = normalize_tool(一条(command=["python", "", "run.py", "  "]))
    assert 工具["command"] == ["python", "run.py"]


def test_没端口就是没有端口():
    工具 = normalize_tool(一条(port=None, health="", open=""))
    assert 工具["port"] is None


def test_标签最多四个():
    工具 = normalize_tool(一条(tags=["一", "二", "三", "四", "五"]))
    assert len(工具["tags"]) == 4


def test_标签写成逗号分隔的字符串也认():
    工具 = normalize_tool(一条(tags="网络, 安全"))
    assert 工具["tags"] == ["网络", "安全"]


def test_停止方式非法要报错():
    with pytest.raises(ManifestError):
        normalize_tool(一条(stop={"mode": "乱来"}))


def test_停止方式有默认值():
    工具 = normalize_tool(一条())
    assert 工具["stop"]["mode"] in ("quit", "close", "kill")
    assert 工具["stop"]["endpoint"] == "/api/quit"


def test_来源标记():
    assert normalize_tool(一条(origin="external"))["origin"] == "external"
    assert normalize_tool(一条(origin="builtin"))["origin"] == "builtin"
    assert normalize_tool(一条(origin="乱写"))["origin"] == "builtin"


def test_颜色不在调色板里就自己挑一个():
    工具 = normalize_tool(一条(color="荧光粉"))
    assert 工具["color"] in ("indigo", "teal", "amber", "rose", "violet", "cyan", "lime")


def test_等待秒数有上下限():
    assert normalize_tool(一条(readyTimeout=0))["readyTimeout"] >= 2
    assert normalize_tool(一条(readyTimeout=9999))["readyTimeout"] <= 120


# --------------------------------------------------------------------------
# 标识
# --------------------------------------------------------------------------
def test_slugify_纯ASCII():
    assert slugify("My Tool") == "my-tool"


def test_slugify_中文退化成哈希():
    结果 = slugify("工具箱")
    assert 结果.startswith("tool-")
    assert len(结果) == len("tool-") + 6


def test_slugify_同一个名字总是同一个id():
    assert slugify("工具箱") == slugify("工具箱")
