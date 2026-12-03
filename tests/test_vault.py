"""配置中心：采集、快照、对比、还原。

**还原会覆写文件**——所以沙箱一律在 `F:/Project/SomeTools/test/` 下面，
绝不碰真实的工具配置。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import vault  # noqa: E402


class 假工具(dict):
    """假装是一条工具清单记录。"""

    def __init__(self, tid: str, name: str, folder: Path, origin: str = "builtin"):
        super().__init__(id=tid, name=name, dir=str(folder), origin=origin)


class 假清单:
    def __init__(self, tools):
        self.tools = tools


@pytest.fixture
def 环境(monkeypatch, sandbox):
    """一个带配置的工具 + 一个指向沙箱的隔离目录。"""
    工具目录 = sandbox / "工具"
    工具目录.mkdir()
    (工具目录 / "config.json").write_text('{"名字": "旧值"}', encoding="utf-8")

    隔离 = sandbox / "vault"
    monkeypatch.setattr(vault, "VAULT_DIR", 隔离)
    monkeypatch.setattr(vault, "INDEX_PATH", 隔离 / "index.json")

    清单 = 假清单([假工具("t1", "测试工具", 工具目录)])
    return 清单, 工具目录, 隔离


# --------------------------------------------------------------------------
# 采集
# --------------------------------------------------------------------------
def test_采集找得到配置文件(环境):
    清单, _, _ = 环境
    文件们 = vault.collect(清单)
    assert len(文件们) == 1
    assert 文件们[0]["name"] == "config.json"
    assert 文件们[0]["tool"] == "t1"
    assert 文件们[0]["sha256"]


def test_外部项目的配置不采集(环境):
    清单, 工具目录, _ = 环境
    清单.tools.append(假工具("t2", "外部项目", 工具目录, origin="external"))
    文件们 = vault.collect(清单)
    assert {f["tool"] for f in 文件们} == {"t1"}, "外部项目的配置可能有密钥，不该收"


def test_没有配置文件的工具不算(环境):
    清单, _, _ = 环境
    清单.tools.append(假工具("t3", "没配置的", Path("/不存在")))
    assert len(vault.collect(清单)) == 1


# --------------------------------------------------------------------------
# 快照
# --------------------------------------------------------------------------
def test_快照存下来了(环境):
    清单, _, 隔离 = 环境
    记录 = vault.snapshot(清单)
    assert 记录["count"] >= 1
    assert (隔离 / 记录["file"]).is_file()
    归档 = {e["arc"] for e in 记录["entries"]}
    assert "t1/config.json" in 归档, 归档


def test_快照历史能列出来(环境):
    清单, _, _ = 环境
    vault.snapshot(清单)
    历史 = vault.snapshots()
    assert len(历史) == 1
    assert 历史[0]["count"] >= 1


def test_连着两次快照各有各的(环境):
    清单, _, _ = 环境
    第一 = vault.snapshot(清单)
    time.sleep(1.1)          # 快照 id 带秒级时间戳，得隔开
    第二 = vault.snapshot(清单)
    assert 第一["id"] != 第二["id"]
    assert len(vault.snapshots()) == 2


# --------------------------------------------------------------------------
# 对比
# --------------------------------------------------------------------------
def test_对比看出变更(环境):
    清单, 工具目录, _ = 环境
    旧的 = vault.snapshot(清单)

    (工具目录 / "config.json").write_text('{"名字": "新值"}', encoding="utf-8")
    time.sleep(1.1)
    新的 = vault.snapshot(清单)

    结果 = vault.diff(旧的["id"], 新的["id"])
    assert 结果["counts"]["changed"] == 1, 结果["counts"]
    变更 = [r for r in 结果["rows"] if r["status"] == "changed"][0]
    文本 = "\n".join(变更["diff"])
    assert "旧值" in 文本 and "新值" in 文本


def test_对比没变就是没变(环境):
    清单, _, _ = 环境
    旧的 = vault.snapshot(清单)
    time.sleep(1.1)
    新的 = vault.snapshot(清单)
    结果 = vault.diff(旧的["id"], 新的["id"])
    assert 结果["counts"]["changed"] == 0
    assert 结果["counts"]["same"] >= 1


# --------------------------------------------------------------------------
# 还原
# --------------------------------------------------------------------------
def test_还原把文件改回去(环境):
    清单, 工具目录, _ = 环境
    快照 = vault.snapshot(清单)

    (工具目录 / "config.json").write_text('{"名字": "被改坏了"}', encoding="utf-8")
    结果 = vault.restore(快照["id"], "t1/config.json", 清单)

    assert 结果["path"] == str(工具目录 / "config.json")
    assert '"旧值"' in (工具目录 / "config.json").read_text(encoding="utf-8")


def test_还原前留了备份(环境):
    清单, 工具目录, _ = 环境
    快照 = vault.snapshot(清单)

    (工具目录 / "config.json").write_text('{"名字": "被改坏了"}', encoding="utf-8")
    结果 = vault.restore(快照["id"], "t1/config.json", 清单)

    备份 = Path(结果["backup"])
    assert 备份.is_file(), "还原前必须留一份 .bak"
    assert "被改坏了" in 备份.read_text(encoding="utf-8")


def test_越权的路径不给还原(环境):
    清单, _, _ = 环境
    快照 = vault.snapshot(清单)
    with pytest.raises(vault.VaultError):
        vault.restore(快照["id"], "../../越权.json", 清单)


def test_不认识的快照要报错(环境):
    清单, _, _ = 环境
    with pytest.raises(vault.VaultError):
        vault.restore("根本没有这个快照", "t1/config.json", 清单)


def test_快照里没有的文件不给还原(环境):
    清单, _, _ = 环境
    快照 = vault.snapshot(清单)
    with pytest.raises(vault.VaultError):
        vault.restore(快照["id"], "t1/不存在.json", 清单)


def test_内容不是合法JSON就不还原(环境):
    """快照里存了坏内容，还原会拿它顶掉现有配置——必须挡住。"""
    清单, 工具目录, _ = 环境
    import zipfile

    坏 = vault.VAULT_DIR / "坏.zip"
    坏.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(坏, "w") as zf:
        zf.writestr("t1/config.json", "{ 这不是合法 JSON")

    vault._write_index([{
        "id": "bad", "file": "坏.zip", "createdAt": time.time(),
        "createdText": "坏快照", "size": 坏.stat().st_size, "count": 1,
        "entries": [{"arc": "t1/config.json", "tool": "t1", "toolName": "测试工具",
                      "name": "config.json", "size": 10, "sha256": "x"}],
    }])

    原来 = (工具目录 / "config.json").read_text(encoding="utf-8")
    with pytest.raises(vault.VaultError):
        vault.restore("bad", "t1/config.json", 清单)
    assert (工具目录 / "config.json").read_text(encoding="utf-8") == 原来, "原文件不能被动"
