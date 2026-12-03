"""扫描快照和实际清理要指向同一份文件。"""

import sys
from pathlib import Path
from time import sleep
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.sweep import cleaner, rules, scanner  # noqa: E402


def test_同名新文件被跳过而原文件可以清理(monkeypatch, sandbox):
    # 测试目录在 SomeTools 内，单测中用允许清理的普通目录语义。
    monkeypatch.setattr(rules, "classify", lambda *_args, **_kwargs: {"locked": False, "risky": False})
    monkeypatch.setattr(scanner, "set_background_priority", lambda _begin: None)
    回收 = Mock(return_value=(True, ""))
    monkeypatch.setattr(cleaner, "to_recycle_bin", 回收)
    已换, 原样 = sandbox / "changed.tmp", sandbox / "unchanged.tmp"
    已换.write_bytes(b"old")
    原样.write_bytes(b"old")
    扫描 = scanner.ScanJob()
    扫描.start("full", str(sandbox), {"minSize": 1})
    扫描.thread.join(timeout=5)
    assert 扫描.state == "done" and len(扫描.cleanable) == 2

    替代 = sandbox / "replacement.tmp"
    替代.write_bytes(b"new")
    for 尝试 in range(6):
        try:
            替代.replace(已换)
            break
        except PermissionError:
            if 尝试 == 5:
                raise
            sleep(0.05 * (尝试 + 1))
    结果 = cleaner.clean([str(已换), str(原样)], 扫描.cleanable)
    assert 结果["summary"]["deleted"] == 1
    assert "重新扫描并确认" in 结果["results"][0]["error"]
    回收.assert_called_once()
    assert Path(回收.call_args.args[0]) == 原样


def test_旧扫描的确认不能用于当前扫描():
    """服务层：scanId 对不上就得拒绝——清理只认本次扫描的结果。"""
    try:
        from core.server import Handler
    except Exception as exc:
        pytest.skip(f"core.server 还不可用（core/_kit.py 未就位？）：{exc}")
    当前 = scanner.ScanJob()
    当前.scan_id = "new-scan"
    处理器 = SimpleNamespace(app=SimpleNamespace(sweep=当前, clean=Mock()), _fail=Mock())
    Handler._do_clean(处理器, {"paths": ["sample.tmp"], "confirm": True, "scanId": "old-scan"})
    处理器._fail.assert_called_once_with("扫描结果已更新，请重新扫描并确认")
    处理器.app.clean.start.assert_not_called()
