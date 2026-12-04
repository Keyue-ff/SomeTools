"""软件源：先测后用。

测源只发请求，**不写任何文件**；要写文件的那部分（应用 / 恢复）
用临时目录里的假 pip.ini、假 .npmrc，绝不碰用户真的配置。
"""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import mirrors  # noqa: E402

INDEX_HTML = ("<html><body>" + "".join(
    f"<a href='/simple/pkg{i}/'>pkg{i}</a>" for i in range(25)) + "</body></html>").encode()

PACKAGE_HTML = (
    "<html><body>"
    "<a href='../../packages/aa/requests-2.31.0-py3-none-any.whl#sha256=aa'>requests-2.31.0-py3-none-any.whl</a>"
    "<a href='../../packages/bb/requests-2.30.0.tar.gz#sha256=bb'>requests-2.30.0.tar.gz</a>"
    "</body></html>"
).encode()


class _Handler(BaseHTTPRequestHandler):
    """假的 PyPI 索引 / npm registry。"""

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if "/drip" in path:
            # 慢吞吞地吐数据：每次都有东西到，但永远传不完——
            # urllib 的 timeout 是「单次 socket 操作」的，这么喂能把 read() 拖到几十秒
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", "1048576")
            self.end_headers()
            try:
                for _ in range(64):
                    self.wfile.write(b"x" * 16384)
                    self.wfile.flush()
                    time.sleep(0.2)
            except Exception:
                pass
            return
        if "/slow" in path and not path.endswith("/requests/"):
            time.sleep(1.0)

        if path.endswith("/requests/"):
            body = PACKAGE_HTML
        elif "/simple" in path:
            body = INDEX_HTML
        elif path.startswith("/empty"):
            body = b"<html><body>here be nothing</body></html>"
        elif path == "/left-pad":
            body = json.dumps({"name": "left-pad", "versions": {"1.3.0": {}}}).encode()
        else:
            body = b"<html><body>not found</body></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def 假源():
    """起一个只在本机回环上的假源服务。"""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------
# 探测：测的是「能不能拿到包索引」，不是「能不能连上」
# --------------------------------------------------------------------------
def test_索引正常判通过(假源):
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/simple"})
    assert 结果["ok"] is True, 结果
    assert 结果["ms"] >= 0
    assert 结果["error"] == ""
    assert "索引" in 结果["detail"]
    assert 结果["checkedAt"] > 0


def test_404不算通过(假源):
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/missing"})
    assert 结果["ok"] is False
    assert "404" in 结果["error"]


def test_返回的不是索引不算通过(假源):
    """HTTP 200 但不是索引页——这种最坑，光看状态码会误判。"""
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/empty"})
    assert 结果["ok"] is False
    assert "索引" in 结果["error"]


def test_npm元数据正常判通过(假源):
    结果 = mirrors.probe_candidate("npm", {"id": "x", "name": "假的", "url": 假源})
    assert 结果["ok"] is True, 结果
    assert "left-pad" in 结果["detail"]


def test_npm返回的不是元数据不算通过(假源):
    结果 = mirrors.probe_candidate("npm", {"id": "x", "name": "假的", "url": f"{假源}/simple"})
    assert 结果["ok"] is False
    assert "JSON" in 结果["error"]


def test_测不动的时候会超时(假源):
    开始 = time.time()
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "慢的", "url": f"{假源}/slow/simple"},
                                    timeout=0.5)
    assert 结果["ok"] is False
    assert "超时" in 结果["error"]
    assert time.time() - 开始 < 4, "超时没生效，请求挂死了"


def test_慢吞吞传数据的源也会被总时间掐掉(假源):
    """源站一直有数据到，但永远传不完——不能让它把界面拖死。"""
    开始 = time.time()
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "滴的", "url": f"{假源}/drip/simple"},
                                    timeout=1.0)
    用时 = time.time() - 开始
    assert 结果["ok"] is False
    assert "超时" in 结果["error"]
    assert 用时 < 4, f"总时间没掐住，实际用了 {用时:.1f} 秒"


def test_多个源是并发测的(假源):
    """串行的话要 3 秒，并发应该 1 秒左右。"""
    额外 = [{"id": f"s{i}", "name": f"慢{i}", "url": f"{假源}/slow{i}/simple"} for i in range(3)]
    开始 = time.time()
    结果 = mirrors.probe_all("pip", only=[], extra=额外)
    用时 = time.time() - 开始
    assert len(结果) == 3
    assert all(r["ok"] for r in 结果), 结果
    assert 用时 < 2.5, f"串行的话要 3 秒以上，实际 {用时:.1f} 秒"


def test_测源不会写任何文件(假源, tmp_path, monkeypatch):
    """测源只发请求——用户的 pip.ini / .npmrc 一个字节都不许动。"""
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/simple"})
    mirrors.probe_candidate("npm", {"id": "x", "name": "假的", "url": 假源})
    assert list(tmp_path.iterdir()) == [], "测源不该留下任何文件"


# --------------------------------------------------------------------------
# 先测后用：没测过 / 测失败 / 测过期，都不许写进配置
# --------------------------------------------------------------------------
def test_没测过的源不能应用(tmp_path):
    目标 = tmp_path / "pip.ini"
    with pytest.raises(RuntimeError) as 错:
        mirrors.apply_pip("https://example.invalid/simple", path=目标)
    assert "还没测试过" in str(错.value)
    assert not 目标.exists()


def test_测失败的源不能应用(假源, tmp_path):
    目标 = tmp_path / "pip.ini"
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/missing"})
    assert 结果["ok"] is False
    with pytest.raises(RuntimeError) as 错:
        mirrors.apply_pip(f"{假源}/missing", path=目标)
    assert "没测通" in str(错.value)
    assert not 目标.exists()


def test_测通过的源能写进去而且回读确认(假源, tmp_path):
    目标 = tmp_path / "pip.ini"
    结果 = mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/simple"})
    assert 结果["ok"] is True

    写入 = mirrors.apply_pip(f"{假源}/simple", path=目标)
    assert 写入["ok"] is True
    assert 写入["verified"] is True, "写完不回读确认，等于没写"
    assert f"{假源}/simple" in 目标.read_text(encoding="utf-8")


def test_写过之后能恢复备份(假源, tmp_path):
    目标 = tmp_path / "pip.ini"
    目标.write_text("[global]\nindex-url = https://old.example/simple\n", encoding="utf-8")

    mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/simple"})
    mirrors.apply_pip(f"{假源}/simple", path=目标)
    assert "old.example" not in 目标.read_text(encoding="utf-8")
    assert (tmp_path / "pip.ini.bak").exists(), "改之前得先备份"

    还原 = mirrors.restore_backup("pip", path=目标)
    assert 还原["ok"] is True
    assert "old.example" in 目标.read_text(encoding="utf-8"), "没恢复回去"


def test_过期的测试不算数(假源, tmp_path):
    """一小时前的结果不能拿来当新的用。"""
    目标 = tmp_path / "pip.ini"
    mirrors.probe_candidate("pip", {"id": "x", "name": "假的", "url": f"{假源}/simple"})
    mirrors._TESTS["pip"][f"{假源}/simple"]["checkedAt"] = time.time() - (mirrors.TEST_TTL + 60)

    with pytest.raises(RuntimeError) as 错:
        mirrors.apply_pip(f"{假源}/simple", path=目标)
    assert "过期" in str(错.value)
    assert not 目标.exists()


def test_npm也是先测后用(假源, tmp_path):
    目标 = tmp_path / ".npmrc"
    with pytest.raises(RuntimeError) as 错:
        mirrors.apply_npm(假源, path=目标)
    assert "还没测试过" in str(错.value)

    mirrors.probe_candidate("npm", {"id": "x", "name": "假的", "url": 假源})
    写入 = mirrors.apply_npm(假源, path=目标)
    assert 写入["verified"] is True
    assert f"registry={假源}" in 目标.read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# 候选源本身
# --------------------------------------------------------------------------
def test_每个候选源都有说明和是否官方():
    for 候选 in mirrors.PIP_CANDIDATES + mirrors.NPM_CANDIDATES:
        assert 候选["name"] and 候选["url"].startswith("https://")
        assert 候选["use"], f"{候选['id']} 少了用途说明"
        assert isinstance(候选["official"], bool)
    官方 = [c["id"] for c in mirrors.PIP_CANDIDATES + mirrors.NPM_CANDIDATES if c["official"]]
    assert 官方 == ["pypi", "official"], 官方


def test_当前状态里带着生效源和测试情况():
    数据 = mirrors.current()
    for kind in ("pip", "npm"):
        assert 数据[kind]["effective"]
        assert 数据[kind]["candidates"]
        assert "tested" in 数据[kind]["test"]
