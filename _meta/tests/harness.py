"""共用测试脚手架。

两条规矩：

1. **破坏性测试的沙箱在 `test/` 下面。**
   凡是会删 / 挪 / 覆写文件的测试，都用 `sandbox()` 拿一个临时目录，
   用完自动清掉。绝不碰真实数据——测试目录里那份 README 写着同样的约定。

2. **起真服务用后台线程。** 需要验接口时用 `tool_client()`：
   它会在一个空闲端口上把工具真的起起来，给一份带令牌的客户端，
   用完把服务停掉。
"""

from __future__ import annotations

import contextlib
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SANDBOX_ROOT = ROOT / "test"

# 走不到代理：本地回环要直连
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# --------------------------------------------------------------------------
# 沙箱
# --------------------------------------------------------------------------
@contextlib.contextmanager
def sandbox(name: str = ""):
    """在 test/ 下面开一个以用例命名的临时目录，用完清掉。

    name 留空时用调用方的函数名——pytest 里就是用例名。
    """
    SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)
    folder = SANDBOX_ROOT / (name or "sandbox")
    if folder.exists():
        _remove_tree(folder)
    folder.mkdir(parents=True)
    try:
        yield folder
    finally:
        _remove_tree(folder)


def _remove_tree(folder: Path) -> None:
    import shutil

    shutil.rmtree(folder, ignore_errors=True)


def clean_sandboxes() -> int:
    """清掉 test/ 下所有残留的沙箱（保留 README.md）。"""
    if not SANDBOX_ROOT.is_dir():
        return 0
    count = 0
    for child in SANDBOX_ROOT.iterdir():
        if child.name == "README.md":
            continue
        if child.is_dir():
            _remove_tree(child)
        else:
            with contextlib.suppress(OSError):
                child.unlink()
        count += 1
    return count


# --------------------------------------------------------------------------
# 端口
# --------------------------------------------------------------------------
def free_port() -> int:
    """找一个当前没人用的端口。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# --------------------------------------------------------------------------
# 客户端
# --------------------------------------------------------------------------
class Client:
    """带令牌的 HTTP 客户端。工具的接口都要求 X-Auth-Token。"""

    def __init__(self, base: str, token: str):
        self.base = base.rstrip("/")
        self.token = token

    def _call(self, path: str, method: str, payload: dict | None,
              raise_on_error: bool = True) -> dict:
        data = None
        headers = {"X-Auth-Token": self.token}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with _OPENER.open(request, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if raise_on_error:
                raise
            body = exc.read().decode("utf-8", "replace")
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                return {"ok": False, "error": body}

    def get(self, path: str) -> dict:
        return self._call(path, "GET", None)

    def get_any(self, path: str) -> dict:
        """GET 并拿回响应体，4xx 也照样拿。"""
        return self._call(path, "GET", None, raise_on_error=False)

    def post(self, path: str, payload: dict | None = None) -> dict:
        return self._call(path, "POST", payload if payload is not None else {})

    def post_any(self, path: str, payload: dict | None = None) -> dict:
        """POST 并拿回响应体，**4xx 也照样拿**。

        服务端用 400 表达「你少带了 confirm」「scanId 对不上」——
        这些恰恰是守卫生效的证据，不该被 urllib 抛成异常。
        """
        return self._call(path, "POST", payload if payload is not None else {}, raise_on_error=False)

    def data(self, path: str) -> dict:
        """GET 并直接返回 data 段。"""
        return self.get(path)["data"]

    def post_data(self, path: str, payload: dict | None = None) -> dict:
        return self.post(path, payload)["data"]

    def token_of(self, index_html: str) -> str:
        import re

        match = re.search(r'<meta name="app-token" content="([^"]+)"', index_html)
        if not match:
            raise AssertionError("页面里没有 app-token")
        return match.group(1)


@contextlib.contextmanager
def tool_client(tool_dir: Path, entry: str = "run.py", port: int | None = None,
                wait: float = 12.0):
    """把工具真起起来，给一份客户端；用完停掉。

    tool_dir  工具目录
    entry     入口脚本名
    port      指定端口；不给就找一个空闲的
    """
    import subprocess

    tool_dir = Path(tool_dir)
    port = port or free_port()
    cmd = [sys.executable, entry, "--no-browser", "--port", str(port)]
    proc = subprocess.Popen(
        cmd,
        cwd=str(tool_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=0x08000000 if sys.platform.startswith("win") else 0,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + wait
        token = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                out = (proc.stdout.read() or b"").decode("utf-8", "replace")
                raise AssertionError(f"工具启动就退出了：\n{out[-800:]}")
            try:
                with _OPENER.open(base + "/", timeout=1) as resp:
                    html = resp.read().decode("utf-8", "replace")
                token = Client(base, "").token_of(html)
                break
            except Exception:
                time.sleep(0.2)
        if not token:
            raise AssertionError("等不到工具起来")
        yield Client(base, token)
    finally:
        _stop(proc)


def _stop(proc) -> None:
    with contextlib.suppress(Exception):
        proc.terminate()
        proc.wait(timeout=6)
    if proc.poll() is None:
        with contextlib.suppress(Exception):
            proc.kill()
            proc.wait(timeout=3)


# --------------------------------------------------------------------------
# 杂项
# --------------------------------------------------------------------------
def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    """`python _meta/tests/harness.py --clean` 清掉残留的沙箱。"""
    if "--clean" in sys.argv:
        count = clean_sandboxes()
        print(f"清掉 {count} 项残留。")
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
