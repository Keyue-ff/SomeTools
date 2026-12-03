"""P0-1 端口归属回归验证。

场景：外部程序占住 8890，FileSweep 被控制台启动后只能顺延到 8891。
要验证的是：
  1. 工具不会和外部程序「共享」8890（Windows 上的双重绑定）
  2. 控制台认到的是 8891，不是 8890
  3. 打开界面的地址指向 8891
  4. 停止走的是 8891，外部程序毫发无损

分两段跑：
  A 段  直接用 Runner（内部逻辑）
  B 段  走控制台的 HTTP 接口（连界面那一层一起验）

外部程序用一个真的 HTTP 服务，这样能看清请求到底打到了谁。

跑法：python _meta/verify_port.py
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import probe                                    # noqa: E402
from core.manifest import Manifest                        # noqa: E402
from core.runner import Runner                            # noqa: E402

TARGET = "file-sweep"
DECLARED_PORT = 8890
CONSOLE_PORT = 7792
failures: list[str] = []
hits: list[str] = []


def check(label: str, passed: bool, detail: str = "") -> None:
    print(("  [OK] " if passed else "  [!!] ") + label + (f"  -- {detail}" if detail else ""))
    if not passed:
        failures.append(label)


class ForeignHandler(BaseHTTPRequestHandler):
    """假装是一个占着 8890 的无关程序。它会记下谁碰过它。"""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:
        pass

    def _reply(self) -> None:
        hits.append(f"{self.command} {self.path}")
        body = json.dumps({"ok": True, "data": {"name": "ForeignApp 无关程序"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _reply
    do_POST = _reply


class ForeignServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_foreign() -> ForeignServer:
    # 这个端口必须是空的——被别的程序占着就没法测「端口漂移」了
    manifest = Manifest()
    runner = Runner(manifest)
    tool = manifest.get(TARGET)
    if tool is not None:
        try:
            if runner.status(tool)["running"]:
                print("  （先把正在运行的同名工具停掉，腾出端口）")
                runner.stop(tool)
        except Exception as exc:
            print(f"  停工具时出错（继续）：{exc}")

    server = ForeignServer(("127.0.0.1", DECLARED_PORT), ForeignHandler)
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True
    ).start()
    time.sleep(0.3)
    return server


# --------------------------------------------------------------------------
# A 段：内部逻辑
# --------------------------------------------------------------------------
def phase_a(manifest: Manifest) -> None:
    print("\n--- A 段：Runner 内部逻辑 ---")
    tool = manifest.get(TARGET)
    runner = Runner(manifest)
    try:
        result = runner.start(tool)
        actual_port = result.get("port")
        pids = result.get("pids") or []
        print(f"  启动 note : {result.get('note')}")
        print(f"  认到端口  : {actual_port}   清单声明: {DECLARED_PORT}   工具 pid: {pids}\n")

        check("工具没有和无关程序共享 8890",
              actual_port is not None and actual_port != DECLARED_PORT,
              f"实际绑定 {actual_port}")
        check("控制台认到工具的真实端口",
              actual_port == DECLARED_PORT + 1, f"port={actual_port}")

        owners = probe.port_pids(fresh=True)
        check("8890 的持有者不是工具进程",
              owners.get(DECLARED_PORT) not in pids,
              f"8890 owner={owners.get(DECLARED_PORT)} 工具={pids}")

        status = runner.status(tool)
        check("状态是运行中", status["running"] is True, f"state={status['state']}")
        check("端口漂移被标记出来", status.get("portDrift") is True)
        check("界面地址指向真实端口",
              f":{actual_port}" in (status.get("open") or ""), status.get("open") or "")
        check("端口占用方被报出来",
              bool(status.get("portConflict")),
              json.dumps(status.get("portConflict") or {}, ensure_ascii=False))

        hits.clear()
        stop_result = runner.stop(tool)
        print(f"\n  停止 note : {stop_result.get('note')}")
        print(f"  无关程序收到的请求: {hits or '（无）'}")

        time.sleep(0.4)
        check("无关程序没有收到退出请求",
              not any("/api/quit" in h for h in hits), f"收到: {hits}")
        check("工具已经停下", runner.status(tool)["running"] is False)
    finally:
        try:
            runner.stop(tool)
        except Exception:
            pass


# --------------------------------------------------------------------------
# B 段：HTTP 接口
# --------------------------------------------------------------------------
def phase_b(manifest: Manifest) -> None:
    print("\n--- B 段：控制台 HTTP 接口 ---")
    from core.server import ConsoleApp, Handler
    from http.server import ThreadingHTTPServer

    app = ConsoleApp(manifest)
    server = ThreadingHTTPServer(("127.0.0.1", CONSOLE_PORT), type(
        "H", (Handler,), {"app": app}))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                     daemon=True).start()
    base = f"http://127.0.0.1:{CONSOLE_PORT}"
    time.sleep(0.3)

    def call(path: str, method: str = "GET", body: dict | None = None) -> dict:
        data = json.dumps(body or {}).encode()
        req = urllib.request.Request(base + path, data=data if method == "POST" else None,
                                     method=method)
        req.add_header("X-Auth-Token", app.token)
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        hits.clear()
        started = call(f"/api/tools/{TARGET}/start", "POST")
        data = (started.get("data") or {}).get("status") or {}
        print(f"  启动返回 note : {data.get('note')}")
        print(f"  启动返回 port : {data.get('port')}\n")

        check("接口返回的端口是真实端口",
              data.get("port") == DECLARED_PORT + 1, f"port={data.get('port')}")

        state = call("/api/state")
        row = next(
            (t for t in state["data"]["tools"] if t["tool"]["id"] == TARGET), None
        )
        status = (row or {}).get("status") or {}
        check("状态接口报出端口漂移", status.get("portDrift") is True)
        check("状态接口报出占用方", bool(status.get("portConflict")))
        check("状态接口的界面地址指向真实端口",
              f":{DECLARED_PORT + 1}" in (status.get("open") or ""),
              status.get("open") or "")

        hits.clear()
        stopped = call(f"/api/tools/{TARGET}/stop", "POST")
        print(f"\n  停止返回 note : {(stopped.get('data') or {}).get('status', {}).get('note')}")
        print(f"  无关程序收到的请求: {hits or '（无）'}")
        check("接口层也没有把退出请求发给无关程序",
              not any("/api/quit" in h for h in hits), f"收到: {hits}")
    finally:
        try:
            call(f"/api/tools/{TARGET}/stop", "POST")
        except Exception:
            pass
        server.shutdown()
        server.server_close()


def main() -> int:
    manifest = Manifest()
    if manifest.get(TARGET) is None:
        print(f"找不到工具 {TARGET}")
        return 2

    foreign = start_foreign()
    print(f"\n=== 无关程序已占用 127.0.0.1:{DECLARED_PORT} ===")
    try:
        phase_a(manifest)
        phase_b(manifest)
    finally:
        foreign.shutdown()
        foreign.server_close()
        time.sleep(0.2)

    print()
    if failures:
        print(f"[FAIL] {len(failures)} 项未通过：" + " / ".join(failures))
        return 1
    print("[PASS] 全部通过：端口归属、探活、停止、界面地址都指向真实进程")
    return 0


if __name__ == "__main__":
    sys.exit(main())
