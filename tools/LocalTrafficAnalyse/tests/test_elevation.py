"""管理员权限自提升的测试。

提权本身要弹 UAC，没法自动化验证，所以这里重点测**可测的部分**：

- 命令行怎么拼（脚本模式与打包模式）；
- 权限状态与提权标记；
- 端口交接（等端口释放、重试绑定）；
- 降级运行时能不能把"哪些功能不可用"说清楚；
- 已经提权时不会再弹一次 UAC。

全程不弹窗、不改系统。
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from traffic_analyzer import elevation
from traffic_analyzer.config import ConfigStore
from traffic_analyzer.elevation import (
    ELEVATION_ENV,
    admin_only_features,
    already_elevated,
    build_elevation_command,
    elevate,
    elevation_state,
    is_admin,
    retry_bind,
    wait_for_port_free,
)


class ElevationStateTest(unittest.TestCase):
    def test_is_admin_returns_bool(self) -> None:
        self.assertIsInstance(is_admin(), bool)

    def test_already_elevated_follows_env_marker(self) -> None:
        original = os.environ.pop(ELEVATION_ENV, None)
        try:
            self.assertFalse(already_elevated())
            os.environ[ELEVATION_ENV] = "1"
            self.assertTrue(already_elevated())
            os.environ[ELEVATION_ENV] = "0"
            self.assertFalse(already_elevated())
        finally:
            os.environ.pop(ELEVATION_ENV, None)
            if original is not None:
                os.environ[ELEVATION_ENV] = original

    def test_already_elevated_follows_command_line_marker(self) -> None:
        """命令行标记才是可靠的那个 —— 提权时环境变量传不过去。"""
        original = os.environ.pop(ELEVATION_ENV, None)
        try:
            with patch.object(sys, "argv", ["run.py", "--elevated"]):
                self.assertTrue(already_elevated())
            with patch.object(sys, "argv", ["run.py", "--port", "80"]):
                self.assertFalse(already_elevated())
        finally:
            os.environ.pop(ELEVATION_ENV, None)
            if original is not None:
                os.environ[ELEVATION_ENV] = original

    def test_admin_only_features_mentions_capture_and_block(self) -> None:
        features = admin_only_features()
        self.assertTrue(features)
        joined = " ".join(features)
        self.assertIn("抓包", joined)
        self.assertIn("防火墙", joined)
        self.assertIn("hosts", joined)

    def test_elevation_state_has_expected_keys(self) -> None:
        state = elevation_state()
        for key in ("is_admin", "elevated", "can_elevate", "admin_only_features"):
            self.assertIn(key, state)
        self.assertIsInstance(state["is_admin"], bool)


class ElevationCommandTest(unittest.TestCase):
    def test_script_mode_uses_the_running_script(self) -> None:
        """提权后必须重启**当前这个脚本**。

        写死去跑 run.py 是错的：调用提权的可能是别的脚本（端到端验证脚本），
        那样提权起来的是另一个程序，参数也对不上。
        """
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "my_probe.py"
            script.write_text("print('probe')\n", encoding="utf-8")
            with patch.object(sys, "argv", [str(script), "--report", "x.json"]):
                exe, params = build_elevation_command()
        self.assertTrue(exe)
        self.assertIn("my_probe.py", params)
        self.assertIn("--report", params)

    def test_script_mode_without_python_script_falls_back(self) -> None:
        """argv[0] 不是 .py 脚本时，退回"只用解释器 + 参数"。"""
        with patch.object(sys, "argv", ["-c"]):
            exe, params = build_elevation_command(["--port", "8799"])
        self.assertTrue(exe)
        self.assertIn("--port", params)

    def test_frozen_mode_elevates_itself(self) -> None:
        with patch.object(sys, "frozen", True, create=True):
            with patch.object(elevation.sys, "executable", r"C:\Tools\lta.exe"):
                exe, params = build_elevation_command(["--no-browser"])
        self.assertEqual(exe, r"C:\Tools\lta.exe")
        self.assertIn("--no-browser", params)
        self.assertNotIn("run.py", params)

    def test_params_are_quoted_safely(self) -> None:
        _exe, params = build_elevation_command(["--bpf", "tcp port 443"])
        self.assertIn('"tcp port 443"', params)

    def test_command_carries_elevated_marker(self) -> None:
        """提权后的实例必须带上标记，否则会再弹一次 UAC。"""
        _exe, params = build_elevation_command(["--port", "80"])
        self.assertIn("--elevated", params)

    def test_elevated_marker_is_not_duplicated(self) -> None:
        _exe, params = build_elevation_command(["--elevated", "--port", "80"])
        self.assertEqual(params.count("--elevated"), 1)

    def test_no_args_uses_current_argv(self) -> None:
        with patch.object(sys, "argv", ["run.py", "--port", "1234"]):
            _exe, params = build_elevation_command()
        self.assertIn("1234", params)


class ElevateTest(unittest.TestCase):
    def test_already_admin_does_not_prompt(self) -> None:
        with patch.object(elevation, "is_admin", return_value=True):
            result = elevate()
        self.assertTrue(result["ok"])
        self.assertFalse(result["declined"])
        self.assertIn("无需提权", result["detail"])

    def test_elevate_never_raises(self) -> None:
        """提权失败也不能把调用方带崩 —— 降级运行比崩溃强。"""
        with patch.object(elevation, "is_admin", return_value=False):
            with patch.object(sys, "platform", "linux"):
                result = elevate()
        self.assertFalse(result["ok"])
        self.assertIn("detail", result)


class PortHandoverTest(unittest.TestCase):
    def test_wait_for_port_free_on_free_port(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.assertTrue(wait_for_port_free(port, timeout=1.0))

    def test_wait_for_port_free_times_out_on_busy_port(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            started = time.monotonic()
            self.assertFalse(wait_for_port_free(port, timeout=0.8))
            self.assertGreaterEqual(time.monotonic() - started, 0.5)
        finally:
            listener.close()

    def test_retry_bind_succeeds_after_port_frees(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def release() -> None:
            time.sleep(0.4)
            listener.close()

        threading.Thread(target=release, daemon=True).start()

        def factory():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", port))
            return sock

        server = retry_bind(factory, port, timeout=5.0)
        server.close()

    def test_retry_bind_raises_after_timeout(self) -> None:
        def always_fail() -> None:
            raise OSError("端口被占用")

        with self.assertRaises(OSError):
            retry_bind(always_fail, 0, timeout=0.5)


class CliAdminModeTest(unittest.TestCase):
    """命令行与持久化的权限模式。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "config.json"
        self.store = ConfigStore(self.path)
        self.patcher = patch(
            "traffic_analyzer.cli.ConfigStore", return_value=self.store
        )
        self.patcher.start()

    def tearDown(self) -> None:
        self.patcher.stop()
        self.tmp.cleanup()

    def test_default_mode_is_auto(self) -> None:
        from traffic_analyzer.cli import _resolve_admin_mode

        args = type("Args", (), {"admin_mode": None})()
        mode, explicit = _resolve_admin_mode(args)
        self.assertEqual(mode, "auto")
        self.assertFalse(explicit)

    def test_explicit_mode_is_persisted(self) -> None:
        from traffic_analyzer.cli import _resolve_admin_mode

        args = type("Args", (), {"admin_mode": "off"})()
        mode, explicit = _resolve_admin_mode(args)
        self.assertEqual(mode, "off")
        self.assertTrue(explicit)
        self.assertEqual(self.store.get("elevation"), {"mode": "off"})

    def test_saved_mode_is_reused(self) -> None:
        from traffic_analyzer.cli import _resolve_admin_mode

        self.store.set("elevation", {"mode": "require"})
        args = type("Args", (), {"admin_mode": None})()
        mode, explicit = _resolve_admin_mode(args)
        self.assertEqual(mode, "require")
        self.assertFalse(explicit)

    def test_invalid_saved_mode_falls_back(self) -> None:
        from traffic_analyzer.cli import _resolve_admin_mode

        self.store.set("elevation", {"mode": "乱写的"})
        args = type("Args", (), {"admin_mode": None})()
        mode, _explicit = _resolve_admin_mode(args)
        self.assertEqual(mode, "auto")


class ServerElevationTest(unittest.TestCase):
    """服务端的提权状态与提权入口。"""

    def setUp(self) -> None:
        from traffic_analyzer.server import AppConfig, TrafficApp

        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=50))
        self.addCleanup(self.app.shutdown)

    def test_status_reports_elevation(self) -> None:
        status = self.app.status()
        self.assertIn("elevation", status)
        elevation_info = status["elevation"]
        self.assertIn("is_admin", elevation_info)
        self.assertTrue(elevation_info["admin_only_features"])

    def test_elevation_info_lists_restricted_features(self) -> None:
        info = self.app.elevation_info()
        self.assertIn("is_admin", info)
        self.assertIn("抓包", " ".join(info["admin_only_features"]))

    def test_request_elevation_noop_when_admin(self) -> None:
        with patch("traffic_analyzer.server.is_admin", return_value=True):
            result = self.app.request_elevation()
        self.assertTrue(result["ok"])
        self.assertIn("无需提权", result["detail"])

    def test_elevation_args_uses_actual_port(self) -> None:
        with patch.object(sys, "argv", ["run.py", "--port", "0"]):
            args = self.app._elevation_args()
        self.assertIn("--port", args)
        self.assertEqual(args[args.index("--port") + 1], str(self.app.port))

    def test_elevation_args_keeps_other_flags(self) -> None:
        with patch.object(sys, "argv", ["run.py", "--no-browser", "--port", "0"]):
            args = self.app._elevation_args()
        self.assertIn("--no-browser", args)
        self.assertNotIn("--port", args[:args.index("--port")])

    def test_request_elevation_reports_failure(self) -> None:
        with patch("traffic_analyzer.server.is_admin", return_value=False):
            with patch("traffic_analyzer.server.elevate", return_value={
                "ok": False, "declined": True, "exit_code": -1, "detail": "用户拒绝了管理员授权",
            }):
                result = self.app.request_elevation()
        self.assertFalse(result["ok"])
        self.assertTrue(result["declined"])
        self.assertIn("拒绝", result["detail"])


class CliElevationFlowTest(unittest.TestCase):
    """CLI 的提权分支。

    UAC 弹窗没法自动化，所以这里只验证**分支走向**：提权成功后本进程
    要退出（否则端口被占着，新实例绑不上），被拒绝时的降级与退出码。
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = ConfigStore(Path(self.tmp.name) / "config.json")
        self.patcher = patch(
            "traffic_analyzer.cli.ConfigStore", return_value=self.store
        )
        self.patcher.start()

    def tearDown(self) -> None:
        self.patcher.stop()
        self.tmp.cleanup()

    def test_successful_elevation_exits_without_starting_server(self) -> None:
        from traffic_analyzer import cli

        with patch.object(cli, "is_admin", return_value=False):
            with patch.object(cli, "elevate", return_value={
                "ok": True, "declined": False, "exit_code": 0,
                "detail": "已启动管理员实例",
            }):
                with patch.object(cli, "create_server") as create:
                    code = cli.main(["--no-browser", "--port", "0"])
        self.assertEqual(code, 0)
        create.assert_not_called()

    def test_require_mode_exits_with_error_when_declined(self) -> None:
        from traffic_analyzer import cli

        with patch.object(cli, "is_admin", return_value=False):
            with patch.object(cli, "elevate", return_value={
                "ok": False, "declined": True, "exit_code": -1,
                "detail": "用户拒绝了管理员授权",
            }):
                with patch.object(cli, "create_server") as create:
                    code = cli.main(["--no-browser", "--port", "0", "--admin-mode", "require"])
        self.assertEqual(code, 2)
        create.assert_not_called()

    def test_off_mode_never_asks_for_elevation(self) -> None:
        from traffic_analyzer import cli

        with patch.object(cli, "is_admin", return_value=False):
            with patch.object(cli, "elevate") as elevate_mock:
                with patch.object(cli, "create_server") as create:
                    with patch.object(cli, "webbrowser"):
                        # 端口被占用也没关系，这里只验证提权没被触发
                        create.side_effect = OSError("端口被占用")
                        cli.main(["--no-browser", "--port", "0", "--admin-mode", "off"])
        elevate_mock.assert_not_called()

    def test_admin_process_skips_elevation_entirely(self) -> None:
        from traffic_analyzer import cli

        with patch.object(cli, "is_admin", return_value=True):
            with patch.object(cli, "elevate") as elevate_mock:
                with patch.object(cli, "create_server", side_effect=OSError("端口被占用")):
                    cli.main(["--no-browser", "--port", "0"])
        elevate_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
