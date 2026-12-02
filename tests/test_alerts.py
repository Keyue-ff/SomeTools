"""告警推送模块的测试。

全部离线运行：webhook 渠道通过注入 ``opener`` 替换真实 HTTP 请求，
不需要联网、不需要管理员权限、不写工作区（临时文件都在临时目录里）。
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path

from traffic_analyzer.alerts import (
    LEVELS,
    Alert,
    AlertCenter,
    AlertChannel,
    ConsoleChannel,
    FileChannel,
    WebhookChannel,
)


class FakeResponse:
    """假的 HTTP 响应，只提供 web 渠道用到的 .status 与 .read()。"""

    def __init__(self, status: int = 200, body: bytes = b"ok") -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def close(self) -> None:
        pass


class FakeOpener:
    """假的 urlopen：记录请求，按需返回响应或抛出异常。"""

    def __init__(self, status: int = 200, error: Exception | None = None) -> None:
        self.status = status
        self.error = error
        self.requests: list[object] = []
        self.timeouts: list[float | None] = []

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        self.timeouts.append(timeout)
        if self.error is not None:
            raise self.error
        return FakeResponse(self.status)


class RecordingChannel(AlertChannel):
    """记录收到告警的测试渠道。"""

    type = "recording"

    def __init__(self, name: str = "recorder", ok: bool = True) -> None:
        super().__init__()
        self.name = name
        self._ok = ok
        self.received: list[Alert] = []

    def send(self, alert: Alert) -> bool:
        self.received.append(alert)
        if not self._ok:
            self.last_error = "测试渠道故意失败"
        return self._ok


class AlertCase(unittest.TestCase):
    """公共脚手架：临时目录 + 统一的收尾清理。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="lta-alerts-")
        self.tmp_path = Path(self._tmp.name)
        self.centers: list[AlertCenter] = []

    def tearDown(self) -> None:
        for center in self.centers:
            try:
                center.shutdown()
            except Exception:
                pass
        self._tmp.cleanup()

    def make_center(self, channels=None, **kwargs) -> AlertCenter:
        center = AlertCenter(channels=channels, **kwargs)
        self.centers.append(center)
        return center

    def file_channel(self, name: str = "file") -> tuple[FileChannel, Path]:
        path = self.tmp_path / "alerts.jsonl"
        return FileChannel(path, name=name), path


# ---------------------------------------------------------------------------
# 基础行为
# ---------------------------------------------------------------------------


class AlertDataclassTest(unittest.TestCase):
    def test_alert_to_dict_contains_all_fields(self) -> None:
        alert = Alert(
            id="abc123",
            ts=1700000000.0,
            level="warning",
            kind="guard",
            title="绕过代理",
            detail="直连出口",
            ip="1.2.3.4",
            target="5.6.7.8",
            source="proxy",
            meta={"process": "curl.exe"},
        )

        data = alert.to_dict()

        self.assertEqual(data["id"], "abc123")
        self.assertEqual(data["level"], "warning")
        self.assertEqual(data["kind"], "guard")
        self.assertEqual(data["title"], "绕过代理")
        self.assertEqual(data["detail"], "直连出口")
        self.assertEqual(data["ip"], "1.2.3.4")
        self.assertEqual(data["target"], "5.6.7.8")
        self.assertEqual(data["source"], "proxy")
        self.assertEqual(data["meta"], {"process": "curl.exe"})

    def test_alert_meta_defaults_to_empty_dict(self) -> None:
        alert = Alert(id="x", ts=1.0, level="info", kind="system", title="t")
        self.assertEqual(alert.meta, {})

    def test_levels_constant(self) -> None:
        self.assertEqual(LEVELS, ("info", "warning", "critical"))


# ---------------------------------------------------------------------------
# 通知与历史
# ---------------------------------------------------------------------------


class NotifyTest(AlertCase):
    def test_notify_records_alert_in_history(self) -> None:
        center = self.make_center()

        result = center.notify("warning", "guard", "绕过代理被截断", ip="1.2.3.4")
        center.wait_idle()

        self.assertTrue(result["sent"])
        self.assertFalse(result["deduped"])
        history = center.history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["title"], "绕过代理被截断")
        self.assertEqual(history[0]["ip"], "1.2.3.4")
        self.assertEqual(history[0]["level"], "warning")

    def test_notify_reports_alert_payload(self) -> None:
        center = self.make_center()

        result = center.notify(
            "critical", "cluster", "关联到攻击组",
            detail="APT-X", ip="9.9.9.9", target="bad.example.com",
            source="correlate", meta={"count": 3},
        )

        self.assertEqual(result["level"], "critical")
        self.assertEqual(result["kind"], "cluster")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["alert"]["meta"], {"count": 3})
        self.assertEqual(len(result["id"]), 12)

    def test_disabled_center_blocks_notification(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder])
        center.set_enabled(False)

        self.assertFalse(center.should_notify("guard"))
        result = center.notify("critical", "guard", "不该被推送")
        center.wait_idle()

        self.assertFalse(result["sent"])
        self.assertEqual(result["reason"], "规则未启用")
        self.assertEqual(recorder.received, [])
        self.assertEqual(center.history(), [])

    def test_rule_disabled_kind_is_not_delivered(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder])
        center.set_rules({"visitor": False})

        self.assertFalse(center.should_notify("visitor"))
        self.assertTrue(center.should_notify("guard"))

        result = center.notify("info", "visitor", "访客被拉黑")
        center.wait_idle()

        self.assertFalse(result["sent"])
        self.assertEqual(result["reason"], "规则未启用")
        self.assertEqual(recorder.received, [])
        self.assertEqual(center.history(), [])

    def test_notify_never_raises_with_weird_arguments(self) -> None:
        center = self.make_center()

        for args in (
            (None, None, None),
            ("info", 123, {"a": 1}),
            ("info", "guard", "t", object(), object(), object(), object(), "not-a-dict"),
            ("", "", "", "", "", "", "", "not-a-dict"),
        ):
            with self.subTest(args=args):
                result = center.notify(*args)
                self.assertIsInstance(result, dict)
                self.assertIn("sent", result)

    def test_invalid_level_is_treated_as_info(self) -> None:
        center = self.make_center()

        result = center.notify("URGENT!!!", "system", "级别非法")
        center.wait_idle()

        self.assertEqual(result["level"], "info")
        self.assertEqual(center.history()[0]["level"], "info")

    def test_history_limit_is_respected(self) -> None:
        center = self.make_center()
        for index in range(5):
            center.notify("info", "system", f"事件 {index}", ip=f"10.0.0.{index}")
            center.wait_idle()

        self.assertEqual(len(center.history(limit=2)), 2)
        self.assertEqual(len(center.history(limit=100)), 5)
        # 新的在前
        self.assertEqual(center.history()[0]["title"], "事件 4")


# ---------------------------------------------------------------------------
# 去重
# ---------------------------------------------------------------------------


class DedupTest(AlertCase):
    def test_same_key_within_window_is_deduplicated(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder], dedup_seconds=60.0)

        first = center.notify("critical", "guard", "绕过代理", ip="1.2.3.4")
        center.wait_idle()
        second = center.notify("critical", "guard", "绕过代理", ip="1.2.3.4")
        center.wait_idle()

        self.assertFalse(first["deduped"])
        self.assertEqual(first["count"], 1)
        self.assertTrue(second["deduped"])
        self.assertEqual(second["count"], 2)
        # 只投递了一次
        self.assertEqual(len(recorder.received), 1)
        self.assertEqual(center.stats()["deduped"], 1)

    def test_different_key_is_not_deduplicated(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder], dedup_seconds=60.0)

        center.notify("critical", "guard", "绕过代理", ip="1.2.3.4")
        center.wait_idle()
        result = center.notify("critical", "guard", "绕过代理", ip="5.6.7.8")
        center.wait_idle()

        self.assertFalse(result["deduped"])
        self.assertEqual(len(recorder.received), 2)

    def test_after_dedup_window_alert_is_delivered_again(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder], dedup_seconds=0.05)

        center.notify("critical", "guard", "绕过代理", ip="1.2.3.4")
        center.wait_idle()
        time.sleep(0.15)
        result = center.notify("critical", "guard", "绕过代理", ip="1.2.3.4")
        center.wait_idle()

        self.assertFalse(result["deduped"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(len(recorder.received), 2)

    def test_dedup_key_falls_back_to_target(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder], dedup_seconds=60.0)

        center.notify("info", "hosts", "新增域名", target="a.example.com")
        center.wait_idle()
        result = center.notify("info", "hosts", "新增域名", target="a.example.com")
        center.wait_idle()

        self.assertTrue(result["deduped"])


# ---------------------------------------------------------------------------
# 渠道
# ---------------------------------------------------------------------------


class FileChannelTest(AlertCase):
    def test_file_channel_writes_parsable_jsonl(self) -> None:
        channel, path = self.file_channel()
        center = self.make_center(channels=[channel])

        center.notify("warning", "visitor", "访客被拉黑", ip="8.8.8.8")
        center.notify("info", "system", "系统启动")
        center.wait_idle()

        lines = path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        second = json.loads(lines[1])
        self.assertEqual(first["title"], "访客被拉黑")
        self.assertEqual(first["ip"], "8.8.8.8")
        self.assertEqual(second["title"], "系统启动")

    def test_file_channel_creates_parent_directory(self) -> None:
        path = self.tmp_path / "logs" / "nested" / "alerts.jsonl"
        center = self.make_center(channels=[FileChannel(path)])

        center.notify("info", "system", "落盘")
        center.wait_idle()

        self.assertTrue(path.parent.is_dir())
        self.assertTrue(path.is_file())
        self.assertEqual(len(path.read_text(encoding="utf-8").strip().splitlines()), 1)


class WebhookChannelTest(AlertCase):
    def test_webhook_posts_json_containing_title(self) -> None:
        opener = FakeOpener()
        channel = WebhookChannel("https://example.com/hook", name="钉钉", opener=opener)
        center = self.make_center(channels=[channel])

        center.notify("critical", "guard", "绕过代理被截断", ip="1.2.3.4")
        center.wait_idle()

        self.assertEqual(len(opener.requests), 1)
        request = opener.requests[0]
        self.assertEqual(request.get_method(), "POST")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["title"], "绕过代理被截断")
        self.assertEqual(body["level"], "critical")
        self.assertEqual(body["kind"], "guard")
        self.assertEqual(request.get_header("Content-type"), "application/json")

    def test_webhook_sends_custom_headers(self) -> None:
        opener = FakeOpener()
        channel = WebhookChannel(
            "https://example.com/hook",
            headers={"X-Token": "abc"},
            opener=opener,
        )
        center = self.make_center(channels=[channel])

        center.notify("info", "system", "带头")
        center.wait_idle()

        request = opener.requests[0]
        self.assertEqual(request.get_header("X-token"), "abc")

    def test_webhook_non_2xx_is_recorded_as_failure(self) -> None:
        opener = FakeOpener(status=500)
        channel = WebhookChannel("https://example.com/hook", opener=opener)
        center = self.make_center(channels=[channel])

        center.notify("info", "system", "会失败")
        center.wait_idle()

        self.assertEqual(center.stats()["failed"], 1)
        record = center.history()[0]
        self.assertEqual(record["status"], "failed")
        self.assertIn("500", record["errors"][0]["error"])

    def test_webhook_failure_does_not_block_other_channels(self) -> None:
        opener = FakeOpener(error=OSError("连接被拒绝"))
        webhook = WebhookChannel("https://example.com/hook", opener=opener)
        file_channel, path = self.file_channel()
        center = self.make_center(channels=[webhook, file_channel])

        center.notify("critical", "guard", "一半失败")
        center.wait_idle()

        stats = center.stats()
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["sent"], 1)
        # 文件渠道照常写盘
        self.assertEqual(len(path.read_text(encoding="utf-8").strip().splitlines()), 1)
        record = center.history()[0]
        self.assertEqual(record["status"], "partial")
        self.assertEqual(len(record["channels"]), 2)


class ConsoleChannelTest(AlertCase):
    def test_console_channel_writes_to_injected_stream(self) -> None:
        stream = io.StringIO()
        center = self.make_center(channels=[ConsoleChannel(stream=stream)])

        center.notify("critical", "guard", "终端告警", ip="1.2.3.4")
        center.wait_idle()

        text = stream.getvalue()
        self.assertIn("终端告警", text)
        self.assertIn("严重", text)  # 中文级别标签
        self.assertIn("1.2.3.4", text)

    def test_console_channel_writes_to_stderr_not_stdout(self) -> None:
        # 不注入 stream 时，通道必须落到 stderr，stdout 专供 MCP 协议
        stdout = io.StringIO()
        stderr = io.StringIO()
        center = self.make_center(channels=[ConsoleChannel()])

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            center.notify("critical", "guard", "终端告警")
            center.wait_idle()

        self.assertIn("终端告警", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")

    def test_console_channel_does_not_touch_stdout(self) -> None:
        stream = io.StringIO()
        center = self.make_center(channels=[ConsoleChannel(stream=stream)])
        stdout = io.StringIO()

        with contextlib.redirect_stdout(stdout):
            center.notify("info", "system", "别进 stdout")
            center.wait_idle()

        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("别进 stdout", stream.getvalue())

    def test_console_channel_defaults_to_stderr(self) -> None:
        channel = ConsoleChannel()
        self.assertEqual(channel.describe()["target"], "stderr")


class MultiChannelTest(AlertCase):
    def test_all_channels_receive_the_alert(self) -> None:
        opener = FakeOpener()
        webhook = WebhookChannel("https://example.com/hook", opener=opener)
        file_channel, path = self.file_channel()
        stream = io.StringIO()
        console = ConsoleChannel(stream=stream)
        center = self.make_center(channels=[webhook, file_channel, console])

        center.notify("critical", "cluster", "多渠道")
        center.wait_idle()

        self.assertEqual(len(opener.requests), 1)
        self.assertEqual(len(path.read_text(encoding="utf-8").strip().splitlines()), 1)
        self.assertIn("多渠道", stream.getvalue())
        self.assertEqual(center.stats()["sent"], 3)
        self.assertEqual(center.stats()["failed"], 0)
        self.assertEqual(len(center.channels()), 3)


# ---------------------------------------------------------------------------
# 配置与统计
# ---------------------------------------------------------------------------


class ConfigureTest(AlertCase):
    def test_configure_adds_channels_and_returns_descriptions(self) -> None:
        center = self.make_center()

        result = center.configure({
            "enabled": True,
            "dedup_seconds": 30,
            "channels": [
                {"type": "webhook", "name": "钉钉", "url": "https://example.com/hook",
                 "headers": {"X-Token": "t"}},
                {"type": "file", "name": "本地日志", "path": str(self.tmp_path / "a.jsonl")},
                {"type": "console", "name": "终端"},
            ],
            "rules": {"guard": True, "visitor": False},
        })

        self.assertTrue(result["ok"])
        self.assertEqual(len(result["channels"]), 3)
        self.assertEqual(result["channels"][0]["name"], "钉钉")
        self.assertEqual(result["channels"][0]["type"], "webhook")
        self.assertEqual(result["channels"][1]["type"], "file")
        self.assertEqual(result["channels"][2]["type"], "console")
        self.assertFalse(result["rules"]["visitor"])
        self.assertTrue(result["rules"]["guard"])
        self.assertEqual(len(center.channels()), 3)

    def test_configure_replaces_previous_channels(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder])

        result = center.configure({
            "channels": [{"type": "console", "name": "终端"}],
        })

        self.assertTrue(result["ok"])
        self.assertEqual(len(center.channels()), 1)
        self.assertEqual(center.channels()[0]["type"], "console")

    def test_configure_ignores_invalid_channel_type(self) -> None:
        center = self.make_center()

        result = center.configure({
            "channels": [
                {"type": "sms", "name": "短信"},
                {"type": "file", "name": "本地日志", "path": str(self.tmp_path / "a.jsonl")},
            ],
        })

        self.assertFalse(result["ok"])
        self.assertIn("sms", result["detail"])
        # 其它条目照常生效
        self.assertEqual(len(result["channels"]), 1)
        self.assertEqual(result["channels"][0]["type"], "file")
        self.assertEqual(len(center.channels()), 1)

    def test_configure_ignores_webhook_without_url(self) -> None:
        center = self.make_center()

        result = center.configure({"channels": [{"type": "webhook", "name": "钉钉"}]})

        self.assertFalse(result["ok"])
        self.assertIn("url", result["detail"])
        self.assertEqual(center.channels(), [])

    def test_configure_updates_enabled_flag(self) -> None:
        center = self.make_center()

        center.configure({"enabled": False})
        self.assertFalse(center.is_enabled())

        center.configure({"enabled": True})
        self.assertTrue(center.is_enabled())


class StatsTest(AlertCase):
    def test_stats_fields_are_correct(self) -> None:
        recorder = RecordingChannel()
        center = self.make_center(channels=[recorder])

        center.notify("info", "guard", "一条", ip="1.1.1.1")
        center.wait_idle()
        center.notify("info", "guard", "重复", ip="1.1.1.1")
        center.wait_idle()

        stats = center.stats()

        self.assertTrue(stats["enabled"])
        self.assertEqual(stats["queued"], 0)
        self.assertEqual(stats["sent"], 1)
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["deduped"], 1)
        self.assertEqual(stats["history"], 1)
        self.assertEqual(len(stats["channels"]), 1)
        self.assertEqual(stats["rules"]["guard"], True)

    def test_stats_reports_failed_delivery(self) -> None:
        center = self.make_center(channels=[RecordingChannel(ok=False)])

        center.notify("critical", "guard", "投递失败")
        center.wait_idle()

        stats = center.stats()
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["sent"], 0)
        self.assertEqual(stats["history"], 1)


class ShutdownTest(AlertCase):
    def test_shutdown_stops_worker_thread(self) -> None:
        center = self.make_center()

        self.assertTrue(center.worker_alive)
        center.shutdown()

        self.assertFalse(center.worker_alive)

    def test_notify_after_shutdown_does_not_raise(self) -> None:
        center = self.make_center()

        center.shutdown()
        result = center.notify("info", "system", "关闭之后")

        self.assertIsInstance(result, dict)
        self.assertFalse(result["sent"])


if __name__ == "__main__":
    unittest.main()
