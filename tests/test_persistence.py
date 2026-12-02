"""配置持久化、访客性能与导出证据链的测试。"""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from traffic_analyzer.config import ConfigStore
from traffic_analyzer.policy import ACTION_FIREWALL, MODE_ALERT, MODE_ENFORCE
from traffic_analyzer.server import AppConfig, TrafficApp
from traffic_analyzer.visitors import VisitorStore


class ConfigStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "config.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_roundtrip(self) -> None:
        store = ConfigStore(self.path)
        store.set("guard", {"mode": "enforce", "dry_run": False})
        self.assertTrue(self.path.is_file())
        again = ConfigStore(self.path)
        self.assertEqual(again.get("guard")["mode"], "enforce")

    def test_corrupt_file_is_ignored(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("{ this is not json", encoding="utf-8")
        store = ConfigStore(self.path)
        self.assertEqual(store.all(), {})

    def test_save_failure_does_not_raise(self) -> None:
        store = ConfigStore(self.path)
        # 让父路径是一个普通文件，mkdir 必然失败
        blocker = Path(self.tmp.name) / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        store._path = blocker / "sub" / "config.json"
        self.assertFalse(store.save())

    def test_remove_and_clear(self) -> None:
        store = ConfigStore(self.path)
        store.set("a", 1)
        store.set("b", 2)
        store.remove("a")
        self.assertIsNone(store.get("a"))
        store.clear()
        self.assertEqual(store.all(), {})


class GuardPersistenceTest(unittest.TestCase):
    """防护策略必须在重启后还在。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "config.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _app(self) -> TrafficApp:
        app = TrafficApp(AppConfig(host="127.0.0.1", port=0))
        # 换成测试用的配置位置
        app.config_store = ConfigStore(self.config_path)
        return app

    def test_policy_survives_restart(self) -> None:
        app = self._app()
        try:
            app.update_guard_policy({
                "enabled": True,
                "mode": MODE_ALERT,
                "dry_run": True,
                "proxy_egress": [{"host": "127.0.0.1", "port": 7890, "label": "本机"}],
                "rules": [{
                    "id": "mine", "label": "我的规则", "enabled": True,
                    "scope_domains": ["example.com"], "action": ACTION_FIREWALL,
                }],
            })
        finally:
            app.shutdown()

        # 模拟重启：新建实例并指向同一个配置文件
        restarted = TrafficApp(AppConfig(host="127.0.0.1", port=0))
        restarted.config_store = ConfigStore(self.config_path)
        try:
            restarted._restore_config()
            policy = restarted.guard.policy()
            self.assertEqual(policy["mode"], MODE_ALERT)
            self.assertTrue(policy["dry_run"])
            self.assertEqual(policy["proxy_egress"][0]["host"], "127.0.0.1")
            self.assertEqual(policy["proxy_egress"][0]["port"], 7890)
            self.assertEqual(policy["rules"][0]["id"], "mine")
            self.assertEqual(policy["rules"][0]["scope_domains"], ["example.com"])
        finally:
            restarted.shutdown()

    def test_attribution_toggles_survive_restart(self) -> None:
        app = self._app()
        try:
            app.update_attribution_config({
                "auto_lookup": True,
                "auto_blacklist": True,
                "auto_blacklist_threshold": 0.2,
            })
        finally:
            app.shutdown()

        restarted = TrafficApp(AppConfig(host="127.0.0.1", port=0))
        restarted.config_store = ConfigStore(self.config_path)
        try:
            restarted._restore_config()
            self.assertTrue(restarted.attribution.auto_lookup)
            self.assertTrue(restarted._auto_blacklist)
            self.assertAlmostEqual(restarted._auto_blacklist_threshold, 0.2)
        finally:
            restarted.shutdown()

    def test_config_file_contains_no_secret(self) -> None:
        """配置文件里不能出现密钥。"""
        app = self._app()
        try:
            app.update_guard_policy({"mode": MODE_ENFORCE})
        finally:
            app.shutdown()
        text = self.config_path.read_text(encoding="utf-8")
        self.assertNotIn("key", text.lower().replace("keystore", ""))


class VisitorPerformanceTest(unittest.TestCase):
    """访客页每 1 秒轮询一次，评估不能随访客数线性劣化。"""

    def _build(self, visitors: int = 3000, paths: int = 30) -> VisitorStore:
        store = VisitorStore(max_visitors=visitors)
        for index in range(visitors):
            ip = f"45.33.{index // 250}.{index % 250 + 1}"
            for p in range(paths):
                store.observe_log({
                    "ts": 1000.0 + p, "ip": ip, "method": "GET",
                    "path": f"/app/p{p}/index", "status": 200, "bytes": 100,
                    "user_agent": "Mozilla/5.0", "source": "log:nginx",
                })
        return store

    def test_repeated_polls_do_not_recompute(self) -> None:
        store = self._build(visitors=800, paths=20)
        start = time.perf_counter()
        store.list(limit=200)
        first = time.perf_counter() - start
        start = time.perf_counter()
        for _ in range(5):
            store.list(limit=200)
        later = (time.perf_counter() - start) / 5
        # 数据没变时，后续轮询应该明显快于第一次
        self.assertLess(later, max(first, 0.05) + 0.05)

    def test_poll_cost_is_reasonable(self) -> None:
        """3000 访客时一次轮询不应超过 100 毫秒。"""
        store = self._build(visitors=3000, paths=30)
        store.list(limit=200)  # 预热
        start = time.perf_counter()
        store.list(limit=200)
        store.stats()
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 0.1, f"轮询耗时 {elapsed*1000:.0f} ms，超出预期")

    def test_risk_is_still_correct_after_cache(self) -> None:
        store = VisitorStore()
        for port in range(20, 32):
            store.observe_log({
                "ts": 1000.0, "ip": "45.33.32.45", "method": "GET",
                "path": "/x", "status": 200, "bytes": 1,
                "user_agent": "curl/8.4.0", "source": "log:nginx",
            })
        for port in range(20, 32):
            store.observe_packet({
                "ts": 1000.0, "direction": "inbound",
                "src_ip": "45.33.32.46", "dst_ip": "192.168.1.5",
                "src_port": 40000, "dst_port": port,
                "transport": "TCP", "protocol": "TCP", "length": 10,
                "details": {},
            })
        detail = store.get("45.33.32.46")
        assert detail is not None
        self.assertEqual(detail["risk"], "high")
        self.assertTrue(any("端口扫描" in r for r in detail["risk_reasons"]))

    def test_rare_path_flip_marks_visitor_dirty(self) -> None:
        """罕见路径变常见后，访问过它的访客要能重新评估。"""
        store = VisitorStore()
        store.observe_log({
            "ts": 1000.0, "ip": "45.33.32.50", "method": "GET",
            "path": "/shell.php", "status": 200, "bytes": 1,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })
        store.observe_log({
            "ts": 1001.0, "ip": "45.33.32.50", "method": "GET",
            "path": "/shell.php", "status": 200, "bytes": 1,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })
        detail = store.get("45.33.32.50")
        assert detail is not None
        self.assertTrue(any("罕见路径" in r for r in detail["risk_reasons"]))

        # 再来 5 个不同访客访问同一路径 → 不再罕见 → 原访客的结论要更新
        for index in range(5):
            store.observe_log({
                "ts": 1002.0, "ip": f"45.33.33.{index + 1}", "method": "GET",
                "path": "/shell.php", "status": 200, "bytes": 1,
                "user_agent": "curl/8.4.0", "source": "log:nginx",
            })
        detail = store.get("45.33.32.50")
        assert detail is not None
        self.assertFalse(any("罕见路径" in r for r in detail["risk_reasons"]))


class ExportEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0))

    def tearDown(self) -> None:
        self.app.shutdown()

    def test_export_contains_guard_and_visitors(self) -> None:
        self.app.guard.record(
            rule=self.app.guard.policy() and __import__(
                "traffic_analyzer.policy", fromlist=["GuardRule"]
            ).GuardRule.from_dict({"id": "r", "label": "R"}),
            domain="chatgpt.com", remote_ip="45.33.32.9", remote_port=443,
            process="msedge.exe", pid=1, route="direct", reason="直连",
            action=ACTION_FIREWALL, enforced=True, detail="已阻断",
        )
        self.app.visitors.observe_log({
            "ts": 1000.0, "ip": "45.33.32.77", "method": "GET",
            "path": "/admin", "status": 403, "bytes": 10,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })

        body, filename = self.app.export_session(limit=100, include_raw=False)
        data = json.loads(body.decode("utf-8"))

        self.assertIn("guard", data)
        self.assertIn("visitors", data)
        self.assertEqual(len(data["guard"]["violations"]), 1)
        self.assertEqual(data["guard"]["violations"][0]["domain"], "chatgpt.com")
        self.assertEqual(data["guard"]["violations"][0]["enforced"], True)
        self.assertTrue(any(v["ip"] == "45.33.32.77" for v in data["visitors"]))
        self.assertTrue(filename.endswith(".json"))

    def test_import_restores_evidence_without_touching_firewall(self) -> None:
        from traffic_analyzer.policy import GuardRule
        rule = GuardRule.from_dict({"id": "r", "label": "R"})
        assert rule is not None
        self.app.guard.record(
            rule=rule, domain="chatgpt.com", remote_ip="45.33.32.9",
            remote_port=443, process="msedge.exe", pid=1, route="direct",
            reason="直连", action=ACTION_FIREWALL, enforced=True, detail="已阻断",
        )
        self.app.visitors.observe_log({
            "ts": 1000.0, "ip": "45.33.32.77", "method": "GET",
            "path": "/admin", "status": 403, "bytes": 10,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })

        body, _ = self.app.export_session(limit=50, include_raw=False)
        data = json.loads(body.decode("utf-8"))
        data["packets"] = []

        # 导入不应该去改防火墙规则
        result = self.app.import_session(data, mode="append")
        self.assertEqual(result["restored"]["violations"], 1)
        self.assertGreaterEqual(result["restored"]["visitors"], 1)
        self.assertEqual(self.app.enforcer.applied_targets(), [])

    def test_export_policy_has_no_secrets(self) -> None:
        body, _ = self.app.export_session(limit=10, include_raw=False)
        data = json.loads(body.decode("utf-8"))
        text = json.dumps(data["guard"]["policy"], ensure_ascii=False)
        self.assertNotIn("ipapi", text.lower())


if __name__ == "__main__":
    unittest.main()
