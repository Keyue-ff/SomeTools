"""防护引擎测试：出口路径判定、作用域规则、违规记录与截断执行器。

注意：本文件与 policy.py / enforcer.py 的新语义保持同步——
  - 默认策略：强制截断、演练模式关闭、默认动作是防火墙阻断；
  - 出口路径三态：via_proxy / direct / unknown；
  - 自检测与显式代理出口**并行**，任一成立即视为经过代理；
  - 规则作用域：作用程序、目标域名、目标地址。
"""

from __future__ import annotations

import http.client
import json
import threading
import time
import unittest
from unittest import mock

from traffic_analyzer.enforcer import (
    CompositeEnforcer,
    EnforcementQueue,
    FirewallEnforcer,
    NullEnforcer,
    ProcessEnforcer,
    _validate_ip,
    is_admin,
)
from traffic_analyzer.policy import (
    ACTION_ALERT,
    ACTION_FIREWALL,
    FIXED_ALLOW_DOMAINS,
    MODE_ALERT,
    MODE_ENFORCE,
    MODE_OFF,
    ROUTE_DIRECT,
    ROUTE_UNKNOWN,
    ROUTE_VIA_PROXY,
    Guard,
    GuardRule,
    ProxyEndpoint,
    allowlist_reason,
    default_policy,
    detect_route,
    domain_matches,
    endpoint_matches,
    ip_matches,
    is_public_address,
    parse_endpoint,
    policy_summary,
)
from traffic_analyzer.server import AppConfig, TrafficApp, create_server


def record(**kwargs) -> dict:
    base = {
        "direction": "outbound",
        "remote_ip": "104.18.32.7",
        "dst_ip": "104.18.32.7",
        "src_ip": "10.0.0.5",
        "src_port": 51000,
        "dst_port": 443,
        "dst_domain": "",
        "service_domain": "",
        "process": "",
        "process_path": "",
        "pid": None,
        "proxy_type": "",
        "proxy_confidence": "",
        "proxy_target": "",
        "via_proxy": False,
        "is_local_proxy": False,
    }
    base.update(kwargs)
    return base


class DomainHelperTest(unittest.TestCase):
    def test_domain_matches_exact_and_suffix(self) -> None:
        self.assertTrue(domain_matches("chatgpt.com", "chatgpt.com"))
        self.assertTrue(domain_matches("api.chatgpt.com", "chatgpt.com"))
        self.assertFalse(domain_matches("notchatgpt.com", "chatgpt.com"))
        self.assertFalse(domain_matches("chatgpt.com.evil.net", "chatgpt.com"))
        self.assertFalse(domain_matches("", "chatgpt.com"))

    def test_is_public_address(self) -> None:
        self.assertTrue(is_public_address("104.18.32.7"))
        self.assertTrue(is_public_address("8.8.8.8"))
        self.assertFalse(is_public_address("127.0.0.1"))
        self.assertFalse(is_public_address("10.0.0.5"))
        self.assertFalse(is_public_address("192.168.1.1"))
        self.assertFalse(is_public_address("169.254.10.1"))
        self.assertFalse(is_public_address("::1"))
        self.assertFalse(is_public_address("not-an-ip"))

    def test_validate_ip_rejects_cidr(self) -> None:
        self.assertEqual(_validate_ip("1.2.3.4"), "1.2.3.4")
        self.assertEqual(_validate_ip("1.2.3.0/24"), "")
        self.assertEqual(_validate_ip("1.2.3.*"), "")
        self.assertEqual(_validate_ip(""), "")

    def test_ip_matches_cidr(self) -> None:
        self.assertTrue(ip_matches("10.1.2.3", "10.0.0.0/8"))
        self.assertFalse(ip_matches("11.1.2.3", "10.0.0.0/8"))
        self.assertTrue(ip_matches("1.2.3.4", "1.2.3.4"))

    def test_parse_endpoint(self) -> None:
        endpoint = parse_endpoint("127.0.0.1:7890")
        assert endpoint is not None
        self.assertEqual(endpoint.host, "127.0.0.1")
        self.assertEqual(endpoint.port, 7890)
        endpoint = parse_endpoint("example.com")
        assert endpoint is not None
        self.assertEqual(endpoint.host, "example.com")
        self.assertIsNone(endpoint.port)
        self.assertIsNone(parse_endpoint(""))

    def test_endpoint_matches_ip_and_port(self) -> None:
        endpoint = ProxyEndpoint(host="1.2.3.4", port=443)
        self.assertTrue(endpoint_matches(endpoint, "1.2.3.4", 443))
        self.assertFalse(endpoint_matches(endpoint, "1.2.3.4", 80))
        self.assertFalse(endpoint_matches(endpoint, "5.6.7.8", 443))

    def test_endpoint_matches_localhost(self) -> None:
        endpoint = ProxyEndpoint(host="127.0.0.1", port=7890)
        self.assertTrue(endpoint_matches(endpoint, "127.0.0.1", 7890))
        self.assertFalse(endpoint_matches(endpoint, "104.18.32.7", 7890))


class AllowlistTest(unittest.TestCase):
    def test_windows_update_is_allowed(self) -> None:
        reason = allowlist_reason(record(
            dst_domain="delivery.mp.microsoft.com", service_domain="delivery.mp.microsoft.com",
        ))
        self.assertIn("放行", reason)

    def test_crl_is_allowed(self) -> None:
        reason = allowlist_reason(record(
            dst_domain="ocsp.digicert.com", service_domain="ocsp.digicert.com",
        ))
        self.assertIn("放行", reason)

    def test_system_process_is_allowed(self) -> None:
        reason = allowlist_reason(record(process="svchost.exe"))
        self.assertIn("放行", reason)

    def test_normal_traffic_is_not_allowed(self) -> None:
        self.assertEqual(allowlist_reason(record(
            dst_domain="chatgpt.com", service_domain="chatgpt.com", process="msedge.exe",
        )), "")

    def test_allowlist_contains_expected_hosts(self) -> None:
        self.assertIn("windowsupdate.com", FIXED_ALLOW_DOMAINS)
        self.assertIn("delivery.mp.microsoft.com", FIXED_ALLOW_DOMAINS)
        self.assertIn("ocsp.digicert.com", FIXED_ALLOW_DOMAINS)


class RouteDetectionTest(unittest.TestCase):
    """出口路径必须是三态：只有明确的直连才判定为绕过。"""

    def test_confirmed_proxy_handshake(self) -> None:
        route, reason = detect_route(record(
            proxy_type="HTTP CONNECT",
            proxy_confidence="confirmed",
            proxy_target="chatgpt.com:443",
        ))
        self.assertEqual(route, ROUTE_VIA_PROXY)
        self.assertIn("代理握手", reason)

    def test_local_proxy_endpoint(self) -> None:
        route, _ = detect_route(record(
            proxy_type="SOCKS5",
            proxy_confidence="possible",
            remote_ip="127.0.0.1",
            dst_ip="127.0.0.1",
        ))
        self.assertEqual(route, ROUTE_VIA_PROXY)

    def test_trusted_proxy_process_is_not_a_bypass(self) -> None:
        """代理程序自己发出的直连不能算绕过，否则上游网卡上会大量误报。"""
        route, reason = detect_route(
            record(process="clash.exe", dst_domain="chatgpt.com"),
            {"clash"},
        )
        self.assertEqual(route, ROUTE_VIA_PROXY)
        self.assertIn("代理出站", reason)

    def test_configured_proxy_egress(self) -> None:
        """显式配置的代理出口命中即视为经过代理。"""
        route, reason = detect_route(
            record(process="msedge.exe", dst_domain="chatgpt.com"),
            set(),
            [ProxyEndpoint(host="104.18.32.7", port=443)],
        )
        self.assertEqual(route, ROUTE_VIA_PROXY)
        self.assertIn("代理出口", reason)

    def test_self_detection_and_egress_run_in_parallel(self) -> None:
        """配置了出口之后，自检测依然独立生效，不存在谁给谁兜底。"""
        # 目标是别的地址（不命中出口），但有已确认的代理握手
        route, reason = detect_route(
            record(
                process="msedge.exe",
                proxy_type="HTTP CONNECT",
                proxy_confidence="confirmed",
                proxy_target="chatgpt.com:443",
            ),
            set(),
            [ProxyEndpoint(host="1.2.3.4", port=443)],
        )
        self.assertEqual(route, ROUTE_VIA_PROXY)
        self.assertIn("代理握手", reason)

    def test_direct_outbound_to_public(self) -> None:
        route, reason = detect_route(record(
            process="msedge.exe", dst_domain="chatgpt.com",
        ))
        self.assertEqual(route, ROUTE_DIRECT)
        self.assertIn("未经过代理出口", reason)

    def test_inbound_is_unknown(self) -> None:
        route, _ = detect_route(record(direction="inbound"))
        self.assertEqual(route, ROUTE_UNKNOWN)

    def test_outbound_to_private_is_unknown(self) -> None:
        """连到内网地址不能算"绕过代理"。"""
        route, _ = detect_route(record(
            remote_ip="192.168.1.10", dst_ip="192.168.1.10",
        ))
        self.assertEqual(route, ROUTE_UNKNOWN)

    def test_allowlisted_traffic_is_unknown(self) -> None:
        route, reason = detect_route(record(
            process="svchost.exe", dst_domain="delivery.mp.microsoft.com",
            service_domain="delivery.mp.microsoft.com",
        ))
        self.assertEqual(route, ROUTE_UNKNOWN)
        self.assertIn("放行", reason)


class GuardRuleTest(unittest.TestCase):
    def test_from_dict_sanitizes(self) -> None:
        rule = GuardRule.from_dict({
            "id": "x",
            "label": "规则",
            "scope_domains": ["ChatGPT.com", "", "bad domain", "127.0.0.1"],
            "scope_process": ["msedge.exe"],
            "scope_ips": ["1.2.3.4", "10.0.0.0/8"],
            "action": "firewall",
        })
        assert rule is not None
        self.assertEqual(rule.scope_domains, ["chatgpt.com"])
        self.assertEqual(rule.scope_process, ["msedge.exe"])
        self.assertEqual(rule.scope_ips, ["1.2.3.4", "10.0.0.0/8"])
        self.assertEqual(rule.action, ACTION_FIREWALL)

    def test_from_dict_rejects_unknown_action(self) -> None:
        rule = GuardRule.from_dict({"id": "x", "action": "rm -rf"})
        assert rule is not None
        self.assertEqual(rule.action, ACTION_FIREWALL)

    def test_from_dict_requires_id(self) -> None:
        self.assertIsNone(GuardRule.from_dict({"label": "无 id"}))
        self.assertIsNone(GuardRule.from_dict("not a dict"))

    def test_global_rule_has_no_scope(self) -> None:
        rule = GuardRule.from_dict({"id": "x"})
        assert rule is not None
        self.assertTrue(rule.is_global)
        self.assertTrue(rule.matches_scope(record()))

    def test_process_scope_matches_name(self) -> None:
        rule = GuardRule.from_dict({"id": "x", "scope_process": ["claude"]})
        assert rule is not None
        self.assertFalse(rule.is_global)
        self.assertTrue(rule.matches_scope(record(process="claude.exe")))
        self.assertFalse(rule.matches_scope(record(process="msedge.exe")))

    def test_process_scope_matches_path(self) -> None:
        rule = GuardRule.from_dict({
            "id": "x", "scope_process": [r"c:\apps\claude.exe"],
        })
        assert rule is not None
        self.assertTrue(rule.matches_scope(record(
            process="claude.exe", process_path=r"C:\Apps\Claude.exe",
        )))
        self.assertFalse(rule.matches_scope(record(process="other.exe")))

    def test_domain_and_process_scope_are_and(self) -> None:
        rule = GuardRule.from_dict({
            "id": "x", "scope_process": ["claude"], "scope_domains": ["github.com"],
        })
        assert rule is not None
        self.assertTrue(rule.matches_scope(record(
            process="claude.exe", dst_domain="github.com", service_domain="github.com",
        )))
        self.assertFalse(rule.matches_scope(record(
            process="claude.exe", dst_domain="other.com", service_domain="other.com",
        )))
        self.assertFalse(rule.matches_scope(record(
            process="edge.exe", dst_domain="github.com", service_domain="github.com",
        )))


class GuardEvaluationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = Guard()
        self.guard.reset_policy(default_policy())

    def test_direct_traffic_is_matched(self) -> None:
        verdict = self.guard.evaluate(record(
            process="msedge.exe", dst_domain="chatgpt.com", pid=4321,
        ))
        assert verdict is not None
        self.assertTrue(verdict["matched"])
        self.assertEqual(verdict["route"], ROUTE_DIRECT)

    def test_proxied_traffic_is_not_matched(self) -> None:
        verdict = self.guard.evaluate(record(
            proxy_type="HTTP CONNECT",
            proxy_confidence="confirmed",
            proxy_target="chatgpt.com:443",
            dst_domain="chatgpt.com",
        ))
        assert verdict is not None
        self.assertFalse(verdict["matched"])
        self.assertEqual(verdict["route"], ROUTE_VIA_PROXY)

    def test_unknown_route_is_not_matched(self) -> None:
        verdict = self.guard.evaluate(record(
            direction="inbound", dst_domain="chatgpt.com",
        ))
        assert verdict is not None
        self.assertFalse(verdict["matched"])
        self.assertEqual(verdict["route"], ROUTE_UNKNOWN)

    def test_allowlisted_traffic_is_not_matched(self) -> None:
        verdict = self.guard.evaluate(record(
            process="svchost.exe",
            dst_domain="delivery.mp.microsoft.com",
            service_domain="delivery.mp.microsoft.com",
        ))
        assert verdict is not None
        self.assertFalse(verdict["matched"])

    def test_unrestricted_domain_still_matched_by_global_rule(self) -> None:
        """全局规则不挑域名：任何直连公网都算绕过。"""
        verdict = self.guard.evaluate(record(dst_domain="www.baidu.com"))
        assert verdict is not None
        self.assertTrue(verdict["matched"])

    def test_disabled_guard_never_matches(self) -> None:
        policy = default_policy()
        policy["enabled"] = False
        self.guard.reset_policy(policy)
        self.assertIsNone(self.guard.evaluate(record(dst_domain="chatgpt.com")))

    def test_mode_off_never_matches(self) -> None:
        policy = default_policy()
        policy["mode"] = MODE_OFF
        self.guard.reset_policy(policy)
        self.assertIsNone(self.guard.evaluate(record(dst_domain="chatgpt.com")))

    def test_process_scope_filters_matches(self) -> None:
        policy = default_policy()
        policy["rules"] = [{
            "id": "scoped", "label": "限定程序", "enabled": True,
            "scope_process": ["claude"], "action": ACTION_FIREWALL,
        }]
        self.guard.reset_policy(policy)
        verdict = self.guard.evaluate(record(process="msedge.exe"))
        assert verdict is not None
        self.assertFalse(verdict["matched"])
        verdict = self.guard.evaluate(record(process="claude.exe"))
        assert verdict is not None
        self.assertTrue(verdict["matched"])

    def test_policy_roundtrip(self) -> None:
        policy = self.guard.policy()
        self.assertTrue(policy["enabled"])
        self.assertEqual(policy["mode"], MODE_ENFORCE)
        self.assertFalse(policy["dry_run"])
        self.assertIn("clash", policy["trusted_processes"])
        self.assertIn("proxy_egress", policy)

    def test_proxy_egress_roundtrip(self) -> None:
        policy = default_policy()
        policy["proxy_egress"] = [{"host": "127.0.0.1", "port": 7890, "label": "本机"}]
        self.guard.reset_policy(policy)
        stored = self.guard.policy()["proxy_egress"]
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["host"], "127.0.0.1")
        self.assertEqual(stored[0]["port"], 7890)

    def test_summary_text(self) -> None:
        policy = default_policy()
        self.assertIn("强制截断", policy_summary(policy))
        self.assertIn("自检测同时生效", policy_summary(policy))
        policy["mode"] = MODE_ALERT
        self.assertIn("仅告警", policy_summary(policy))
        policy["enabled"] = False
        self.assertIn("关闭", policy_summary(policy))

    def test_default_policy_defaults(self) -> None:
        policy = default_policy()
        self.assertEqual(policy["mode"], MODE_ENFORCE)
        self.assertFalse(policy["dry_run"])
        self.assertEqual(policy["rules"][0]["action"], ACTION_FIREWALL)


class ViolationRecordTest(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = Guard()
        self.guard.reset_policy(default_policy())

    def _rule(self):
        rule = GuardRule.from_dict(self.guard.policy()["rules"][0])
        assert rule is not None
        return rule

    def _record_violation(self, domain: str = "chatgpt.com") -> None:
        rule = self._rule()
        self.guard.record(
            rule=rule,
            domain=domain,
            remote_ip="104.18.32.7",
            remote_port=443,
            process="",
            pid=None,
            route=ROUTE_DIRECT,
            reason="直连",
            action=ACTION_FIREWALL,
            enforced=False,
        )

    def test_violation_is_recorded(self) -> None:
        self._record_violation()
        items = self.guard.violations()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["domain"], "chatgpt.com")
        self.assertEqual(items[0]["route_label"], "直连（未经过代理）")
        self.assertEqual(self.guard.stats()["total"], 1)

    def test_duplicate_is_folded(self) -> None:
        self._record_violation()
        self._record_violation()
        # 同一 (规则, 域名, 进程) 在去重窗口内只记一次
        self.assertEqual(len(self.guard.violations()), 1)
        self.assertEqual(self.guard.stats()["total"], 1)

    def test_enrich_fills_late_process(self) -> None:
        """域名先出现、进程后出现时，事件应被回填进程信息。"""
        rule = self._rule()
        violation = self.guard.record(
            rule=rule, domain="chatgpt.com", remote_ip="104.18.32.7",
            remote_port=443, process="", pid=None, route=ROUTE_DIRECT,
            reason="直连", action=ACTION_FIREWALL, enforced=False,
        )
        self.assertEqual(self.guard.violations()[0]["process"], "")
        self.guard.enrich(violation, "msedge.exe", 4321, r"C:\app\msedge.exe")
        items = self.guard.violations()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["process"], "msedge.exe")
        self.assertEqual(items[0]["pid"], 4321)
        self.assertEqual(items[0]["process_path"], r"C:\app\msedge.exe")

    def test_update_outcome_marks_enforced(self) -> None:
        rule = self._rule()
        violation = self.guard.record(
            rule=rule, domain="claude.ai", remote_ip="1.2.3.4",
            remote_port=443, process="edge.exe", pid=1, route=ROUTE_DIRECT,
            reason="直连", action=ACTION_FIREWALL, enforced=False,
            detail="已提交防火墙截断任务",
        )
        self.guard.update_outcome(violation, True, "已按程序…阻断出站流量")
        items = self.guard.violations()
        self.assertTrue(items[-1]["enforced"])
        self.assertIn("阻断", items[-1]["detail"])

    def test_pending_is_stored_and_readable(self) -> None:
        self.guard.note_pending("42", {"violation": None, "process": "", "pid": None})
        pending = self.guard.pending_for("42")
        assert pending is not None
        self.assertEqual(pending["process"], "")
        self.guard.drop_pending("42")
        self.assertIsNone(self.guard.pending_for("42"))

    def test_violations_are_capped(self) -> None:
        rule = self._rule()
        for index in range(600):
            self.guard.record(
                rule=rule,
                domain=f"host{index}.example.com",
                remote_ip="104.18.32.7",
                remote_port=443,
                process="msedge.exe",
                pid=1,
                route=ROUTE_DIRECT,
                reason="直连",
                action=ACTION_FIREWALL,
                enforced=False,
            )
        self.assertLessEqual(len(self.guard.violations(1000)), 500)


class EnforcerTest(unittest.TestCase):
    def test_null_enforcer_records_only(self) -> None:
        enforcer = NullEnforcer()
        result = enforcer.apply("1.2.3.4")
        self.assertTrue(result.ok)
        self.assertIn("未改动系统", result.detail)

    def test_firewall_rejects_invalid_ip(self) -> None:
        enforcer = FirewallEnforcer()
        result = enforcer.apply("1.2.3.0/24")
        self.assertFalse(result.ok)
        self.assertIn("无效", result.detail)

    def test_firewall_requires_a_target(self) -> None:
        enforcer = FirewallEnforcer()
        result = enforcer.apply("", {})
        self.assertFalse(result.ok)
        self.assertIn("缺少", result.detail)

    def test_firewall_builds_expected_command(self) -> None:
        """拦截规则必须按出站 + 目标 IP 构造，并且只清理自建规则。"""
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []

        def fake_run(args):
            calls.append(list(args))
            return 0, "Ok."

        enforcer._run = fake_run  # type: ignore[assignment]
        result = enforcer.apply("104.18.32.7")
        self.assertTrue(result.ok)
        self.assertEqual(len(calls), 1)
        self.assertIn("advfirewall", calls[0])
        self.assertIn("dir=out", calls[0])
        self.assertIn("action=block", calls[0])
        self.assertIn("remoteip=104.18.32.7", calls[0])
        self.assertTrue(any(
            item.startswith("name=LocalTrafficAnalyse-Block-") for item in calls[0]
        ))

    def test_firewall_supports_program_scope(self) -> None:
        """程序作用域：只拦这个程序的出站，不影响其它程序。"""
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        result = enforcer.apply("104.18.32.7", {
            "action": ACTION_FIREWALL,
            "program": r"C:\app\claude.exe",
        })
        self.assertTrue(result.ok)
        self.assertTrue(any(
            item.startswith('program="') for item in calls[0]
        ))
        self.assertIn("程序", result.scope)

    def test_firewall_rollback_removes_only_own_rules(self) -> None:
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []

        def fake_run(args):
            calls.append(list(args))
            return 0, "Ok."

        enforcer._run = fake_run  # type: ignore[assignment]
        enforcer.apply("104.18.32.7")
        result = enforcer.rollback()
        self.assertTrue(result.ok)
        self.assertIn("delete", calls[-1])
        self.assertTrue(any(
            item.startswith("name=LocalTrafficAnalyse-Block-") for item in calls[-1]
        ))
        self.assertEqual(enforcer.applied_targets(), [])

    def test_firewall_is_idempotent(self) -> None:
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        enforcer.apply("1.2.3.4")
        enforcer.apply("1.2.3.4")
        self.assertEqual(len(calls), 1)

    def test_cleanup_stale_only_removes_own_prefix(self) -> None:
        """启动清理只能删自建前缀的规则，不能误删用户已有规则。"""
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        with mock.patch("traffic_analyzer.enforcer.is_admin", return_value=True), \
             mock.patch("traffic_analyzer.enforcer.shutil.which", return_value="netsh"):
            enforcer.cleanup_stale()
        self.assertTrue(calls)
        for call in calls:
            self.assertIn("delete", call)
            self.assertTrue(any(
                item.startswith("name=LocalTrafficAnalyse-") for item in call
            ))

    def test_cleanup_stale_is_safe_without_admin(self) -> None:
        """没有管理员权限时直接跳过，不能报错也不能删规则。"""
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        with mock.patch("traffic_analyzer.enforcer.is_admin", return_value=False):
            result = enforcer.cleanup_stale()
        self.assertTrue(result.ok)
        self.assertEqual(calls, [])

    def test_process_enforcer_requires_pid(self) -> None:
        enforcer = ProcessEnforcer()
        result = enforcer.apply("1.2.3.4", {"pid": None, "process": "msedge.exe"})
        self.assertFalse(result.ok)
        self.assertIn("PID", result.detail)

    def test_composite_dispatches_by_action(self) -> None:
        enforcer = CompositeEnforcer()
        result = enforcer.apply("1.2.3.4", {"action": ACTION_ALERT})
        self.assertEqual(result.action, ACTION_ALERT)
        availability = enforcer.availability()
        self.assertIn("firewall", availability)
        self.assertIn("process", availability)
        self.assertIn("alert", availability)

    def test_firewall_availability_reports_admin_need(self) -> None:
        enforcer = FirewallEnforcer()
        ok, note = enforcer.available()
        if not ok:
            self.assertTrue(note)


class EnforcementQueueTest(unittest.TestCase):
    def test_task_runs_off_the_caller_thread(self) -> None:
        enforcer = CompositeEnforcer()
        queue = EnforcementQueue(enforcer)
        queue.start()
        try:
            self.assertTrue(queue.submit("1.2.3.4", {"action": ACTION_ALERT}))
            deadline = time.time() + 3.0
            while queue.stats()["completed"] == 0 and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(queue.stats()["completed"], 1)
        finally:
            queue.stop()

    def test_queue_drops_when_full(self) -> None:
        enforcer = CompositeEnforcer()
        queue = EnforcementQueue(enforcer, maxsize=1)
        # 不启动消费线程，先塞满
        self.assertTrue(queue.submit("1.1.1.1", {"action": ACTION_ALERT}))
        self.assertFalse(queue.submit("2.2.2.2", {"action": ACTION_ALERT}))
        self.assertEqual(queue.stats()["dropped"], 1)

    def test_on_done_callback_receives_result(self) -> None:
        """截断完成后要把真实结果回传，事件才能标记为"已截断"。"""
        enforcer = CompositeEnforcer()
        queue = EnforcementQueue(enforcer)
        queue.start()
        received: list[object] = []
        try:
            queue.submit("1.2.3.4", {
                "action": ACTION_ALERT,
                "on_done": lambda result: received.append(result),
            })
            deadline = time.time() + 3.0
            while not received and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(received), 1)
            self.assertTrue(getattr(received[0], "ok", False))
        finally:
            queue.stop()

    def test_on_done_callback_is_optional(self) -> None:
        enforcer = CompositeEnforcer()
        queue = EnforcementQueue(enforcer)
        queue.start()
        try:
            self.assertTrue(queue.submit("1.2.3.4", {"action": ACTION_ALERT}))
            deadline = time.time() + 3.0
            while queue.stats()["completed"] == 0 and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(queue.stats()["completed"], 1)
        finally:
            queue.stop()


class GuardApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0))
        self.server = create_server(self.app)
        self.port = self.server.server_address[1]
        self.token = self.app.token
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.app.shutdown()

    def _get(self, path: str) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path, headers={"X-Auth-Token": self.token})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body)
        finally:
            conn.close()

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            data = json.dumps(payload).encode("utf-8")
            conn.request(
                "POST", path, body=data,
                headers={
                    "X-Auth-Token": self.token,
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body)
        finally:
            conn.close()

    def test_guard_status_endpoint(self) -> None:
        status, data = self._get("/api/guard")
        self.assertEqual(status, 200)
        self.assertIn("policy", data)
        self.assertIn("enforcers", data)
        self.assertIn("stats", data)

    def test_status_includes_guard(self) -> None:
        status, data = self._get("/api/status")
        self.assertEqual(status, 200)
        self.assertIn("guard", data)

    def test_policy_update_endpoint(self) -> None:
        status, data = self._post("/api/guard/policy", {
            "enabled": True,
            "mode": MODE_ALERT,
            "dry_run": True,
        })
        self.assertEqual(status, 200)
        self.assertEqual(data["policy"]["mode"], MODE_ALERT)
        self.assertTrue(data["policy"]["dry_run"])

    def test_policy_accepts_proxy_egress(self) -> None:
        status, data = self._post("/api/guard/policy", {
            "proxy_egress": [{"host": "127.0.0.1", "port": 7890, "label": "本机"}],
        })
        self.assertEqual(status, 200)
        self.assertEqual(data["policy"]["proxy_egress"][0]["host"], "127.0.0.1")

    def test_policy_rejects_bad_mode(self) -> None:
        status, data = self._post("/api/guard/policy", {"mode": "nuke"})
        self.assertEqual(status, 400)
        self.assertIn("error", data)

    def test_policy_rejects_bad_proxy_egress(self) -> None:
        status, _ = self._post("/api/guard/policy", {"proxy_egress": "127.0.0.1"})
        self.assertEqual(status, 400)

    def test_violations_endpoint(self) -> None:
        status, data = self._get("/api/guard/violations")
        self.assertEqual(status, 200)
        self.assertIn("violations", data)

    def test_system_proxy_endpoint(self) -> None:
        status, data = self._get("/api/guard/system-proxy")
        self.assertEqual(status, 200)
        self.assertIn("endpoints", data)

    def test_enforce_requires_valid_action(self) -> None:
        status, _ = self._post("/api/guard/enforce", {"action": "explode"})
        self.assertEqual(status, 400)

    def test_guard_requires_token(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/api/guard")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
        finally:
            conn.close()


class IngestGuardTest(unittest.TestCase):
    """_ingest 必须在检测到直连绕过时记录事件。"""

    def setUp(self) -> None:
        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0))

    def tearDown(self) -> None:
        self.app.shutdown()

    def test_direct_bypass_is_recorded(self) -> None:
        self.app.guard.reset_policy(default_policy())
        verdict = self.app.guard.evaluate(record(
            process="msedge.exe", dst_domain="chatgpt.com", pid=1234,
        ))
        assert verdict is not None
        self.assertTrue(verdict["matched"])

    def test_guard_failure_does_not_break_ingest(self) -> None:
        """判定异常不能影响抓包主流程。"""
        def boom(_record):
            raise RuntimeError("boom")

        self.app.guard.evaluate = boom  # type: ignore[assignment]
        result = self.app._ingest(b"", 1000.0, 100)
        self.assertIsInstance(result, dict)

    def test_same_flow_late_process_is_enriched(self) -> None:
        """同一条连接的第二个包补上进程后，首个事件应被回填。"""
        policy = default_policy()
        policy["rules"] = [{
            "id": "t", "label": "T", "enabled": True,
            "scope_domains": [], "action": ACTION_FIREWALL,
        }]
        self.app.guard.reset_policy(policy)

        base = {
            "direction": "outbound",
            "remote_ip": "104.18.32.7",
            "dst_ip": "104.18.32.7",
            "src_ip": "10.0.0.5",
            "src_port": 51000,
            "dst_port": 443,
            "dst_domain": "chatgpt.com",
            "service_domain": "chatgpt.com",
            "transport": "TCP",
            "app": "tls",
            "length": 100,
            "ts": 1000.0,
        }
        self.app._check_guard(dict(base, flow_id=7, process="", pid=None))
        items = self.app.guard.violations()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["process"], "")

        self.app._check_guard(dict(
            base, flow_id=7, process="msedge.exe", pid=4321,
            process_path=r"C:\app\msedge.exe",
        ))
        items = self.app.guard.violations()
        self.assertEqual(len(items), 1, "同一条连接不应重复记事件")
        self.assertEqual(items[0]["process"], "msedge.exe")
        self.assertEqual(items[0]["pid"], 4321)


if __name__ == "__main__":
    unittest.main()
