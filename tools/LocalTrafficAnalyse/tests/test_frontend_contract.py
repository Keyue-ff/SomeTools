"""前端契约测试：保证 index.html 与 app.js 的元素引用始终一致。

这类问题（app.js 引用了 HTML 里不存在的 id）会让 bindEvents 在运行时抛错，
进而导致所有按钮失效，但单元测试完全发现不了，因此单独做静态校验。
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

STATIC_DIR = Path(__file__).resolve().parent.parent / "traffic_analyzer" / "static"
INDEX = STATIC_DIR / "index.html"
APP_JS = STATIC_DIR / "app.js"
STYLE_CSS = STATIC_DIR / "style.css"

_ID_IN_HTML = re.compile(r'\bid="([^"]+)"')
_ID_IN_JS = re.compile(r"\$\('([^']+)'\)")
_DATA_VIEW = re.compile(r'data-view="([^"]+)"')


class FrontendContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = INDEX.read_text(encoding="utf-8")
        cls.js = APP_JS.read_text(encoding="utf-8")
        cls.css = STYLE_CSS.read_text(encoding="utf-8")
        cls.html_ids = set(_ID_IN_HTML.findall(cls.html))
        cls.js_ids = set(_ID_IN_JS.findall(cls.js))

    def test_every_referenced_id_exists(self) -> None:
        missing = sorted(self.js_ids - self.html_ids)
        self.assertEqual(
            missing, [],
            f"app.js 引用了 index.html 中不存在的 id: {missing}",
        )

    def test_no_duplicate_ids(self) -> None:
        found = _ID_IN_HTML.findall(self.html)
        duplicates = sorted({item for item in found if found.count(item) > 1})
        self.assertEqual(duplicates, [], f"index.html 存在重复 id: {duplicates}")

    def test_views_match_navigation(self) -> None:
        views = set(_DATA_VIEW.findall(self.html))
        # 每个 .view 都要有对应的导航入口，反之亦然
        nav_views = set(re.findall(
            r'class="nav-item[^"]*"\s+type="button"\s+data-view="([^"]+)"', self.html
        ))
        self.assertEqual(views, nav_views, "视图与导航项不一致")
        self.assertIn("guard", views, "缺少防护视图")
        self.assertIn("visitors", views, "缺少访客视图")

    def test_theme_is_configurable(self) -> None:
        self.assertIn('data-theme="dark"', self.html, "缺少默认主题")
        self.assertIn('[data-theme="light"]', self.css, "缺少浅色主题")
        self.assertIn("prefers-reduced-motion", self.css, "缺少动效降级")
        self.assertIn(":focus-visible", self.css, "缺少键盘焦点样式")

    def test_no_inline_style_attributes(self) -> None:
        """CSP 为 style-src 'self'，HTML 内联 style 会被浏览器拦截。"""
        self.assertIsNone(
            re.search(r'<[a-zA-Z][^>]*\sstyle="', self.html),
            "index.html 不允许出现内联 style 属性",
        )

    def test_no_external_resources(self) -> None:
        for pattern in (r'src="https?://', r'href="https?://', r"url\(https?://"):
            self.assertIsNone(
                re.search(pattern, self.html + self.css),
                f"不允许引用外部资源: {pattern}",
            )

    def test_guard_view_has_required_controls(self) -> None:
        for node_id in (
            "guard-enabled", "guard-dry-run", "guard-mode", "guard-rules",
            "guard-save", "guard-enforcers", "guard-rollback", "guard-block",
            "guard-block-ip", "guard-violations", "guard-violations-count",
            "guard-summary", "guard-stats",
            "guard-egress-list", "guard-egress-input", "guard-egress-add",
            "guard-import-proxy",
        ):
            self.assertIn(node_id, self.html_ids, f"防护视图缺少 {node_id}")

    def test_visitors_view_has_required_controls(self) -> None:
        for node_id in (
            "visitors-summary", "visitors-metrics", "visitors-body",
            "visitors-empty", "visitors-source", "visitors-risk",
            "visitors-sort", "visitors-lookup", "visitors-lookup-all",
            "attribution-config", "attribution-key", "attribution-save",
            "attribution-quota", "weblog-path", "weblog-format",
            "weblog-import-btn", "weblog-result",
            "visitor-drawer", "visitor-mask", "visitor-drawer-close",
            "nav-visitor-count",
        ):
            self.assertIn(node_id, self.html_ids, f"访客视图缺少 {node_id}")

    def test_visitor_drawer_is_separate_from_packet_drawer(self) -> None:
        """访客抽屉与数据包抽屉要分开，避免两套逻辑互相干扰。"""
        self.assertIn("packet-body", self.html_ids)
        self.assertIn("visitor-drawer", self.html_ids)
        self.assertIn("visitor-mask", self.html_ids)

    def test_guard_view_defaults_are_enforcing(self) -> None:
        """默认必须是强制截断 + 演练模式关闭，且动作不含终止进程。"""
        guard_html = self.html[self.html.find('id="view-guard"'):]
        dry_run = self.html[guard_html.find('id="guard-dry-run"'):]
        dry_run = dry_run[:dry_run.find(">")]
        self.assertNotIn("checked", dry_run, "演练模式默认应当关闭")
        mode = guard_html[guard_html.find('id="guard-mode"'):]
        mode = mode[:mode.find("</select>")]
        self.assertIn('value="enforce" selected', mode, "默认处理方式应为强制截断")

    def test_guard_view_has_no_process_termination_action(self) -> None:
        """规则动作不应提供结束程序的可选项，默认只截断流量。"""
        self.assertNotIn(
            "终止进程", self.html,
            "index.html 不应暴露结束程序的动作",
        )
        # app.js 的动作清单与后端展示清单都不应包含 process
        self.assertNotIn(
            "{ value: 'process'", self.js,
            "app.js 的规则动作清单不应包含 process",
        )
        self.assertNotIn(
            "'firewall', 'process', 'alert'", self.js,
            "app.js 的截断能力清单不应包含 process",
        )

    def test_guard_view_has_css_rules(self) -> None:
        for name in (
            ".guard-hero", ".guard-grid", ".guard-panel", ".guard-rules",
            ".guard-rule", ".guard-enforcers", ".guard-enforcer",
            ".violation-table", ".guard-stat", ".guard-switches",
            ".runbar", ".stat-strip", ".guide-panel",
            ".visitors-hero", ".visitors-metrics", ".visitors-panel",
            ".visitors-tools", ".visitor-table", ".visitor-row",
            ".visitor-kinds", ".attribution-config", ".weblog-import",
            ".fingerprint-card", ".visitor-note", ".visitor-reasons",
        ):
            self.assertIn(name, self.css, f"style.css 缺少 {name} 样式")

    def test_guide_view_is_folded_into_capture(self) -> None:
        """网卡参考应合并进抓包页，不再单独占用一个导航项。"""
        self.assertNotIn('data-view="guide"', self.html)
        self.assertIn('class="panel guide-panel"', self.html)
        self.assertIn("guide-detected", self.html_ids)

    def test_defense_view_has_required_controls(self) -> None:
        """域名级阻断与告警推送的界面元素不能少。"""
        self.assertIn("defense", set(_DATA_VIEW.findall(self.html)), "缺少阻断与告警视图")
        for node_id in (
            # hosts 域名级阻断
            "hosts-domains", "hosts-address", "hosts-note", "hosts-dry-run",
            "hosts-block", "hosts-unblock", "hosts-clear", "hosts-body",
            "hosts-count", "hosts-path", "hosts-admin", "hosts-status",
            # 告警推送
            "alert-enabled", "alert-dedup", "alert-channels", "alert-save",
            "alert-test", "alert-history",
            "alert-rule-guard", "alert-rule-visitor", "alert-rule-cluster",
            "alert-rule-hosts", "alert-rule-system",
        ):
            self.assertIn(node_id, self.html_ids, f"阻断与告警视图缺少 {node_id}")

    def test_reassembly_and_cluster_panels_exist(self) -> None:
        """流重组统计与跨访客关联面板必须能在界面上找到。"""
        for node_id in (
            "reassembly-messages", "reassembly-h2", "reassembly-pending",
            "reassembly-note",
            "cluster-body", "cluster-count", "cluster-empty", "cluster-foot",
        ):
            self.assertIn(node_id, self.html_ids, f"缺少 {node_id}")

    def test_multi_interface_selector_exists(self) -> None:
        """多网卡同时抓包的选择器。"""
        for node_id in ("iface-multi", "iface-multi-list", "capture-active-ifaces"):
            self.assertIn(node_id, self.html_ids, f"抓包视图缺少 {node_id}")

    def test_new_panels_call_the_new_endpoints(self) -> None:
        """前端必须真的去调新接口，否则界面只是摆设。"""
        for path in (
            "/api/reassembly",
            "/api/visitors/clusters",
            "/api/hosts",
            "/api/alerts",
        ):
            self.assertIn(path, self.js, f"app.js 没有调用 {path}")
        for path in (
            "/api/hosts/block",
            "/api/hosts/unblock",
            "/api/hosts/clear",
            "/api/alerts/config",
            "/api/alerts/test",
        ):
            self.assertIn(path, self.js, f"app.js 没有调用 {path}")

    def test_hsts_and_alert_notes_are_explicit_about_limits(self) -> None:
        """界面必须写清能力边界：HTTPS 上的 HTTP/2 看不到路径、hosts 是全机生效。"""
        self.assertIn("加密", self.html, "缺少关于加密可见性的说明")
        self.assertIn("全机", self.html, "缺少 hosts 全机生效的提示")

    def test_admin_notice_exists_and_calls_elevate(self) -> None:
        """权限提示与一键提权入口。"""
        for node_id in ("admin-notice", "admin-notice-text", "btn-elevate"):
            self.assertIn(node_id, self.html_ids, f"缺少 {node_id}")
        self.assertIn("/api/elevate", self.js, "app.js 没有调用 /api/elevate")
        self.assertIn("renderElevation", self.js, "app.js 没有渲染权限状态")


if __name__ == "__main__":
    unittest.main()
