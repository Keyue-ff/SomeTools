"""跨访客关联测试：同一客户端在多个出口 IP 上的活动串组。

全部是本地内存操作：不 import 服务器、不访问网络。
"""

from __future__ import annotations

import threading
import time
import unittest

from traffic_analyzer.correlate import MAX_TRACKED, VisitorCorrelator


class CorrelateTest(unittest.TestCase):
    """关联器的分组规则与边界。"""

    # -- 基础分组 -----------------------------------------------------------

    def test_same_ja3_on_three_ips_makes_one_cluster(self) -> None:
        """同一个 JA3 出现在 3 个不同 IP 上 → 1 个组，count == 3。"""
        correlator = VisitorCorrelator()
        for ip in ("45.33.1.1", "45.33.1.2", "45.33.1.3"):
            correlator.observe(ip, ja3="e7d705a3286e1ea42fdc")

        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["count"], 3)
        self.assertEqual(cluster["ips"], ["45.33.1.1", "45.33.1.2", "45.33.1.3"])
        self.assertEqual(cluster["kind"], "ja3")
        self.assertEqual(cluster["value"], "e7d705a3286e1ea42fdc")
        self.assertEqual(cluster["id"], "ja3:e7d705a3286e1ea42fdc")
        self.assertEqual(cluster["label"], "同一 TLS 指纹")

    def test_single_ip_ja3_makes_no_cluster(self) -> None:
        """同一个 JA3 只出现在 1 个 IP 上 → 不产生组。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="e7d705a3286e1ea42fdc")

        self.assertEqual(correlator.clusters(), [])
        self.assertIsNone(correlator.cluster_of("45.33.1.1"))
        self.assertEqual(correlator.groups_for("45.33.1.1"), [])

    def test_same_ip_repeated_does_not_form_group(self) -> None:
        """同一个 IP 自己不构成组——哪怕特征被记录了很多次。"""
        correlator = VisitorCorrelator()
        for _ in range(5):
            correlator.observe("45.33.1.1", ja3="e7d705a3286e1ea42fdc")

        self.assertEqual(correlator.clusters(), [])
        self.assertEqual(correlator.stats()["groups"], 0)

    def test_two_ips_same_ja3_makes_cluster(self) -> None:
        """两个不同 IP 共用指纹即成组（min_members 默认 2）。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="abc")
        correlator.observe("45.33.1.2", ja3="abc")

        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["count"], 2)

    def test_min_members_threshold_is_respected(self) -> None:
        """min_members 抬到 3 时，两个 IP 不再成组。"""
        correlator = VisitorCorrelator(min_members=3)
        correlator.observe("45.33.1.1", ja3="abc")
        correlator.observe("45.33.1.2", ja3="abc")
        self.assertEqual(correlator.clusters(), [])

        correlator.observe("45.33.1.3", ja3="abc")
        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["count"], 3)

    # -- 多组归属 -----------------------------------------------------------

    def test_cluster_of_picks_largest_and_groups_for_returns_all(self) -> None:
        """一个 IP 属于多个组时，cluster_of 取成员最多的，groups_for 给全部。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="fp-a", user_agent="curl/8.0", asn="AS15169")
        correlator.observe("45.33.1.2", ja3="fp-a", user_agent="curl/8.0", asn="AS15169")
        correlator.observe("45.33.1.3", asn="AS15169")
        correlator.observe("45.33.1.4", asn="AS15169")

        groups = correlator.groups_for("45.33.1.1")
        self.assertEqual(len(groups), 3)
        kinds = {group["kind"] for group in groups}
        self.assertEqual(kinds, {"ja3", "user_agent", "asn"})

        best = correlator.cluster_of("45.33.1.1")
        self.assertIsNotNone(best)
        assert best is not None
        # asn 组有 4 个成员，ja3 / user_agent 组只有 2 个
        self.assertEqual(best["kind"], "asn")
        self.assertEqual(best["count"], 4)
        # groups_for 的第一个必须和 cluster_of 一致
        self.assertEqual(groups[0]["id"], best["id"])

    def test_cluster_of_breaks_ties_by_signal_strength(self) -> None:
        """成员数相同时优先 ja3，其次 user_agent，最后 asn。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="fp-a", user_agent="curl/8.0", asn="AS15169")
        correlator.observe("45.33.1.2", ja3="fp-a", user_agent="curl/8.0", asn="AS15169")

        best = correlator.cluster_of("45.33.1.1")
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best["kind"], "ja3")

        # 去掉 ja3 之后，user_agent 胜出
        correlator.observe("45.33.1.3", user_agent="curl/8.0", asn="AS15169")
        best = correlator.cluster_of("45.33.1.1")
        assert best is not None
        self.assertEqual(best["kind"], "user_agent")

    def test_asn_cluster_same_asn_different_ips(self) -> None:
        """同一个 ASN 出现在不同 IP 上 → 弱信号组。"""
        correlator = VisitorCorrelator()
        correlator.observe("198.51.100.7", asn="AS14061 DigitalOcean")
        correlator.observe("198.51.100.8", asn="AS14061 DigitalOcean")

        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["kind"], "asn")
        self.assertEqual(clusters[0]["value"], "AS14061 DigitalOcean")
        self.assertEqual(clusters[0]["count"], 2)
        self.assertEqual(clusters[0]["label"], "同一 ASN")
        self.assertEqual(clusters[0]["id"], "asn:AS14061 DigitalOcean")

    # -- 空值与清洗 ---------------------------------------------------------

    def test_empty_features_do_not_participate(self) -> None:
        """空的 ja3 / user_agent / asn 不参与关联。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="", user_agent="", asn="")
        correlator.observe("45.33.1.2", ja3="   ", user_agent="", asn="")

        self.assertEqual(correlator.clusters(), [])
        self.assertEqual(correlator.stats()["tracked_members"], 0)

    def test_values_are_trimmed_and_truncated(self) -> None:
        """输入的 IP / 特征值会被 strip，并截断到长度上限。"""
        correlator = VisitorCorrelator()
        correlator.observe("  45.33.1.1  ", ja3="  fp-a  ")
        correlator.observe("45.33.1.2", ja3="fp-a")

        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["value"], "fp-a")
        self.assertEqual(clusters[0]["ips"], ["45.33.1.1", "45.33.1.2"])

        # 超长特征值会被截断到 512 字符
        long_ja3 = "x" * 600
        correlator.observe("45.33.1.3", ja3=long_ja3)
        correlator.observe("45.33.1.4", ja3=long_ja3)
        long_cluster = correlator.cluster_of("45.33.1.3")
        self.assertIsNotNone(long_cluster)
        assert long_cluster is not None
        self.assertEqual(len(long_cluster["value"]), 512)
        self.assertEqual(long_cluster["count"], 2)

    def test_blank_ip_is_ignored(self) -> None:
        """空 IP 直接忽略，不会污染统计。"""
        correlator = VisitorCorrelator()
        correlator.observe("", ja3="fp-a")
        correlator.observe("   ", ja3="fp-a")

        self.assertEqual(correlator.clusters(), [])
        self.assertEqual(correlator.stats()["tracked_ips"], 0)

    # -- 域名与国家 ---------------------------------------------------------

    def test_domains_and_countries_accumulate_per_cluster(self) -> None:
        """域名取成员并集，国家去重升序。"""
        correlator = VisitorCorrelator()
        correlator.observe(
            "45.33.1.1",
            ja3="fp-a",
            country="德国",
            domains=["api.anthropic.com", "example.com"],
        )
        correlator.observe(
            "45.33.1.2",
            ja3="fp-a",
            country="德国",
            domains=["api.anthropic.com", "cdn.example.org"],
        )
        correlator.observe("45.33.1.3", ja3="fp-a", country="日本")

        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(
            cluster["domains"],
            ["api.anthropic.com", "cdn.example.org", "example.com"],
        )
        self.assertEqual(cluster["countries"], ["德国", "日本"])

    def test_domains_are_capped_at_twenty(self) -> None:
        """输出的域名最多 20 个。"""
        correlator = VisitorCorrelator()
        for index in range(40):
            correlator.observe(
                "45.33.1.1",
                ja3="fp-a",
                domains=[f"host{index:02d}.example.com"],
            )
        correlator.observe("45.33.1.2", ja3="fp-a")

        cluster = correlator.clusters()[0]
        self.assertEqual(len(cluster["domains"]), 20)
        self.assertEqual(cluster["domains"], sorted(cluster["domains"]))

    def test_first_and_last_seen_are_tracked(self) -> None:
        """组的时间范围覆盖所有成员。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="fp-a", ts=1700000000.0)
        correlator.observe("45.33.1.2", ja3="fp-a", ts=1700000100.0)

        cluster = correlator.clusters()[0]
        self.assertEqual(cluster["first_seen"], 1700000000.0)
        self.assertEqual(cluster["last_seen"], 1700000100.0)

    def test_ts_zero_falls_back_to_now(self) -> None:
        """ts 传 0 时用当前时间兜底。"""
        correlator = VisitorCorrelator()
        before = time.time()
        correlator.observe("45.33.1.1", ja3="fp-a")
        correlator.observe("45.33.1.2", ja3="fp-a")

        cluster = correlator.clusters()[0]
        self.assertGreaterEqual(cluster["last_seen"], before - 1)
        self.assertLessEqual(cluster["last_seen"], time.time() + 1)

    # -- 机房 / VPN 标记 ----------------------------------------------------

    def test_datacenter_flag_from_asn_text(self) -> None:
        """ASN 文本里带机房特征时标出机房来源。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="fp-a", asn="AS15169 Google LLC")
        correlator.observe("45.33.1.2", ja3="fp-a", asn="AS15169 Google LLC")

        self.assertTrue(correlator.clusters()[0]["is_datacenter"])
        self.assertFalse(correlator.clusters()[0]["is_vpn"])

    def test_explicit_flags_override_inference(self) -> None:
        """调用方手上更准的归属结果可以覆盖推测值。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="fp-a", asn="AS15169 Google LLC")
        correlator.observe("45.33.1.2", ja3="fp-a", asn="AS15169 Google LLC")
        self.assertTrue(correlator.set_flags("45.33.1.2", is_datacenter=False))

        # 组标记取"任一成员是机房来源"——还有一个成员是机房，组就仍是机房
        self.assertTrue(correlator.clusters()[0]["is_datacenter"])

        self.assertTrue(correlator.set_flags("45.33.1.1", is_datacenter=False))
        self.assertFalse(correlator.clusters()[0]["is_datacenter"])

    # -- 上限与并发 ---------------------------------------------------------

    def test_lru_evicts_oldest_when_over_capacity(self) -> None:
        """超过上限后，最久未更新的记录被淘汰。"""
        correlator = VisitorCorrelator()
        for index in range(MAX_TRACKED):
            correlator.observe(f"10.0.{index // 256}.{index % 256}", ja3=f"ja3-{index}")
        self.assertEqual(correlator.stats()["tracked_members"], MAX_TRACKED)

        # 再灌一条就超上限：最早的那条应当被淘汰
        correlator.observe("203.0.113.9", ja3="ja3-new")
        stats = correlator.stats()
        self.assertEqual(stats["tracked_members"], MAX_TRACKED)
        self.assertLessEqual(stats["tracked_members"], stats["capacity"])

        self.assertEqual(correlator.groups_for("10.0.0.0"), [])
        self.assertIsNone(correlator.cluster_of("10.0.0.0"))
        # 最新写入的还在
        self.assertIsNotNone(correlator.groups_for("203.0.113.9"))

    def test_concurrent_observe_is_safe(self) -> None:
        """多线程并发写入不崩溃，且结果一致。"""
        correlator = VisitorCorrelator()
        threads_count = 6
        per_thread = 200
        errors: list[BaseException] = []

        def worker(index: int) -> None:
            try:
                for step in range(per_thread):
                    correlator.observe(
                        f"198.51.100.{index}",
                        ja3="shared-fp",
                        user_agent="curl/8.0",
                        asn="AS14061 DigitalOcean",
                        domains=["example.com"],
                        country="美国",
                    )
            except BaseException as exc:  # noqa: BLE001 - 测试要看到任何异常
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(threads_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(errors, [])
        clusters = correlator.clusters()
        self.assertEqual(len(clusters), 3)
        self.assertTrue(all(cluster["count"] == threads_count for cluster in clusters))

    # -- 统计与排序 ---------------------------------------------------------

    def test_clusters_sorted_by_member_count_desc(self) -> None:
        """组按成员数从多到少排列。"""
        correlator = VisitorCorrelator()
        for index in range(2):
            correlator.observe(f"45.33.1.{index}", ja3="small")
        for index in range(4):
            correlator.observe(f"45.33.2.{index}", ja3="big")

        counts = [cluster["count"] for cluster in correlator.clusters()]
        self.assertEqual(counts, [4, 2])

    def test_clusters_limit_is_applied(self) -> None:
        """limit 限制返回的组数量。"""
        correlator = VisitorCorrelator()
        for index in range(5):
            correlator.observe(f"45.33.1.{index}", ja3=f"fp-{index}")
            correlator.observe(f"45.33.2.{index}", ja3=f"fp-{index}")

        self.assertEqual(len(correlator.clusters(limit=3)), 3)
        self.assertEqual(len(correlator.clusters(limit=50)), 5)

    def test_stats_summary(self) -> None:
        """统计摘要反映组数与跟踪规模。"""
        correlator = VisitorCorrelator()
        correlator.observe("45.33.1.1", ja3="fp-a", user_agent="curl/8.0")
        correlator.observe("45.33.1.2", ja3="fp-a", user_agent="curl/8.0")

        stats = correlator.stats()
        self.assertEqual(stats["groups"], 2)
        self.assertEqual(stats["by_kind"], {"ja3": 1, "user_agent": 1, "asn": 0})
        self.assertEqual(stats["tracked_ips"], 2)
        self.assertEqual(stats["clustered_ips"], 2)
        self.assertEqual(stats["tracked_members"], 4)
        self.assertEqual(stats["min_members"], 2)
        self.assertEqual(stats["capacity"], MAX_TRACKED)

    def test_unknown_ip_returns_none(self) -> None:
        """没见过的 IP 返回 None / 空列表。"""
        correlator = VisitorCorrelator()
        self.assertIsNone(correlator.cluster_of("203.0.113.200"))
        self.assertEqual(correlator.groups_for("203.0.113.200"), [])


if __name__ == "__main__":
    unittest.main()
