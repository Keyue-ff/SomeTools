"""行为分析单元与接口测试。"""

from __future__ import annotations

import csv
import http.client
import io
import json
import threading
import time
import unittest

from traffic_analyzer.behavior import BEHAVIOR_RULES, analyze_behaviors
from traffic_analyzer.server import AppConfig, TrafficApp, create_server

BEHAVIOR_HEADER = [
    "行为", "状态", "置信度", "应用进程", "目标域名", "连接数",
    "包数", "字节数", "首次时间", "最后时间", "说明",
]


def flow(
    flow_id: int,
    *,
    process: str = "",
    domains: tuple[str, ...] = (),
    server_domain: str = "",
    packets: int = 1,
    bytes_: int = 100,
    first_ts: float = 900.0,
    last_ts: float = 950.0,
) -> dict:
    return {
        "id": flow_id,
        "process": process,
        "process_key": process[:-4].lower() if process.lower().endswith(".exe") else process.lower(),
        "domains": set(domains),
        "server_domain": server_domain or (domains[0] if domains else ""),
        "client_domain": "",
        "packets": packets,
        "bytes": bytes_,
        "first_ts": first_ts,
        "last_ts": last_ts,
    }


def by_id(results: list[dict]) -> dict[str, dict]:
    return {item["id"]: item for item in results}


class BehaviorRuleTest(unittest.TestCase):
    def test_all_rules_returned_and_unique(self) -> None:
        results = analyze_behaviors([], now=1000.0)
        self.assertEqual(len(results), len(BEHAVIOR_RULES))
        self.assertEqual([item["id"] for item in results], [rule.id for rule in BEHAVIOR_RULES])
        for item in results:
            self.assertEqual(item["status"], "idle")
            self.assertEqual(item["flows"], 0)
            self.assertEqual(item["flow_ids"], [])
            self.assertEqual(item["first_ts"], 0.0)
            self.assertEqual(item["last_ts"], 0.0)

    def test_process_and_domain_is_high(self) -> None:
        result = by_id(analyze_behaviors([
            flow(1, process="wps.exe", domains=("docs.kdocs.cn",))
        ], now=1000.0))["wps-cloud"]
        self.assertEqual(result["status"], "active")
        self.assertEqual(result["confidence"], "high")
        self.assertEqual(result["matched_by"], "process+domain")
        self.assertEqual(result["processes"], ["wps"])
        self.assertEqual(result["domains"], ["docs.kdocs.cn"])

    def test_domain_only_is_medium(self) -> None:
        result = by_id(analyze_behaviors([
            flow(1, process="chrome.exe", domains=("wps.cn",))
        ], now=1000.0))["wps-cloud"]
        self.assertEqual(result["confidence"], "medium")
        self.assertEqual(result["matched_by"], "domain")
        self.assertEqual(result["processes"], [])

    def test_process_only_is_not_a_hit(self) -> None:
        results = by_id(analyze_behaviors([
            flow(1, process="wps.exe", domains=("example.com",))
        ], now=1000.0))
        self.assertEqual(results["wps-cloud"]["status"], "idle")
        self.assertEqual(results["wps-cloud"]["flows"], 0)

    def test_suffix_boundary(self) -> None:
        results = by_id(analyze_behaviors([
            flow(1, domains=("docs.kdocs.cn",)),
            flow(2, domains=("evilkdocs.cn",)),
        ], now=1000.0))
        self.assertEqual(results["wps-cloud"]["flows"], 1)
        self.assertEqual(results["wps-cloud"]["domains"], ["docs.kdocs.cn"])

    def test_social_and_broad_domains_do_not_match(self) -> None:
        results = by_id(analyze_behaviors([
            flow(1, domains=("tencent.com",)),
            flow(2, domains=("qq.com",)),
            flow(3, domains=("microsoft.com",)),
        ], now=1000.0))
        self.assertEqual(results["tencent-cloud"]["flows"], 0)
        self.assertEqual(results["windows-update"]["flows"], 0)
        self.assertEqual(results["system-update"]["flows"], 0)
        self.assertEqual(results["huawei-cloud"]["flows"], 0)

    def test_svchost_alone_is_not_a_hit(self) -> None:
        result = by_id(analyze_behaviors([
            flow(1, process="svchost.exe", domains=("example.com",))
        ], now=1000.0))["windows-update"]
        self.assertEqual(result["status"], "idle")

    def test_same_flow_counts_once_across_rules(self) -> None:
        results = by_id(analyze_behaviors([
            flow(1, process="svchost.exe", domains=("update.microsoft.com",))
        ], now=1000.0))
        self.assertEqual(results["windows-update"]["flows"], 1)
        self.assertEqual(results["system-update"]["flows"], 0)

        results = by_id(analyze_behaviors([
            flow(2, process="winget.exe", domains=("update.microsoft.com",))
        ], now=1000.0))
        self.assertEqual(results["system-update"]["flows"], 1)
        self.assertEqual(results["system-update"]["confidence"], "high")
        self.assertEqual(results["windows-update"]["flows"], 0)

    def test_aggregation_and_status_boundaries(self) -> None:
        now = 1000.0
        flows = [
            flow(1, process="wps.exe", domains=("wps.cn",), packets=2, bytes_=200,
                 first_ts=900.0, last_ts=940.0),
            flow(2, process="wpscloudsvr.exe", domains=("kdocs.cn",), packets=3, bytes_=300,
                 first_ts=880.0, last_ts=950.0),
            flow(3, domains=("pan.baidu.com",), packets=4, bytes_=400,
                 first_ts=800.0, last_ts=0.0),
        ]
        flows[2]["last_ts"] = 300.0
        results = by_id(analyze_behaviors(flows, now=now))
        wps = results["wps-cloud"]
        self.assertEqual(wps["flows"], 2)
        self.assertEqual(wps["packets"], 5)
        self.assertEqual(wps["bytes"], 500)
        self.assertEqual(wps["processes"], ["wps", "wpscloudsvr"])
        self.assertEqual(wps["domains"], ["kdocs.cn", "wps.cn"])
        self.assertEqual(wps["first_ts"], 880.0)
        self.assertEqual(wps["last_ts"], 950.0)
        self.assertEqual(wps["flow_ids"], [1, 2])
        self.assertEqual(wps["status"], "active")

        cloud = results["cloud-drive"]
        self.assertEqual(cloud["status"], "seen")
        self.assertEqual(cloud["confidence"], "medium")

        recent = by_id(analyze_behaviors([
            flow(4, domains=("wps.cn",), last_ts=400.0)
        ], now=now))["wps-cloud"]
        self.assertEqual(recent["status"], "recent")

        active_edge = by_id(analyze_behaviors([
            flow(5, domains=("wps.cn",), last_ts=940.0)
        ], now=now))["wps-cloud"]
        self.assertEqual(active_edge["status"], "active")

        recent_edge = by_id(analyze_behaviors([
            flow(6, domains=("wps.cn",), last_ts=400.0)
        ], now=now))["wps-cloud"]
        self.assertEqual(recent_edge["status"], "recent")

    def test_flow_ids_are_capped(self) -> None:
        flows = [
            flow(index, domains=("wps.cn",), last_ts=950.0)
            for index in range(1, 206)
        ]
        result = by_id(analyze_behaviors(flows, now=1000.0))["wps-cloud"]
        self.assertEqual(result["flows"], 205)
        self.assertEqual(len(result["flow_ids"]), 200)
        self.assertEqual(result["flow_ids"][0], 1)
        self.assertEqual(result["flow_ids"][-1], 200)

    def test_bad_flow_fields_are_skipped(self) -> None:
        results = analyze_behaviors([
            None,
            {"id": "x", "process": object(), "domains": object()},
            flow(9, domains=("wps.cn",)),
        ], now=1000.0)
        self.assertEqual(by_id(results)["wps-cloud"]["flows"], 1)


class BehaviorApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=50))
        self.server = create_server(self.app)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, path: str):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest("GET", path, skip_accept_encoding=True)
        conn.putheader("X-Auth-Token", self.app.token)
        conn.endheaders()
        resp = conn.getresponse()
        data = resp.read()
        headers = {key.lower(): value for key, value in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, headers, data

    def seed(self) -> None:
        now = time.time()
        self.app.flows.update({
            "ts": now, "src_ip": "192.168.1.5", "src_port": 51000,
            "dst_ip": "203.0.113.10", "dst_port": 443, "transport": "TCP",
            "direction": "outbound", "length": 1200, "process": "wps.exe",
            "dst_domain": "docs.kdocs.cn", "dst_domain_source": "TLS SNI",
        })
        self.app.flows.update({
            "ts": now, "src_ip": "192.168.1.5", "src_port": 51001,
            "dst_ip": "203.0.113.11", "dst_port": 443, "transport": "TCP",
            "direction": "outbound", "length": 800, "process": "chrome.exe",
            "dst_domain": "ecs.myhuaweicloud.com", "dst_domain_source": "TLS SNI",
        })

    def csv_rows(self, body: bytes) -> list[list[str]]:
        return list(csv.reader(io.StringIO(body.decode("utf-8-sig"))))

    def test_analysis_includes_all_behavior_rules(self) -> None:
        self.seed()
        status, _, body = self.request("/api/analysis?limit=300")
        self.assertEqual(status, 200, body)
        behaviors = by_id(json.loads(body)["behaviors"])
        self.assertEqual(behaviors["wps-cloud"]["status"], "active")
        self.assertEqual(behaviors["wps-cloud"]["confidence"], "high")
        self.assertEqual(behaviors["wps-cloud"]["flows"], 1)
        self.assertEqual(behaviors["huawei-cloud"]["confidence"], "medium")
        self.assertEqual(behaviors["google-drive"]["status"], "idle")
        for key in ("id", "label", "description", "category", "status", "confidence",
                    "flows", "packets", "bytes", "processes", "domains",
                    "first_ts", "last_ts", "flow_ids", "matched_by"):
            self.assertIn(key, behaviors["wps-cloud"])

    def test_json_export_includes_behaviors(self) -> None:
        self.seed()
        status, headers, body = self.request("/api/analysis/export?format=json")
        self.assertEqual(status, 200, body)
        self.assertIn("application/json", headers["content-type"])
        payload = json.loads(body)
        self.assertIn("behaviors", payload)
        self.assertEqual(len(payload["behaviors"]), len(BEHAVIOR_RULES))
        behaviors = by_id(payload["behaviors"])
        self.assertEqual(behaviors["wps-cloud"]["flows"], 1)
        self.assertEqual(behaviors["wps-cloud"]["confidence"], "high")

        status, _, body = self.request("/api/analysis/export?format=json&search=kdocs")
        self.assertEqual(status, 200)
        behaviors = by_id(json.loads(body)["behaviors"])
        self.assertEqual(behaviors["wps-cloud"]["flows"], 1)
        self.assertEqual(behaviors["huawei-cloud"]["flows"], 0)

    def test_behaviors_csv_header_rows_and_filters(self) -> None:
        self.seed()
        status, _, body = self.request("/api/analysis/export?format=csv&scope=behaviors")
        self.assertEqual(status, 200, body)
        rows = self.csv_rows(body)
        self.assertEqual(rows[0], BEHAVIOR_HEADER)
        self.assertEqual(len(rows), 3)
        labels = {row[0] for row in rows[1:]}
        self.assertEqual(labels, {"WPS 云文档同步", "华为云访问"})

        wps = next(row for row in rows[1:] if row[0] == "WPS 云文档同步")
        self.assertEqual(wps[1], "进行中")
        self.assertEqual(wps[2], "高")
        self.assertEqual(wps[3], "wps")
        self.assertEqual(wps[4], "docs.kdocs.cn")
        self.assertEqual(wps[5], "1")
        self.assertRegex(wps[8], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertEqual(wps[8], wps[9])

        huawei = next(row for row in rows[1:] if row[0] == "华为云访问")
        self.assertEqual(huawei[2], "中")
        self.assertEqual(huawei[3], "")

        status, _, body = self.request(
            "/api/analysis/export?format=csv&scope=behaviors&search=kdocs"
        )
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "WPS 云文档同步")

        status, _, body = self.request(
            "/api/analysis/export?format=csv&scope=behaviors&search=no-such-behavior"
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.csv_rows(body), [BEHAVIOR_HEADER])

    def test_empty_behaviors_csv_has_header_only(self) -> None:
        status, _, body = self.request("/api/analysis/export?format=csv&scope=behaviors")
        self.assertEqual(status, 200, body)
        self.assertEqual(self.csv_rows(body), [BEHAVIOR_HEADER])

    def test_invalid_scope_still_rejected(self) -> None:
        status, _, body = self.request("/api/analysis/export?format=csv&scope=behavior")
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))


if __name__ == "__main__":
    unittest.main()
