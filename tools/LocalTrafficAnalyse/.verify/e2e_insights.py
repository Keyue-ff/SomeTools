"""溯源增强的端到端验证：DNS 解析历史 → 请求节奏 → 关联组 → 跨重启保留。

走的是**真实链路**：手工构造的 DNS 应答包与 TCP 连接包喂进 ``_ingest``，
经过解析器、访客画像、关联器一路走到接口返回。

不联网、不抓包、不需要管理员权限。
"""
from __future__ import annotations

import os
import socket
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from traffic_analyzer.correlate import ClusterStore, VisitorCorrelator  # noqa: E402
from traffic_analyzer.server import AppConfig, TrafficApp  # noqa: E402

LOCAL_IP = "192.168.10.20"
CLIENT_A = "45.33.1.1"
CLIENT_B = "45.33.1.2"

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    mark = "✓" if condition else "✘"
    print(f"  {mark} {label}" + (f"  —— {detail}" if detail else ""), flush=True)
    if not condition:
        failures.append(label)


def eth(payload: bytes) -> bytes:
    return bytes.fromhex("aabbcc000002") + bytes.fromhex("aabbcc000001") + b"\x08\x00" + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + payload


def tcp(sport: int, dport: int, payload: bytes = b"", seq: int = 1000) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_response(domain: str, ip: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return header + question + answer


def dns_packet(domain: str, ip: str) -> bytes:
    payload = dns_response(domain, ip)
    return eth(ipv4("10.0.0.53", "192.168.10.20", 17, udp(5353, 53, payload)))


def connect_packet(client: str, sport: int, dport: int, seq: int) -> bytes:
    return eth(ipv4(client, LOCAL_IP, 6, tcp(sport, dport, b"", seq=seq)))


def build_app(store_path: Path) -> TrafficApp:
    app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=200))
    app.cluster_store = ClusterStore(store_path, app.correlator)
    # 登记本机地址，否则入站流量会被判成出站，访客画像根本不会建立
    app.analyzer.set_local_addresses([LOCAL_IP])
    return app


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "clusters.json"
        app = build_app(store_path)
        try:
            print("=== ① 本地被动 DNS ===")
            app._ingest(dns_packet("evil.example.com", CLIENT_A), 1700000000.0, 60)
            app._ingest(dns_packet("evil.example.com", CLIENT_B), 1700000001.0, 60)
            domains = app.dns_history.domains_for(CLIENT_A)
            check("DNS 应答进了解析历史", "evil.example.com" in domains, str(domains))
            shared = app.dns_history.shared_ips(CLIENT_A)
            check("顺着域名找到另一个出口", CLIENT_B in shared, str(shared))

            print("=== ② 请求节奏（机械间隔）===")
            # 每 200ms 一个连接，间隔高度规律 → 机械节奏
            for index in range(10):
                app._ingest(
                    connect_packet(CLIENT_A, 40000 + index, 80 + index, 1000 + index * 100),
                    1700000002.0 + index * 0.2,
                    60,
                )
            visitor = app.visitors.get(CLIENT_A)
            timing = (visitor or {}).get("timing") or {}
            check("识别出机械节奏", timing.get("pattern") == "steady", str(timing.get("pattern")))
            check("给出节奏签名", bool(timing.get("signature")), str(timing.get("signature")))

            print("=== ③ 跨访客关联 ===")
            # 同一个域名解析到两个 IP → domain 依据成组
            for index in range(8):
                app._ingest(
                    connect_packet(CLIENT_B, 41000 + index, 90 + index, 2000 + index * 100),
                    1700000003.0 + index * 0.2,
                    60,
                )
            clusters = app.correlator.clusters()
            kinds = {c["kind"] for c in clusters}
            check("产生了关联组", bool(clusters), f"{len(clusters)} 组，类型 {sorted(kinds)}")
            domain_groups = [c for c in clusters if c["kind"] == "domain"]
            check("共享域名成组", bool(domain_groups),
                  str(domain_groups[0]["ips"]) if domain_groups else "无")
            for cluster in clusters:
                check(
                    f"组 {cluster['kind']} 给出置信度",
                    cluster.get("confidence") in ("high", "medium", "low")
                    and bool(cluster.get("confidence_reasons")),
                    f"{cluster.get('confidence_label')} / {cluster.get('confidence_score')}",
                )
                break

            print("=== ④ 落盘与跨重启保留 ===")
            app._persist_observations()
            check("关联组已落盘", store_path.is_file(), str(store_path))
            restored = VisitorCorrelator()
            check(
                "新实例能从磁盘恢复",
                ClusterStore(store_path, restored).load() and bool(restored.clusters()),
                f"{len(restored.clusters())} 组",
            )

            print("=== ⑤ 接口层 ===")
            detail = app.visitor_detail(CLIENT_A)
            check("访客详情带节奏", bool((detail or {}).get("timing")))
            check("访客详情带解析域名", "evil.example.com" in ((detail or {}).get("dns_domains") or []))
            check("访客详情带共享 IP", CLIENT_B in ((detail or {}).get("shared_ips") or []))
            query = app.dns_history_query(ip=CLIENT_A)
            check("DNS 历史接口可用", "evil.example.com" in (query.get("domains") or []))
        finally:
            app.shutdown()

    print()
    if failures:
        print(f"=== 有 {len(failures)} 项未通过: {', '.join(failures)} ===")
        return 1
    print("=== 全部通过 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
