"""临时验证服务器：在 8766 端口注入行为样本，供无头浏览器检查。"""

from __future__ import annotations

import sys
import time

from traffic_analyzer.server import AppConfig, TrafficApp, create_server


def main() -> int:
    app = TrafficApp(AppConfig(host="127.0.0.1", port=8766, buffer_size=200))
    now = time.time()

    samples = [
        ("wps.exe", "docs.kdocs.cn", 14000, 12),
        ("chrome.exe", "ecs.myhuaweicloud.com", 8000, 9),
        ("svchost.exe", "delivery.mp.microsoft.com", 52000, 30),
        ("OneDrive.exe", "onedrive.live.com", 26000, 18),
        ("baidunetdisk.exe", "pan.baidu.com", 18000, 15),
        ("GoogleDriveFS.exe", "drive.google.com", 9000, 6),
    ]
    for index, (process, domain, length, packets) in enumerate(samples, start=1):
        app.flows.update({
            "ts": now,
            "src_ip": "192.168.1.5",
            "src_port": 51000 + index,
            "dst_ip": f"203.0.113.{index}",
            "dst_port": 443,
            "transport": "TCP",
            "direction": "outbound",
            "length": length,
            "process": process,
            "dst_domain": domain,
            "dst_domain_source": "TLS SNI",
            "category": "cloud",
            "category_label": "云服务",
            "activity": "TLS 加密连接",
            "protocol": "TLS",
            "summary": f"TLS {domain}",
        })
        for packet in range(packets):
            app.store.add({
                "ts": now - (packets - packet),
                "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - (packets - packet))),
                "src": "192.168.1.5",
                "dst": f"203.0.113.{index}",
                "src_ip": "192.168.1.5",
                "dst_ip": f"203.0.113.{index}",
                "src_port": 51000 + index,
                "dst_port": 443,
                "transport": "TCP",
                "protocol": "TLS",
                "length": length,
                "process": process,
                "pid": 1000 + index,
                "dst_domain": domain,
                "dst_domain_source": "TLS SNI",
                "category": "cloud",
                "category_label": "云服务",
                "summary": f"TLS {domain}",
                "flow_id": index,
                "direction": "outbound",
            }, b"", False)

    server = create_server(app)
    print(f"READY http://127.0.0.1:8766/ token={app.token}", flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
