"""性能基准：量出控制台各环节的真实耗时。

跑法：python _meta/bench.py
"""

from __future__ import annotations

import statistics
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import probe                      # noqa: E402
from core.manifest import Manifest          # noqa: E402
from core.runner import Runner              # noqa: E402


def timeit(label: str, fn, rounds: int = 20, warmup: int = 3) -> dict:
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(rounds):
        started = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - started) * 1000)
    samples.sort()
    row = {
        "label": label,
        "min": samples[0],
        "median": statistics.median(samples),
        "max": samples[-1],
        "mean": statistics.fmean(samples),
    }
    print(f"  {label:<34} 中位 {row['median']:7.2f} ms   均值 {row['mean']:7.2f} ms"
          f"   最快 {row['min']:7.2f}   最慢 {row['max']:8.2f}")
    return row


def main() -> int:
    manifest = Manifest()
    runner = Runner(manifest)

    print("\n=== 探针 ===")
    timeit("probe.snapshot() 全量进程", lambda: probe.snapshot(None))
    timeit("probe.snapshot(names) 按名过滤", lambda: probe.snapshot({"python.exe", "pythonw.exe", "watchprogress.exe"}))
    timeit("probe.port_pids() netstat", lambda: probe.port_pids(fresh=True))
    timeit("probe.port_open(8890)", lambda: probe.port_open(8890))
    timeit("probe.http_alive(控制台健康)", lambda: probe.http_alive("http://127.0.0.1:7791/api/status", timeout=0.3))

    print("\n=== 运行器 ===")
    timeit("runner.status_all() 全部工具", lambda: runner.status_all())

    print("\n=== 内存 ===")
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    snap = probe.snapshot(None)
    after = tracemalloc.get_traced_memory()[0]
    print(f"  probe.snapshot() 一次快照占用        {(after - before) / 1024:8.1f} KB"
          f"   （{len(snap)} 个进程）")
    tracemalloc.stop()

    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    rows = runner.status_all()
    after = tracemalloc.get_traced_memory()[0]
    print(f"  runner.status_all() 峰值增量         {(after - before) / 1024:8.1f} KB"
          f"   （{len(rows)} 个工具）")
    tracemalloc.stop()

    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    runner._snapshot()
    after = tracemalloc.get_traced_memory()[0]
    print(f"  runner._snapshot() 缓存占用          {(after - before) / 1024:8.1f} KB")
    tracemalloc.stop()

    import json
    payload = json.dumps({"tools": [{"tool": t, "status": s} for t, s in
                                    zip(manifest.tools, rows)]}, ensure_ascii=False, default=str)
    print(f"  /api/state 载荷大小                  {len(payload.encode('utf-8')) / 1024:8.1f} KB")

    print("\n=== 轮询周期内的实际开销（模拟 2.5 秒一轮）===")
    # 真实轮询里两次快照之间隔了 2.5 秒，缓存必然过期——
    # 所以这里手动作废缓存，量的是「每轮从头来一遍」的真实成本
    def cold_round():
        runner._snap_cache = None
        probe.invalidate_ports()
        runner.status_all()

    cold_round()
    started = time.perf_counter()
    for _ in range(5):
        cold_round()
    total = (time.perf_counter() - started) * 1000
    print(f"  status_all() 一轮（缓存全冷）          {total / 5:8.2f} ms"
          f"   占轮询周期 {(total / 5) / 2500 * 100:5.1f}%")
    print(f"  推算每小时（1440 轮）额外 CPU         {total / 5 * 1440 / 1000:8.1f} 秒")

    started = time.perf_counter()
    for _ in range(20):
        runner.status_all()
    warm = (time.perf_counter() - started) * 1000
    print(f"  status_all() 一轮（缓存命中）          {warm / 20:8.2f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
