"""进程快照：找出没有主人的进程。

**两类**：

  僵尸 zombie    进程已经退出，但句柄没释放，PID 和进程对象还占着
  残留 orphan    进程还活着，父进程已经退出、没人管它了

## 「僵尸」在 Windows 上的真实长相

Unix 的僵尸是「进程退出了但父进程没 wait()，内核还留着条目」。
Windows 没有这个机制——**进程一退出，进程表里的条目立刻消失**，
Toolhelp 快照和 psutil 都再也看不到它。

但 Windows 有同一个问题的另一种长相：**句柄没释放的已退出进程**。
进程对象和它的 PID 会一直占着，直到最后一个句柄被关掉。这种进程：

  · 不在任何进程枚举里，只能遍历 PID 空间逐个 OpenProcess 去问
  · 退出码不再是 STILL_ACTIVE —— 这是唯一能认出它的特征
  · **结束不了**（已经死了，TerminateProcess 直接失败）

实测本机 135 个这样的 PID，最早的已经退出两个多小时。

## 「残留」的一句实话

**在 Windows 上，父进程退出是常态而不是异常。**
任何短命启动器（双击一个 exe、跑一条命令）退出后，它拉起来的孩子就变成孤儿了——
`explorer.exe` 每次重启后父进程都是已退出的。所以「父进程没了」本身**不是**异常信号，
只是一条线索。

## 为什么没有「卸载残留」这一类

曾经有过：进程还活着，但可执行文件已从磁盘上消失。**在 Windows 上这是不可能的**——
运行中的 exe 被文件锁锁住，`os.remove` 直接拒绝，改名后也删不掉，
`MoveFileEx(延迟到重启)` 同样失败；而 `QueryFullProcessImageNameW` 会跟着改名走，
文件始终「在」。实测确认：这一类在 Windows 上永远不触发，是死代码，已经删掉。
（Unix 上 unlink 一个正在跑的二进制是可以的，所以那一类只在 Unix 上有意义。）

## 这个模块做什么

  1. 把**确定是垃圾**的挑出来（僵尸）——零误报
  2. 把「残留」挑出来，同时**滤掉三类明显不该管的**：
       句柄打不开的进程   系统进程（csrss / wininit / services…），普通用户碰不到
       Session 0 的进程   系统服务，杀了系统会拉起，用户也管不着
       有子进程的进程     它是别人的父进程，杀它会牵连一串后代
  3. 给每一条附上能自己判断的信息：占多少内存、还占不占端口、有没有窗口

采集、详情、端口、窗口这些**都在共用底座 `_syskit.py`** 里
（母本 `_meta/syskit.py` 的分发副本）。这个文件只管「怎么判」。
"""

from __future__ import annotations

import time

from ._syskit import (      # noqa: F401 —— 下面这些是转出去给 server / 测试用的
    IS_WINDOWS,
    PID_SPACE,
    PROTECTED_PIDS,
    SYSTEM_PARENTS,
    SYSTEM_SESSION,
    collect,
    details,
    port_map,
    system_info,
    window_owners,
)


def _is_zombie(status: str) -> bool:
    """已终止但实体还挂着。Windows 是 terminated，Unix 是 zombie。"""
    return status in ("zombie", "terminated")


def classify(rows: list[dict]) -> list[dict]:
    """判定哪些是僵尸 / 残留。

    这段逻辑**不关心数据从哪来**，两种采集方式的结果都走这里——
    两份实现各判一次，早晚会长歪。

    滤掉三类不该管的：
      句柄打不开的进程   系统进程（csrss / wininit / services…），普通用户碰不到
      Session 0 的进程   系统服务，杀了系统会拉起，用户也管不着
      有子进程的进程     它是别人的父进程，杀它会牵连一串后代
    """
    live = {int(r.get("pid") or 0) for r in rows}
    names = {int(r.get("pid") or 0): str(r.get("name") or "") for r in rows}
    children: dict[int, int] = {}
    for r in rows:
        ppid = int(r.get("ppid") or 0)
        if ppid:
            children[ppid] = children.get(ppid, 0) + 1

    out: list[dict] = []
    for row in rows:
        pid = int(row.get("pid") or 0)
        ppid = int(row.get("ppid") or 0)
        status = str(row.get("status") or "")
        session = row.get("session")

        if pid in PROTECTED_PIDS:
            continue

        item = dict(row)
        item["childCount"] = children.get(pid, 0)

        if _is_zombie(status):
            # 死了但实体还在：确定是垃圾，不看父进程也不看会话
            item["kind"] = "zombie"
            item["reason"] = "进程已经终止，但实体还挂着（句柄没释放），白占内存"
            item["parentAlive"] = ppid in live
            item["parentName"] = names.get(ppid, "") if ppid in live else ""
            out.append(item)
            continue

        if item.get("denied"):
            continue                      # 系统进程，普通用户碰不到
        if session == SYSTEM_SESSION:
            continue                      # 系统服务，用户管不着
        if item["childCount"] > 0:
            continue                      # 它是别人的父进程

        if ppid > 0 and ppid != pid and ppid not in live and ppid not in SYSTEM_PARENTS:
            item["kind"] = "orphan"
            item["reason"] = f"父进程 {ppid}（{names.get(ppid) or '已退出'}）已经退出，它还在跑"
            item["parentAlive"] = False
            item["parentName"] = ""
            out.append(item)

    return out


def ghosts_of(rows: list[dict]) -> list[dict]:
    """僵尸：进程已经退出，但还有句柄开着，PID 与进程对象都没回收。

    **它们不在任何进程枚举里**（Toolhelp 和 psutil 都看不到），
    只能遍历 PID 空间逐个去问：能 OpenProcess、退出码又不是 STILL_ACTIVE，
    就是它。实测扫 16383 个 PID 只要 8 毫秒。

    这类进程**结束不了**（已经死了，TerminateProcess 直接失败），
    所以 canEnd 恒为 False。唯一的处置是关掉握着它句柄的那个进程。
    """
    if not IS_WINDOWS:
        return []
    from ._syskit import exit_code_of, times_of

    live = {int(r.get("pid") or 0) for r in rows}
    out: list[dict] = []
    for pid in range(4, PID_SPACE, 4):
        if pid in live:
            continue
        code = exit_code_of(pid)
        if code is None:
            continue                     # 打不开、或者还活着 —— 都不是僵尸
        started_at, exited_at = times_of(pid)
        out.append({
            "pid": pid,
            "ppid": 0,
            "name": "(已退出)",
            "status": "terminated",
            "session": None,
            "denied": False,
            "kind": "zombie",
            "reason": f"已退出（码 {code}），句柄没释放，PID 还占着",
            "exitCode": code,
            "started": started_at,
            "exited": exited_at,
            "memory": 0,
            "cmdline": "",
            "exe": "",
            "ports": [],
            "hasWindow": False,
            "exeExists": None,
            "childCount": 0,
            "parentAlive": False,
            "parentName": "",
            # 已经死了，结束不了
            "canEnd": False,
        })
    return out


def sorted_for_display(items: list[dict]) -> list[dict]:
    """给前端看的顺序：僵尸在前（确定的垃圾），残留按内存从大到小。

    **单独拎出来是因为排序必须发生在补完详情之后**——classify 那一趟还没有内存，
    那时按内存排等于按 pid 排，毫无意义。
    """
    order = {"zombie": 0, "orphan": 1}
    return sorted(items, key=lambda r: (order.get(r["kind"], 9), -int(r.get("memory") or 0),
                                        int(r.get("pid") or 0)))


def scan() -> dict:
    """扫一遍，返回给前端的结果。"""
    started = time.time()
    rows, source = collect()
    total = len(rows)

    suspects = classify(rows)          # 残留
    ghosts = ghosts_of(rows)           # 僵尸（遍历 PID 空间）

    ports = port_map()
    windows = window_owners()

    # 只给活着的可疑进程补详情（僵尸已经死了，读不到也不用读）
    for item in suspects:
        det = details(int(item["pid"]))
        for key in ("started", "memory", "cmdline", "exe"):
            if det.get(key):
                item[key] = det[key]
        item["ports"] = sorted(ports.get(int(item["pid"]), []))
        item["hasWindow"] = int(item["pid"]) in windows
        # 读不到创建时间就没法核对身份，这个进程不许被结束
        item["canEnd"] = bool(item.get("started"))

    suspects += ghosts

    counts = {"zombie": 0, "orphan": 0}
    for item in suspects:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1

    suspects = sorted_for_display(suspects)

    return {
        "source": source,
        "total": total,
        "duration": round(time.time() - started, 3),
        "scannedAt": time.time(),
        "counts": counts,
        "processes": suspects,
    }
