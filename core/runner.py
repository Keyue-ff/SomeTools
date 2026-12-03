"""执行器：启动、停止、重启，以及把「现在到底什么状态」算清楚。

停止优先走工具自己的退出通道（HTTP 退出接口 / WM_CLOSE），
实在不听话才强杀进程树——强杀会丢内存里的数据，能避就避。
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import probe
from .manifest import LOG_DIR, Manifest, read_state, write_state

IS_WINDOWS = sys.platform.startswith("win")
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
LOG_LIMIT = 4 * 1024 * 1024


class ToolError(RuntimeError):
    """可以直接展示给用户的失败原因。"""


# 命令里写了解释器名，就能推出它跑起来是什么进程名。
# 猜对了就能按名过滤进程快照——猜不对就得给全机每个进程补细节，慢一个数量级。
INTERPRETER_IMAGES = {
    "python": ("python.exe", "pythonw.exe"),
    "pythonw": ("pythonw.exe", "python.exe"),
    "py": ("python.exe", "pythonw.exe"),
    "node": ("node.exe"),
    "npm": ("node.exe", "cmd.exe", "conhost.exe"),
    "java": ("java.exe", "javaw.exe"),
    "dotnet": ("dotnet.exe"),
    "bun": ("bun.exe"),
    "deno": ("deno.exe"),
    "pwsh": ("pwsh.exe"),
    "powershell": ("powershell.exe", "pwsh.exe"),
}


def retarget(url: str, port: int | None) -> str:
    """把 URL 里的端口换成实际端口，路径与查询原样保留。

    工具端口被占时会自己顺延（8890 → 8891），清单里的 URL 还指着旧端口。
    不换的话，「打开界面」会打开别人的程序，「停止」会把别人的程序关掉。
    """
    if not url or not port:
        return url
    parsed = urllib.parse.urlsplit(url)
    if not parsed.port or parsed.port == port:
        return url
    host = parsed.hostname or "127.0.0.1"
    netloc = f"{host}:{port}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def log_path(tid: str) -> Path:
    return LOG_DIR / f"{tid}.log"


def _rotate(path: Path) -> None:
    try:
        if path.exists() and path.stat().st_size > LOG_LIMIT:
            keep = path.with_suffix(".log.1")
            if keep.exists():
                keep.unlink()
            path.replace(keep)
    except OSError:
        pass


def tail(path: Path, lines: int = 200, max_bytes: int = 240_000) -> str:
    try:
        size = path.stat().st_size
    except OSError:
        return ""
    try:
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                fh.readline()  # 丢掉被截断的半行
            data = fh.read()
    except OSError:
        return ""
    text = data.decode("utf-8", "replace")
    rows = text.splitlines()
    if lines > 0:
        rows = rows[-lines:]
    return "\n".join(rows)


def _fmt_bytes(value: int) -> str:
    step = 1024.0
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < step or unit == "GB":
            return f"{size:.0f} {unit}" if unit in ("B", "KB") else f"{size:.1f} {unit}"
        size /= step
    return f"{size:.1f} GB"


class Runner:
    def __init__(self, manifest: Manifest):
        self.manifest = manifest
        self._locks: dict[str, threading.RLock] = {}
        self._pending: dict[str, tuple[str, float]] = {}
        self.errors: dict[str, str] = {}
        self._guard = threading.RLock()
        self._snap_cache: tuple[float, list[dict]] | None = None
        self.state = read_state()
        # 线程池常驻：每 2.5 秒轮询一次，每次新建一批线程纯属浪费
        self._pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="probe")

    # -- 基础设施 -----------------------------------------------------
    def _lock(self, tid: str) -> threading.RLock:
        with self._guard:
            return self._locks.setdefault(tid, threading.RLock())

    def _mark(self, tid: str, state: str, ttl: float = 60) -> None:
        self._pending[tid] = (state, time.time() + ttl)

    def _pending_state(self, tid: str) -> str:
        item = self._pending.get(tid)
        if not item:
            return ""
        state, deadline = item
        if time.time() > deadline:
            self._pending.pop(tid, None)
            return ""
        return state

    def _clear(self, tid: str) -> None:
        self._pending.pop(tid, None)

    def _remember(self, tid: str, pid: int, started: float, command: list[str],
                  port: int | None = None) -> None:
        self._snap_cache = None
        record = {
            "pid": pid,
            "processStartedAt": started,
            "command": command,
            "log": str(log_path(tid)),
        }
        if port:
            record["port"] = int(port)
        with self._guard:
            self.state[tid] = record
            write_state(self.state)

    # -- 端口归属 -----------------------------------------------------
    def _locate(self, tool: dict, hits: list[dict], procs: list[dict] | None = None) -> tuple[int | None, int, str]:
        """定位这个工具真正占用的端口。

        清单里的 port 只是「期望值」。端口被占时工具会自己顺延，
        这时还按清单端口探测，就会打到别的程序身上——甚至误杀。

        返回 (端口, 持有者 pid, 依据)：
          "process" —— 端口确实是这个工具的进程监听的（最可靠）
          "status"  —— 端口归属查不到，但服务在状态接口里自报了身份
          ""        —— 没定位到。别猜，猜错了会误伤别的程序。
        """
        declared = tool.get("port")
        if not declared:
            return None, 0, ""

        pids = {p["pid"] for p in hits if p.get("pid")}

        # 1) 端口表反查：端口的持有者就是这个工具的进程
        owners = probe.port_pids()
        if pids:
            if owners.get(declared) in pids:
                return declared, owners[declared], "process"
            mine = sorted(port for port, pid in owners.items() if pid in pids)
            if mine:
                return mine[0], owners[mine[0]], "process"

        # 2) 进程没匹配上（多半是没装 psutil）：让服务自己报身份
        #    双重校验：自报的名字对得上，且 netstat 说这个 pid 确实占着这个端口
        known = {p["pid"] for p in hits if p.get("pid")}
        recorded = int((self.state.get(tool["id"]) or {}).get("port") or 0)
        candidates = ([recorded] if recorded else []) + [
            port for port in range(declared, declared + 5) if port != recorded
        ]
        # 没人监听的端口不可能有服务在应答，先筛掉，省掉一串白等的 HTTP
        for candidate in candidates:
            if not candidate or candidate not in owners:
                continue
            ident = probe.http_identity(self._health_url(tool, candidate), timeout=0.4)
            if not ident:
                continue
            pid = int(ident.get("pid") or 0)
            if not pid or owners.get(candidate) != pid:
                continue
            if known and pid not in known:
                continue
            if not known and not self._name_matches(tool, ident):
                continue
            return candidate, pid, "status"
        return None, 0, ""

    def _name_matches(self, tool: dict, ident: dict) -> bool:
        """状态接口自报的名字和清单对不对得上。

        工具的状态接口会回「英文名 中文名」，清单里存的是中文名，
        所以清单的名字是自报名字的子串，就算对得上。
        """
        reported = str(ident.get("name") or "").strip().lower()
        want = str(tool.get("name") or "").strip().lower()
        if not reported or not want:
            return False
        return want in reported

    def _health_url(self, tool: dict, port: int | None) -> str:
        """健康检查地址。端口漂移时把 URL 里的端口换成实际的。"""
        health = tool.get("health") or (tool.get("open") if tool.get("kind") == "web" else "")
        return retarget(health, port)

    def _open_url(self, tool: dict, port: int | None) -> str:
        """界面的真实地址。端口漂移时同样要换。"""
        base = tool.get("open") or ""
        if not base and port:
            base = f"http://127.0.0.1:{port}/"
        return retarget(base, port)

    def _names(self) -> set[str] | None:
        """所有工具可能出现的进程名。任何一个是猜不出来的就退回全量。

        猜不出来的情况其实很少：命令里写着解释器名就能推出进程名。
        退回全量意味着要给全机每个进程补细节——身份有缓存撑着，
        但还是比按名过滤慢一个数量级，所以这里尽量猜。
        """
        names: set[str] = set()
        for tool in self.manifest.tools:
            detect = tool.get("detect") or {}
            images = [str(i).lower() for i in detect.get("image") or []]
            if images:
                names.update(images)
                continue
            first = Path(tool["command"][0]).name.lower()
            if first.endswith(".exe"):
                names.add(first)
                continue
            guessed = INTERPRETER_IMAGES.get(first.removesuffix(".exe"))
            if guessed:
                names.update(guessed)
                continue
            return None
        return names or None

    def _snapshot(self, fresh: bool = False) -> list[dict]:
        now = time.time()
        cached = getattr(self, "_snap_cache", None)
        if not fresh and cached and now - cached[0] < 1.0:
            return cached[1]
        rows = probe.snapshot(self._names())
        self._snap_cache = (now, rows)
        return rows

    def _forget(self, tid: str) -> None:
        self._snap_cache = None
        with self._guard:
            if self.state.pop(tid, None) is not None:
                write_state(self.state)

    # -- 状态 ---------------------------------------------------------
    def status(self, tool: dict, procs: list[dict] | None = None,
               hits: list[dict] | None = None,
               memory: dict[int, int] | None = None) -> dict:
        tid = tool["id"]
        procs = procs if procs is not None else self._snapshot()
        if hits is None:
            hits = probe.find(tool, procs)
        tracked = self.state.get(tid) or {}
        tracked_pid = int(tracked.get("pid") or 0)
        tracked_started = float(tracked.get("processStartedAt") or 0)
        tracked_alive = probe.same_process(tracked_pid, tracked_started)
        if tracked_started and not tracked_alive:
            hits = [row for row in hits if (row["pid"], row.get("started")) != (tracked_pid, tracked_started)]
        pids = [p["pid"] for p in hits]

        declared = tool.get("port")
        # 端口以进程为准：清单里的 port 只是期望值
        port, owner_pid, evidence = self._locate(tool, hits, procs)

        if not port and tracked_alive:
            # 进程快照没认出来，但控制台记得自己起过它 —— 直接问它占了哪些端口
            owned = probe.ports_of(tracked_pid)
            if owned:
                port = declared if declared in owned else owned[0]
                owner_pid = tracked_pid
                evidence = "process"

        if not pids and tracked_alive:
            pids = [tracked_pid]

        port_up = probe.port_open(port) if port else False
        health = self._health_url(tool, port)
        # 进程和端口都对上了就别再发 HTTP——那个检查是用来兜
        # 「从控制台外启动」的实例的，这里已经确认过了，省一次往返
        conclusive = bool(hits) and port_up
        http_up, http_code = (False, 0)
        # 端口没开就没必要再发 HTTP：那只会白等一个超时
        if health and not conclusive and (port_up or not declared):
            http_up, http_code = probe.http_alive(health)

        running = bool(pids) or bool(port and (port_up or http_up))
        if not running:
            source = ""
        elif pids:
            source = "process"
        elif port_up:
            source = "port"
        else:
            source = "http"

        started_at = 0.0
        if hits and hits[0].get("started"):
            started_at = float(hits[0]["started"])
        elif tracked_alive:
            started_at = tracked_started

        if memory is None:
            memory = probe.memory_of(pids)
        else:
            # 兜底 PID（控制台记得起过、但进程快照没认出来的那一个）
            # 不在预先算好的内存表里，这里单独补一次
            missing = [pid for pid in pids if pid not in memory]
            if missing:
                memory = dict(memory)
                memory.update(probe.memory_of(missing))
        mem_total = sum(int(memory.get(pid, 0) or 0) for pid in pids)
        pending = self._pending_state(tid)
        if pending:
            state = pending
        else:
            state = "running" if running else "stopped"

        names = []
        for p in hits:
            label = f"{p['name']}({p['pid']})"
            if label not in names:
                names.append(label)

        # 清单端口被别人占着 → 工具多半会顺延到别的端口，提前讲清楚
        conflict = None
        if declared and port != declared:
            owner = probe.port_owner(declared, procs)
            if owner:
                conflict = {
                    "port": declared,
                    "pid": owner.get("pid") or 0,
                    "name": owner.get("name") or "",
                    "cmdline": (owner.get("cmdline") or "")[:200],
                }

        return {
            "id": tid,
            "state": state,
            "running": running,
            "source": source,
            "pids": pids,
            "processes": names,
            "port": port,
            "portPid": owner_pid,
            "declaredPort": declared,
            "portDrift": bool(declared and port and port != declared),
            "portEvidence": evidence,
            "portConflict": conflict,
            "open": self._open_url(tool, port),
            "portOpen": port_up,
            "httpCode": http_code,
            "startedAt": started_at or None,
            "uptime": int(time.time() - started_at) if running and started_at else 0,
            "memory": mem_total,
            "memoryText": _fmt_bytes(mem_total) if mem_total else "",
            "log": str(log_path(tid)),
            "error": self.errors.get(tid, ""),
        }

    def _safe_status(self, tool: dict, procs: list[dict], hits: list[dict] | None = None,
                     memory: dict[int, int] | None = None) -> dict:
        try:
            return self.status(tool, procs, hits, memory)
        except Exception as exc:  # 单个工具探测失败不该拖垮整页
            return {"id": tool["id"], "state": "error", "running": False,
                    "error": f"状态探测失败：{exc}", "pids": [], "processes": []}

    def status_all(self) -> list[dict]:
        procs = self._snapshot()
        tools = list(self.manifest.tools)
        if not tools:
            return []
        # 两段式：先按身份匹配（命令行走缓存，很便宜），
        # 再只给**认出来的那十几个进程**读内存——不给上百个候选挨个读一遍。
        matched = {tool["id"]: probe.find(tool, procs) for tool in tools}
        live = {p["pid"] for hits in matched.values() for p in hits}
        memory = probe.memory_of(live)
        # 端口/HTTP 探测是 IO 等待，串行 8 个工具要 0.6 秒，并发后只剩一个超时的时间。
        # 线程池常驻，不再每轮新建一批线程。
        return list(self._pool.map(
            lambda t: self._safe_status(t, procs, matched[t["id"]], memory), tools))

    # -- 启动 ---------------------------------------------------------
    def _command(self, tool: dict) -> tuple[list[str], str]:
        """解析启动命令，返回 (命令行, 给用户看的备注)。"""
        workdir = Path(tool["dir"])
        if not workdir.exists():
            raise ToolError(f"工作目录不存在：{workdir}")

        command = list(tool["command"])
        note = ""
        first = command[0]
        target = Path(first)
        if not target.is_absolute():
            target = workdir / first
        if not target.exists():
            if first.lower() in ("python", "python.exe", "py", "py.exe"):
                # 用系统解释器占位，属正常写法，不必提示
                command = [sys.executable] + command[1:]
            elif first.lower().endswith((".py",)) or "python" in first.lower():
                note = f"没找到 {first}，改用控制台自带 Python（{Path(sys.executable).name}）"
                command = [sys.executable] + command[1:]
            else:
                raise ToolError(f"启动程序不存在：{target}")
        else:
            command[0] = str(target)
        return command, note

    def _port_of_pid(self, pid: int, declared: int | None) -> int | None:
        """刚启动的进程占住了哪个端口。

        查不到就返回 None——宁可说「不知道」，也不要记下一个
        我们没验证过的端口（那正是把无关程序认成工具的根源）。
        """
        owned = probe.ports_of(pid, fresh=True)
        if not owned:
            return None
        if declared and declared in owned:
            return declared
        return owned[0]

    def start(self, tool: dict) -> dict:
        tid = tool["id"]
        with self._lock(tid):
            if self.status(tool)["running"]:
                raise ToolError(f"「{tool['name']}」已经在运行了")
            command, note = self._command(tool)
            declared = tool.get("port")

            # 启动前先看看端口有没有被别人占着：
            # 占了工具会自己顺延，提前说清楚，免得用户以为还在原来那个端口
            conflict = None
            if declared:
                owner = probe.port_owner(declared, self._snapshot(), fresh=True)
                if owner:
                    conflict = {
                        "port": declared,
                        "pid": owner.get("pid") or 0,
                        "name": owner.get("name") or "",
                        "cmdline": (owner.get("cmdline") or "")[:200],
                    }

            path = log_path(tid)
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            _rotate(path)

            env = os.environ.copy()
            env.setdefault("PYTHONUNBUFFERED", "1")
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONUTF8"] = "1"

            self._mark(tid, "starting", tool.get("readyTimeout", 15) + 30)
            self.errors.pop(tid, None)
            with path.open("ab") as fh:
                fh.write(
                    f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} 控制台启动 =====\n".encode("utf-8")
                )
                fh.write(("$ " + " ".join(command) + f"\n").encode("utf-8"))
                fh.flush()
                try:
                    proc = subprocess.Popen(
                        command,
                        cwd=str(Path(tool["dir"])),
                        stdin=subprocess.DEVNULL,
                        stdout=fh,
                        stderr=subprocess.STDOUT,
                        env=env,
                        creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP if IS_WINDOWS else 0,
                    )
                except OSError as exc:
                    self._clear(tid)
                    raise ToolError(f"启动失败：{exc}")

            started = probe.process_started(proc.pid)
            if proc.poll() is not None:
                started = 0.0
            self._remember(tid, proc.pid, started, command)

            # 就绪判定：有端口的看端口，没端口的看进程有没有被认出来。
            # 注意不能用 status()["running"]——它把「我自己 spawn 的进程还活着」也算运行，
            # 会在工具刚开始 import 的时候就误判为已就绪。
            ready = float(tool.get("readyTimeout") or 15)
            deadline = time.time() + ready
            is_ready = False

            while time.time() < deadline:
                time.sleep(0.3)
                if declared:
                    # 查询端口时同时确认启动的子进程还活着。
                    probe.invalidate_ports()
                    is_ready = proc.poll() is None and bool(probe.ports_of(proc.pid))
                else:
                    is_ready = bool(probe.find(tool, self._snapshot()))

                if is_ready:
                    break

                if proc.poll() is not None:
                    snippet = tail(path, lines=18).strip()
                    self._clear(tid)
                    self._forget(tid)
                    self.errors[tid] = snippet or "进程启动后立即退出"
                    raise ToolError(
                        f"「{tool['name']}」启动后立刻退出了。日志末尾：\n{snippet or '（没有输出）'}"
                    )
            # 记下真实端口：后面探活、开界面、停止都要按它来
            # 刚绑定完端口，缓存里的表多半是旧的，作废重来
            probe.invalidate_ports()
            port = self._port_of_pid(proc.pid, declared) if probe.same_process(proc.pid, started) else None
            self._remember(tid, proc.pid, started, command, port)

            self._clear(tid)
            snapshot = self.status(tool)
            extra = []
            if note:
                extra.append(note)
            if conflict:
                who = conflict["name"] or "别的程序"
                extra.append(f"端口 {conflict['port']} 已被 {who}（pid {conflict['pid']}）占用")
            if snapshot.get("portDrift"):
                extra.append(f"实际改用端口 {snapshot['port']}")
            if not is_ready:
                extra.append("启动较慢，仍在等待就绪")
            snapshot["note"] = "；".join(extra)
            return snapshot

    # -- 停止 ---------------------------------------------------------
    def _graceful_quit(self, tool: dict, port: int, pid: int, started: float) -> bool:
        """叫工具自己退出。

        port 必须是**已确认属于本工具**的端口——按清单端口盲发的话，
        端口被占时会把同端口的无关程序关掉。所以定位不到就不发。
        """
        stop = tool.get("stop") or {}
        endpoint = stop.get("endpoint") or "/api/quit"
        base = self._open_url(tool, port)
        if not base:
            return False
        if not base.endswith("/"):
            base += "/"
        with probe.pin_process(pid, started) as matched:
            # 句柄一直握着：Windows 保证这期间 PID 不会被分配给新进程，
            # 所以核对一次就够——反复查创建时间是白花的开销
            if not matched:
                return False
            if probe.port_pids(fresh=True).get(port) != pid:
                return False
            token = probe.page_token(base)
            url = base.rstrip("/") + endpoint
            ok, _detail = probe.http_post(url, token)
            return ok

    def stop(self, tool: dict) -> dict:
        tid = tool["id"]
        with self._lock(tid):
            # 端口归属必须用最新的表：拿旧表判断会把同端口的别的程序当成工具
            probe.invalidate_ports()
            procs = self._snapshot(fresh=True)
            hits = probe.find(tool, procs)
            snapshot = self.status(tool, procs, hits)
            if not snapshot["running"]:
                self._forget(tid)
                self._clear(tid)
                raise ToolError(f"「{tool['name']}」没有在运行")

            pids = list(snapshot["pids"])
            identities = {p["pid"]: p["started"] for p in hits if p.get("started")}
            tracked = self.state.get(tid) or {}
            if tracked.get("pid") in pids and tracked.get("processStartedAt"):
                identities.setdefault(tracked["pid"], tracked["processStartedAt"])
            # 只往「确认属于本工具」的端口发退出请求
            port = snapshot.get("port")
            owner = snapshot["portPid"]
            stop = tool.get("stop") or {}
            mode = stop.get("mode") or "close"
            timeout = float(stop.get("timeout") or 8)
            self._mark(tid, "stopping", timeout + 25)
            notes: list[str] = []

            # 1) 工具自己的退出接口
            if mode == "quit":
                owner_started = identities.get(owner)
                if owner and not owner_started and snapshot["portEvidence"] == "status":
                    owner_started = probe.process_started(owner)
                if port and owner_started and self._graceful_quit(tool, port, owner, owner_started):
                    gone = probe.wait_gone(identities, timeout) if identities else self._wait_port_closed(port, timeout)
                    if gone:
                        # 进程没了，但监听套接字可能还挂着几十毫秒，等它真正释放再判定
                        if port:
                            self._wait_port_closed(port, 2.0)
                        self._clear(tid)
                        self._forget(tid)
                        result = self.status(tool)
                        result["note"] = "已通过工具自带接口退出"
                        return result
                    notes.append("退出接口没反应")
                else:
                    notes.append("退出接口不可用")

            # 身份核对不上的那部分跳过，其余照常。
            # 防御的目的是「别误杀别的进程」，不是「一个都杀不掉」——
            # 一个都核对不上时才是真的无从下手，那才报错。
            无法核对 = [pid for pid in pids if pid not in identities]
            if 无法核对:
                notes.append(f"{len(无法核对)} 个进程身份无法核对，已跳过")
            if pids and not identities:
                self._clear(tid)
                raise ToolError("无法核对进程身份，已取消停止")

            # 2) 请求窗口关闭（GUI 程序走 WM_CLOSE，等同点右上角 ×）
            if mode in ("quit", "close") and pids:
                for pid, started in identities.items():
                    probe.request_close(pid, started)
                if probe.wait_gone(identities, min(4.0, timeout)):
                    if port:
                        self._wait_port_closed(port, 2.0)
                    self._clear(tid)
                    self._forget(tid)
                    result = self.status(tool)
                    result["note"] = "已请求窗口关闭"
                    return result
                notes.append("窗口没关掉")

            # 3) 最后手段：结束进程树
            for pid, started in identities.items():
                probe.kill_pid(pid, started, force=True)
            gone = probe.wait_gone(identities, 6)
            if not gone or (not pids and not self._wait_port_closed(port, 4)):
                self._clear(tid)
                raise ToolError("停止失败：进程仍然活着（可能需要管理员权限）")

            self._clear(tid)
            self._forget(tid)
            result = self.status(tool)
            result["note"] = "已强制结束进程" + ("（" + "；".join(notes) + "）" if notes else "")
            return result

    def _wait_port_closed(self, port: int | None, timeout: float) -> bool:
        """等监听套接字真正释放。没端口就不用等。"""
        if not port:
            return True
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not probe.port_open(port):
                return True
            time.sleep(0.2)
        return not probe.port_open(port)

    def restart(self, tool: dict) -> dict:
        with self._lock(tool["id"]):
            try:
                self.stop(tool)
            except ToolError:
                pass
            for _ in range(20):
                if not self.status(tool)["running"]:
                    break
                time.sleep(0.2)
            result = self.start(tool)
            result["note"] = "已重启"
            return result

    def stop_all(self) -> list[dict]:
        results = []
        for tool in self.manifest.tools:
            if not tool.get("enabled", True):
                continue
            if not self.status(tool)["running"]:
                continue
            try:
                results.append(self.stop(tool))
            except ToolError as exc:
                results.append({"id": tool["id"], "state": "error", "error": str(exc), "running": False})
        return results

    def start_all(self) -> list[dict]:
        results = []
        for tool in self.manifest.tools:
            if not tool.get("enabled", True):
                continue
            try:
                if self.status(tool)["running"]:
                    continue
                results.append(self.start(tool))
            except ToolError as exc:
                results.append({"id": tool["id"], "state": "error", "error": str(exc), "running": False})
        return results
