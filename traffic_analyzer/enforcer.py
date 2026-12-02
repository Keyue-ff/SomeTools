"""截断执行器：把"未经过代理出口"的判定落实到系统层面。

提供三种后端，可按规则分别选择：

``firewall``
    通过 Windows 防火墙（``netsh advfirewall``）添加出站阻断规则。
    支持**作用域**：

    - ``program="<exe 路径>"``  只拦这个程序的出站，不影响其它程序；
    - ``remoteip=<ip>``        只拦到这个目标地址。

    作用域组合起来就实现了"只针对某个应用 / 某个服务"的截断。
    程序与目标地址通常成对使用：程序负责"不影响其它程序"，地址负责
    "不误伤同 IP 的其它服务"。

    需要管理员权限。

``process``
    终止发起越界连接的进程。**默认不使用**——它会改变被监控程序的运行行为，
    与"只截断流量、不动进程"的要求冲突，仅作为可选项保留。

``alert``
    只记录不干预（演练模式）。

所有后端都必须满足两点：

1. 任何失败都不能影响抓包主流程，异常一律转成结果字符串；
2. 只清理自己创建的规则/记录，``rollback`` 不会误删用户已有规则。
"""

from __future__ import annotations

import hashlib
import ipaddress
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from typing import Any

from .elevation import is_admin

#: 自建防火墙规则的名称前缀，回滚时只按此前缀删除
RULE_PREFIX = "LocalTrafficAnalyse-Block-"
ALLOW_RULE_PREFIX = "LocalTrafficAnalyse-AllowProxy-"
#: 单条命令超时（秒）
COMMAND_TIMEOUT = 15.0
#: 允许屏蔽的最大目标数量，避免规则爆炸
MAX_BLOCKED_TARGETS = 256


def _validate_ip(value: Any) -> str:
    """只接受合法的单个 IP，拒绝网段、通配符等其它形式。"""
    text = str(value or "").strip()
    if not text or "/" in text or "-" in text or "*" in text:
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return ""
    return str(address)


@dataclass
class EnforceResult:
    ok: bool
    action: str
    detail: str
    targets: list[str] = field(default_factory=list)
    dry_run: bool = False
    scope: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "detail": self.detail,
            "targets": list(self.targets),
            "dry_run": self.dry_run,
            "scope": self.scope,
        }


class Enforcer:
    """截断执行器基类。"""

    action = "alert"

    def __init__(self) -> None:
        self._lock = threading.RLock()

    def available(self) -> tuple[bool, str]:
        """返回 (是否可用, 说明)。"""
        return True, ""

    def apply(self, target_ip: str, context: dict[str, Any] | None = None) -> EnforceResult:
        raise NotImplementedError

    def rollback(self) -> EnforceResult:
        """默认没有需要回滚的内容。子类按需覆盖。"""
        return EnforceResult(
            ok=True, action=self.action, detail="无需回滚",
        )

    def applied_targets(self) -> list[str]:
        return []


class NullEnforcer(Enforcer):
    """只记录，不干预系统。"""

    action = "alert"

    def available(self) -> tuple[bool, str]:
        return True, "演练模式：只记录事件，不改动系统"

    def apply(self, target_ip: str, context: dict[str, Any] | None = None) -> EnforceResult:
        return EnforceResult(
            ok=True,
            action=self.action,
            detail="已记录，未改动系统",
            targets=[target_ip] if target_ip else [],
        )

    def rollback(self) -> EnforceResult:
        return EnforceResult(ok=True, action=self.action, detail="没有需要回滚的记录")


class FirewallEnforcer(Enforcer):
    """使用 Windows 防火墙按作用域阻断出站连接。"""

    action = "firewall"

    def __init__(self) -> None:
        super().__init__()
        # 规则签名 -> 规则名，用来避免重复添加、方便精确回滚
        self._applied: dict[str, str] = {}

    def available(self) -> tuple[bool, str]:
        if sys.platform != "win32":
            return False, "防火墙阻断仅支持 Windows"
        if shutil.which("netsh") is None:
            return False, "未找到 netsh，无法调用 Windows 防火墙"
        if not is_admin():
            return False, "添加防火墙规则需要管理员权限，请点击侧栏的「以管理员身份重启」授权后再试"
        return True, "Windows 防火墙出站阻断可用"

    # -- 规则构造 -----------------------------------------------------------
    @staticmethod
    def _signature(context: dict[str, Any]) -> str:
        parts = [
            str(context.get("direction") or "out"),
            str(context.get("program") or ""),
            str(context.get("remote_ip") or ""),
            str(context.get("remoteport") or ""),
        ]
        return "|".join(parts)

    def _rule_name(self, signature: str) -> str:
        digest = hashlib.sha1(signature.encode("utf-8")).hexdigest()[:12]
        return f"{RULE_PREFIX}{digest}"

    def _allow_rule_name(self, signature: str) -> str:
        digest = hashlib.sha1(("allow:" + signature).encode("utf-8")).hexdigest()[:12]
        return f"{ALLOW_RULE_PREFIX}{digest}"

    @staticmethod
    def _scope_text(context: dict[str, Any]) -> str:
        bits = []
        direction = str(context.get("direction") or "out")
        if direction == "in":
            bits.append("入站")
        else:
            bits.append("出站")
        program = str(context.get("program") or "")
        if program:
            bits.append(f"程序 {program}")
        ip = str(context.get("remote_ip") or "")
        if ip:
            bits.append(f"目标 {ip}")
        port = context.get("remoteport")
        if port:
            bits.append(f"端口 {port}")
        return "、".join(bits) or "全部出站"

    def _run(self, args: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=COMMAND_TIMEOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            return 1, "netsh 执行超时"
        except OSError as exc:
            return 1, f"netsh 执行失败：{exc}"
        return proc.returncode, (proc.stdout or "").strip()

    # -- 应用 ---------------------------------------------------------------
    def apply(self, target_ip: str, context: dict[str, Any] | None = None) -> EnforceResult:
        context = dict(context or {})
        ip = _validate_ip(target_ip)
        program = str(context.get("program") or "").strip()

        if target_ip and not ip:
            return EnforceResult(
                ok=False, action=self.action,
                detail="目标地址无效，未执行截断",
            )
        if not ip and not program:
            return EnforceResult(
                ok=False, action=self.action,
                detail="缺少可用的截断目标（既没有目标地址也没有作用程序）",
            )

        scope = self._scope_text(context)
        signature = self._signature(context)
        with self._lock:
            if signature in self._applied:
                return EnforceResult(
                    ok=True, action=self.action,
                    detail=f"{scope} 已在截断列表中", targets=[ip] if ip else [],
                    scope=scope,
                )
            if len(self._applied) >= MAX_BLOCKED_TARGETS:
                return EnforceResult(
                    ok=False, action=self.action,
                    detail=f"截断目标数量已达上限（{MAX_BLOCKED_TARGETS}），请先回滚",
                    scope=scope,
                )

            rule = self._rule_name(signature)
            direction = str(context.get("direction") or "out").strip().lower()
            if direction not in ("in", "out"):
                direction = "out"
            args = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule}",
                f"dir={direction}",
                "action=block",
            ]
            if program:
                # netsh 需要带引号的完整路径，整个参数作为单个 argv 传入
                args.append(f'program="{program}"')
            if ip:
                args.append(f"remoteip={ip}")
            # 注意：不加 remoteport。netsh 要求 remoteport 必须配具体协议
            # （TCP/UDP），与 protocol=any 冲突；只按程序 + 目标地址阻断，
            # TCP 与 UDP 都能覆盖，精度已经足够。
            args.extend(["protocol=any", "enable=yes"])

            code, output = self._run(args)
            if code != 0:
                return EnforceResult(
                    ok=False, action=self.action,
                    detail=f"添加防火墙规则失败：{output[:200] or code}",
                    targets=[ip] if ip else [],
                    scope=scope,
                )
            self._applied[signature] = rule

        detail = f"已按{scope}阻断出站流量"
        # 伴随的放行规则：确保目标程序仍然可以连接本机代理
        allow_note = self._allow_proxy_endpoint(program, context)
        if allow_note:
            detail += f"；{allow_note}"
        return EnforceResult(
            ok=True, action=self.action, detail=detail,
            targets=[ip] if ip else [], scope=scope,
        )

    def _allow_proxy_endpoint(self, program: str, context: dict[str, Any]) -> str:
        """为目标程序放行到本机代理端口，避免程序级阻断挡住代理链路。"""
        if not program:
            return ""
        endpoints = context.get("proxy_endpoints") or []
        if not endpoints:
            return ""
        added = 0
        for endpoint in endpoints:
            host = str(getattr(endpoint, "host", "") or "")
            port = getattr(endpoint, "port", None)
            if not host or not port:
                continue
            if host.lower() not in ("127.0.0.1", "localhost", "::1", "[::1]"):
                continue
            signature = f"allow:{program}|{host}|{port}"
            with self._lock:
                if signature in self._applied:
                    continue
                rule = self._allow_rule_name(signature)
                code, _ = self._run([
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule}",
                    "dir=out",
                    "action=allow",
                    f'program="{program}"',
                    f"remoteip=127.0.0.1",
                    f"remoteport={int(port)}",
                    # netsh 要求 remoteport 必须配具体协议，不能用 any
                    "protocol=TCP",
                    "enable=yes",
                ])
                if code == 0:
                    self._applied[signature] = rule
                    added += 1
        if added:
            return f"已放行该程序到本机代理（{added} 条）"
        return ""

    # -- 回滚 ---------------------------------------------------------------
    def rollback(self) -> EnforceResult:
        with self._lock:
            if not self._applied:
                return EnforceResult(ok=True, action=self.action, detail="没有需要回滚的规则")
            failed: list[str] = []
            removed = 0
            for signature, rule in list(self._applied.items()):
                code, output = self._run([
                    "netsh", "advfirewall", "firewall", "delete", "rule",
                    f"name={rule}",
                ])
                if code == 0:
                    removed += 1
                else:
                    failed.append(f"{rule}: {output[:80]}")
                self._applied.pop(signature, None)
            if failed:
                return EnforceResult(
                    ok=False, action=self.action,
                    detail=f"已回滚 {removed} 条，{len(failed)} 条失败：" + "；".join(failed[:3]),
                )
            return EnforceResult(
                ok=True, action=self.action,
                detail=f"已回滚 {removed} 条防火墙规则",
            )

    def cleanup_stale(self) -> EnforceResult:
        """清理上一次运行残留的自建规则。

        stop.bat 用 Stop-Process -Force 结束进程，来不及走 shutdown()，
        防火墙规则会残留并造成"看不见的断网"。启动时主动清理一次。
        """
        if sys.platform != "win32" or shutil.which("netsh") is None:
            return EnforceResult(ok=True, action=self.action, detail="非 Windows，无需清理")
        if not is_admin():
            return EnforceResult(
                ok=True, action=self.action,
                detail="无管理员权限，跳过残留规则清理",
            )
        removed = 0
        for prefix in (RULE_PREFIX, ALLOW_RULE_PREFIX):
            code, output = self._run([
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={prefix}*",
            ])
            if code == 0:
                removed += 1
            elif "No rules match" not in output and "没有" not in output:
                return EnforceResult(
                    ok=False, action=self.action,
                    detail=f"清理残留规则失败：{output[:200]}",
                )
        return EnforceResult(
            ok=True, action=self.action,
            detail="已清理上次运行残留的防火墙规则" if removed else "没有残留的防火墙规则",
        )

    def applied_targets(self) -> list[str]:
        with self._lock:
            return sorted(self._applied.values())


class ProcessEnforcer(Enforcer):
    """终止发起越界连接的进程。

    默认不启用：终止进程会改变被监控程序的运行行为，与"只截断流量"的
    要求冲突。仅在明确选择该动作时才会生效。
    """

    action = "process"

    def __init__(self) -> None:
        super().__init__()
        self._terminated: dict[int, str] = {}

    def available(self) -> tuple[bool, str]:
        try:
            import psutil  # noqa: F401
        except Exception:
            return False, "缺少 psutil，无法终止进程"
        return True, "终止越界进程可用（会改变程序行为，默认不启用）"

    def apply(self, target_ip: str, context: dict[str, Any] | None = None) -> EnforceResult:
        context = context or {}
        pid = context.get("pid")
        process = str(context.get("process") or "")
        try:
            pid_int = int(pid) if pid is not None else 0
        except (TypeError, ValueError):
            pid_int = 0
        if pid_int <= 0:
            return EnforceResult(
                ok=False, action=self.action,
                detail="无法确定越界进程 PID（需要管理员权限才能读取其它用户的连接）",
                targets=[target_ip] if target_ip else [],
            )
        try:
            import psutil

            handle = psutil.Process(pid_int)
            name = handle.name()
            handle.terminate()
            try:
                handle.wait(timeout=3.0)
            except psutil.TimeoutExpired:
                handle.kill()
        except Exception as exc:
            return EnforceResult(
                ok=False, action=self.action,
                detail=f"终止进程失败：{exc}",
                targets=[target_ip] if target_ip else [],
            )
        with self._lock:
            self._terminated[pid_int] = name or process
        return EnforceResult(
            ok=True, action=self.action,
            detail=f"已终止越界进程 {name or process}（PID {pid_int}）",
            targets=[target_ip] if target_ip else [],
        )

    def rollback(self) -> EnforceResult:
        # 进程被终止后无法"恢复"，回滚仅清空记录。
        with self._lock:
            count = len(self._terminated)
            self._terminated.clear()
        return EnforceResult(
            ok=True, action=self.action,
            detail=f"已清空 {count} 条进程终止记录（进程无法恢复，请手动重启应用）",
        )

    def applied_targets(self) -> list[str]:
        with self._lock:
            return [f"{name} (PID {pid})" for pid, name in sorted(self._terminated.items())]


class CompositeEnforcer(Enforcer):
    """按动作分发到具体后端，并汇总可用性。"""

    def __init__(self, backends: dict[str, Enforcer] | None = None) -> None:
        super().__init__()
        self._backends: dict[str, Enforcer] = backends or {
            "alert": NullEnforcer(),
            "firewall": FirewallEnforcer(),
            "process": ProcessEnforcer(),
        }

    def backend(self, action: str) -> Enforcer:
        return self._backends.get(action, self._backends["alert"])

    def apply(self, target_ip: str, context: dict[str, Any] | None = None) -> EnforceResult:
        action = str((context or {}).get("action") or "alert")
        return self.backend(action).apply(target_ip, context)

    def rollback(self) -> EnforceResult:
        details: list[str] = []
        ok = True
        for backend in self._backends.values():
            try:
                result = backend.rollback()
            except Exception as exc:
                ok = False
                details.append(f"{backend.action}: {exc}")
                continue
            if not result.ok:
                ok = False
            details.append(result.detail)
        return EnforceResult(
            ok=ok,
            action="rollback",
            detail="；".join(item for item in details if item),
        )

    def applied_targets(self) -> list[str]:
        targets: list[str] = []
        for backend in self._backends.values():
            try:
                targets.extend(backend.applied_targets())
            except Exception:
                continue
        return sorted(set(targets))

    def availability(self) -> dict[str, dict[str, Any]]:
        """各后端的可用性，供界面展示。"""
        result: dict[str, dict[str, Any]] = {}
        for name, backend in self._backends.items():
            try:
                ok, note = backend.available()
            except Exception as exc:
                ok, note = False, str(exc)
            result[name] = {
                "available": bool(ok),
                "note": note,
                "action": getattr(backend, "action", name),
            }
        return result

    def cleanup_stale(self) -> list[str]:
        """启动时清理各后端残留状态，返回提示信息列表。"""
        notes: list[str] = []
        for backend in self._backends.values():
            cleanup = getattr(backend, "cleanup_stale", None)
            if not callable(cleanup):
                continue
            try:
                result = cleanup()
            except Exception:
                continue
            if result is not None and getattr(result, "detail", ""):
                notes.append(result.detail)
        return notes


def build_enforcer() -> CompositeEnforcer:
    return CompositeEnforcer()


class EnforcementQueue:
    """后台执行截断动作。

    抓包回调线程只负责投递任务，绝不等待 ``netsh`` 或进程终止完成，
    否则一次阻断会把整条抓包管线卡住几百毫秒。
    """

    def __init__(self, enforcer: CompositeEnforcer, maxsize: int = 256) -> None:
        self._enforcer = enforcer
        self._maxsize = max(1, int(maxsize))
        self._queue: list[tuple[str, dict[str, Any]]] = []
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = False
        self._thread: threading.Thread | None = None
        self.completed = 0
        self.failed = 0
        self.dropped = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop = False
        self._thread = threading.Thread(
            target=self._run, name="guard-enforcer", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        self._wake.set()

    def submit(self, target_ip: str, context: dict[str, Any] | None = None) -> bool:
        """投递一次截断任务；队列已满时丢弃并计数，不阻塞调用方。"""
        with self._lock:
            if len(self._queue) >= self._maxsize:
                self.dropped += 1
                return False
            self._queue.append((target_ip, dict(context or {})))
        self._wake.set()
        return True

    def pending(self) -> int:
        with self._lock:
            return len(self._queue)

    def _run(self) -> None:
        while not self._stop:
            self._wake.wait(timeout=0.5)
            self._wake.clear()
            while True:
                with self._lock:
                    if not self._queue:
                        break
                    target_ip, context = self._queue.pop(0)
                result: EnforceResult | None = None
                try:
                    result = self._enforcer.apply(target_ip, context)
                except Exception:
                    self.failed += 1
                else:
                    if result.ok:
                        self.completed += 1
                    else:
                        self.failed += 1
                # 把真实执行结果回传给调用方（事件记录据此标注"已截断"）
                callback = context.get("on_done")
                if callable(callback):
                    try:
                        callback(result)
                    except Exception:
                        pass

    def stats(self) -> dict[str, int]:
        return {
            "completed": self.completed,
            "failed": self.failed,
            "dropped": self.dropped,
            "pending": self.pending(),
        }
