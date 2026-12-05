"""体检项：找出「环境悄悄漂移」的地方。

只诊断、不修改——唯一输出是「哪里不对 + 该敲哪条命令」。
每项都包在 try 里，单个检查炸了不影响整份报告。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import mirrors

IS_WINDOWS = sys.platform.startswith("win")
SELF = Path(__file__).resolve().parents[1]
CREATE_NO_WINDOW = 0x08000000

def _detect_project_root() -> str | None:
    """如果本工具装在 SomeTools 里，就默认去它的上一层找项目。"""
    parents = SELF.parents
    if len(parents) >= 3 and (parents[1] / "console.py").is_file():
        return str(parents[2])
    return None


def default_roots() -> list[str]:
    roots = []
    guessed = _detect_project_root()
    if guessed and os.path.isdir(guessed):
        roots.append(guessed)
    home = os.environ.get("USERPROFILE") or str(Path.home())
    if os.path.isdir(home) and home not in roots:
        roots.append(home)
    return roots


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------
def run(cmd: list[str], timeout: float = 8) -> tuple[int, str]:
    try:
        done = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
        )
        out = (done.stdout or b"").decode("utf-8", "replace") + (done.stderr or b"").decode("utf-8", "replace")
        return done.returncode, out.strip()
    except Exception as exc:
        return -1, str(exc)


def which_all(name: str) -> list[str]:
    """不调 where，自己扫 PATH，快且能保留顺序。"""
    found = []
    exts = [""] + [e.lower() for e in (os.environ.get("PATHEXT") or ".EXE;.CMD;.BAT").split(";") if e]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not folder or not os.path.isdir(folder):
            continue
        for ext in exts:
            candidate = os.path.join(folder, name + ext)
            if os.path.isfile(candidate):
                real = os.path.normcase(os.path.abspath(candidate))
                if real not in [os.path.normcase(p) for p in found]:
                    found.append(os.path.abspath(candidate))
                break
    return found


def is_store_stub(path: str) -> bool:
    lowered = path.lower()
    return "\\windowsapps\\" in lowered or "/windowsapps/" in lowered


def item(severity: str, title: str, detail: str = "", evidence=None, fix: str = "") -> dict:
    return {
        "severity": severity,
        "title": title,
        "detail": detail,
        "evidence": [e for e in (evidence or []) if e],
        "fix": fix,
    }


# --------------------------------------------------------------------------
# 1. Python 解释器
# --------------------------------------------------------------------------
def check_python() -> list[dict]:
    out: list[dict] = []
    candidates: list[str] = []
    for name in ("python.exe", "python3.exe"):
        candidates.extend(which_all(name))

    # py launcher 的注册视图（-0p 列出所有已安装版本）
    code, text = run(["py", "-0p"], timeout=6)
    if code == 0:
        for line in text.splitlines():
            m = re.search(r"([A-Za-z]:\\.*python\.exe)", line)
            if m and m.group(1) not in candidates:
                candidates.append(m.group(1))

    unique = []
    seen = set()
    for path in candidates:
        # 同一目录下的 python.exe / python3.exe 是同一份安装，只留一个
        key = os.path.normcase(os.path.dirname(os.path.realpath(path)))
        if key in seen or not os.path.isfile(path):
            continue
        seen.add(key)
        unique.append(path)

    def probe(path: str):
        if is_store_stub(path):
            return (path, "占位符", "微软商店的 python.exe 占位符，运行它只会弹商店")
        code, text = run([path, "-c", "import platform,sys;print(platform.python_version());print(sys.executable)"], timeout=8)
        if code == 0 and text:
            return (path, text.splitlines()[0].strip(), "")
        return (path, "无法运行", text.splitlines()[0][:120] if text else "")

    rows = []
    if unique:
        with ThreadPoolExecutor(max_workers=min(6, len(unique))) as pool:
            rows = list(pool.map(probe, unique))

    real = [r for r in rows if r[1] not in ("占位符", "无法运行")]
    if not real:
        out.append(item("error", "没找到可用的 Python 解释器",
                        "PATH 里没有能正常运行的 python.exe。",
                        [f"{p}  →  {v}" for p, v, _ in rows] or ["PATH 中没有 python"],
                        "到 python.org 安装，或检查 PATH"))
    else:
        first = os.path.normcase(os.path.abspath(real[0][0]))
        evidence = []
        for idx, (path, version, note) in enumerate(rows):
            mark = "← PATH 里第一个" if os.path.normcase(os.path.abspath(path)) == first else ""
            evidence.append(f"{version:<10} {path} {note} {mark}".strip())
        if len(real) > 1:
            out.append(item("warn", f"PATH 里有 {len(real)} 个可用的 Python",
                            "多个版本并存本身没问题，但「哪个生效」由 PATH 顺序决定，"
                            "装包时容易装到不是你以为的那个。",
                            evidence,
                            "where python   # 确认实际生效的是哪个"))
        else:
            out.append(item("ok", f"Python {real[0][1]}（唯一）", "", evidence))

        stubs = [p for p, v, _ in rows if v == "占位符"]
        if stubs:
            out.append(item("warn", "存在微软商店的 Python 占位符",
                            "这类 python.exe 不是真解释器，被调用时会弹 Microsoft Store，"
                            "在脚本里表现为「什么都没干」。",
                            stubs,
                            "设置 → 应用 → 高级应用设置 → 应用执行别名 → 关掉 python.exe / python3.exe"))

    # 关键环境变量
    for var in ("PYTHONHOME", "PYTHONPATH"):
        value = os.environ.get(var)
        if not value:
            continue
        missing = [p for p in value.split(os.pathsep) if p and not os.path.exists(p)]
        if missing:
            out.append(item("warn", f"{var} 指向了不存在的目录",
                            "这两个变量会强行改变解释器的搜索路径，是「明明装了却 import 不到」的常见原因。",
                            [f"{var}={value}"] + missing[:3],
                            f'setx {var} ""'))
        else:
            out.append(item("info", f"{var} 被显式设置（路径都存在）",
                            "会改变解释器的模块搜索顺序。如果一切正常就不用管它。",
                            [f"{var}={value}"]))
    return out


# --------------------------------------------------------------------------
# 2. 虚拟环境
# --------------------------------------------------------------------------
def _venv_dirs(roots: list[str], max_depth: int = 4, budget_seconds: float = 20) -> list[Path]:
    found: list[Path] = []
    if max_depth <= 0:
        return found
    deadline = time.time() + budget_seconds
    seen = set()
    for root in roots:
        root = os.path.abspath(SELF / Path(root).expanduser())
        if not os.path.isdir(root):
            continue
        for base, dirs, _files in os.walk(root):
            if time.time() > deadline:
                return found
            depth = base[len(root):].count(os.sep)
            if depth >= max_depth:
                dirs[:] = []
            dirs[:] = [d for d in dirs if d not in ("node_modules", "__pycache__", ".git", "dist", "bin", "obj")]
            for name in list(dirs):
                if name in (".venv", "venv", "env") and (Path(base) / name / "pyvenv.cfg").is_file():
                    p = (Path(base) / name).resolve()
                    if str(p).lower() not in seen:
                        seen.add(str(p).lower())
                        found.append(p)
                    dirs.remove(name)
    return found


def _read_cfg(path: Path) -> dict:
    cfg = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                cfg[key.strip()] = value.strip()
    except OSError:
        pass
    return cfg


def _shim_target(exe: Path) -> str | None:
    """pip.exe 这类启动器会把解释器绝对路径塞进文件尾部的 #! 行，要整个读。"""
    try:
        raw = exe.open("rb").read(8 * 1024 * 1024)
    except OSError:
        return None
    m = re.search(rb"#!([A-Za-z]:\\[^\r\n]{2,240}?python\.exe)", raw)
    if m:
        return m.group(1).decode("mbcs", "replace")
    m = re.search(rb"[A-Za-z]:\\[^\x00\r\n]{2,220}?python\.exe", raw)
    return m.group(0).decode("mbcs", "replace") if m else None


def check_venvs(roots: list[str], max_depth: int = 4, budget_seconds: float = 20) -> list[dict]:
    out: list[dict] = []
    if max_depth <= 0:
        return [item("info", "按配置没有扫描虚拟环境",
                     "venvScanDepth = 0。需要的话在「配置」面板里调大。")]
    venvs = _venv_dirs(roots, max_depth=max_depth, budget_seconds=budget_seconds)
    if not venvs:
        return [item("info", "没有找到虚拟环境",
                     "在默认目录里没扫到 .venv / venv。可以在上方添加项目目录再体检一次。")]

    healthy = 0
    for venv in venvs:
        cfg = _read_cfg(venv / "pyvenv.cfg")
        problems: list[dict] = []

        # 基座解释器
        home = cfg.get("home", "")
        home_py = os.path.join(home, "python.exe") if home else ""
        if home and not os.path.isfile(home_py):
            problems.append(item("error", "基座解释器不见了",
                                 f"pyvenv.cfg 里的 home 指向 {home}，但那里已经没有 python.exe。"
                                 "常见于卸载/升级了 Python，或把 venv 拷到了别的机器。",
                                 [f"home = {home}"],
                                 f'rmdir /s /q "{venv}" && 重新创建虚拟环境'))

        # 自己的解释器
        venv_py = venv / "Scripts" / "python.exe"
        if not venv_py.is_file():
            problems.append(item("error", "venv 里没有 python.exe",
                                 "目录结构不完整，这个环境启动不了。",
                                 [str(venv_py)]))

        # 配置里引用的旧路径（搬家的痕迹）
        command = cfg.get("command", "")
        if command:
            stale = []
            for m in re.finditer(r"[A-Za-z]:\\[^\"'\s]+", command):
                raw = m.group(0)
                if raw.lower().endswith(("python.exe", "pythonw.exe")):
                    continue
                if not os.path.exists(raw):
                    stale.append(raw)
            if stale:
                problems.append(item("warn", "配置里记着已经不存在的路径",
                                     "pyvenv.cfg 的 command 行记录了当初创建环境时的路径。"
                                     "这些路径现在不存在，通常说明 venv 被移动过——"
                                     "venv 本身能跑，但 pip 之类写死路径的启动器可能会失效。",
                                     stale,
                                     "python -m pip --version   # 用模块方式验证 pip 是否还能用"))

        # pip.exe 启动器里的路径
        pip_exe = venv / "Scripts" / "pip.exe"
        if pip_exe.is_file():
            target = _shim_target(pip_exe)
            if target and not os.path.exists(target):
                problems.append(item("warn", "pip.exe 里写死的路径已失效",
                                     "这个启动器把 python.exe 的旧位置编译进了二进制，"
                                     "直接敲 pip 会报错，但 python -m pip 是好的。",
                                     [f"pip.exe → {target}"],
                                     f'"{venv_py}" -m pip --version'))
        else:
            problems.append(item("info", "没有 pip.exe", "只能通过 python -m pip 使用。", [str(venv)]))

        # .pth 指向
        site = venv / "Lib" / "site-packages"
        if site.is_dir():
            dead = []
            for pth in site.glob("*.pth"):
                try:
                    for line in pth.read_text(encoding="utf-8", errors="replace").splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or line.startswith("import"):
                            continue
                        if re.match(r"^[A-Za-z]:\\", line) and not os.path.exists(line):
                            dead.append(f"{pth.name} → {line}")
                except OSError:
                    continue
            if dead:
                problems.append(item("warn", ".pth 指向的目录不存在",
                                     "site-packages 里有些路径挂载指向了不存在的目录，"
                                     "通常是环境被移动后留下的残迹。",
                                     dead[:4]))

        # 版本一致性
        declared = cfg.get("version", "") or cfg.get("version_info", "")
        actual = ""
        if venv_py.is_file():
            code, text = run([str(venv_py), "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"], timeout=8)
            if code == 0:
                actual = text.splitlines()[0].strip() if text else ""
        if declared and actual and not actual.startswith(declared):
            problems.append(item("warn", "声明版本与实际版本不一致",
                                 f"pyvenv.cfg 写的是 {declared}，实际跑起来是 {actual}。",
                                 [f"version = {declared}", f"实际 = {actual}"]))

        label = f"{venv.parent.name}\\{venv.name}"
        for problem in problems:
            problem["title"] = f"{label} · {problem['title']}"
            problem["evidence"] = [str(venv)] + problem["evidence"]
            out.append(problem)
        if not problems:
            healthy += 1

    if healthy:
        out.insert(0, item("ok", f"{healthy} 个虚拟环境状态正常",
                           f"共发现 {len(venvs)} 个 venv。"))
    return out


# --------------------------------------------------------------------------
# 3. Node
# --------------------------------------------------------------------------
def check_node() -> list[dict]:
    out: list[dict] = []
    nodes = which_all("node.exe")
    if not nodes:
        return [item("info", "没装 Node.js", "没在 PATH 里找到 node.exe。")]

    rows = []
    for path in nodes:
        code, text = run([path, "--version"], timeout=6)
        rows.append(f"{text.splitlines()[0].strip() if code == 0 and text else '无法运行':<10} {path}")

    if len(nodes) > 1:
        out.append(item("warn", f"PATH 里有 {len(nodes)} 个 node",
                        "npm 全局包装到哪个 node 的目录下，取决于 PATH 顺序。", rows,
                        "where node"))
    else:
        out.append(item("ok", f"Node {rows[0].split()[0] if rows else ''}", "", rows))

    npm = which_all("npm.cmd") or which_all("npm")
    if npm:
        code, text = run(["npm.cmd" if npm[0].lower().endswith(".cmd") else npm[0], "config", "get", "registry"], timeout=12)
        if code == 0 and text:
            registry = text.strip().splitlines()[-1]
            if registry.rstrip("/") == "https://registry.npmjs.org":
                out.append(item("ok", "npm registry 是官方源", "", [registry]))
            else:
                out.append(item("info", f"npm registry 指向 {registry}",
                                "如果不是你主动设的，装包慢或 404 多半和它有关。",
                                [registry], "npm config set registry https://registry.npmjs.org"))
    return out


# --------------------------------------------------------------------------
# 4. 代理与网络
# --------------------------------------------------------------------------
def _proxy_from_registry() -> tuple[bool, str]:
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except FileNotFoundError:
                server = ""
            return bool(enabled), str(server)
    except Exception:
        return False, ""


def check_network() -> list[dict]:
    out: list[dict] = []
    env_proxy = {k: os.environ[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") if os.environ.get(k)}
    enabled, server = _proxy_from_registry()

    if not env_proxy and not enabled:
        out.append(item("ok", "没有配置代理", "env 与系统代理都是空的。"))
        return out

    evidence = [f"{k} = {v}" for k, v in env_proxy.items()]
    if enabled:
        evidence.append(f"系统代理（WinINET）= {server}")

    targets: dict[int, set[str]] = {}
    for name, value in list(env_proxy.items()) + ([("系统代理", server)] if server else []):
        for m in re.finditer(r"(?:127\.0\.0\.1|localhost):(\d{2,5})", value):
            targets.setdefault(int(m.group(1)), set()).add(name)

    if targets:
        dead = {p: src for p, src in targets.items() if not _port_open(p)}
        if dead:
            lines = [f"端口 {p} ← {'、'.join(sorted(src))}" for p, src in dead.items()]
            out.append(item("error", f"代理端口没在监听：{', '.join(map(str, dead))}",
                            "配置指向一个已经关掉的本地端口，走代理的请求会全部失败，"
                            "表现为「网明明是通的但就是连不上」。",
                            lines + evidence,
                            "启动代理软件；或清掉失效的那一处配置"))
        else:
            out.append(item("ok", f"代理端口正常：{', '.join(map(str, sorted(targets)))}", "", evidence))
    else:
        out.append(item("info", "配置了代理（非本地端口）", "", evidence))

    if env_proxy and enabled and server:
        env_host = env_proxy.get("HTTPS_PROXY") or env_proxy.get("HTTP_PROXY") or ""
        if env_host and env_host.replace("http://", "").strip("/") != server.strip("/"):
            out.append(item("warn", "环境变量与系统代理指向不同地址",
                            "两套代理设置会按程序不同各走一套，排查网络问题时极易误判。",
                            [f"env  = {env_host}", f"系统 = {server}"]))
    return out


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# 5. Git
# --------------------------------------------------------------------------
def check_git() -> list[dict]:
    out: list[dict] = []
    git = shutil.which("git")
    if not git:
        return [item("info", "没装 Git", "PATH 里没有 git.exe。")]

    code, text = run([git, "--version"], timeout=6)
    out.append(item("ok", text.splitlines()[0] if code == 0 and text else "git 已安装", "", [git]))

    for key, label in (("user.name", "user.name"), ("user.email", "user.email")):
        code, text = run([git, "config", "--global", key], timeout=6)
        if code != 0 or not text.strip():
            out.append(item("warn", f"Git 没配 {label}",
                            "没配的话，commit 会报错或用机器名占位。",
                            [], f'git config --global {key} "你的名字"' if key == "user.name"
                            else 'git config --global user.email "you@example.com"'))
        else:
            out.append(item("ok", f"git {key} = {text.strip()}", ""))

    code, text = run([git, "config", "--global", "core.autocrlf"], timeout=6)
    if code == 0 and text.strip() and text.strip().lower() not in ("false", "input"):
        out.append(item("info", f"core.autocrlf = {text.strip()}",
                        "在 Windows 上开着 autocrlf 时，换行符会在提交时被改写，"
                        "跨平台协作容易出「整文件都变了」的 diff。"))

    for root in ("C:\\", os.environ.get("USERPROFILE", "")):
        pass
    return out


# --------------------------------------------------------------------------
# 6. PATH
# --------------------------------------------------------------------------
def check_path() -> list[dict]:
    out: list[dict] = []
    raw = os.environ.get("PATH", "")
    parts = [p.strip('"') for p in raw.split(os.pathsep) if p.strip()]
    missing, seen, dupes = [], {}, []
    for p in parts:
        key = os.path.normcase(os.path.abspath(p)) if p else ""
        if not os.path.isdir(p):
            missing.append(p)
            continue
        if key in seen:
            dupes.append(p)
        else:
            seen[key] = True

    if missing:
        out.append(item("warn", f"PATH 里有 {len(missing)} 个不存在的目录",
                        "不影响使用，但会拖慢每条命令的查找，也常是「卸载后没清干净」的痕迹。",
                        missing[:6]))
    if dupes:
        out.append(item("warn", f"PATH 里有 {len(dupes)} 个重复项",
                        "重复本身不致命，但会让 PATH 越来越长。",
                        dupes[:6]))
    if len(raw) > 1800:
        out.append(item("warn", f"PATH 长度 {len(raw)} 字符",
                        "接近旧的 2048 字符限制，某些老工具会截断 PATH。",
                        [f"{len(raw)} 字符"]))
    if not missing and not dupes and len(raw) <= 1800:
        out.append(item("ok", f"PATH 结构正常（{len(parts)} 项）", ""))
    return out


# --------------------------------------------------------------------------
# 7. 系统级设置
# --------------------------------------------------------------------------
def check_system() -> list[dict]:
    out: list[dict] = []
    if IS_WINDOWS:
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
                value, _ = winreg.QueryValueEx(key, "LongPathsEnabled")
                if int(value) == 1:
                    out.append(item("ok", "已启用长路径支持", ""))
                else:
                    out.append(item("warn", "未启用长路径支持（260 字符上限）",
                                    "node_modules、Python 站点包这类深层目录很容易超过 260 字符，"
                                    "表现为「路径太长」「文件找不到」。",
                                    ["LongPathsEnabled = 0"],
                                    r'reg add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f'))
        except Exception:
            pass

        code, text = run(["py", "--version"], timeout=6)
        if code == 0:
            out.append(item("ok", f"py 启动器可用（{text.splitlines()[0].strip() if text else ''}）",
                            "", [], "py -0p   # 列出所有已安装版本"))
        else:
            out.append(item("info", "没有 py 启动器", "只能用完整路径或 PATH 里的 python。"))

        code, text = run(["powershell", "-NoProfile", "-Command", "Get-ExecutionPolicy"], timeout=10)
        policy = text.strip().splitlines()[-1] if code == 0 and text else ""
        if policy.lower() in ("restricted", "allsigned"):
            out.append(item("warn", f"PowerShell 执行策略是 {policy}",
                            "脚本类安装器（pip 的 get-pip.ps1、各种 .ps1 一键脚本）会被直接拦下。",
                            [policy],
                            "Set-ExecutionPolicy -Scope CurrentUser RemoteSigned"))
        elif policy:
            out.append(item("ok", f"PowerShell 执行策略 {policy}", ""))
    return out


# --------------------------------------------------------------------------
# 8. 软件源
# --------------------------------------------------------------------------
def check_mirrors() -> list[dict]:
    out: list[dict] = []
    data = mirrors.current()
    for kind, label in (("pip", "pip"), ("npm", "npm")):
        info = data[kind]
        evidence = [f"{info['effective']}"]

        if info["conflicts"]:
            detail = (f"有多处配置同时存在，实际生效的是「{info['source']}」。"
                      f"另外 {len(info['conflicts'])} 处配置的值不一样，但没生效——"
                      "这正是「明明换了源却还是慢」最常见的原因。")
            for c in info["conflicts"]:
                evidence.append(f"未生效：{c['layer']}（{c['path']}）= {c['value']}")
            severity = "warn"
        else:
            detail = f"来自{info['source']}，只有这一处配置，不存在覆盖关系。"
            severity = "ok"

        if info["extra"]:
            detail += f" 另外启用了额外源：{info['extra']}（会和主源一起查）。"
            evidence.append(f"extra-index-url = {info['extra']}")

        # 这个生效源测过没有？测通了吗？——「先测后用」，报告里得说清楚
        state = info.get("test") or {}
        record = state.get("record") or {}
        if not state.get("tested"):
            detail += " 这个源还没测过——在「软件源」面板点「测试」确认它能不能用。"
        elif not record.get("ok"):
            detail += f" 上次测试没通过：{record.get('error') or '原因不明'}。"
            evidence.append(f"测试失败：{record.get('error')}")
            severity = "warn"
        elif not state.get("fresh"):
            detail += f" 上次测试通过，但已经过期了（{int(state.get('age', 0) // 60)} 分钟前测的），建议重测。"
            evidence.append(f"测试通过（{record.get('ms')} ms），但已过期")
        else:
            when = _ago(state.get("age") or 0)
            detail += f" 上次测试通过（{record.get('ms')} ms，{when}测的）。"
            evidence.append(f"测试通过：{record.get('ms')} ms（{when}）")

        out.append(item(severity, f"{label} 源：{info['label']}", detail, evidence))
    return out


def _ago(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} 秒前"
    if seconds < 3600:
        return f"{seconds // 60} 分钟前"
    return f"{seconds // 3600} 小时前"


# --------------------------------------------------------------------------
# 汇总
# --------------------------------------------------------------------------
GROUPS = [
    ("python", "Python 解释器", check_python),
    ("venv", "虚拟环境", None),          # 需要 roots，单独处理
    ("mirror", "软件源与镜像", check_mirrors),
    ("node", "Node 生态", check_node),
    ("network", "代理与网络", check_network),
    ("git", "Git 配置", check_git),
    ("path", "PATH 与环境变量", check_path),
    ("system", "系统级设置", check_system),
]

SEVERITY_ORDER = {"error": 0, "warn": 1, "info": 2, "ok": 3}


def group_list() -> list[tuple[str, str]]:
    """分组 id 与名字——配置模板要靠它来预览「会查什么」。"""
    return [(gid, name) for gid, name, _fn in GROUPS]


def select_groups(groups: list[str] | None) -> list[tuple[str, str, object]]:
    """按配置挑要跑哪几组。空 = 全跑；写错的 id 直接丢掉。"""
    if not groups:
        return list(GROUPS)
    wanted = {str(g) for g in groups}
    return [entry for entry in GROUPS if entry[0] in wanted]


def _safe(fn, roots=None):
    try:
        return fn() if roots is None else fn(roots)
    except Exception as exc:
        return [item("error", "这项检查本身出错了", str(exc))]


def build_report(roots: list[str] | None = None, groups: list[str] | None = None,
                 venv_depth: int | None = None, venv_budget: int | None = None) -> dict:
    roots = roots or default_roots()
    started = time.time()
    depth = 4 if venv_depth is None else max(0, int(venv_depth))
    budget = 20 if venv_budget is None else max(0, int(venv_budget))

    # 各组互不依赖，并行跑：串行要 3 秒多，并行能压到最长那组的时间
    jobs = []
    for gid, name, fn in select_groups(groups):
        if gid == "venv":
            jobs.append((gid, name, lambda: _safe(lambda: check_venvs(roots, depth, budget))))
        else:
            jobs.append((gid, name, lambda fn=fn: _safe(fn)))

    results: dict[str, list[dict]] = {}
    if jobs:
        with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
            futures = {pool.submit(fn): gid for gid, _name, fn in jobs}
            for future, gid in futures.items():
                results[gid] = future.result()

    groups_out = []
    for gid, name, _fn in select_groups(groups):
        items = sorted(results.get(gid) or [], key=lambda it: SEVERITY_ORDER.get(it["severity"], 9))
        groups_out.append({"id": gid, "name": name, "items": items})

    counts = {"error": 0, "warn": 0, "ok": 0, "info": 0}
    for group in groups_out:
        for it in group["items"]:
            counts[it["severity"]] = counts.get(it["severity"], 0) + 1

    return {
        "groups": groups_out,
        "summary": counts,
        "roots": roots,
        "duration": round(time.time() - started, 1),
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": {
            "hostname": socket.gethostname(),
            "platform": f"{sys.platform} {sys.version.split()[0]}",
        },
    }
