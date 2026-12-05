"""环境操作：列出解释器与已有 venv、新建虚拟环境。

只做「用户按下按钮后」的动作，诊断仍然留在 checks.py 里。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import checks

CREATE_NO_WINDOW = 0x08000000
_CACHE: dict[str, tuple[float, list[dict]]] = {}


def interpreters(force: bool = False) -> list[dict]:
    """所有能用的 python.exe，带版本。结果缓存 60 秒，避免每次点开都重新探测。"""
    cached = _CACHE.get("py")
    if cached and not force and time.time() - cached[0] < 60:
        return cached[1]

    candidates: list[str] = []
    for name in ("python.exe", "python3.exe"):
        candidates.extend(checks.which_all(name))
    code, text = checks.run(["py", "-0p"], timeout=6)
    if code == 0:
        import re

        for line in text.splitlines():
            m = re.search(r"([A-Za-z]:\\.*python\.exe)", line)
            if m:
                candidates.append(m.group(1))

    seen, rows = set(), []
    for path in candidates:
        key = os.path.normcase(os.path.dirname(os.path.realpath(path)))
        if key in seen or not os.path.isfile(path):
            continue
        seen.add(key)
        stub = checks.is_store_stub(path)
        version = ""
        if not stub:
            code, text = checks.run(
                [path, "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"], timeout=8
            )
            if code == 0:
                version = text.splitlines()[0].strip()
        rows.append({
            "path": path,
            "version": version or ("商店占位符" if stub else "无法运行"),
            "usable": bool(version),
            "stub": stub,
            "source": "PATH" if path.lower() in [c.lower() for c in candidates[:2]] else "py 启动器",
        })

    rows.sort(key=lambda r: (not r["usable"], r["stub"]))
    _CACHE["py"] = (time.time(), rows)
    return rows


def list_venvs(roots: list[str]) -> list[dict]:
    """已有虚拟环境，给「参考着建一个新的」用。"""
    rows = []
    for venv in checks._venv_dirs(roots, max_depth=4, budget_seconds=12):
        cfg = checks._read_cfg(venv / "pyvenv.cfg")
        py = venv / "Scripts" / "python.exe"
        version = cfg.get("version", "") or cfg.get("version_info", "")
        packages = 0
        site = venv / "Lib" / "site-packages"
        if site.is_dir():
            try:
                packages = sum(1 for p in site.iterdir() if p.is_dir() and not p.name.startswith("_"))
            except OSError:
                packages = 0
        rows.append({
            "path": str(venv),
            "parent": str(venv.parent),
            "name": venv.name,
            "version": version,
            "baseHome": cfg.get("home", ""),
            "basePython": str(Path(cfg.get("home", "")) / "python.exe") if cfg.get("home") else "",
            "packages": packages,
            "healthy": py.is_file(),
        })
    rows.sort(key=lambda r: r["path"])
    return rows


def create_venv(parent: str, name: str, python: str, system_site: bool,
                requirements: str, on_log=None) -> dict:
    """在 parent/name 建一个虚拟环境。返回 {ok, target, log, error}。"""
    logs: list[str] = []

    def log(text: str) -> None:
        logs.append(text)
        if on_log:
            on_log(text)

    parent_path = Path(parent).expanduser()
    if not parent_path.is_dir():
        return {"ok": False, "error": f"目录不存在：{parent}", "log": "\n".join(logs)}

    target = parent_path / (name or ".venv")
    if target.exists():
        return {"ok": False, "error": f"目标已存在：{target}", "log": "\n".join(logs)}

    exe = python or sys.executable
    if not Path(exe).is_file():
        return {"ok": False, "error": f"解释器不存在：{exe}", "log": "\n".join(logs)}

    args = [exe, "-m", "venv", str(target)]
    if system_site:
        args.append("--system-site-packages")

    log(f"$ {' '.join(args)}")
    started = time.time()
    try:
        done = subprocess.run(args, capture_output=True, timeout=240,
                              creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "创建超时（240 秒）", "log": "\n".join(logs)}
    except OSError as exc:
        return {"ok": False, "error": f"启动失败：{exc}", "log": "\n".join(logs)}

    out = ((done.stdout or b"") + (done.stderr or b"")).decode("utf-8", "replace").strip()
    if out:
        log(out)
    if done.returncode != 0:
        return {"ok": False, "error": f"venv 返回码 {done.returncode}", "log": "\n".join(logs)}

    venv_py = target / "Scripts" / "python.exe"
    if not venv_py.is_file():
        return {"ok": False, "error": "创建后没有找到 python.exe", "log": "\n".join(logs)}
    log(f"已创建：{target}（{time.time() - started:.1f}s）")

    if requirements:
        req = Path(requirements).expanduser()
        if not req.is_file():
            log(f"跳过依赖安装：找不到 {req}")
        else:
            log(f"$ {venv_py} -m pip install -r {req}")
            try:
                done = subprocess.run(
                    [str(venv_py), "-m", "pip", "install", "-r", str(req), "--disable-pip-version-check"],
                    capture_output=True, timeout=900,
                    creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
                )
                text = ((done.stdout or b"") + (done.stderr or b"")).decode("utf-8", "replace")
                log(text.strip()[-2000:] or "（pip 无输出）")
                if done.returncode != 0:
                    log(f"依赖安装失败，返回码 {done.returncode}，环境本身是可用的")
            except subprocess.TimeoutExpired:
                log("依赖安装超时（900 秒），可以稍后手动执行")
            except OSError as exc:
                log(f"依赖安装启动失败：{exc}")

    return {"ok": True, "target": str(target), "log": "\n".join(logs), "error": ""}
