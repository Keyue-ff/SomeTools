#!/usr/bin/env python
"""把本地流量分析注册成 MCP 服务端。

默认目标：**MiniMax Code / WorkBuddy 系列**（运行时数据目录下的 mcp.json）。
其它宿主（Claude Code、Codex CLI）默认不碰，需要时用 --agents 显式指定。

服务端本身与宿主无关（MCP stdio + JSON-RPC 2.0），任何实现了 MCP 的
客户端都能直接接上，这里只是把配置文件写进对应宿主。

用法：
    python tools/install_mcp.py                 # 自动探测并安装到 MiniMax Code / WorkBuddy
    python tools/install_mcp.py --list          # 只看当前注册情况
    python tools/install_mcp.py --uninstall
    python tools/install_mcp.py --agents codex  # 需要时手动指定其它宿主
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SERVER_NAME = "local-traffic"
DESCRIPTION = "本地流量分析：抓包、流量分类、代理合规检测与出口截断（本地 MCP 服务端，纯标准库实现）"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PYTHON = PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"


# ---------------------------------------------------------------------------
# 路径
# ---------------------------------------------------------------------------

def project_python() -> str:
    if DEFAULT_PYTHON.exists():
        return str(DEFAULT_PYTHON)
    return sys.executable


def server_args() -> list[str]:
    return ["-m", "traffic_analyzer", "--mcp"]


def server_env() -> dict[str, str]:
    return {
        "PYTHONPATH": str(PROJECT_ROOT),
        "PYTHONIOENCODING": "utf-8",
    }


def candidate_data_dirs() -> dict[str, list[Path]]:
    """各宿主可能使用的 MCP 配置目录。"""
    home = Path.home()
    result: dict[str, list[Path]] = {
        "minimax": [],
        "codebuddy": [],
        "workbuddy": [],
    }
    env = os.environ
    # MiniMax Code / WorkBuddy 系列：运行时数据目录
    for key in ("MINIMAX_HOME", "MINIMAX_DATA_DIR", "WORKBUDDY_HOME"):
        value = env.get(key)
        if value:
            result["minimax"].append(Path(value))
    project_drive = Path(PROJECT_ROOT.anchor)
    result["minimax"].append(project_drive / "MinimaxUse" / ".minimax")
    result["minimax"].append(home / ".minimax")
    result["codebuddy"].append(home / ".codebuddy")
    result["codebuddy"].append(home / ".workbuddy")
    result["workbuddy"].append(home / ".workbuddy")
    return result


def find_config_file(agent: str) -> Path | None:
    """找到该宿主真正使用的 MCP 配置文件。"""
    if agent == "claude":
        # Claude Code 的用户级 MCP 配置在 ~/.claude.json
        path = Path.home() / ".claude.json"
        return path if path.exists() else None
    if agent == "codex":
        path = Path.home() / ".codex" / "config.toml"
        return path if path.exists() else None
    for base in candidate_data_dirs().get(agent, []):
        path = base / "mcp.json"
        if path.exists():
            return path
    return None


# ---------------------------------------------------------------------------
# 安装
# ---------------------------------------------------------------------------

def install_json_agent(agent: str, dry_run: bool = False) -> tuple[bool, str]:
    """写 mcp.json 格式的宿主（MiniMax Code / WorkBuddy / CodeBuddy）。"""
    path = find_config_file(agent)
    if path is None:
        return False, f"未找到 {agent} 的 mcp.json"

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"读取 {path} 失败：{exc}"
    if not isinstance(data, dict):
        return False, f"{path} 顶层不是对象"

    servers = data.setdefault("mcpServers", {})
    servers[SERVER_NAME] = {
        "type": "stdio",
        "enabled": True,
        "configured": True,
        "builtin": False,
        "timeout": 120000,
        "description": DESCRIPTION,
        "command": project_python(),
        "args": server_args(),
        "env": server_env(),
    }
    if dry_run:
        return True, f"[试运行] 将写入 {path}"
    try:
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    except OSError as exc:
        return False, f"写入 {path} 失败：{exc}"
    return True, f"已写入 {path}"


def install_claude(dry_run: bool = False) -> tuple[bool, str]:
    """用 claude mcp add 注册。"""
    claude = shutil.which("claude")
    if not claude:
        return False, "未找到 claude 命令"
    cmd = [
        claude, "mcp", "add", SERVER_NAME,
        "--scope", "user",
    ]
    for key, value in server_env().items():
        cmd += ["-e", f"{key}={value}"]
    cmd += ["--", project_python()] + server_args()
    if dry_run:
        return True, "[试运行] " + " ".join(cmd)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120,
        )
    except Exception as exc:
        return False, f"执行 claude mcp add 失败：{exc}"
    if proc.returncode != 0:
        return False, f"claude mcp add 失败：{(proc.stderr or proc.stdout or '').strip()[:300]}"
    return True, (proc.stdout or "").strip() or "已通过 claude mcp add 注册"


def install_codex(dry_run: bool = False) -> tuple[bool, str]:
    """往 ~/.codex/config.toml 追加 [mcp_servers.local-traffic]。"""
    path = find_config_file("codex")
    if path is None:
        return False, "未找到 ~/.codex/config.toml"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return False, f"读取 {path} 失败：{exc}"

    # 先删掉旧的本工具段落，再重新追加，保证幂等
    marker = f"[mcp_servers.{SERVER_NAME}]"
    if marker in text:
        lines = text.splitlines()
        out: list[str] = []
        skip = False
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("["):
                skip = stripped.startswith(marker) or stripped.startswith(
                    f"[mcp_servers.{SERVER_NAME}."
                )
            if not skip:
                out.append(line)
        text = "\n".join(out).rstrip() + "\n"

    def toml_escape(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"')

    block = [
        "",
        marker,
        'type = "stdio"',
        f'command = "{toml_escape(project_python())}"',
        "args = [" + ", ".join(f'"{toml_escape(a)}"' for a in server_args()) + "]",
        "startup_timeout_sec = 120",
        "",
        f"[mcp_servers.{SERVER_NAME}.env]",
    ]
    for key, value in server_env().items():
        block.append(f'{key} = "{toml_escape(value)}"')
    block_text = "\n".join(block) + "\n"

    if dry_run:
        return True, f"[试运行] 将追加到 {path}"
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(block_text)
    except OSError as exc:
        return False, f"写入 {path} 失败：{exc}"
    return True, f"已追加到 {path}"


INSTALLERS = {
    "minimax": install_json_agent,
    "codebuddy": install_json_agent,
    "workbuddy": install_json_agent,
    "claude": install_claude,
    "codex": install_codex,
}

#: 默认只装到 MiniMax Code / WorkBuddy 系列；Claude / Codex 需显式指定
DEFAULT_AGENTS = ("minimax", "codebuddy", "workbuddy")
DETECT_ORDER = ("minimax", "codebuddy", "workbuddy", "claude", "codex")


def detect_agents() -> list[str]:
    """只探测默认目标宿主；Claude / Codex 不自动纳入。"""
    found: list[str] = []
    for agent in DEFAULT_AGENTS:
        if find_config_file(agent) is not None:
            found.append(agent)
    return found


def show_status() -> None:
    print("=== 当前注册情况 ===")
    for agent in DETECT_ORDER:
        path = find_config_file(agent)
        if path is None:
            print(f"  {agent:<10} 未找到配置文件")
            continue
        if path.suffix == ".json":
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                servers = (data or {}).get("mcpServers") or {}
            except Exception:
                servers = {}
            state = "已注册" if SERVER_NAME in servers else "未注册"
            detail = ""
            if SERVER_NAME in servers:
                detail = servers[SERVER_NAME].get("command", "")
            print(f"  {agent:<10} {state:<6} {path}  {detail}")
        else:
            try:
                text = path.read_text(encoding="utf-8")
            except Exception:
                text = ""
            state = "已注册" if f"[mcp_servers.{SERVER_NAME}]" in text else "未注册"
            print(f"  {agent:<10} {state:<6} {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="安装本地流量分析的 MCP 服务端")
    parser.add_argument("--agents", default="", help="逗号分隔：minimax,codebuddy,workbuddy,claude,codex")
    parser.add_argument("--list", action="store_true", help="只显示注册情况")
    parser.add_argument("--dry-run", action="store_true", help="只演示不落盘")
    parser.add_argument("--uninstall", action="store_true", help="移除注册")
    args = parser.parse_args()

    print(f"项目根目录: {PROJECT_ROOT}")
    print(f"解释器    : {project_python()}")
    print()

    if args.list:
        show_status()
        return 0

    agents = (
        [item.strip() for item in args.agents.split(",") if item.strip()]
        if args.agents else detect_agents()
    )
    if not agents:
        print("没有探测到已安装的 Agent 宿主，可用 --agents 指定。")
        return 1

    print(f"目标宿主: {', '.join(agents)}\n")
    failures = 0
    for agent in agents:
        installer = INSTALLERS.get(agent)
        if installer is None:
            print(f"  {agent:<10} 未知宿主")
            failures += 1
            continue
        if args.uninstall:
            ok, message = uninstall_agent(agent)
        else:
            ok, message = installer(args.dry_run)
        mark = "✓" if ok else "✗"
        print(f"  {mark} {agent:<10} {message}")
        if not ok:
            failures += 1

    print()
    if args.uninstall:
        print("卸载完成。")
    else:
        print("安装完成。重启对应 Agent 宿主后即可看到 local-traffic 提供的工具。")
        print("提示：抓包与防火墙截断需要以管理员身份运行宿主。")
    return 1 if failures else 0


def uninstall_agent(agent: str) -> tuple[bool, str]:
    if agent == "claude":
        claude = shutil.which("claude")
        if not claude:
            return False, "未找到 claude 命令"
        try:
            proc = subprocess.run(
                [claude, "mcp", "remove", SERVER_NAME, "--scope", "user"],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=60,
            )
        except Exception as exc:
            return False, f"执行失败：{exc}"
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "").strip()[:200]
        return True, "已移除"

    if agent == "codex":
        path = find_config_file("codex")
        if path is None:
            return False, "未找到 config.toml"
        text = path.read_text(encoding="utf-8")
        marker = f"[mcp_servers.{SERVER_NAME}]"
        if marker not in text:
            return True, "本来就未注册"
        lines = text.splitlines()
        out: list[str] = []
        skip = False
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("["):
                skip = stripped.startswith(marker) or stripped.startswith(
                    f"[mcp_servers.{SERVER_NAME}."
                )
            if not skip:
                out.append(line)
        path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
        return True, f"已从 {path} 移除"

    path = find_config_file(agent)
    if path is None:
        return False, "未找到 mcp.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    servers = (data or {}).get("mcpServers") or {}
    if SERVER_NAME not in servers:
        return True, "本来就未注册"
    servers.pop(SERVER_NAME, None)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return True, f"已从 {path} 移除"


if __name__ == "__main__":
    raise SystemExit(main())
