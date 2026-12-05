"""工具在这台机器上能不能跑、缺什么。

启动自检（`setup.py`）和更新提示（`update.py`）用的是**同一份判断**——
两处各写一套，出现「自检说好了、更新说没构建」这种事最难查。

判断依据只有一条：**清单里写的启动命令，第一个参数解出来的那个东西在不在。**

- `python` / `py` 这类系统命令 → 找 PATH
- `dist/WatchProgress.exe` 这类相对路径 → 相对**工具目录**解
- 相对路径的工具目录 → 相对**仓库根**解

这一条就够用了：WatchProgress 缺 `dist/`、本地流量分析缺 `.venv/`，
都会被它如实报出来——因为清单里的 `command[0]` 本来就指向那两个东西。
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 这些按名字去 PATH 里找，不当作文件路径解
系统命令 = {"python", "python3", "pythonw", "py", "cmd", "cmd.exe",
            "powershell", "powershell.exe", "pwsh", "node", "node.exe",
            "npm", "npm.cmd", "dotnet", "dotnet.exe"}


def 解路径(相对: str, 工具目录: str) -> Path:
    """相对路径按「工具目录 → 仓库根」的顺序解。"""
    p = Path(相对)
    if p.is_absolute():
        return p
    if 工具目录:
        return (ROOT / 工具目录 / p).resolve()
    return (ROOT / p).resolve()


def 命令首项(tool: dict) -> str:
    命令 = tool.get("command") or []
    return str(命令[0]) if 命令 else ""


def 状态(tool: dict) -> dict:
    """这个工具现在能不能跑。

    返回:
        ready   能不能跑
        原因    一句话说清缺什么
        缺      缺的东西（路径或命令名），空列表表示没缺
        工具目录 工具目录绝对路径
        入口     解析出来的启动程序绝对路径（能解析时）
    """
    目录 = 解路径(str(tool.get("dir") or ""), "")
    结果 = {"ready": False, "原因": "", "缺": [], "工具目录": str(目录), "入口": ""}

    if not tool.get("dir"):
        结果["原因"] = "清单里没写 dir"
        结果["缺"].append("dir")
        return 结果

    if not 目录.is_dir():
        结果["原因"] = f"工具目录不存在：{目录}"
        结果["缺"].append(str(目录))
        return 结果

    首项 = 命令首项(tool)
    if not 首项:
        结果["原因"] = "清单里没写 command"
        结果["缺"].append("command")
        return 结果

    名字 = Path(首项).name
    if 首项.lower() in 系统命令 or 名字.lower() in 系统命令:
        找到 = shutil.which(首项)
        if not 找到:
            结果["原因"] = f"系统里找不到 {首项}"
            结果["缺"].append(首项)
            return 结果
        结果["入口"] = 找到
    else:
        入口 = 解路径(首项, str(tool.get("dir") or ""))
        if not 入口.exists():
            结果["原因"] = f"启动程序不存在：{入口}"
            结果["缺"].append(str(入口))
            return 结果
        结果["入口"] = str(入口)

    结果["ready"] = True
    结果["原因"] = "就绪"
    return 结果


def 逐个检查(tools: list[dict]) -> list[dict]:
    """给一批工具做就绪检查，顺手带上工具名和目录。"""
    出 = []
    for t in tools:
        st = 状态(t)
        st["id"] = t.get("id", "")
        st["name"] = t.get("name", t.get("id", ""))
        st["dir"] = t.get("dir", "")
        出.append(st)
    return 出


def 汇总(检查结果: list[dict]) -> dict:
    就绪 = [c for c in 检查结果 if c["ready"]]
    未就绪 = [c for c in 检查结果 if not c["ready"]]
    return {"就绪": 就绪, "未就绪": 未就绪, "总数": len(检查结果)}
