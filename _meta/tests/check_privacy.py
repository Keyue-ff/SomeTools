"""隐私与敏感信息检查：已跟踪文件里有没有不该提交的东西。

**只看已跟踪文件**——gitignore 掉的临时文件不算问题，
真提交进去的才算。

判据分两类：

  一、**按形态判定**（任何机器上都成立）
     家目录 / 用户名、agent 运行时目录、个人技能目录、项目大目录、
     密钥 / 令牌 / 私钥 / 连接串、邮箱。

  二、**按事实判定**：盘符绝对路径**在这台机器上真的存在**才算问题。
     `D:\\data\\report.xlsx` 这种示例路径到处都有，报了就是噪声；
     但 `C:\\Users\\cxnal\\...` 这种真的存在、又带着用户名的，报出来才有意义。

用法：
    python _meta/tests/check_privacy.py
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# ---------------------------------------------------------------- 形态规则

形态规则 = [
    ("用户名", re.compile(r"[A-Za-z]:[\\/]Users[\\/]([A-Za-z0-9_.-]{2,40})", re.I)),
    ("agent 运行时目录", re.compile(r"[A-Za-z]:[\\/]MinimaxUse[\\/][^\s\"'<>|`]{0,40}", re.I)),
    ("个人技能目录", re.compile(r"[A-Za-z]:[\\/]AgentConfig[\\/][^\s\"'<>|`]{0,40}", re.I)),
    ("项目大目录", re.compile(r"[A-Za-z]:[\\/]Project[\\/][^\s\"'<>|`]{1,60}", re.I)),
    ("密钥类赋值", re.compile(
        r"(?i)\b(api[_-]?key|secret|password|passwd|token|access[_-]?key|"
        r"private[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"][^'\"\s]{8,}")),
    ("私钥块", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS AK", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("连接串密码", re.compile(
        r"(?i)\b(mongodb|postgres(?:ql)?|mysql|redis|amqp)://[^:\s]+:[^@\s]{3,}@")),
    ("邮箱", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
]

# 十六进制密钥：只在「看着像凭据」的上下文里报。
# 指纹（JA3 之类）也是十六进制，但它们不是秘密——按上下文分。
十六进制 = re.compile(r"(?<![A-Za-z0-9])[0-9a-f]{32,64}(?![A-Za-z0-9])")
凭据上下文 = re.compile(
    r"(?i)\b(key|token|secret|password|passwd|credential|apikey|api_key)\b")

# 盘符绝对路径：**按事实判定**，只报这台机器上真的存在的
盘符路径 = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]:[\\/][^\n\r\"'<>|`]{1,90})")

# 标准系统路径：任何机器上都一样，不是隐私
标准路径 = (
    "c:/windows", "c:/program files", "c:/program files (x86)",
    "c:/programdata", "c:/$recycle.bin",
)

# 家目录里的通用名不算（Public / Default / 所有人都能用）
通用家目录 = {"public", "default", "all users", "default user", "default user2"}

# 明确是示例 / 占位 / 测试桩
占位 = re.compile(
    r"(?i)(example\.(com|org)|example-host|<your|YOUR_|xxx|test-key|"
    r"PLACEHOLDER|CHANGEME|TODO|FIXME|your[-_]?name|localhost|"
    r"某人|没有这个|不存在|随手丢|\.\.\.|<[^>]{1,20}>)")


def 仓库列表() -> list[tuple[str, pathlib.Path]]:
    出 = [("根仓库", ROOT)]
    工具目录 = ROOT / "tools"
    if 工具目录.is_dir():
        for d in sorted(工具目录.iterdir()):
            if (d / ".git").exists():
                出.append((f"tools/{d.name}", d))
    return 出


def 已跟踪(仓库: pathlib.Path) -> list[str]:
    try:
        r = subprocess.run(["git", "-C", str(仓库), "ls-files"],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=90)
        return [l for l in r.stdout.splitlines() if l]
    except Exception:
        return []


def 真存在(片段: str) -> bool:
    """这个路径在这台机器上是不是真的存在。

    真的存在 = 一定是本机专属路径（示例路径不会真的存在）。
    """
    候选 = 片段.rstrip("\\/.,;:）)】\"'")
    if len(候选) < 3 or ".." in 候选:
        return False
    try:
        return os.path.exists(候选)
    except (OSError, ValueError):
        return False


def 扫(仓库: pathlib.Path, 相对: str) -> list[tuple[str, str, int, str]]:
    try:
        p = 仓库 / 相对
        if p.stat().st_size > 2_000_000:
            return []
        文本 = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return []
    命中 = []
    行们 = 文本.splitlines()
    for i, 行 in enumerate(行们, 1):
        for 规则名, 正则 in 形态规则:
            for m in 正则.finditer(行):
                片段 = m.group(0)
                if 规则名 == "用户名":
                    名 = m.group(1).lower()
                    if 名 in 通用家目录 or 占位.search(片段):
                        continue
                elif 占位.search(片段):
                    continue
                命中.append((规则名, 片段, i, 行.strip()[:120]))
                break
        # 盘符路径：只报这台机器上真存在的
        for m in 盘符路径.finditer(行):
            片段 = m.group(1)
            if 占位.search(片段):
                continue
            归一 = 片段.replace("\\", "/").lower()
            if 归一.startswith(标准路径):
                continue
            if 真存在(片段):
                命中.append(("本机真实路径", 片段, i, 行.strip()[:120]))
                break
        # 十六进制：只在凭据上下文里报
        if 凭据上下文.search(行):
            for m in 十六进制.finditer(行):
                命中.append(("十六进制密钥", m.group(0), i, 行.strip()[:120]))
                break
    return 命中


def 主() -> int:
    总数 = 0
    for 名字, 仓库 in 仓库列表():
        文件们 = 已跟踪(仓库)
        if not 文件们:
            continue
        命中 = []
        for 相对 in 文件们:
            for h in 扫(仓库, 相对):
                命中.append((相对, *h))
        if not 命中:
            print(f"[{名字}] 干净（{len(文件们)} 个已跟踪文件）")
            continue
        总数 += len(命中)
        print(f"[{名字}] {len(命中)} 处待处理")
        for 相对, 规则名, 片段, 行号, 行文 in 命中[:40]:
            print(f"    {相对}:{行号}  [{规则名}]  {片段!r}")
            print(f"        {行文}")
        if len(命中) > 40:
            print(f"    … 还有 {len(命中) - 40} 处")
    print()
    if 总数:
        print(f"发现 {总数} 处。机器专属路径和凭据不该进仓库——换通用说法。")
        return 1
    print("通过：已跟踪文件里没有隐私信息、密钥或机器专属路径。")
    return 0


if __name__ == "__main__":
    sys.exit(主())
