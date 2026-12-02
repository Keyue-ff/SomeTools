"""上传前自检：确认仓库里没有敏感信息、绝对路径与危险编码。

为什么需要
----------
这个工具自己要抓包、改防火墙、写 hosts，权限很高；一旦把密钥、真实抓包
或本机绝对路径推上 GitHub，泄露的是**别人的隐私**和**自己的凭据**。

用法::

    python tools/check_release.py            # 检查将要提交的文件
    python tools/check_release.py --all      # 连被忽略的目录也一起扫（更彻底）

退出码 0 表示通过，1 表示发现问题。
"""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: 默认忽略的目录（不参与检查）
SKIP_DIRS = {
    ".venv", "__pycache__", ".git", ".pytest_cache",
    "cache", "config", "exports",
    # 浏览器配置目录：Cookies / 历史记录 / 抓包产物
    ".workbuddy", ".verify",
}

#: 敏感内容模式：(名称, 正则)
#:
#: 模式都刻意收得比较紧，避免把测试夹具、JA3 指纹、界面 placeholder
#: 误判成密钥 —— 一个天天误报的自检脚本等于没有自检。
SECRET_PATTERNS: list[tuple[str, str]] = [
    # ipapi.is 的 key 恰好 16 位十六进制；前后不能再接十六进制字符，
    # 这样 32 位的 JA3 指纹不会误命中
    ("ipapi.is key 形态", r"(?<![A-Za-z0-9])[0-9a-f]{16}(?![A-Za-z0-9])"),
    ("硬编码 api key/secret", r"(?i)(api[_-]?key|secret|token|passwd|password|bearer)\s*[=:]\s*[\"'][A-Za-z0-9_\-]{12,}[\"']"),
    ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{20,}"),
    ("私钥块", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("页面令牌", r"name=[\"']app-token[\"']\s+content=[\"'][^\"']{20,}[\"']"),
]

#: webhook 地址：排除带占位符的示例（…、xxx、your_、<…>）
WEBHOOK_PATTERN = (
    r"https://(hooks\.slack\.com|oapi\.dingtalk\.com|qyapi\.weixin\.qq\.com)"
    r"/[A-Za-z0-9_\-/%?=&.]{10,}"
)

#: 绝对路径模式：(名称, 正则)
ABS_PATH_PATTERNS: list[tuple[str, str]] = [
    ("本机项目路径", r"[A-Za-z]:\\\\?Project\\\\?LocalTrafficAnalyse"),
    ("用户目录", r"[A-Za-z]:\\\\?Users\\\\?[A-Za-z0-9_\-]+"),
    ("盘符绝对路径", r"(?<![A-Za-z0-9])[A-Za-z]:\\\\[A-Za-z0-9_\-]{3,}\\\\"),
    ("POSIX 用户目录", r"/(?:home|Users)/[A-Za-z0-9_\-]+"),
]

#: 允许出现在文档里的示例路径（不是本机真实路径）
PATH_ALLOWLIST = (
    "C:\\Tools\\LocalTrafficAnalyse",
    "C:\\\\Tools\\\\LocalTrafficAnalyse",
    "%ProgramFiles%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
)

#: 占位符特征：出现这些就不算真地址
PLACEHOLDER_MARKERS = ("…", "...", "xxx", "your_", "<", ">", "{", "}", "示例", "占位")


def git_files() -> list[Path]:
    """取 git 将会提交的文件列表；不在 git 仓库里就退回扫描整个目录。

    用 ``git ls-files -c -o --exclude-standard`` 而不是 ``git add -n``：
    后者只列**尚未暂存**的文件，已经进暂存区的会被漏掉 —— 自检漏文件
    是最糟的情况。
    """
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-c", "-o", "--exclude-standard"],
            cwd=str(ROOT),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        names = [
            line.strip()
            for line in proc.stdout.splitlines()
            if line.strip() and not line.startswith("warning:")
        ]
        if names:
            return [ROOT / name for name in names]
    except Exception:
        pass
    files = []
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def scan(files: list[Path]) -> list[str]:
    """扫描文件，返回问题清单。"""
    problems: list[str] = []
    for path in files:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8000]:
            continue  # 二进制
        text = raw.decode("utf-8", "replace")
        rel = path.relative_to(ROOT)
        lines = text.split("\n")
        for label, pattern in SECRET_PATTERNS:
            for match in re.finditer(pattern, text):
                line = text[: match.start()].count("\n") + 1
                problems.append(f"[敏感信息/{label}] {rel}:{line}  {match.group(0)[:60]}")
        # webhook 地址：占位符不算
        for match in re.finditer(WEBHOOK_PATTERN, text):
            line = text[: match.start()].count("\n") + 1
            source = lines[line - 1] if line - 1 < len(lines) else ""
            if any(mark in source for mark in PLACEHOLDER_MARKERS):
                continue
            problems.append(f"[敏感信息/webhook 地址] {rel}:{line}  {match.group(0)[:70]}")
        for label, pattern in ABS_PATH_PATTERNS:
            for match in re.finditer(pattern, text):
                line = text[: match.start()].count("\n") + 1
                source = lines[line - 1] if line - 1 < len(lines) else ""
                # 整行判断：占位路径常常比匹配片段更长
                if any(allow in source for allow in PATH_ALLOWLIST):
                    continue
                problems.append(f"[绝对路径/{label}] {rel}:{line}  {match.group(0)[:60]}")
    return problems


def check_encoding(files: list[Path]) -> list[str]:
    """检查 BOM 与批处理换行。"""
    problems: list[str] = []
    for path in files:
        rel = path.relative_to(ROOT)
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if raw.startswith(b"\xef\xbb\xbf"):
            problems.append(f"[编码/BOM] {rel} 开头有 UTF-8 BOM")
        if path.suffix.lower() in (".bat", ".cmd") and b"\r\n" not in raw and raw:
            problems.append(f"[编码/换行] {rel} 是 LF 换行，批处理建议用 CRLF")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="上传前自检")
    parser.add_argument("--all", action="store_true", help="连被忽略的目录也一起扫描")
    args = parser.parse_args(argv)

    files = git_files()
    if args.all:
        for path in ROOT.rglob("*"):
            rel = path.relative_to(ROOT)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            if path.is_file() and path not in files:
                files.append(path)

    print(f"检查文件数: {len(files)}")
    problems = scan(files) + check_encoding(files)
    if not problems:
        print("=== 通过：没有发现敏感信息、绝对路径或编码问题 ===")
        return 0
    print(f"=== 发现 {len(problems)} 个问题 ===")
    for item in problems:
        print(" ", item)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
