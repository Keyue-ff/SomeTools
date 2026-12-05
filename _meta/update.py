"""统一更新流程：一条命令把整个工具箱更新到最新。

    python _meta/update.py              更新（拉取 + 重新分发母本 + 体检）
    python _meta/update.py --check      只检查不动手
    python _meta/update.py --no-sync    拉取，但不重新分发母本
    python _meta/update.py --dry        全程不写，只打印会做什么

四条铁律（改代码前先看一眼）：

1. **只 fast-forward。** 分叉了停下来报告，绝不 reset / checkout 覆盖 / stash /
   force push——用户的本地提交比更新重要。
2. **本地有未提交的改动就停下来。** 把改动列出来交给人处理，不自作主张。
3. **母本变了要重新分发。** `_meta/` 里的母本和各工具里的副本是两份文件，
   不同步的话工具跑的还是旧底座。
4. **就绪状态只认 `_meta/toolstate.py`。** 启动自检和更新提示必须同一份口径，
   否则会出现「自检说好了、更新说没构建」这种最难查的事。

还有一条不是铁律、但同样重要：**这个流程永远不写 git 历史**——
不建提交、不改分支、不动远端。它只做两件事：把远端的提交**拉**下来，
把母本**分发**到工作区的文件里。分发完工作区会有改动，报告里会写清楚
怎么提交，但**不替用户提交**。

退出码：0 = 正常（报告里可能有待办），1 = 被挡住了或拉取失败，2 = 参数错。
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
META = ROOT / "_meta"

# 主分支。更新的前提是「人和远端在同一条线上」，
# 不是 main 的分支照样能拉，但要先提醒一句——多半是拿错了工作区。
主分支 = "main"

# 这些工具的「产物」不入库：源码一变，产物就得重新生成。
# 命令抄自各工具自己的 README——那里是唯一权威，别在这儿凭空发明。
# 类型：重建 = 编译产物；补装 = 运行环境（venv 之类）。
重建指引 = {
    "watch-progress": {
        "类型": "重建",
        "产物": "tools/WatchProgress/dist/WatchProgress.exe",
        "说明": "dist/ 是编译产物，不入库",
        "源码变了": "dist/ 里的 exe 就是旧的了，必须重新 publish",
        "命令": [
            "cd tools\\WatchProgress\\src",
            "dotnet publish -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o ../dist",
        ],
    },
    "local-traffic-analyse": {
        "类型": "补装",
        "产物": "tools/LocalTrafficAnalyse/.venv",
        "说明": ".venv 不入库，要自己建",
        "源码变了": "依赖可能要跟着重装",
        "命令": [
            "cd tools\\LocalTrafficAnalyse",
            "python -m venv .venv",
            ".venv\\Scripts\\python.exe -m pip install -r requirements.txt",
        ],
    },
}

# 报告里最多列多少条文件/提交。多出来的只给个总数——
# 一次更新几十个文件是常态，逐条念出来没人看。
最多列 = 12


# --------------------------------------------------------------------------
# 底层：跑命令
# --------------------------------------------------------------------------
def 跑命令(命令: list[str], cwd: Path | None = None, 超时: int = 240) -> tuple[int, str, str]:
    """跑一条命令，拿 (返回码, 标准输出, 标准错误)。

    统一按 utf-8 解：Windows 上 git 默认按本地代码页输出中文路径，
    解花了就等于没有——而我们要拿文件名做比对。
    """
    try:
        完成 = subprocess.run(
            命令,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=超时,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"超时（{超时} 秒）"
    except FileNotFoundError as exc:
        return 127, "", f"找不到命令：{exc}"
    return 完成.returncode, 完成.stdout or "", 完成.stderr or ""


def 跑_git(参数: list[str], 仓库: Path, 超时: int = 240) -> tuple[int, str, str]:
    """跑 git。

    两个设置是刻意的：

    - GIT_TERMINAL_PROMPT=0：没凭据时立刻失败，而不是挂着等输入。
      双击 update.bat 时没人盯着终端，等下去就变成「卡住了」。
    - core.quotepath=false：中文路径原样输出，不转成八进制转义。
    """
    环境 = dict(os.environ)
    环境["GIT_TERMINAL_PROMPT"] = "0"
    try:
        完成 = subprocess.run(
            ["git", "-c", "core.quotepath=false", "-C", str(仓库), *参数],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=超时,
            env=环境,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"超时（{超时} 秒）"
    except FileNotFoundError as exc:
        return 127, "", f"找不到 git：{exc}"
    return 完成.returncode, 完成.stdout or "", 完成.stderr or ""


def 取模块(路径: Path, 名字: str):
    """按路径加载一个模块（不塞进 sys.modules）。

    为什么不用 import：toolstate 把自己的仓库根写死在模块里（toolstate.ROOT），
    而这里要检查的可能是**另一个**仓库——测试里就是临时仓库。
    按路径加载，模块里的根自然落在被检查的那个仓库上。

    加载时关掉字节码缓存：不然会在被检查的仓库里留下一堆 __pycache__，
    更新流程不该顺手往别人仓库里写垃圾。
    """
    if not 路径.is_file():
        return None
    原值 = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(名字, 路径)
        if spec is None or spec.loader is None:
            return None
        模块 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(模块)
        return 模块
    except Exception as exc:  # 加载失败不该拖垮整场更新
        print(f"[!] 加载 {路径.name} 失败：{exc}")
        return None
    finally:
        sys.dont_write_bytecode = 原值


def 缩(文本: str, 宽度: int = 76) -> str:
    """截一段文本，保留前半截并标注截断。"""
    文本 = (文本 or "").strip()
    if len(文本) <= 宽度:
        return 文本
    return 文本[:宽度] + " …"


# --------------------------------------------------------------------------
# 仓库状态
# --------------------------------------------------------------------------
def 读状态(仓库: Path) -> dict:
    """当前分支、HEAD、工作区有没有未提交改动。"""
    码, 分支, _ = 跑_git(["rev-parse", "--abbrev-ref", "HEAD"], 仓库)
    分支名 = 分支.strip() if 码 == 0 else ""

    码, HEAD, _ = 跑_git(["rev-parse", "HEAD"], 仓库)
    提交 = HEAD.strip() if 码 == 0 else ""

    已跟踪: list[dict] = []
    未跟踪: list[str] = []
    码, 输出, _ = 跑_git(["status", "--porcelain=v1"], 仓库)
    for 行 in 输出.splitlines():
        if not 行.strip():
            continue
        标记 = 行[:2]
        路径 = 行[3:].strip()
        if 标记 == "??":
            未跟踪.append(路径)
        else:
            已跟踪.append({"标记": 标记.strip() or 标记, "路径": 路径})

    return {
        "分支": 分支名,
        "HEAD": 提交,
        "已跟踪改动": 已跟踪,
        "未跟踪": 未跟踪,
    }


def 找上游(仓库: Path, 分支: str) -> str:
    """这个分支该跟谁比。

    标准做法是 `git rev-parse @{u}`，但那要求 branch.<名>.remote / .merge 配好了。
    不少本地仓库是「先 init、后加 remote」建起来的，上游压根没配——
    这种仓库直接 `git pull` 会报 "no tracking information for the current branch"。

    所以退一步找**同名的远程跟踪分支**（origin/<分支>）：能对上就拿它当上游，
    拉取时显式带上「远端 + 分支」，一样是 fast-forward。
    都找不到就返回空字符串，报告里如实说「没配上游」，不瞎猜。
    """
    码, 出, _ = 跑_git(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], 仓库)
    if 码 == 0 and 出.strip():
        return 出.strip()
    if not 分支:
        return ""
    码, 远端列表, _ = 跑_git(["remote"], 仓库)
    for 远端 in 远端列表.split():
        候选 = f"{远端}/{分支}"
        码, _, _ = 跑_git(["rev-parse", "--verify", "--quiet", f"refs/remotes/{候选}"], 仓库)
        if 码 == 0:
            return 候选
    return ""


def 拆上游(上游: str) -> tuple[str, str]:
    """origin/main -> ("origin", "main")。不是这个形状就返回空。"""
    if "/" not in 上游:
        return "", ""
    远端, 分支 = 上游.split("/", 1)
    return 远端, 分支


def 查远程(仓库: Path, 分支: str, 联网: bool) -> dict:
    """上游是谁、远端领先几个提交、本地领先几个提交。

    联网=False 时不 fetch，只看**本地已知的**远程状态——
    用来回答「--dry 会做什么」这种假设性问题，不该为此改动 .git。
    """
    出 = {"上游": "", "远端": "", "分支": "", "远端领先": 0, "本地领先": 0,
          "错误": "", "fetch失败": ""}

    上游 = 找上游(仓库, 分支)
    if not 上游:
        出["错误"] = "这个分支没配上游（remote + branch），也找不到同名的远程分支，没法自动更新"
        return 出
    出["上游"] = 上游
    出["远端"], 出["分支"] = 拆上游(上游)

    if 联网:
        抓取 = ["fetch", "--quiet"] + ([出["远端"]] if 出["远端"] else [])
        码, _, 错 = 跑_git(抓取, 仓库)
        if 码 != 0:
            出["fetch失败"] = 缩(错 or "未知原因")
            return 出

    码, 文本, _ = 跑_git(["rev-list", "--count", f"HEAD..{出['上游']}"], 仓库)
    出["远端领先"] = int(文本.strip() or 0) if 码 == 0 else 0
    码, 文本, _ = 跑_git(["rev-list", "--count", f"{出['上游']}..HEAD"], 仓库)
    出["本地领先"] = int(文本.strip() or 0) if 码 == 0 else 0
    return 出


def 拉取(仓库: Path, 干跑: bool) -> dict:
    """git pull --ff-only。

    只允许 fast-forward。有分叉、有本地未推送提交、或者拉取失败，
    一律停下来如实报告——**绝不用 --force、绝不 reset、绝不 stash**。
    """
    结果 = {
        "成功": False,
        "阻断": "",
        "说明": "",
        "旧HEAD": "",
        "新HEAD": "",
        "对比": "",   # 拿哪个 ref 去比「哪些文件变了」
        "提交": [],
        "文件": [],
        "原始输出": "",
    }

    码, 旧, _ = 跑_git(["rev-parse", "HEAD"], 仓库)
    结果["旧HEAD"] = 旧.strip()

    码, 分支名, _ = 跑_git(["rev-parse", "--abbrev-ref", "HEAD"], 仓库)
    分支 = 分支名.strip() if 码 == 0 else ""

    远 = 查远程(仓库, 分支, 联网=not 干跑)
    if 远["错误"]:
        结果["阻断"] = 远["错误"]
        return 结果
    if 远["fetch失败"]:
        结果["阻断"] = f"连不上远端（fetch 失败）：{远['fetch失败']}"
        return 结果

    结果["上游"] = 远["上游"]

    if 远["本地领先"] and 远["远端领先"]:
        结果["阻断"] = (
            f"本地和 {远['上游']} 已经分叉（本地独有 {远['本地领先']} 个提交，"
            f"远端独有 {远['远端领先']} 个）"
        )
        结果["分叉"] = True
        return 结果

    if 远["远端领先"] == 0:
        结果["成功"] = True
        结果["新HEAD"] = 结果["旧HEAD"]
        结果["对比"] = 结果["旧HEAD"]
        if 远["本地领先"]:
            结果["说明"] = f"已是最新；本地另有 {远['本地领先']} 个提交还没推送"
        else:
            结果["说明"] = "已是最新，没有新东西可拉"
        return 结果

    if 干跑:
        结果["成功"] = True
        结果["说明"] = f"会 fast-forward 拉 {远['远端领先']} 个提交"
        结果["提交"] = _提交列表(仓库, f"HEAD..{远['上游']}")
        结果["文件"] = _文件列表(仓库, f"HEAD..{远['上游']}")
        结果["新HEAD"] = 结果["旧HEAD"]
        # 干跑不落盘，但「哪些工具的源码会变」照样算得出来——
        # 那正是用户问「更新完我还得准备什么」时最想先看到的。
        结果["对比"] = 远["上游"]
        return 结果

    # --ff-only：只要不是纯快进，git 自己就会拒绝。
    # --no-rebase：万一全局配了 pull.rebase，两边打架会直接报错，
    # 这里显式说清楚要的是「合并式快进」。
    # 显式带上「远端 + 分支」：有些仓库压根没配 branch.<名>.remote，
    # 光靠 `git pull` 会报 "no tracking information"，那就白跑一趟。
    if 远["远端"] and 远["分支"]:
        拉取参数 = ["pull", "--ff-only", "--no-rebase", 远["远端"], 远["分支"]]
    else:
        拉取参数 = ["pull", "--ff-only", "--no-rebase"]
    码, 出, 错 = 跑_git(拉取参数, 仓库)
    结果["原始输出"] = 缩((出 or "") + (("\n" + 错) if 错 else ""), 1200)
    if 码 != 0:
        结果["阻断"] = "拉取失败：" + 缩(错 or 出 or "未知原因")
        return 结果

    码, 新, _ = 跑_git(["rev-parse", "HEAD"], 仓库)
    结果["新HEAD"] = 新.strip()
    结果["对比"] = 结果["新HEAD"]
    结果["成功"] = True
    结果["说明"] = f"拉了 {远['远端领先']} 个提交"
    结果["提交"] = _提交列表(仓库, f"{结果['旧HEAD']}..{结果['新HEAD']}")
    结果["文件"] = _文件列表(仓库, f"{结果['旧HEAD']}..{结果['新HEAD']}")
    return 结果


def _提交列表(仓库: Path, 区间: str) -> list[str]:
    码, 出, _ = 跑_git(["log", "--oneline", "--no-decorate", 区间], 仓库)
    return 出.strip().splitlines() if 码 == 0 else []


def _文件列表(仓库: Path, 区间: str) -> list[str]:
    码, 出, _ = 跑_git(["diff", "--name-status", 区间], 仓库)
    行 = []
    for 条 in 出.splitlines():
        段 = 条.split("\t")
        if len(段) < 2:
            continue
        状态 = 段[0]
        路径 = 段[-1]  # 重命名取目标路径
        记 = {"A": "新增", "M": "改", "D": "删", "R": "改名"}.get(状态[:1], 状态[:1])
        行.append(f"{记} {路径}")
    return 行


# --------------------------------------------------------------------------
# 母本分发
# --------------------------------------------------------------------------
def 解析同步输出(文本: str) -> dict:
    """把 sync_kit.py 的输出拆成「漂移 / 已同步 / 一致」三类。

    sync_kit.py 的输出是给人看的（`  ! 标签  状态`），这里按同样的格式拆回来，
    好在报告里点名到具体哪个工具的副本变了。
    只认行首的三个记号，认不出的行丢进「其它」——
    输出格式变了顶多少报几行，不会读错。
    """
    出: dict = {"漂移": [], "已同步": [], "一致": 0, "其它": []}
    for 行 in 文本.splitlines():
        条 = 行.strip()
        if not 条:
            continue
        记号 = 条[0]
        剩余 = 条[1:].strip()
        if 记号 == "=":
            出["一致"] += 1
        elif 记号 == "!":
            出["漂移"].append(_拆标签(剩余))
        elif 记号 == ">":
            出["已同步"].append(_拆标签(剩余))
        else:
            出["其它"].append(条)
    return 出


def _拆标签(剩余: str) -> str:
    """把 `标签  状态` 拆成只剩标签（状态那两个字对报告没用）。"""
    if not 剩余:
        return ""
    段 = 剩余.rsplit(None, 1)
    return 段[0] if len(段) == 2 else 剩余


def 同步母本(仓库: Path, 只检查: bool = False, 干跑: bool = False) -> dict:
    """重新分发母本（kit.py / webkit.js / webkit.css / syskit.py）。

    顺序是刻意的：先 --check 看清哪些漂移了，再真分发——
    这样报告里能说清「哪些工具的副本旧了、这次更新了哪些」。
    """
    脚本 = 仓库 / "_meta" / "sync_kit.py"
    结果 = {
        "可同步": 脚本.is_file(),
        "漂移": [],
        "已同步": [],
        "一致": 0,
        "其它": [],
        "输出": "",
        "失败": "",
    }
    if not 脚本.is_file():
        结果["失败"] = f"找不到 {脚本}"
        return 结果

    码, 出, 错 = 跑命令([sys.executable, str(脚本), "--check"], cwd=仓库)
    检查 = 解析同步输出(出)
    结果["漂移"] = 检查["漂移"]
    结果["一致"] = 检查["一致"]
    结果["其它"].extend(检查["其它"])
    if 码 not in (0, 1):
        结果["失败"] = "母本检查跑不起来：" + 缩(错 or 出)
        return 结果

    if 只检查 or 干跑:
        结果["输出"] = 缩(出, 800)
        return 结果

    码, 出, 错 = 跑命令([sys.executable, str(脚本)], cwd=仓库)
    结果["输出"] = 缩(出, 800)
    if 码 != 0:
        结果["失败"] = "母本分发失败：" + 缩(错 or 出)
        return 结果
    分发 = 解析同步输出(出)
    结果["已同步"] = 分发["已同步"]
    结果["其它"].extend(分发["其它"])
    return 结果


# --------------------------------------------------------------------------
# 工具清单与就绪状态
# --------------------------------------------------------------------------
def 取清单(仓库: Path) -> list[dict]:
    """读 config/tools.json。

    只读原始 JSON，不经过 core/manifest.py——那个类在清单缺失时会**写**一份默认清单出来，
    而更新流程绝不该动用户的 config。
    """
    路径 = 仓库 / "config" / "tools.json"
    if not 路径.is_file():
        return []
    try:
        数据 = json.loads(路径.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[!] 读不到 {路径}：{exc}")
        return []
    工具 = 数据.get("tools") or []
    出 = []
    for t in 工具:
        if not isinstance(t, dict):
            continue
        副本 = dict(t)
        命令 = 副本.get("command")
        if isinstance(命令, str):
            # toolstate 按 list 取 command[0]，字符串会被切成第一个字符
            副本["command"] = [命令]
        出.append(副本)
    return 出


def 取toolstate(仓库: Path):
    """拿仓库自己的 toolstate 模块。

    按路径加载而不是 import：那个模块把仓库根写死在自身位置，
    而这里要检查的可能是另一个仓库（测试里就是临时仓库）。
    """
    return 取模块(仓库 / "_meta" / "toolstate.py", "toolstate_本地")


def 检查就绪(仓库: Path, 工具: list[dict]) -> list[dict]:
    """用仓库自己的 _meta/toolstate.py 判断就绪状态。

    刻意复用：启动自检（setup.py）和更新提示必须是同一份判断，
    否则会出现「自检说好了、更新说没构建」这种事。
    """
    模块 = 取toolstate(仓库)
    if 模块 is None:
        return []
    try:
        return 模块.逐个检查(工具)
    except Exception as exc:
        print(f"[!] toolstate 检查失败：{exc}")
        return []


def 汇总就绪(仓库: Path, 检查: list[dict]) -> dict:
    """就绪统计。口径同样来自 toolstate.汇总。"""
    模块 = 取toolstate(仓库)
    if 模块 is not None:
        try:
            return 模块.汇总(检查)
        except Exception:
            pass
    就绪 = [c for c in 检查 if c.get("ready")]
    return {"就绪": 就绪, "未就绪": [c for c in 检查 if not c.get("ready")], "总数": len(检查)}


def 工具目录候选(工具: dict) -> list[str]:
    """这个工具在仓库里可能对应的目录前缀。"""
    出 = []
    d = str(工具.get("dir") or "").replace("\\", "/").strip("/")
    if d:
        出.append(d)
        名 = d.rsplit("/", 1)[-1]
        if 名:
            出.append(f"tools/{名}")
    return 出


def 变了哪些工具(仓库: Path, 旧HEAD: str, 新HEAD: str, 工具: list[dict]) -> dict:
    """哪些工具的文件在这次更新里变了 -> {工具 id: [文件名]}。

    源码变了但产物没重新生成，是更新之后最常见的「看着在、其实是旧版」，
    这一步就是把这种工具挑出来。
    """
    出: dict = {}
    if not 旧HEAD or not 新HEAD or 旧HEAD == 新HEAD:
        return 出
    码, 文本, _ = 跑_git(["diff", "--name-status", 旧HEAD, 新HEAD], 仓库)
    if 码 != 0:
        return 出
    for 条 in 文本.splitlines():
        段 = 条.split("\t")
        if len(段) < 2:
            continue
        路径 = 段[-1].replace("\\", "/")
        for t in 工具:
            tid = str(t.get("id") or "")
            for 候选 in 工具目录候选(t):
                if 路径 == 候选 or 路径.startswith(候选 + "/"):
                    出.setdefault(tid, [])
                    if 路径 not in 出[tid]:
                        出[tid].append(路径)
    return 出


def 要做什么(工具: list[dict], 前: list[dict], 后: list[dict],
              变化: dict) -> list[dict]:
    """更新之后，哪些工具需要「重新准备」。

    返回一串待办，每个工具最多一条，形如：
        {工具, 类型, 说明, 命令}
    类型有三种：
      - 重建  产物不在库里，源码变了要重新生成（WatchProgress 的 exe）
      - 重启  纯 Python 源码，重启进程就能用上新版
      - 补装  现在就跑不起来，缺的东西得补上
    """
    前map = {c.get("id"): c for c in 前}
    后map = {c.get("id"): c for c in 后}
    待办: list[dict] = []

    for t in 工具:
        tid = str(t.get("id") or "")
        名称 = str(t.get("name") or tid)
        改动 = 变化.get(tid) or []
        指引 = 重建指引.get(tid)
        前项 = 前map.get(tid) or {}
        后项 = 后map.get(tid) or {}

        之前就绪 = bool(前项.get("ready"))
        现在就绪 = bool(后项.get("ready"))

        说明: list[str] = []
        类型 = ""
        命令: list[str] = []

        # 1) 源码变了 → 产物要重建；纯 Python 的重启就行
        if 改动:
            if 指引:
                类型 = 指引["类型"]
                说明.append(f"源码变了（{len(改动)} 个文件）：{指引['源码变了']}")
                命令 = list(指引["命令"])
            else:
                类型 = "重启"
                说明.append(f"源码变了（{len(改动)} 个文件），重启这个工具就能用上新版")

        # 2) 现在跑不起来 → 给补救命令
        if 后项 and not 现在就绪:
            缺 = str(后项.get("原因") or "")
            if 指引:
                类型 = 指引["类型"]
                说明.append(f"{缺}；{指引['说明']}")
                命令 = list(指引["命令"])
            else:
                类型 = 类型 or "补装"
                说明.append(_补装说明(后项))
                命令 = 命令 or _补装命令(后项)
            if 前项 and not 之前就绪:
                说明.append("（更新前就缺，不是这次更新造成的）")

        if 类型:
            待办.append({
                "工具": 名称,
                "类型": 类型,
                "说明": "；".join(说明),
                "命令": 命令,
            })

    return 待办


def _补装说明(检查项: dict) -> str:
    原因 = str(检查项.get("原因") or "")
    缺 = 检查项.get("缺") or []
    if 缺:
        return f"{原因}（缺：{', '.join(str(x) for x in 缺)}）"
    return 原因


def _补装命令(检查项: dict) -> list[str]:
    """缺系统命令的，给一句明确的话；缺文件的，让用户去看该工具的 README。"""
    缺 = 检查项.get("缺") or []
    工具目录 = str(检查项.get("工具目录") or "")
    for 项 in 缺:
        名 = str(项)
        if Path(名).is_absolute() or 名.endswith((".exe", ".py", ".json")):
            读本 = Path(工具目录) / "README.md" if 工具目录 else None
            if 读本 and 读本.is_file():
                return [f"看 {读本} 里「怎么跑起来」那一节"]
            return []
    return []


# --------------------------------------------------------------------------
# 正在运行的工具
# --------------------------------------------------------------------------
def 找在跑的(仓库: Path, 工具: list[dict]) -> list[dict]:
    """哪些工具现在正在跑。

    更新会改磁盘上的文件，运行中的工具可能读到半新半旧的东西
    （比如 python 进程正开着某个 .py，替换它之后行为就不确定了）。
    这里**只报告不强杀**——磁盘管家可能有正在进行的清理，
    命令面板可能正跑着命令，强杀会丢东西。让人自己决定什么时候停。

    探测复用仓库自己的 core/probe.py：和控制台判定「跑没跑」同一份逻辑。
    """
    命中: list[dict] = []
    模块 = 取模块(仓库 / "core" / "probe.py", "probe_本地")
    if 模块 is not None:
        候选名 = {"python.exe", "pythonw.exe"}
        for t in 工具:
            detect = t.get("detect") or {}
            for n in detect.get("image") or []:
                候选名.add(str(n).lower())
            命令 = t.get("command") or []
            if 命令:
                候选名.add(Path(str(命令[0])).name.lower())
        try:
            进程 = 模块.snapshot(names=候选名)
        except Exception:
            进程 = []
        for t in 工具:
            try:
                命中进程 = 模块.find(t, 进程)
            except Exception:
                命中进程 = []
            for p in 命中进程:
                命中.append({
                    "工具": str(t.get("name") or t.get("id") or ""),
                    "id": str(t.get("id") or ""),
                    "pid": p.get("pid"),
                    "进程名": p.get("name") or "",
                    "命令行": p.get("cmdline") or p.get("exe") or "",
                })

    # 端口兜底：控制台之外启动的实例探测不到进程，但端口在监听。
    for t in 工具:
        端口 = t.get("port")
        if not 端口:
            continue
        try:
            with socket.create_connection(("127.0.0.1", int(端口)), timeout=0.3):
                命中.append({
                    "工具": str(t.get("name") or t.get("id") or ""),
                    "id": str(t.get("id") or ""),
                    "pid": 0,
                    "进程名": "",
                    "命令行": f"端口 {端口} 有东西在听",
                })
        except (OSError, ValueError):
            pass
    return 命中


# --------------------------------------------------------------------------
# 报告
# --------------------------------------------------------------------------
def 标题(文字: str) -> list[str]:
    return ["", f"── {文字} " + "─" * 20, ""]


def 列文件(行: list[str], 条目: list[str], 缩进: str = "    ") -> None:
    for 条 in 条目[:最多列]:
        行.append(f"{缩进}{条}")
    if len(条目) > 最多列:
        行.append(f"{缩进}…还有 {len(条目) - 最多列} 条")


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def 解析参数(argv: list[str] | None = None) -> argparse.Namespace:
    解析器 = argparse.ArgumentParser(
        description="统一更新流程：拉取 + 重新分发母本 + 体检",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    解析器.add_argument("--check", action="store_true", help="只检查不动手")
    解析器.add_argument("--no-sync", action="store_true", help="拉取但不重新分发母本")
    解析器.add_argument("--dry", action="store_true", help="全程不写，只打印会做什么")
    return 解析器.parse_args(argv)


def 主流程(参数: argparse.Namespace, 仓库: Path = ROOT) -> tuple[int, str]:
    """跑一遍更新，返回 (退出码, 报告全文)。

    报告做成一段纯文本返回，是为了让测试能直接断言报告里有没有那几句话，
    不用去猜终端输出长什么样。
    """
    行: list[str] = []
    退出码 = 0

    工具 = 取清单(仓库)
    前检查 = 检查就绪(仓库, 工具)
    状态 = 读状态(仓库)
    # 正在跑的工具两种模式都要报：更新会改磁盘上的文件，
    # 跑着的工具可能读到半新半旧的东西。
    在跑 = 找在跑的(仓库, 工具)

    # ---------------- 只检查 ----------------
    if 参数.check:
        远 = 查远程(仓库, 状态["分支"], 联网=True)
        行 += 标题("一、检查结果")
        行.append(f"  分支：{状态['分支'] or '（未知）'}   HEAD：{状态['HEAD'][:8]}")
        if 状态["已跟踪改动"]:
            行.append(f"  [!] 本地有 {len(状态['已跟踪改动'])} 个已跟踪文件的改动（更新会被挡住）：")
            列文件(行, [f"{d['标记']} {d['路径']}" for d in 状态["已跟踪改动"]])
            行.append("      提交掉，或自己 stash / checkout 之后再来更新。")
            行.append("      更新流程不会替你 stash、reset 或丢弃任何东西。")
        if 状态["未跟踪"]:
            行.append(f"  [.] {len(状态['未跟踪'])} 个未跟踪文件（不影响更新）")
        if 远["错误"]:
            行.append(f"  [!] {远['错误']}")
        elif 远["fetch失败"]:
            行.append(f"  [!] 连不上远端：{远['fetch失败']}")
        elif 远["本地领先"] and 远["远端领先"]:
            行.append(f"  [!] 本地和 {远['上游']} 已分叉，不能 fast-forward")
        elif 远["远端领先"]:
            行.append(f"  [+] {远['上游']} 上有 {远['远端领先']} 个新提交可以拉")
            列文件(行, _提交列表(仓库, f"HEAD..{远['上游']}"))
        else:
            行.append("  [OK] 已是最新")

        同步 = 同步母本(仓库, 只检查=True)
        行 += 标题("二、母本副本")
        if not 同步["可同步"]:
            行.append(f"  [!] {同步['失败']}")
        elif 同步["漂移"]:
            行.append(f"  [!] {len(同步['漂移'])} 处副本和母本不一致，需要重新分发：")
            列文件(行, 同步["漂移"])
            行.append("      同步命令：python _meta\\sync_kit.py")
        else:
            行.append(f"  [OK] {同步['一致']} 份副本全部与母本一致")

        行 += 标题("三、工具状态")
        # --check 没有「更新前 / 更新后」之分，前后都传同一份，
        # 「更新前就缺」那种话就不该出现（没有「前」可谈）。
        行 += _状态段(仓库, 工具, [], 前检查, {}, 在跑)

        行 += 标题("四、接下来该做什么")
        行.append("  跑 python _meta\\update.py 就能更新。")
        return 0, "\n".join(行)

    # ---------------- 更新前检查 ----------------
    阻断: list[str] = []
    提示: list[str] = []

    if 状态["分支"] and 状态["分支"] != 主分支:
        提示.append(f"当前分支是 {状态['分支']}，不是 {主分支}——确认一下这是不是你要更新的那条线")

    if 状态["已跟踪改动"]:
        阻断.append("本地有未提交的改动")

    if 在跑:
        提示.append(f"有 {len(在跑)} 个工具正在运行")

    if 阻断:
        行 += 标题("一、被挡住了")
        for 条 in 阻断:
            行.append(f"  [!] {条}")
        if 状态["已跟踪改动"]:
            行.append("      这些文件还没提交：")
            列文件(行, [f"{d['标记']} {d['路径']}" for d in 状态["已跟踪改动"]])
            行.append("      处理完（提交，或自己 stash / checkout）再来更新。")
            行.append("      更新流程不会替你 stash 或丢弃任何东西。")
        if 状态["未跟踪"]:
            行.append(f"      （另有 {len(状态['未跟踪'])} 个未跟踪文件，不影响更新）")
        if 在跑:
            行.append("")
            行.append("  正在运行的工具（建议先在控制台里停掉再更新）：")
            for 项 in 在跑:
                行.append(f"      - {项['工具']} {项['命令行']}")
        for 条 in 提示:
            if 条 not in 阻断:
                行.append(f"  [.] {条}")
        行 += 标题("二、接下来该做什么")
        行.append("  先把本地改动处理掉，再重新跑一次更新。")
        return 1, "\n".join(行)

    # ---------------- 拉取 ----------------
    拉取结果 = 拉取(仓库, 干跑=参数.dry)
    if not 拉取结果["成功"]:
        行 += 标题("一、更新失败")
        行.append(f"  [!] {拉取结果['阻断']}")
        if 拉取结果.get("原始输出"):
            行.append("      git 说：")
            for 条 in 拉取结果["原始输出"].splitlines():
                行.append(f"      {条}")
        行.append("      什么都没动——本地文件还是原样。")
        行 += 标题("二、接下来该做什么")
        行.append("  看看上面的 git 报错。网络不通就等会儿再试；")
        行.append("  如果是本地和远端分叉了，自己决定怎么合，别让更新流程替你 reset。")
        return 1, "\n".join(行)

    # ---------------- 重新分发母本 ----------------
    if 参数.no_sync:
        同步 = 同步母本(仓库, 只检查=True)
        同步["跳过"] = True
    else:
        同步 = 同步母本(仓库, 干跑=参数.dry)

    # ---------------- 更新后的状态 ----------------
    后检查 = 检查就绪(仓库, 工具)
    变化 = 变了哪些工具(仓库, 拉取结果["旧HEAD"], 拉取结果["对比"], 工具)
    待办 = 要做什么(工具, 前检查, 后检查, 变化)

    # ---------------- 报告 ----------------
    行 += 标题("一、更新了什么")
    行.append(f"  分支：{状态['分支'] or '（未知）'}   {拉取结果['说明']}")
    if 状态["未跟踪"]:
        行.append(f"  另外有 {len(状态['未跟踪'])} 个未跟踪文件（不影响更新）")
    if 拉取结果["提交"]:
        行.append(f"  拉到的提交（{len(拉取结果['提交'])} 个）：")
        列文件(行, 拉取结果["提交"])
    if 拉取结果["文件"]:
        行.append(f"  涉及文件（{len(拉取结果['文件'])} 个）：")
        列文件(行, 拉取结果["文件"])

    if 同步.get("跳过"):
        行.append(f"  母本：按 --no-sync 跳过了重新分发；{len(同步['漂移'])} 处副本仍是旧的")
        列文件(行, 同步["漂移"])
    elif 同步["失败"]:
        行.append(f"  母本：重新分发失败——{同步['失败']}")
    elif 同步["已同步"]:
        行.append(f"  母本：{len(同步['已同步'])} 份副本已重新分发")
        列文件(行, 同步["已同步"])
        行.append("      这些文件现在有改动，提交一下（否则下次更新会被挡住）：")
        行.append("      git add -A && git commit -m \"同步母本副本\"")
    elif 同步["漂移"]:
        行.append(f"  母本：{len(同步['漂移'])} 处副本本来就不一致（--dry 没动）")
        列文件(行, 同步["漂移"])
    else:
        行.append(f"  母本：{同步['一致']} 份副本全部与母本一致，不用动")

    行 += 标题("二、现在什么状态")
    行 += _状态段(仓库, 工具, 前检查, 后检查, 变化, 在跑)

    行 += 标题("三、接下来该做什么")
    if 待办:
        for 项 in 待办:
            行.append(f"  [{项['类型']}] {项['工具']}：{项['说明']}")
            for 命令 in 项["命令"]:
                行.append(f"      {命令}")
    else:
        行.append("  不用做什么，所有工具都是就绪的。")

    if 在跑:
        行.append("")
        行.append("  注意：更新期间这些工具正在跑，重启一次才能用上新代码：")
        for 项 in 在跑:
            行.append(f"      - {项['工具']} {项['命令行']}")

    for 条 in 提示:
        行.append(f"  [.] {条}")

    if 参数.dry:
        行.append("")
        行.append("  （--dry：以上都只是演示，一个文件都没改）")

    return 退出码, "\n".join(行)


def _状态段(仓库: Path, 工具: list[dict], 前: list[dict], 后: list[dict],
            变化: dict, 在跑: list[dict]) -> list[str]:
    """工具就绪状态那一段。"""
    行: list[str] = []
    前map = {c.get("id"): c for c in 前}
    统计 = 汇总就绪(仓库, 后)
    就绪 = 统计.get("就绪") or []
    未就绪 = 统计.get("未就绪") or []

    行.append(f"  工具就绪：{len(就绪)}/{len(后)}")
    for c in 后:
        名称 = c.get("name") or c.get("id")
        if c.get("ready"):
            动了 = 变化.get(c.get("id"))
            尾巴 = f"（源码有更新，重启后生效）" if 动了 else ""
            行.append(f"      [OK] {名称}{尾巴}")
        else:
            前项 = 前map.get(c.get("id")) or {}
            变化说明 = ""
            if 前项.get("ready"):
                变化说明 = "（更新前还能跑）"
            elif 前项:
                变化说明 = "（更新前就缺）"
            行.append(f"      [!] {名称}：{c.get('原因')}{变化说明}")

    if 在跑:
        行.append(f"  正在运行：{len(在跑)} 个")
        for 项 in 在跑:
            行.append(f"      - {项['工具']} {项['命令行']}")
    else:
        行.append("  正在运行：没有")
    return 行


def main(argv: list[str] | None = None) -> int:
    参数 = 解析参数(argv)
    码, 报告 = 主流程(参数, ROOT)
    print(报告)
    return 码


if __name__ == "__main__":
    sys.exit(main())
