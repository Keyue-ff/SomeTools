# tools/ 索引

这个目录是工具箱的「货架」。`SomeTools` 根目录放控制台，所有被管理的工具都在这里，
**一个工具一个子目录**。

**控制台和工具在同一个仓库里。** 以前每个工具是独立仓库、`tools/` 被 gitignore，
现在整个 `tools/` 纳入版本管理：

- `git pull` 一次，**控制台和所有工具一起更新**，不用挨个仓库去拉
- 以后加的新工具也放在 `tools/<名字>/` 下，提交到本仓库就行
- 每个工具自己的开发历史用 `git subtree` 并进来了，
  `git log -- tools/DiskMate` 照样看得到

各工具的**运行时数据**（`config/`、`dist/`、`.venv/`、`snippets.json` …）不入库，
由**每个工具目录里的 .gitignore** 各自挡着。

## 清单

| 工具 | 目录 | 入口 | 端口 | 依赖 | 运行时数据 |
|---|---|---|---|---|---|
| 本地流量分析 | `LocalTrafficAnalyse/` | `.venv/Scripts/python.exe run_desktop.py --port 8765` | 8765 | Python 3.13 + scapy/psutil（`.venv` 不入库，要自己建） | `config/config.json`、`config/ipapi.key` |
| WatchProgress | `WatchProgress/` | `dist/WatchProgress.exe` | — | .NET（`dist/` 是编译产物，不入库，要自己 publish） | 系统 `LocalApplicationData` |
| 磁盘管家 | `DiskMate/` | `python diskmate.py` | 8950 | 纯标准库 | `sorter.json`（归档规则）、`quarantine/`（隔离区） |
| 环境体检 | `DevDoctor/` | `python doctor.py` | 8910 | 纯标准库 | `config.json`（项目目录） |
| 命令面板 | `SnippetBox/` | `python snippetbox.py` | 8920 | 纯标准库 | `snippets.json`（命令卡片） |
| 僵尸扫描 | `ZombieSweep/` | `python zombiesweep.py` | 8960 | 纯标准库（psutil 可选） | 无（结果在内存） |
| 启动项审计 | `StartupAudit/` | `python startupaudit.py` | 8970 | 纯标准库 | `startup.json`（禁用账本）、`backup/`（挪走的启动项） |
| 文件解锁 | `FileUnlock/` | `python fileunlock.py` | 8980 | 纯标准库 | 无（结果在内存） |

> 磁盘管家是四个工具合并成的：空间图（原 SpaceMap）、清扫（原 FileSweep）、
> 重复文件（原 DupFinder）、下载归档（原 DownloadSorter）。一个端口、一个进程、界面里一页四个标签。

> 僵尸扫描 / 启动项审计 / 文件解锁是**系统类工具**，共用 `_meta/syskit.py`
> 分发下来的 `core/_syskit.py`（进程枚举 / 详情 / 结束 / 端口 / 窗口）——
> 「动手前核对创建时间」这种要命的逻辑只有一份。

> 端口视图在 **WatchProgress** 里（.NET 原生，采样 7–20 ms，带服务识别与 Docker 探测）。
> 原先还有一个网页版「端口地图」，能力已被 WatchProgress 覆盖，已合并退场。

> 8765 是本地流量分析自己的默认端口，不在 89xx 工具段里——改它要连带改它的配置和防火墙规则，所以保持原样。

`LocalTrafficAnalyse` 和 `WatchProgress` 是收纳进来的既有项目，不算工具箱原生组件，
控制台里会标「外部」。

## 新克隆下来要准备什么

```bat
setup.bat
```

它会检查 Python、git、dotnet，逐个工具看能不能跑，**缺的会明确说缺什么、怎么补**，
能自动补的（比如 WatchProgress 的 `dotnet publish`）就直接补上。

只想看不想动：

```bat
python _meta\setup.py --check
```

两个工具带着「编译产物 / 虚拟环境」这类缺口，是正常的——那东西不入库：

- `LocalTrafficAnalyse` 需要 `.venv`（`python -m venv .venv` 再装依赖）
- `WatchProgress` 需要 `dist/WatchProgress.exe`（`dotnet publish`）

其余六个工具纯标准库，克隆下来直接能跑。

## 加一个新工具

```bat
python _meta\add_tool.py MyTool --name "我的工具" --port 9100
```

生成 `tools/MyTool/`（入口、`core/_kit.py`、前端、`tests/`、`.gitignore`、README），
注册进 `config/tools.json`，并**真的起一次服务验一遍**。

不想写文件就看会做什么：

```bat
python _meta\add_tool.py MyTool --dry
```

## 统一的约定

新增工具时请遵守这几条，控制台才能正确接管：

1. **只绑 `127.0.0.1`**，端口从 89xx 段里挑一个没被占的
2. **令牌鉴权**：页面注入 `X-Auth-Token`，所有 `/api` 请求校验；同时校验 `Host` / `Origin`
3. **提供 `GET /api/status`**（健康检查）和 **`POST /api/quit`**（优雅退出），控制台靠这两条判断存活和停止
4. **入口接受 `--port` / `--no-browser`**
5. 页面里写 `<meta name="app-token" content="...">`，控制台的停止逻辑要从这里取令牌
6. **自己的 `.gitignore` 挡住运行时数据**——工具的运行时数据不由根 `.gitignore` 统一管

安全层的实现见 `_meta/kit.py`：各工具 `core/_kit.py` 是它的分发副本，改动请改母本再同步，别在工具里单独改。

```bat
python _meta\sync_kit.py --check     # 检查各工具副本是否与母本一致
python _meta\sync_kit.py             # 把母本同步到所有工具
```
