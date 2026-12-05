# SomeTools · 总控制台

> 📋 优化路线与新工具规划见 **[docs/ROADMAP.md](docs/ROADMAP.md)** —— 含一个已实测的端口误判缺陷、重复度量化与 6 个新工具提案。

把自建工具收进一个面板，一键启动 / 停止 / 看状态 / 翻日志。
控制台本身零依赖（只要 Python 3.10+），工具是「声明」进 `config/tools.json` 的——
以后再加十个工具，也只是往清单里加十条记录，不用改一行控制台代码。

**控制台和工具在同一个仓库里**（`tools/` 下的每个子目录都是一个工具）。
一次 `git pull`，控制台和所有工具一起更新。

目前接入：

| 工具 | 目录 | 启动方式 |
|---|---|---|
| 本地流量分析 | `tools\LocalTrafficAnalyse` | `.venv\Scripts\python.exe run_desktop.py --port 8765` |
| WatchProgress | `tools\WatchProgress` | `dist\WatchProgress.exe` |
| 磁盘管家 | `tools\DiskMate` | `python diskmate.py --no-browser --port 8950` |
| 环境体检 | `tools\DevDoctor` | `python doctor.py --no-browser --port 8910` |
| 命令面板 | `tools\SnippetBox` | `python snippetbox.py --no-browser --port 8920` |
| 僵尸扫描 | `tools\ZombieSweep` | `python zombiesweep.py --no-browser --port 8960` |
| 启动项审计 | `tools\StartupAudit` | `python startupaudit.py --no-browser --port 8970` |
| 文件解锁 | `tools\FileUnlock` | `python fileunlock.py --no-browser --port 8980` |

> 「磁盘管家」是四个工具合并成的：空间图（原 SpaceMap）、清扫（原 FileSweep）、
> 重复文件（原 DupFinder）、下载归档（原 DownloadSorter）。一个端口、一个进程、一页四个标签。

---

## 快速开始

```bat
setup.bat          :: 首次：检查环境，把缺的准备好
start.bat          :: 起控制台 → http://127.0.0.1:7788/
```

**`setup.bat` 是新克隆后的第一步。** 它会检查 Python / git / .NET SDK，
逐个工具看能不能跑，缺什么**明确说缺什么、怎么补**：

```
[2/3] 工具就绪（清单里 8 个）
  [!!] 本地流量分析         tools/LocalTrafficAnalyse
       缺：tools/LocalTrafficAnalyse/.venv/Scripts/python.exe
       补：缺虚拟环境，建好并装上依赖就能跑
           cd tools/LocalTrafficAnalyse
           python -m venv .venv
           .venv\Scripts\python.exe -m pip install -r requirements.txt
  [OK] WatchProgress        tools/WatchProgress
  ...
```

能自动补的直接补上（WatchProgress 的 `dotnet publish` 只要几秒）。
**装 Python 依赖不自动做**——太重、可能要联网，只给确切命令让你自己跑。

只想看不碰：

```bat
python _meta\setup.py --check
```

`start.bat` 会先做一次轻量自检，把没准备好的工具列出来（缺什么、怎么补），
**但不会因为有工具没准备好就拒绝启动**——控制台照常能用，只是那几张卡是灰的。

关掉命令行窗口或按 `Ctrl+C` 退出控制台，**已经启动的工具会继续在后台运行**（这是特性，不是漏洞）。

想彻底关掉控制台又找不到窗口：

```bat
stop.bat
```

命令行参数：

```bat
python console.py --port 7799        # 换端口
python console.py --no-browser       # 只起服务（开机自启用这个）
python console.py --force            # 忽略已存在的实例，强行再起一个
```

---

## 怎么更新

```bat
update.bat
```

一条命令把整个工具箱更新到最新，并说清楚**更新了什么、现在什么状态、接下来该做什么**：

```
── 一、更新了什么 ────────────────────
  分支：main   拉了 3 个提交
  母本：23 份副本已重新分发（DevDoctor/core/_kit.py …）

── 二、现在什么状态 ────────────────────
  工具就绪：7/8
      [!] WatchProgress：启动程序不存在：...\dist\WatchProgress.exe（更新前还能跑）

── 三、接下来该做什么 ────────────────────
  [重建] WatchProgress：源码变了（2 个文件）：dist/ 里的 exe 就是旧的了，必须重新 publish
      cd tools\WatchProgress\src
      dotnet publish -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o ../dist
```

要点：

- **只允许 fast-forward**。本地和远端有分叉就停下报告，
  **不会** reset、不会 checkout 覆盖、不会 stash、不会 force——你的本地提交比更新重要
- **本地有未提交改动就停下**，逐条列出来，不替你 stash 或丢弃
- 更新会改磁盘上的文件，**正在运行的工具可能读到半新半旧的文件**，所以会提示你（但不替你强杀）
- 母本（`_meta/kit.py`、`_meta/webkit.*`、`_meta/syskit.py`）更新后会自动重新分发到各工具
- 重新分发会留下已跟踪文件的改动，**要提交一下**（报告里给命令）：
  `git add -A && git commit -m "同步母本副本"`

只看不动：

```bat
python _meta\update.py --check      :: 看有没有更新、哪些工具缺东西
python _meta\update.py --dry        :: 演练：会做什么，但不写任何东西
```

---

## 界面

- **卡片总览**：每个工具一张卡，实时显示运行状态、PID、端口、运行时长、内存
- **开关**：卡片右上角拨一下就能启停，不用去翻目录找 bat
- **全部启动 / 全部停止**：左侧总控，只作用于勾了「参与总控」的工具
- **日志**：抽屉里实时跟随 stdout/stderr，日志落在 `logs/<id>.log`
- **日志总览**：把各工具的日志和你自己指定的日志文件合成**一条时间线**，错误/警告分底色，可正则筛选、可导出
- **配置中心**：给各工具的配置**建快照**、**比差异**、**一键还原**（还原前自动备份 `.bak`）
- **深浅色**：跟随系统，也可以手动锁定（侧栏左下角切换）
- **设置**：改名称、目录、启动程序、参数、端口、停止方式，全部写回清单
- **添加工具**：填目录后点「自动识别」，会猜出可执行文件 / Python 入口 / Node 脚本
- **筛选与搜索**：按状态过滤，或按名称、标签、路径搜索
- **开机自启**：左下角开关，写的是 `HKCU\...\Run`，随时可撤销

状态每 2.5 秒刷新一次，页面切到后台就暂停轮询。

---

## 加一个新工具

**一条命令**：

```bat
python _meta\add_tool.py MyTool --name "我的工具" --port 9100 --summary "一句话说明"
```

它会生成 `tools/MyTool/`（入口、`core/_kit.py`、前端、`tests/`、`.gitignore`、README），
注册进 `config/tools.json`，然后**真的起一次服务、打一次 `/api/status`、停下来**——
生成完就算数不算数，跑过才算。

```bat
python _meta\add_tool.py MyTool --dry    :: 只看会做什么，一个文件都不写
```

生成完还差三步（一次性的，新工具才需要）：

1. 把工具名加进 `_meta/tests/frontend_smoke.mjs` 的 `TARGETS` 和 `_meta/ci.py` 的 `TOOLS`
2. `git add tools/MyTool config/tools.json` 提交进本仓库
3. `python _meta\sync_kit.py --check` 确认母本副本没有漂移

**也可以手工加**，控制台不挑你怎么加：

**1. 界面里加**：右上角「添加工具」→ 填目录 → 点「自动识别」→ 保存。

**2. 改 `config/tools.json`**（重启控制台生效）：

```json
{
  "id": "my-tool",
  "name": "我的工具",
  "summary": "一句话说明，显示在卡片上",
  "kind": "web",
  "dir": "tools/MyTool",
  "command": [".venv/Scripts/python.exe", "run.py", "--port", "9100"],
  "open": "http://127.0.0.1:9100/",
  "port": 9100,
  "health": "http://127.0.0.1:9100/api/status",
  "stop": { "mode": "quit", "endpoint": "/api/quit", "meta": "app-token" },
  "readyTimeout": 15,
  "tags": ["网络"],
  "color": "teal",
  "autoStart": false,
  "enabled": true
}
```

**3. 调接口**：`POST /api/tools`，字段同上。

### 字段说明

| 字段 | 说明 |
|---|---|
| `command` | 启动命令数组。第一项相对 `dir` 解析；`python.exe` 不存在时自动回退到系统 Python |
| `dir` | 工作目录。相对路径以 SomeTools 根目录为基准，也是默认的进程识别目录 |
| `detect.path` | 可选的进程识别路径。相对路径同样以 SomeTools 根目录为基准，空字符串关闭路径匹配 |
| `port` | 有端口就填，用来兜住「从控制台外启动」的实例；没有留空 |
| `open` | 卡片上「打开界面」的地址；留空则按钮变成「打开目录」 |
| `health` | 健康检查 URL，有 HTTP 响应（含 401）即视为存活 |
| `stop.mode` | `quit` 调退出接口 / `close` 关窗口（WM_CLOSE）/ `kill` 直接结束进程树 |
| `stop.endpoint` `stop.meta` | 退出接口路径；`meta` 指定从页面 `<meta name="...">` 里取令牌 |
| `readyTimeout` | 启动后最多等多久算「起来了」，慢工具（如抓包）调大 |
| `enabled` | 是否参与「全部启动 / 全部停止」 |
| `autoStart` | 控制台起来时是否顺带启动它 |

---

## 它是怎么判断「跑没跑」的

三种信号叠加，谁命中算谁：

1. **进程**：默认按 `dir` 匹配可执行文件路径，装了 `psutil` 还能按命令行/内存精确识别
2. **端口**：TCP 连得上就说明在监听
3. **HTTP**：健康接口有响应就算活着（401 也算，那是鉴权拦的，不是没起）

所以哪怕你绕过控制台，自己双击 `start.bat` 把工具跑起来了，面板上也会显示「运行中 · 外部实例」，
这时点停止一样能把它收掉（按端口/进程反查）。

**停止是有优先级的**，能优雅就不硬来：

```
调用工具自己的退出接口  →  请求窗口关闭（WM_CLOSE）  →  结束进程树
```

本地流量分析走第一条（`POST /api/quit`，令牌从页面 meta 里现取），
WatchProgress 走第二条（等同点窗口右上角的 ×），都不行才强杀。

### 端口以进程为准

工具端口被占时会**自己顺延**（8890 → 8891）。如果还按清单里的静态端口去探测，
就会打到别的程序身上——甚至在点「停止」时把一个无关的应用关掉。

所以控制台的做法是：

- 从进程反查它**实际监听**的端口（`netstat -ano` 解析，不依赖 psutil）
- 反查不到就让服务在 `/api/status` 里自证身份（名字对得上，且端口表确认这个 pid 确实占着它）
- 定位不到就不发退出请求——宁可停不掉，也不误杀
- 卡片上显示真实端口；漂移时显示成 `8891 ← 8890` 并标黄，同时报出占用方的进程名和 pid

工具侧也堵住了另一个坑：Windows 上 `SO_REUSEADDR` 允许**两个进程同时监听一个端口**，
请求随机落到其中一个。工具的服务基类已显式关闭端口复用，端口被占会老老实实报 10048。

---

## 安全边界

控制台能启动任意命令，所以门关得比较紧：

- 只绑 `127.0.0.1`，不监听外网
- 页面令牌由服务端注入，所有 `/api` 请求都要带 `X-Auth-Token`；令牌每次启动随机生成
- 校验 `Host` 与 `Origin`，挡掉 DNS 重绑定和跨站表单提交
- 前端 CSP 只允许同源脚本，无 CDN、无内联脚本
- 清单里的路径就是本机路径，没有联网上报

---

## 目录结构

```
SomeTools/
├─ console.py            入口：起服务、开浏览器、单实例检测
├─ start.bat             双击起控制台（先做一次快速就绪自检）
├─ setup.bat             双击做首次准备（环境检查 + 编译/补齐）
├─ update.bat            双击更新（pull + 重新分发母本 + 报告）
├─ stop.bat              关掉控制台
├─ core/
│  ├─ manifest.py        清单读写与校验（config/tools.json）
│  ├─ probe.py           进程快照 / 端口归属 / HTTP 探测、结束进程
│  ├─ runner.py          启动、停止、重启、状态计算、日志落盘
│  ├─ vault.py           配置中心：快照 / 对比 / 还原
│  ├─ logscope.py        日志聚合：多来源时间线 / 高亮 / 筛选 / 导出
│  └─ server.py          REST API + 静态页面 + 安全校验
├─ web/                  界面（原生 HTML/CSS/JS，无构建）
├─ tools/                被管的工具本体，一个工具一个子目录
│  ├─ LocalTrafficAnalyse/   本地流量分析（外部收录）
│  ├─ WatchProgress/         进程/服务/端口管理器（外部收录，.NET）
│  ├─ DiskMate/              磁盘管家（空间图 + 清扫 + 重复文件 + 下载归档）
│  ├─ DevDoctor/             环境体检（解释器/venv/代理/PATH 诊断）
│  ├─ SnippetBox/            命令面板（常用命令卡片化）
│  ├─ ZombieSweep/           僵尸扫描（已退出未回收的进程 + 无主残留）
│  ├─ StartupAudit/          启动项审计（注册表/启动夹/计划任务/服务）
│  └─ FileUnlock/            文件解锁（谁占着这个文件）
├─ _meta/
│  ├─ kit.py             各工具共用服务外壳的**母本**（后端）
│  ├─ syskit.py          系统类工具共用的底座母本（进程/端口/窗口）
│  ├─ webkit.js          各工具共用的前端底座（取令牌、发请求、弹提示）
│  ├─ webkit.css         各工具共用的前端底座（配色变量、通用零件、布局）
│  ├─ sync_kit.py        把母本分发下去 / --check 查漂移
│  ├─ toolstate.py       「这个工具现在能不能跑、缺什么」的**唯一判断**
│  ├─ setup.py           启动前自检与准备
│  ├─ update.py          更新流程（pull / 重新分发 / 报告）
│  ├─ add_tool.py        新工具脚手架
│  ├─ ci.py              一次跑完全部检查（本地与 CI 同一套）
│  ├─ bench.py           性能基准
│  ├─ check_dup_decls.py 扫前端顶层声明撞名（撞了整页白屏）
│  └─ tests/
│     ├─ harness.py      测试脚手架（沙箱一律在 test/ 下面）
│     ├─ frontend_smoke.mjs  前端冒烟测试
│     ├─ check_css_vars.py / check_css_parse.py / check_layout.py
│     │                   样式母本的三道检查（变量自洽 / Chrome 解析 / 布局）
│     ├─ check_tool_layout.py  量**每个工具的真实页面**在三个宽度下的布局
│     └─ check_privacy.py  隐私与敏感信息检查（机器专属路径、密钥）
├─ config/tools.json     工具清单（可手改）
├─ logs/<id>.log         每个工具的输出
├─ data/state.json       控制台启动过的 PID 记录
├─ data/vault/           配置中心的快照
├─ test/                 破坏性测试的沙箱（跑完就清空）
├─ tests/                控制台自己的测试
└─ docs/ROADMAP.md       规划与落地记录
```

`tools/` 里的每个子目录是**一个工具**，跟控制台在同一个仓库里。
每个工具自己的 `.gitignore` 挡住它的运行时数据（`config/`、`dist/`、`.venv/`、
`snippets.json` …），根 `.gitignore` 不统一管这些。

安全层的实现见 `_meta/kit.py`：各工具 `core/_kit.py` 是它的分发副本，
改动请改母本再同步，别在工具里单独改。

---

## 回归验证

改完代码跑一遍就知道有没有弄坏：

```bat
python _meta\ci.py                :: 跑全部检查（本地与 CI 同一套）
python _meta\verify_all.py        :: 只跑回归验证
python _meta\bench.py             :: 性能基准
```

`ci.py` 依次跑八类检查：编译 / 母本漂移 / 前端声明撞名 / 样式母本（三道）
/ 隐私与敏感信息 / 前端冒烟 / 单元测试 / 回归验证。

| 套件 | 覆盖 |
|---|---|
| `port` | 端口归属：端口被占时，探活 / 停止 / 界面地址都指向真实进程，无关程序毫发无损 |
| `vault` | 配置中心：快照 / 对比 / 还原，以及越权路径与坏内容的拦截 |
| `dupfinder` | 重复文件：三级比对 / 隔离 / 撤销 / 坏路径拦截 |
| `logscope` | 日志聚合：时间线 / 高亮 / 筛选 / 导出 / 移除 |

> **破坏性测试的沙箱在 `test/` 下面。**
> 会删、挪、覆写文件的测试都在这里开一个以用例命名的子目录，用完自动清掉——
> 真实的下载夹和工具配置一秒都不碰。约定见 `test/README.md`。

前端还有两道专门的守门：

- `_meta/check_dup_decls.py` —— 扫顶层声明撞名。`const $` 在两个脚本里各声明一次，
  第二个直接抛 "Identifier has already been declared"，**整页白屏**。
- `_meta/tests/frontend_smoke.mjs` —— 用 Node 把 `webkit.js` + `app.js` 真加载一遍，
  跑完 `boot()`，抓「页面一加载就炸」这类问题。

---

## 前端的公共部分只有一份

各工具的界面外壳（取令牌、发请求、弹提示、建元素、格式化、配色变量、按钮与输入框）
都收在 `_meta/webkit.js` 与 `_meta/webkit.css` 两个母本里，
`sync_kit.py` 负责分发到各工具，`--check` 一次查全部漂移。

改一处就行，不用再改六个地方。各工具自己的品牌色、logo 渐变、布局与组件都留在原处。

```bat
python _meta\sync_kit.py --check    :: 查漂移（CI 里跑这个）
python _meta\sync_kit.py            :: 同步下去
```

---

## 性能

控制台每 2.5 秒轮询一次工具状态。优化过一次，一轮轮询的成本降到了 1/8：

| 指标 | 改前 | 改后 |
|---|---|---|
| 一轮轮询（缓存全冷） | 58.94 ms | **7.37 ms** |
| 一轮轮询（缓存命中） | 41.90 ms | **0.37 ms** |
| 进程全量快照 | 1778 ms | **7.25 ms** |
| 端口归属查询 | 25.79 ms | **0.71 ms** |
| 一次快照的内存 | 245 KB | **108 KB** |
| 每小时额外 CPU | 84.9 秒 | **10.6 秒** |

控制台进程常驻约 26 MB，反复轮询不涨。

关键做法：进程的身份信息（命令行、启动时间）**缓存**住，内存单独读且只给
**真正匹配上的**那几个进程读；端口归属改用 psutil 一次拿全表（比 netstat 快 36 倍）；
端口存活改成查表而不是真去连一次。

---

## 已知限制

- 只在 Windows 上验证过（进程识别、WM_CLOSE、注册表自启都依赖 Win32）
- 不装 `psutil` 也能跑，但只能按进程名 + 端口识别，同名进程多时可能认错
- 控制台自己不是服务，关掉就没有人守着；要常驻可以用「开机自启」或扔进任务计划程序
- 工具的内存数是进程 RSS 之和，与任务管理器的「私有工作集」口径不同，会偏大
