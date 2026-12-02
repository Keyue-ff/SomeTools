# DevDoctor · 开发环境体检

开发环境出问题往往不报错，只「诡异」：明明装了却 import 不到、pip 突然用不了、昨天还能跑的脚本今天找不到模块。这些大多是**环境悄悄漂了**——解释器换了、venv 搬过家、代理关了但变量还留着。

DevDoctor 把这些地方挨个体检一遍。**只诊断，不修改**：每条问题给出证据（路径、版本、配置行）和该敲的命令，改不改、怎么改由你决定。

---

## 快速开始

```bat
start.bat
```

浏览器停在 `http://127.0.0.1:8910/`，点「开始体检」，3 秒左右出报告。也可以由 SomeTools 控制台统一启停。

```bat
python doctor.py --no-browser --port 8911
```

Python 3.10+，零第三方依赖。

---

## 查哪些东西

| 分组 | 具体检查 |
|---|---|
| **Python 解释器** | PATH 里所有 python、`py -0p` 注册的所有版本、各自版本号、哪个在 PATH 里第一个生效；微软商店占位符；`PYTHONHOME` / `PYTHONPATH` 是否被强行设置 |
| **虚拟环境** | 逐个 venv 验证：基座解释器还在不在、`pyvenv.cfg` 里记的路径是否已失效（搬家痕迹）、`pip.exe` 内嵌的解释器路径是否还有效、`site-packages/*.pth` 挂载是否断链、声明版本与实际版本是否一致 |
| **Node 生态** | PATH 里几个 node、各自版本、npm registry 指向 |
| **代理与网络** | 环境变量与 Windows 系统代理是否冲突、指着的本地端口是否真的在监听 |
| **Git** | 版本、`user.name` / `user.email` 是否配、`core.autocrlf` 是否开着 |
| **PATH** | 不存在的目录、重复项、路径长度是否逼近 2048 上限 |
| **系统设置** | 长路径支持（260 字符上限）、`py` 启动器、PowerShell 执行策略 |

---

## 软件源（右上角「软件源」）

pip 和 npm 都能配好几个地方，最终只有一个生效。面板里直接把这件事摊开：

- **现在生效的是哪个源、来自哪一处**（环境变量 / 用户级 pip.ini / 全局 pip.ini、~/.npmrc）
- **被覆盖的配置**会点名列出——"我明明换源了怎么还是慢"基本都是这里
- **全部测速**：并发打六个候选源，标出毫秒数与成败
- **使用**：一键切换。pip 写 `%APPDATA%\pip\pip.ini`，npm 写 `~/.npmrc`，**改之前先备份 .bak**，其它键原样保留

候选源：清华 TUNA、阿里云、中科大、腾讯云、华为云、官方 PyPI；npm 侧是 npmmirror、腾讯云、cnpmjs、官方。

## 新建虚拟环境（右上角「新建环境」）

- **参考已有环境**：从扫到的 venv 里挑一个，自动带出它的父目录和基座解释器版本——"照着这个再建一个"就能一步到位
- 选解释器（自动列出 PATH 与 `py -0p` 里所有可用版本，商店占位符不出现）
- 可选 `--system-site-packages`
- 填了 `requirements.txt` 就在建完后自动 `pip install -r`，日志实时滚动
- 建完自动把这个目录加进体检范围

## 报告怎么组织的

顶部一排分类胶囊（Python 解释器 / 虚拟环境 / 软件源与镜像 / Node 生态 / 代理与网络 / Git 配置 / PATH / 系统设置），
点哪个只看哪一类；每组内部按「严重 → 警告 → 提示 → 正常」排序，不用在几十条里找红色的。

体检是**并行**跑的：各组同时开工，整份报告 0.7 秒左右（之前串行要 3 秒多）。

---

## 两类它最擅长抓的问题

**一、venv 搬过家**

```
LocalTrafficAnalyse\.venv · 配置里记着已经不存在的路径
  F:\WorkBuddyUse\LocalTrafficAnalyse\.venv
  → python -m pip --version

LocalTrafficAnalyse\.venv · pip.exe 里写死的路径已失效
  pip.exe → F:\WorkBuddyUse\LocalTrafficAnalyse\.venv\Scripts\python.exe
  → "…\LocalTrafficAnalyse\.venv\Scripts\python.exe" -m pip --version
```

venv 整个目录被移动/重命名后，`python.exe` 照样能跑，但 `pip.exe` 是把解释器路径编译进二进制的启动器，会直接失效。这类问题不会在报错里告诉你原因，只表现为「pip 装不上」。

**二、代理关了但变量还在**

```
代理端口没在监听：7897
  端口 7897 ← 系统代理
  HTTP_PROXY = http://127.0.0.1:65084
```

两套代理设置各指一个端口，其中一个已经关了。所有走那套设置的请求都会卡住超时，看起来像「网明明是通的」。

---

## 项目目录

体检默认扫这两个地方找 venv：**本工具所在的项目根**（如果装在 SomeTools 里，就是 SomeTools 的上一层）和 **用户目录**，深度 4 层。

右上角可以加减目录，选择会存进 `config.json`。目录越多、层级越深，体检越慢——虚拟环境检查有 20 秒的时间预算，超时会把已找到的部分返回。

---

## 接口

只绑 `127.0.0.1`，令牌注入页面，`/api` 请求带 `X-Auth-Token`，并校验 `Host` / `Origin`。

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/status` | 版本、端口、当前体检状态、项目目录 |
| POST | `/api/report/run` | 开始体检（`{roots:[...]}` 可顺带改目录） |
| GET | `/api/report` | 进度与报告 |
| POST | `/api/roots` | 设置项目目录 |
| POST | `/api/pick-folder` | 弹目录选择框 |
| POST | `/api/reveal` | 在资源管理器里定位 |
| POST | `/api/quit` | 退出 |

---

## 目录结构

```
DevDoctor/
├─ doctor.py             入口
├─ core/
│  ├─ checks.py          全部体检项（每项独立 try，互不影响）
│  └─ server.py          REST API + 页面
├─ web/                  界面
└─ config.json           项目目录（运行时生成）
```

---

## 已知限制

- 只在 Windows 上验证（注册表、`py -0p`、执行策略、盘符都是 Windows 概念）
- 体检会执行几个只读命令（`python -c ...`、`npm config get`、`Get-ExecutionPolicy`），所以有 2–5 秒耗时；不联网
- venv 只按目录名 `.venv` / `venv` / `env` 识别，自定义名字的环境扫不到
- 不判断「这个包该不该装」——它只看环境结构是否自洽，不看业务依赖
- 不会自动修复：改环境是有副作用的操作，交给人判断
