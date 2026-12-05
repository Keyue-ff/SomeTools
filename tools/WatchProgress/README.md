# WatchProgress · 轻量进程管理器

一个用来平替 Windows 任务管理器的轻量工具：**常驻内存约 20 MB**，专注进程 / 服务 / 端口三件事，支持分类、搜索、结束进程。

---

## 为什么它更轻

| | 任务管理器 | WatchProgress |
|---|---|---|
| 内存（私有工作集） | 60–150 MB（打开性能页更高） | **约 20 MB** |
| 数据来源 | WMI / 性能计数器 | 直接调用 Win32 / NtQuerySystemInformation |
| 单次采样耗时 | — | **约 7–20 ms** |
| 磁盘占用 | 系统组件 | 单个 **440 KB** 的 exe |

实现上的几个关键取舍：

- **不用 WMI**。WMI 首次查询会拉起整个服务栈，延迟和内存都高。这里改用 `NtQuerySystemInformation(SystemProcessInformation)`，一次系统调用拿回所有进程的线程数、句柄数、工作集、CPU 时间，也不需要逐个 `OpenProcess`（因此 SYSTEM 权限的进程也能读到内存，不会显示 0）。
- **UI 用 WinForms 而不是 WPF**。同等规模界面下 WPF 基线就要 120 MB，WinForms 只要 10 MB。整个界面是自绘的（标题栏、卡片、表格、下拉、复选、分类树），所以看起来并不"原生古董"。
- **表格用虚拟模式**。`DataGridView` 只按需向数据源取值，不为 300+ 行创建任何行对象；刷新时只重绘，不重建。
- **主题与刷新都可控**。采样间隔 1–5 秒可调，可随时暂停，窗口最小化时自动停止采样。

---

## 功能

### 1. 系统概览
CPU、内存、网络吞吐三张实时卡片，磁盘占用条，系统信息（计算机名 / 版本 / 运行时长 / 进程线程数 / 句柄总数），以及**资源占用 TOP 6** 一键跳转。

### 2. 进程
- 列：进程名称（带图标）、PID、CPU、内存、线程数、分类、启动时间
- **搜索**：进程名 / PID / 路径 / 分类，实时过滤
- **分类筛选**：左侧树形结构，一级分「系统 / 应用 / 未知」，二级细分为
  - 系统：内核与核心、服务宿主、系统组件、系统工具
  - 应用：浏览器、开发工具、办公文档、影音娱乐、通讯社交、游戏、虚拟化与容器、安全防护、其它应用
  - 每个节点实时显示进程数量
- **结束进程**：单个结束、批量结束、结束进程树；系统关键进程（csrss、wininit、lsass 等）会被主动拦截并说明原因
- 右侧详情面板：CPU / 内存 / 线程 / 句柄四项指标、分类、公司、描述、启动时间、完整文件路径
- 右键菜单：结束进程 / 结束进程树 / 打开文件位置 / 复制路径 / 复制信息 / 查看该进程占用的端口

### 3. 服务
- 756 个服务（含驱动），列：显示名称、服务名、状态、启动类型、PID、宿主进程、**监听端口**、归属
- 归属自动区分为 Microsoft / 第三方 / 驱动
- 筛选：全部 / 正在运行 / 已停止 / Microsoft / 第三方 / 驱动
- 可直接启动、停止、重启服务（需管理员权限，界面会提示）

### 4. 端口
- TCP / TCP6 / UDP / UDP6 全部连接，列：协议、本地端口、本地地址、状态、远程地址、PID、进程、**用途 / 识别**、**可达范围**
- **可达范围**：这一列标的是「**同网段的人能不能连上**」。
  绑在 `0.0.0.0` 或 `::` 上的是**对外**（同网段能连，安全上要留意），
  绑在 `127.0.0.1` 或 `::1` 上的只在本机。
  筛选用「对外开放的」就能只看这一类。
- **服务识别**：不再只是"Web / HTTP""动态端口"这种粗分类，而是结合**命令行**判断真实服务
  - 开发服务器：`Vite 开发` / `Vite 预览` / `Next.js` / `Nuxt` / `Webpack` / `Angular` / `FastAPI` / `Flask` / `Django` / `Spring Boot` / `ASP.NET Core` / `Jupyter` / `Streamlit` / `Ollama`…
  - 数据库：`MySQL` / `PostgreSQL` / `Redis` / `MongoDB` / `SQL Server` / `Elasticsearch`…
  - **端口转发**：`Docker 转发` / `WSL 转发` / `SSH 隧道` / `内网穿透`
  - 认不出具体框架时退回运行时（`Node.js` / `Python` / `Java`），再退回端口约定（`Vite 默认端口` / `Redis 端口`…）
- **底部详情条**：选中任意一条，即可看到
  - 进程完整路径
  - **完整命令行**（这才是开发者真正要看的东西）
  - **项目目录**：从命令行参数自动推断；相对路径（如 `python server.js`）会结合进程工作目录解析
  - 一键「打开进程位置」「打开项目目录」「复制命令」
- **Docker / WSL 转发场景**：如果某个端口其实是被 Docker 转发的，会明确标注，并提供「查询容器」按钮 —— 直接问 Docker 是哪个容器在监听（如 `容器 my-app · 镜像 node:20 · Up 2 hours`）
- 筛选：全部 / 仅监听 / 已建立连接 / 开发服务器 / 数据库 / 端口转发 / 系统端口 / **对外开放的**
- 双击行：优先打开项目目录，其次打开可执行文件位置；打不开时会明确告知原因，不再静默无反应

### 5. 开机启动
- 读取 HKCU / HKLM / 32 位 Run 键与两个启动文件夹
- 点状态胶囊即时启用/禁用（走 Windows 官方 `StartupApproved` 机制，与任务管理器一致，可随时恢复）

---

## 快捷键

| 按键 | 作用 |
|---|---|
| `Ctrl + 1` ~ `Ctrl + 5` | 切换 概览 / 进程 / 服务 / 端口 / 启动项 |
| `Ctrl + F` | 聚焦搜索框 |
| `F5` | 立即刷新 |
| `Delete` | 结束选中进程（进程页） |
| `Enter` | 打开选中进程的文件位置 |
| 双击行 | 打开文件所在位置 |
| 双击标题栏 | 最大化 / 还原 |

**窗口操作**：拖动标题栏空白处移动窗口；鼠标移到窗口边缘或四角会出现缩放光标，按住拖动即可调整大小；标题栏上的搜索框和按钮不会被误触发拖动。

启动参数：`WatchProgress.exe --page 2` 可直接打开服务页（0 概览、1 进程、2 服务、3 端口、4 启动项）。

### 排查某个端口"找不到文件"

```bash
WatchProgress.exe --dump-port 4173
```

结果会写到 `%TEMP%\wp_port_dump.txt`，包含该端口的进程、路径、命令行、项目目录、**可达范围**（对外/本机），以及（若是转发端口）对应的 Docker 容器。适合排查"端口被占用了但不知道是谁"的情况。

---

## 运行要求

- Windows 10 / 11（x64）
- [.NET 9 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/9.0)（若未安装，可用自包含方式重新发布，见下）
- 结束受保护进程、启停服务需要管理员权限 —— 左下角点「以管理员身份重启」即可

---

## 从源码构建

```bash
cd src
dotnet build -c Release

# 轻量单文件（依赖本机 .NET 运行时，约 440 KB）
dotnet publish -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o ../dist

# 完全自包含（约 70 MB，可拷给没装运行时的机器）
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o ../dist-standalone
```

---

## 源码结构

```
src/
├─ Program.cs                 入口：单实例、DPI、全局异常
├─ Core/
│  ├─ NativeMethods.cs        Win32/NT API：进程查询、端口表、图标、内存、权限
│  ├─ ProcessSampler.cs       进程采样（增量、零托管分配）+ 系统总体指标
│  ├─ ServiceSampler.cs       服务枚举（SCM + 注册表）
│  ├─ PortSampler.cs          TCP/UDP 端口表
│  └─ ProcessActions.cs       结束进程、服务启停、启动项读写
├─ Models/
│  ├─ ProcCatalog.cs          ★ 分类规则表（新增分类只改这里）
│  └─ Rows.cs                 进程/服务/端口/启动项数据模型
└─ UI/
   ├─ Theme.cs                配色、字体、DPI 缩放
   ├─ AppState.cs             采样调度与状态广播
   ├─ MainForm.cs             无边框主窗、标题栏、导航、状态栏
   ├─ Controls/               自绘控件：按钮、下拉、复选、卡片、进度条、分类树、表格
   └─ Views/                  概览 / 进程 / 服务 / 端口 / 启动项
```

### 想加一个进程分类？

打开 `src/Models/ProcCatalog.cs`，在 `AppRules` 数组里加一行即可，例如：

```csharp
(SubMedia, new[] { "vlc", "potplayer", "musicbee", "你的进程名" }),
```

一级分类走 `KernelNames` / `ServiceHostNames` / `SysToolNames` 三个集合，判定顺序是：内核核心 → 服务宿主 → 系统目录 → 应用关键词 → 兜底。

---

## 已知限制

- 进程图标只有 16×16（系统小图标），放大窗口不会变清晰
- 部分受保护进程（如 Defender 的核心进程）无法结束，会提示权限不足
- 服务页的「监听端口」是共享宿主进程（svchost）可见的端口集合，同一 svchost 上的多个服务会显示同一组端口
- 启动文件夹里的项目只能在资源管理器里管理（与任务管理器行为一致）
