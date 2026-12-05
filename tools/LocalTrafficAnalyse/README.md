# 本地流量分析（LocalTrafficAnalyse）

轻量级本地流量检测与代理分析工具。基于 **Scapy + Npcap** 抓包，**纯 Python 标准库** 提供 Web 界面与 MCP 服务端。

**全部数据只在本机**：抓包内容只存在内存里，归属查询是可选功能且只查 IP 的注册信息，不查真人身份。

---

## 它能做什么

| 能力 | 说明 |
|---|---|
| **实时抓包** | 单网卡或多网卡同时抓，明文 HTTP 逐包解析 + **TCP 流重组**还原完整请求 |
| **代理合规防护** | 判定"绕过代理出口"的流量并**截断**，可按程序 / 域名 / 地址限定作用域 |
| **访客溯源** | 本地画像（TLS 指纹、请求节奏、风险信号）+ 可选的 IP 归属查询（机房 / VPN / 滥用源） |
| **跨访客关联** | 把同一客户端在多个出口 IP 上的活动串成一组，还原攻击者的 IP 池；给出置信度与理由 |
| **本地被动 DNS** | 从抓到的 DNS 应答积累「域名 ↔ IP」解析历史，换了 IP 也能顺着域名找到人 |
| **域名级阻断** | 写 hosts 把域名指向 `0.0.0.0`，换 IP、换浏览器都挡不住 |
| **多网卡同时抓包** | 每块网卡一个捕获通道，共用同一条解析管线 |
| **告警推送** | 安全事件推到 webhook / 本地文件 / 终端 |
| **MCP 服务端** | 把上述能力暴露给 Agent 宿主（MiniMax Code / Claude Code / Codex 等） |

---

## 环境要求

- **Windows**（抓包、防火墙、hosts 都依赖 Windows 机制；代码里有部分跨平台兜底，但不保证）
- **Python 3.10+**
- **Npcap**（抓包驱动）—— <https://npcap.com/>
- 管理员权限（抓包 / 截断 / hosts 写入需要，见下文）

依赖只有两个，都装在 `requirements.txt` 里：

```
scapy>=2.5.0     # 抓包
psutil>=5.9.0    # 可选：进程关联与方向判断，缺失时自动降级
```

---

## 快速开始

```bat
start.bat
```

脚本会自动创建虚拟环境、装依赖、启动应用并打开桌面窗口。

手动方式：

```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python run_desktop.py
```

常用参数：

```bat
run.py --interface auto          # 自动选择最活跃的网卡
run.py --interfaces WLAN,以太网   # 同时抓多块网卡
run.py --bpf "tcp port 443"      # BPF 过滤
run.py --admin-mode off          # 不请求管理员权限（只做分析）
run.py --mcp                     # 以 MCP 服务端方式运行
```

---

## 管理员权限

工具的三项核心能力在 Windows 上**必须**管理员权限：Npcap 抓包、防火墙截断、hosts 域名阻断。

工具会**自己弹 UAC 对话框请求授权**，你点「是」即可；点「否」则以普通权限运行，并明确告诉你哪些功能不可用。

| 模式 | 行为 |
|---|---|
| `auto`（默认） | 请求；被拒绝就降级运行 |
| `require` | 请求；被拒绝就不启动 |
| `off` | 完全不提权 |

界面侧栏常驻权限提示，并提供「以管理员身份重启」按钮。

详见 [docs/ADMIN.md](docs/ADMIN.md)。

---

## MCP 接入

把能力暴露给 Agent 宿主：

```bat
install-mcp.bat
```

脚本自动探测 MiniMax Code / WorkBuddy 的运行时数据目录并写入 `mcp.json`，写完**重启宿主**即可看到 30 个工具。

手动配置与其它宿主见 [docs/MCP.md](docs/MCP.md)。

> MCP 走 stdio 管道，**提权会切断管道**，因此 MCP 模式只提示、不提权。
> `capture_status` 会返回 `is_admin`，Agent 据此判断工具能不能用。

---

## 项目结构

```
traffic_analyzer/          主包
├── analyzer.py             原始字节 → 结构化记录（不依赖 Scapy）
├── capture.py              抓包管理：网卡枚举、多网卡、启停
├── stream.py               TCP 流重组 + HTTP/1.1 分帧 + h2c 帧解析
├── hpack.py                HPACK 解码器（RFC 7541）
├── flows.py                连接流聚合与自动分析
├── classifier.py           应用 / 站点 / 类别归类
├── behavior.py             行为识别（同步、更新、登录等）
├── policy.py               防护策略与路由判定
├── enforcer.py             截断执行（防火墙 / 进程 / 告警三后端）
├── hostsfile.py            域名级阻断（hosts 受管区块）
├── visitors.py             访客本地画像与风险判定
├── fingerprint.py          JA3 / TLS 画像 / HTTP 头序指纹
├── correlate.py            跨访客关联（把 IP 池串成一个人）+ 置信度评分
├── dnshistory.py           本地被动 DNS：域名 ↔ IP 解析历史
├── attribution.py          IP 归属查询（RDAP / PTR / ipapi.is）
├── weblog.py               Web 访问日志解析（nginx / Apache / IIS）
├── elevation.py            管理员权限自提升（UAC）
├── alerts.py               告警推送（webhook / 文件 / 终端）
├── config.py               本地配置持久化
├── server.py               REST API + 静态页面 + 导出
├── mcp_server.py           MCP 服务端（JSON-RPC 2.0 / stdio）
└── static/                 前端（无框架、无外部资源）

tests/                      单元与集成测试
docs/                       文档
tools/install_mcp.py        MCP 安装脚本
.verify/                    端到端与渲染验证脚本（不含浏览器配置产物）
```

---

## 安全设计

工具本身要抓包、改防火墙、写 hosts，权限很高，所以它对**自己的输出**也很克制：

- **只在本机**：抓包内容只在内存里，关掉即消失；不向任何第三方上报流量。
- **归属查询不等于身份查询**：IP 只能查到注册组织、所属机房、滥用联系方式，**不能定位到真人**。
- **只查 IP 本身**：不查端口、不查域名、不查具体请求内容。
- **有节制地出网**：归属查询默认关闭；ipapi.is 触发 429 后立刻停止当天后续请求，绝不重试风暴。
- **密钥不外泄**：ipapi.is 的 key 单独放在 `config/ipapi.key`，**永不经接口返回**；告警 webhook 地址在接口里是打码的。
- **只清理自己的痕迹**：防火墙规则带专属前缀，回滚只删自己建的，不碰用户已有规则。
- **hosts 只碰受管区块**：文件里其它任何一行逐字节保持不变，写前自动备份。
- **不终止被监控进程**：截断只作用于流量，不改变进程行为。
- **前端零外部依赖**：无 CDN、无内联脚本，CSP 为 `style-src 'self'`。

**仓库里不包含任何真实数据**：`.gitignore` 已排除 `config/`（含密钥）、`cache/`、浏览器配置目录与抓包产物、导出的会话与报告。

---

## 测试

```bat
.venv\Scripts\python -m pytest tests/ -q
```

端到端与渲染验证脚本在 `.verify/`：

| 脚本 | 作用 |
|---|---|
| `e2e_features.py` | 新增功能的接口层端到端验证 |
| `e2e_insights.py` | 溯源增强：DNS 解析历史 → 请求节奏 → 关联组 → 跨重启保留 |
| `e2e_guard_egress.py` | 代理出口截断：真实 baidu.com 直连 + 真实防火墙规则（需管理员） |
| `e2e_persistence.py` | 配置持久化与重启恢复（跑完自动还原配置） |
| `e2e_guard.py` / `e2e_apps.py` | 防护判定与应用识别（真实流量） |
| `e2e_behavior_server.py` | 起一个后台服务，供手动验证行为识别 |
| `mcp_smoke.py` | MCP 协议握手与工具清单 |
| `edge_check.mjs` | Edge 无头渲染检查（7 个视图 + console 错误） |

> `mcp_smoke.py` 建议**单独串行运行**：与其它测试并发时，Npcap 枚举会被拖慢而假超时。
> `e2e_guard.py` 与 `e2e_guard_egress.py` 需要管理员权限：没有时会弹 UAC
> 请求授权，提权后的实例把结果写回临时文件，由父进程读取后打印。
> 关联进程 PID 在 Windows 上要提权才能读到 —— 否则 Edge 这类外部程序的
> 外连会被记成「无进程」，那是权限限制，不是产品缺陷。

### 上传前自检

推仓库前先跑一遍自检，确认没有密钥、真实抓包、绝对路径混进去：

```bat
.venv\Scripts\python tools\check_release.py
```

它按 git 的忽略规则取出「将会提交的文件」，逐个扫描：

- 密钥形态（ipapi.is key、GitHub token、硬编码 secret、私钥、页面令牌）
- webhook 地址（带 token 的那种）
- 本机绝对路径（盘符路径、用户目录）
- 编码问题（UTF-8 BOM、批处理 LF 换行）

发现问题时退出码为 1。`--all` 会连被忽略的目录也一起扫。

---

## 文档

| 文档 | 内容 |
|---|---|
| [docs/IP-RECON.md](docs/IP-RECON.md) | 访客溯源：本地画像、归属查询、跨访客关联 |
| [docs/ADMIN.md](docs/ADMIN.md) | 管理员权限：UAC 提权、权限模式、端口交接 |
| [docs/ENHANCEMENTS.md](docs/ENHANCEMENTS.md) | TCP 流重组、跨访客关联、域名阻断、多网卡、告警推送 |
| [docs/MCP.md](docs/MCP.md) | MCP 接入指南与工具清单 |

---

## 边界与已知限制

- **HTTPS 上的 HTTP/2 请求头看不到**。TLS 加密了头部，只能从 ClientHello 的 ALPN 判断"协商了 h2"，拿不到具体路径 —— 这是加密的必然结果。
- **明文 HTTP/1.1 与 h2c** 可完整还原请求行、响应头与正文。
- **hosts 是全机生效的**，改动会影响本机所有程序；本工具只管理带标记的受管区块。
- **防火墙截断**在当前会话**没有管理员权限时无法验证**（需要提权）。
- 访客画像与关联分析是**辅助信号**，不是定论；ASN 组只说明"同一机房"，不等于同一个人。
