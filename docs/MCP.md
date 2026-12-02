# MCP 接入指南

把「本地流量分析」的能力通过 **MCP（Model Context Protocol）** 暴露给 Agent 宿主。

MCP 是目前 Agent 工具接入的事实标准，本服务端实现的是 **stdio 传输 + JSON-RPC 2.0**，
**只用 Python 标准库**，不引入任何新依赖 —— 装好 Python + Npcap 就能用。

---

## 一分钟接入

```bat
install-mcp.bat
```

脚本会自动探测 MiniMax Code / WorkBuddy 的运行时数据目录，写入 `mcp.json`。
写完后**重启宿主**，工具就会出现。

想看当前注册情况：

```bat
.venv\Scripts\python.exe tools\install_mcp.py --list
```

卸载：

```bat
.venv\Scripts\python.exe tools\install_mcp.py --uninstall
```

---

## 手动配置（等价片段）

### MiniMax Code / WorkBuddy

数据目录下的 `mcp.json`（**把下面的路径换成你自己的安装目录**）：

```json
{
  "mcpServers": {
    "local-traffic": {
      "type": "stdio",
      "enabled": true,
      "timeout": 120000,
      "command": "C:\\Tools\\LocalTrafficAnalyse\\.venv\\Scripts\\python.exe",
      "args": ["-m", "traffic_analyzer", "--mcp"],
      "env": {
        "PYTHONPATH": "C:\\Tools\\LocalTrafficAnalyse",
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

也可以直接让 Agent 执行：

```
mavis mcp create local-traffic stdio \
  "C:\Tools\LocalTrafficAnalyse\.venv\Scripts\python.exe" \
  -m traffic_analyzer --mcp
```

### 其它 MCP 宿主

服务端本身与宿主无关，只要能配 stdio 就能接：

| 宿主 | 配置位置 | 备注 |
|---|---|---|
| Claude Code | `~/.claude.json` 的 `mcpServers` | 或 `claude mcp add` |
| Codex CLI | `~/.codex/config.toml` 的 `[mcp_servers.local-traffic]` | 需 `type = "stdio"` |
| 任意 MCP 客户端 | — | 只要能启动子进程并按行发 JSON-RPC |

> 本仓库的安装脚本**默认只写 MiniMax Code / WorkBuddy**。需要装到其它宿主时显式指定：
> `python tools/install_mcp.py --agents codex`。

---

## 工具清单（30 个）

### 抓包控制

| 工具 | 作用 |
|---|---|
| `list_interfaces` | 列出可抓包的网卡，附类型判断与抓包建议 |
| `detect_active_interface` | 采样各网卡流量，自动选出当前最活跃的一块 |
| `start_capture` | 开始抓包（网卡留空 = 自动选择；`interfaces` 数组 = 同时抓多块） |
| `stop_capture` | 停止抓包（缓冲区数据保留） |
| `capture_status` | 抓包状态 + 统计 + 防护摘要（含在抓的全部网卡与管理员权限状态） |

### 数据查询

| 工具 | 作用 |
|---|---|
| `query_packets` | 按显示过滤条件查数据包，返回精简字段 |
| `get_packet_detail` | 单包完整字段 + 十六进制原文 |
| `analyze_traffic` | 应用 / 网站 / 类别 / 行为的中文分析摘要 |

### 代理合规防护

| 工具 | 作用 |
|---|---|
| `get_guard_status` | 策略、代理出口、截断能力可用性、越界统计 |
| `set_guard_policy` | 改策略（开关 / 模式 / 演练 / 代理出口 / 规则） |
| `get_guard_violations` | 越界事件明细（含是否已实际截断） |
| `read_system_proxy` | 读 Windows 系统代理，用于一键填代理出口 |
| `block_target` | 手动按地址（可指定作用程序）阻断**出站** |
| `rollback_blocks` | 回滚本工具添加的全部阻断规则 |

### 访客溯源

| 工具 | 作用 |
|---|---|
| `get_attribution_status` | 归属查询配置与配额（是否配了 key、剩余额度、缓存量） |
| `list_visitors` | 访客列表：本地画像 + 已缓存归属，可按来源 / 风险筛选排序 |
| `get_visitor_detail` | 单访客完整画像：风险信号、TLS 指纹、行为、归属与滥用联系方式 |
| `lookup_ip_attribution` | 批量触发归属查询（异步），返回队列状态 |
| `import_web_log` | 导入本地 Web 访问日志（nginx / Apache / IIS W3C / nginx JSON） |
| `block_visitor` | 把访客加入防火墙**入站**阻断，只影响该来源 IP |

### 流重组与跨访客关联

| 工具 | 作用 |
|---|---|
| `get_reassembly_stats` | TCP 流重组统计：完整 HTTP 消息数、明文 HTTP/2 连接数、乱序与重传数 |
| `list_visitor_clusters` | 跨访客关联组：把同一客户端在多个出口 IP 上的活动串成一组 |

### 域名级阻断

| 工具 | 作用 |
|---|---|
| `list_host_blocks` | 查看 hosts 受管区块里的域名阻断清单（只读） |
| `block_domain` | 把域名写进 hosts，让它解析到 0.0.0.0 |
| `unblock_domain` | 解除 hosts 里的域名阻断 |
| `clear_host_blocks` | 清空 hosts 受管区块（区块外的条目不受影响） |

### 告警推送

| 工具 | 作用 |
|---|---|
| `get_alert_config` | 告警配置：总开关、渠道、规则开关与投递历史 |
| `set_alert_config` | 配置告警渠道（webhook / file / console）与规则 |
| `send_test_alert` | 发一条测试告警，验证外部渠道是否通 |

### 导出

| 工具 | 作用 |
|---|---|
| `export_traffic` | 导出 CSV / JSON / PCAP，**返回文件路径** |

> 抓包、防火墙截断与 hosts 域名阻断需要管理员权限。MCP 走 stdio 管道，
> 提权会切断管道，因此 MCP 模式只提示、不提权 —— `capture_status` 会返回
> `is_admin` 与 `admin_only_features`，据此判断工具能不能用。
> 详见 [ADMIN.md](ADMIN.md)。

---

## 访客溯源说明

访客画像分两层：

**本地层（零网络）** —— 抓到入站连接或导入访问日志后立刻可用：

- **TLS 客户端指纹**：JA3 哈希 + 可读画像（版本、密码套件数、扩展集合、ALPN、曲线组），
  并推断客户端工具（浏览器 / curl / Python requests / Go / Java / 扫描器）。
  指纹刻画的是"用什么软件"，**不是身份**。
- **HTTP 指纹**：User-Agent + 请求头顺序指纹。
- **行为信号**：端口扫描、服务枚举、凭据爆破、罕见路径（可能 WebShell）、
  缺少 User-Agent、TLS 指纹轮换、首次出现后的突发探测。

**归属层（出网）** —— 需要显式触发（`lookup_ip_attribution`）或打开自动反查：

- **RDAP**（`rdap.org`）：注册组织、国家、网段、分配日期、**滥用投诉邮箱与电话**。
- **PTR**：反向 DNS，VPS 常在这里暴露供应商与客户名。
- **ipapi.is**：是否机房 / VPN / 代理 / Tor / 滥用源，滥用评分，联系方式。

> **没有 ipapi.is key 时**只能拿到归属与地理，**拿不到机房 / VPN 判定**，
> 接口会返回 `note` 字段明确说明。免费账号（1000 次/天）在
> <https://ipapi.is/app/signup> 申请，key 填进「访客」页即可。

**触发方式默认是手动**：「访客」页的「新访客自动反查」开关默认关闭，
关闭时全程零外部请求。**「高风险访客自动拉黑」开关也默认关闭**，
打开后仅对"机房来源且滥用评分高"的访客自动加**入站**阻断规则。

**拉黑访客用的是 `dir=in`**（阻断对方访问本机），与代理合规的
`dir=out`（阻断本机直连外网）是两套规则，回滚时一并清除。

---

## 设计取舍

**1. 大数据不塞进上下文。**
`query_packets` 最多返回 300 条精简字段；`analyze_traffic` 返回摘要而不是原始表。
需要完整数据时用 `export_traffic`，它返回文件路径，由 Agent 自己去读。

**2. 有副作用的动作单独成工具。**
`start_capture` / `stop_capture` / `block_target` / `rollback_blocks` / `set_guard_policy`
各自独立，描述里写清影响范围，Agent 不会误触。

**3. stdout 是协议通道。**
所有日志走 stderr，避免污染 JSON-RPC 报文流。

**4. 退出时自动回滚。**
收到 SIGINT / SIGTERM 时会回滚自建的防火墙规则，避免留下"隐形断网"。
另外启动时会清理上次强杀残留的规则（按 `LocalTrafficAnalyse-` 前缀）。

**5. 支持接入已有实例。**
```bat
python -m traffic_analyzer --mcp --attach http://127.0.0.1:8791 --token <访问令牌>
```
Web 界面和 Agent 就能共用同一个抓包会话。令牌从界面注入页面时能拿到，
也可以用环境变量 `LTA_TOKEN`。

---

## 权限说明

| 能力 | 需要管理员 |
|---|---|
| 列出网卡、读系统代理、查询与分析已有数据 | 否 |
| 抓包（多数网卡） | **是** |
| 防火墙阻断出站流量 | **是** |

Agent 宿主要以管理员身份运行，否则 `block_target` 会返回
"添加防火墙规则需要管理员权限"，而抓包会返回权限错误。

---

## 协议实现要点

- 支持的协议版本：`2025-06-18` / `2025-03-26` / `2024-11-05`，
  客户端请求哪个就回应哪个。
- 支持方法：`initialize`、`notifications/initialized`、`ping`、`tools/list`、
  `tools/call`、`resources/list`、`prompts/list`。
- 未知方法返回 JSON-RPC `-32601`；工具参数非法返回 `-32602`；
  业务失败返回 `-32000` 并带上中文原因。
- 工具出错时返回 `isError: true` 而不是抛协议错误，方便 Agent 读到具体原因。

---

## 自检

```bat
.venv\Scripts\python.exe .verify\mcp_smoke.py
```

会按 JSON-RPC 走一遍 `initialize` → `tools/list` → 三次 `tools/call`，
确认握手、工具清单和实际调用都正常（不抓包、不联网）。
