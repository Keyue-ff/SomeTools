# StartupAudit · 启动项审计

把 Windows 上的开机自启项**列清楚**，看清楚之后由你决定要不要禁用——而且**禁用一定可逆**。

四类来源：

| 来源 | 在哪 | 怎么禁用 | 怎么恢复 |
|---|---|---|---|
| **注册表** | `HKCU` / `HKLM` 的 `Run`、`RunOnce`（含 32 位视图） | 记下值名、数据、类型、键和视图，再删掉值 | 按记录原样写回 |
| **启动文件夹** | `%APPDATA%` 与 `%ProgramData%` 下的 `Startup` | 把文件**挪**进工具的 `backup/`（不是删） | 挪回原位置 |
| **计划任务** | 触发器是「登录时」或「开机时」的任务 | `schtasks /change /tn <名字> /disable` | `/enable` |
| **服务** | `Start=2`（自动 / 延迟自动）的 Win32 服务 | `sc config <名字> start= demand` | `start= auto`（延迟标记补回去） |

每一笔都记在工具目录的 `startup.json`（已进 `.gitignore`，是运行时数据）。
**只有真的改成功了才记账**——每个动作做完都回读验证，验证不过就不写账。

## 跑起来

```bat
python startupaudit.py                  # 起服务并打开页面
python startupaudit.py --no-browser     # 只起服务
python startupaudit.py --port 8971      # 换端口
```

或者双击 `start.bat`。零依赖，纯标准库，Python 3.10+ 即可。

单独把这个目录拷到别处也能跑——它不依赖仓库里的任何东西。

## 实测本机（2026-12-04，非管理员）

```
整轮扫描（HTTP）        431 毫秒      进程内冷启动 424 / 429 / 469 毫秒
共 152 条：注册表 11 · 启动文件夹 1 · 计划任务 37 · 服务 103
已禁用 17 条（都是本来就被 Windows 禁掉的任务）
可禁用 30 / 不可禁用 122（非管理员：HKLM、服务全部改不动）
对应进程在跑 91 · 没在跑 61 · 未知 0
```

各阶段实测：

```
schtasks /query /xml    150 毫秒   177 个任务，其中 37 个是登录 / 开机触发
tasklist /svc           227 毫秒   服务名 → PID，一次拿全
服务注册表（841 个子键）  22 毫秒   Start=2 的 125 个里 103 个是服务、22 个是驱动
进程全表 + 全部 exe 路径    10 毫秒   277 个进程
注册表 Run / RunOnce      0.4 毫秒
```

> 这些数字会随机器变：实测过程中 HKCU\Run 就从 9 条变到 10 条又变回 9 条
> （有程序在往里写）。**别把某个具体条数当结论。**

## 几条实测换来的坑

1. **HKCU 不受 WOW64 重定向。** 实测本机 `HKCU\...\Run` 的 64 位视图和 32 位视图读到的是
   同一份值；`HKLM` 的两个视图才是两份。照两边各报一遍，HKCU 会凭空多出一倍。
   所以两个视图一样时只报一份。
2. **`schtasks /query /xml` 的字节是 ANSI（实测 cp936），但每一段都写着 `encoding="UTF-16"`。**
   而且它不是一份 XML，是 177 份文档塞在一个 `<Tasks>` 里，每份前面一行 `<!-- 任务全名 -->`。
   整段丢给解析器必挂；一段一段切开才成。
3. **切块的时候要拦住「跨到下一条」。** 某一条缺了 `</Task>`，非贪婪匹配会一路吃到**下一条**的
   `</Task>`，一次丢两条——所以块内用 `(?!<!--)` 封住边界。
4. **`os.access(目录, W_OK)` 在 Windows 上会撒谎。** 实测 `%ProgramData%\...\Startup` 它说可写，
   真去建文件是 `PermissionError`。所以「能不能挪走这个文件」改用 `CreateFileW(DELETE)`
   单独问每一个文件——只开不删，不动文件。
5. **服务不能靠 `ImagePath` 猜「在不在跑」。** 104 个自动服务里 59 个是 svchost 托管的，
   十几个服务共用一个进程，按路径匹配会把「在跑」判成「没在跑」。用 `tasklist /svc`。
6. **68 个服务的 `DisplayName` 是 `@dll,-编号`。** `RegLoadMUIStringW` 能解成本地语言
   （实测每个约 0.3 毫秒），解不开就原样显示，不猜。
7. **`.lnk` 直接按 MS-SHLLINK 解析。** 实测 0.107 毫秒，和 PowerShell `WScript.Shell` 给的
   目标一致（`E:\ollama\ollama app.exe`），而 PowerShell 那条路要 258 毫秒。
   注意 `LinkTargetIDList` 的 2 字节长度**不计入** `IDListSize`，算错一个字节后面全歪。

## 动手的底线

1. **只允许动本次扫描结果里出现过的启动项。** 接口要带 `scanId`，对不上整批拒绝。
2. **每一条都必须在本次扫描结果里找得到**，找不到的**跳过那一个**，不影响其余。
3. **记不清「原值是什么」的条目不许禁用**——扫描时就标 `canDisable: false` 并在 `note` 里说明，
   界面上不给勾选，接口这边再挡一道。
4. **动手前再核一遍现状。** 注册表值被改过、服务启动方式被改过、文件已经不在了——
   统统跳过那一个，不拿旧值去覆盖新值。
5. **系统关键服务不给禁**（`RpcSs` / `DcomLaunch` / `BFE` / `Schedule` / `WinDefend` 等）。
   这条守卫在本机真的会命中，不是摆设。

## 代码结构

```
core/
  audit.py    四类来源的采集与归一、备份账本、禁用 / 恢复
  server.py   HTTP 路由
  _kit.py     服务外壳（由 _meta/kit.py 分发，别单独改）
  _syskit.py  进程底座（由 _meta/syskit.py 分发，别单独改）
web/          界面（原生 HTML/CSS/JS，无构建步骤）
tests/        pytest
```

运行时数据：`startup.json`（备份账本）、`backup/`（被挪走的启动文件）。
测试可以用环境变量 `STARTUPAUDIT_DATA_DIR` 把这两个指到别处。

## 测试

```bat
python -m pytest tests -q
python -m compileall -q .
```

44 个测试。动手的测试只碰**自己造的测试项**（`HKCU\...\Run` 下一个叫
`StartupAuditSelfTest` 的值，命令是无害的 `cmd /c exit`），用完删掉，
绝不碰机器上真实的启动项；账本指到临时目录。
