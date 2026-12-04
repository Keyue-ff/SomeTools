"""内置命令清单。

程序启动时把这份清单和用户自己的命令合并（规则见 `store.merge`）：

- 同 id 以**用户那份**为准——用户改过的内置命令不会被新版本覆盖；
- 清单里新增的命令会自动出现在面板上；
- 用户在界面上删掉的内置命令不会再来（记在 `snippets.json` 的 removed 里）。

**cwd 用的是相对工具目录的相对路径**（`store.resolve_cwd` 的约定）：

    "."      = 工具自己的目录
    ".."     = 工具的上一级
    "../.."  = 工具箱根目录（大多数内置命令的默认位置）

不写 cwd 的条目默认用工具箱根目录，所以工具被拷到别的盘、别的层级也不用改。
"""

from __future__ import annotations

BUILTIN_SNIPPETS: list[dict] = [
    # ---------------------------------------------------------- Git
    {
        "id": "git-status",
        "name": "看仓库状态",
        "group": "Git",
        "cmd": ["git", "status", "-sb"],
        "mode": "argv",
        "timeout": 30,
        "params": [],
        "danger": False,
        "note": "短格式，一行一个文件",
    },
    {
        "id": "git-log",
        "name": "最近提交",
        "group": "Git",
        "cmd": ["git", "log", "--oneline", "-{n}"],
        "mode": "argv",
        "timeout": 30,
        "params": [{"key": "n", "label": "条数", "default": "10"}],
        "danger": False,
        "note": "",
    },
    {
        "id": "git-branch",
        "name": "分支列表",
        "group": "Git",
        "cmd": ["git", "branch", "-a", "-vv"],
        "mode": "argv",
        "timeout": 30,
        "params": [],
        "danger": False,
        "note": "本地 + 远程，每个分支带最后一次提交",
    },
    {
        "id": "git-remote",
        "name": "远程仓库",
        "group": "Git",
        "cmd": ["git", "remote", "-v"],
        "mode": "argv",
        "timeout": 30,
        "params": [],
        "danger": False,
        "note": "",
    },
    {
        "id": "git-diff-stat",
        "name": "改动统计",
        "group": "Git",
        "cmd": ["git", "diff", "--stat", "HEAD"],
        "mode": "argv",
        "timeout": 30,
        "params": [],
        "danger": False,
        "note": "工作区 + 暂存区，一共改了哪些文件、多少行",
    },
    {
        "id": "git-diff-file",
        "name": "看某文件改动",
        "group": "Git",
        "cmd": ["git", "diff", "--", "{file}"],
        "mode": "argv",
        "timeout": 30,
        "params": [{"key": "file", "label": "文件", "default": "README.md"}],
        "danger": False,
        "note": "文件是相对仓库根的路径",
    },
    {
        "id": "git-file-log",
        "name": "某文件最近提交",
        "group": "Git",
        "cmd": ["git", "log", "--oneline", "-{n}", "--", "{file}"],
        "mode": "argv",
        "timeout": 30,
        "params": [
            {"key": "n", "label": "条数", "default": "5"},
            {"key": "file", "label": "文件", "default": "README.md"},
        ],
        "danger": False,
        "note": "这个文件最近被谁改过",
    },
    {
        "id": "git-clean",
        "name": "清理未跟踪文件",
        "group": "Git",
        "cmd": ["git", "clean", "-fd"],
        "mode": "argv",
        "timeout": 60,
        "params": [],
        "danger": True,
        "note": "删掉 git 不跟踪的文件和空目录，删了找不回来",
    },

    # ---------------------------------------------------------- 系统
    {
        "id": "disk-free",
        "name": "看磁盘剩余",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "Get-PSDrive -PSProvider FileSystem | Select-Object Name, "
            "@{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}, "
            "@{n='UsedGB';e={[math]::Round($_.Used/1GB,1)}}",
        ],
        "mode": "argv",
        "timeout": 40,
        "params": [],
        "danger": False,
        "note": "每个盘还剩多少",
    },
    {
        "id": "dir-size-top",
        "name": "目录体积 top",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$root=(Get-Location).Path; "
            "Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | "
            "ForEach-Object { $s=(Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force "
            "-ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum; "
            "[pscustomobject]@{Dir=$_.Name; MB=[math]::Round(($s/1MB),1)} } | "
            "Sort-Object MB -Descending | Select-Object -First {n} | Format-Table -AutoSize",
        ],
        "mode": "argv",
        "timeout": 240,
        "params": [{"key": "n", "label": "条数", "default": "8"}],
        "danger": False,
        "note": "统计工作目录下各子目录占了多少",
    },
    {
        "id": "proc-mem-top",
        "name": "进程内存 top",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "Get-Process | Sort-Object WS -Descending | Select-Object -First {n} Name, Id, "
            "@{n='MemMB';e={[math]::Round($_.WS/1MB,1)}} | Format-Table -AutoSize",
        ],
        "mode": "argv",
        "timeout": 60,
        "params": [{"key": "n", "label": "条数", "default": "10"}],
        "danger": False,
        "note": "谁在吃内存",
    },
    {
        "id": "port-listen",
        "name": "监听端口总览",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
            "Sort-Object LocalPort | Select-Object -First 60 LocalAddress, LocalPort, "
            "OwningProcess | Format-Table -AutoSize",
        ],
        "mode": "argv",
        "timeout": 60,
        "params": [],
        "danger": False,
        "note": "本机在听哪些端口",
    },
    {
        "id": "port-owner",
        "name": "某端口谁在占用",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$c=@(Get-NetTCPConnection -LocalPort {port} -ErrorAction SilentlyContinue); "
            "if($c.Count -eq 0){'端口 {port} 当前没有进程占用'} else { $c | ForEach-Object { "
            "$p=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; "
            "[pscustomobject]@{Local=($_.LocalAddress+':'+$_.LocalPort); State=$_.State; "
            "PID=$_.OwningProcess; Process=$(if($p){$p.Name}else{'?'})} } | Format-Table -AutoSize }",
        ],
        "mode": "argv",
        "timeout": 60,
        "params": [{"key": "port", "label": "端口", "default": "8920"}],
        "danger": False,
        "note": "端口被哪个进程占着",
    },
    {
        "id": "sysinfo",
        "name": "系统信息",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; "
            "[pscustomobject]@{Computer=$env:COMPUTERNAME; OS=$os.Caption; Build=$os.BuildNumber; "
            "RAM_GB=[math]::Round($cs.TotalPhysicalMemory/1GB,1); "
            "CPU=$cs.NumberOfLogicalProcessors; "
            "UptimeH=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,1)} | Format-List",
        ],
        "mode": "argv",
        "timeout": 90,
        "params": [],
        "danger": False,
        "note": "系统、内存、CPU、开机时长",
    },
    {
        "id": "startup-count",
        "name": "开机启动项",
        "group": "系统",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$items=@(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue); "
            "'开机启动项共 ' + $items.Count + ' 条'; "
            "$items | Select-Object Name, Location | Format-Table -AutoSize",
        ],
        "mode": "argv",
        "timeout": 90,
        "params": [],
        "danger": False,
        "note": "开机自动跑的东西，看谁在拖慢启动",
    },

    # ---------------------------------------------------------- 网络
    {
        "id": "ping-host",
        "name": "ping 主机",
        "group": "网络",
        "cmd": ["ping", "-n", "4", "{host}"],
        "mode": "argv",
        "timeout": 40,
        "params": [{"key": "host", "label": "主机", "default": "223.5.5.5"}],
        "danger": False,
        "note": "发 4 个包看通不通",
    },
    {
        "id": "tcp-check",
        "name": "测 TCP 端口连通",
        "group": "网络",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$r=Test-NetConnection -ComputerName {host} -Port {port} -WarningAction SilentlyContinue; "
            "[pscustomobject]@{Target=('{host}:{port}'); TcpSucceeded=$r.TcpTestSucceeded; "
            "RemoteAddress=$r.RemoteAddress} | Format-List",
        ],
        "mode": "argv",
        "timeout": 90,
        "params": [
            {"key": "host", "label": "主机", "default": "127.0.0.1"},
            {"key": "port", "label": "端口", "default": "22"},
        ],
        "danger": False,
        "note": "端口通不通、对方地址是什么",
    },
    {
        "id": "local-ip",
        "name": "本机 IP",
        "group": "网络",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | "
            "Select-Object IPAddress, InterfaceAlias | Format-Table -AutoSize",
        ],
        "mode": "argv",
        "timeout": 60,
        "params": [],
        "danger": False,
        "note": "网卡上的 IPv4",
    },
    {
        "id": "curl-head",
        "name": "取响应头",
        "group": "网络",
        "cmd": ["curl.exe", "-sS", "-I", "--max-time", "15", "{url}"],
        "mode": "argv",
        "timeout": 60,
        "params": [{"key": "url", "label": "地址", "default": "https://www.baidu.com"}],
        "danger": False,
        "note": "只取响应头，不下载正文",
    },

    # ---------------------------------------------------------- 开发
    {
        "id": "node-version",
        "name": "Node 版本",
        "group": "开发",
        "cmd": ["node", "--version"],
        "mode": "argv",
        "timeout": 30,
        "params": [],
        "danger": False,
        "note": "",
    },
    {
        "id": "npm-version",
        "name": "npm 版本",
        "group": "开发",
        "cmd": ["npm.cmd", "--version"],
        "mode": "argv",
        "timeout": 60,
        "params": [],
        "danger": False,
        "note": "Windows 上 npm 是 .cmd，直接调 npm 会找不到",
    },
    {
        "id": "python-version",
        "name": "Python 版本",
        "group": "开发",
        "cmd": ["python", "--version"],
        "mode": "argv",
        "timeout": 30,
        "params": [],
        "danger": False,
        "note": "",
    },
    {
        "id": "pip-list",
        "name": "Python 已装依赖",
        "group": "开发",
        "cmd": ["python", "-m", "pip", "list", "--disable-pip-version-check"],
        "mode": "argv",
        "timeout": 90,
        "params": [],
        "danger": False,
        "note": "",
    },
    {
        "id": "npm-ls",
        "name": "Node 依赖",
        "group": "开发",
        "cmd": ["npm.cmd", "ls", "--depth=0"],
        "mode": "argv",
        "timeout": 90,
        "params": [],
        "danger": False,
        "note": "只列一层，以工作目录下的 package.json 为准",
    },
    {
        "id": "pytest",
        "name": "跑测试",
        "group": "开发",
        "cmd": ["python", "-m", "pytest", "-q"],
        "cwd": ".",
        "mode": "argv",
        "timeout": 300,
        "params": [],
        "danger": False,
        "note": "默认跑 SnippetBox 自己的测试；改工作目录就能跑别的项目",
    },

    # ---------------------------------------------------------- 清理
    {
        "id": "empty-recycle",
        "name": "清空回收站",
        "group": "清理",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "try { Clear-RecycleBin -Force -ErrorAction Stop; '回收站已清空' } "
            "catch { '回收站本来就是空的，或清空失败：' + $_.Exception.Message }",
        ],
        "mode": "argv",
        "timeout": 60,
        "params": [],
        "danger": True,
        "note": "回收站里的东西删掉就找不回来了",
    },
    {
        "id": "clean-temp",
        "name": "清理临时目录",
        "group": "清理",
        "cmd": [
            "powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$old=(Get-Date).AddDays(-{days}); "
            "$items=@(Get-ChildItem -LiteralPath $env:TEMP -Force -ErrorAction SilentlyContinue | "
            "Where-Object { $_.LastWriteTime -lt $old }); "
            "'准备清理临时目录里 ' + $items.Count + ' 项（超过 {days} 天没动过）'; "
            "$items | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue; '清理完成'",
        ],
        "mode": "argv",
        "timeout": 180,
        "params": [{"key": "days", "label": "天数", "default": "7"}],
        "danger": True,
        "note": "删 %TEMP% 里超过指定天数没动过的文件",
    },
]

BUILTIN_IDS = frozenset(item["id"] for item in BUILTIN_SNIPPETS)
