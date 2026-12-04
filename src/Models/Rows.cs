using System.Drawing;

namespace WatchProgress.Models;

/// <summary>进程行数据。轻量 POCO：不做属性变更通知，界面按需重绘。</summary>
public sealed class ProcessRow
{
    public int Pid { get; init; }
    public string Name { get; set; } = "";
    public double Cpu { get; set; }
    public double MemMb { get; set; }
    public double PrivateMb { get; set; }
    public int Threads { get; set; }
    public int Handles { get; set; }
    public DateTime? StartTime { get; set; }
    public string? Path { get; set; }
    public string? Company { get; set; }
    public string? Description { get; set; }
    public ProcGroup Group { get; set; } = ProcGroup.Unknown;
    public string SubCategory { get; set; } = "";
    public int ServiceCount { get; set; }
    public Icon? Icon { get; set; }

    /// <summary>完整命令行（选中时按需读取）。</summary>
    public string? CommandLine { get; set; }
    /// <summary>从命令行推断出的项目目录。</summary>
    public string? ProjectPath { get; set; }

    public string GroupText => ProcCatalog.GroupName(Group);
    public bool IsCritical => ProcCatalog.IsCritical(Name);

    public string CpuText => Cpu <= 0 ? "-" : $"{Cpu:F1}%";

    /// <summary>0=空闲 3=低 1=中 2=高。</summary>
    public int CpuLevel => Cpu <= 0.05 ? 0 : Cpu >= 70 ? 2 : Cpu >= 35 ? 1 : 3;

    public string MemText => MemMb < 1
        ? $"{MemMb * 1024:F0} KB"
        : MemMb < 1024 ? $"{MemMb:F1} MB" : $"{MemMb / 1024:F2} GB";

    public string StartText => StartTime?.ToString("MM-dd HH:mm") ?? "-";

    private string? _blob;
    /// <summary>搜索用合并文本（惰性构建并缓存）。</summary>
    public string SearchBlob => _blob ??=
        $"{Name}\n{Pid}\n{Path}\n{SubCategory}".ToLowerInvariant();

    public void InvalidateSearchBlob() => _blob = null;
}

public sealed class ServiceRow
{
    public string Name { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string Description { get; init; } = "";
    public string Status { get; set; } = "";
    public string StartType { get; init; } = "";
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string ExecutablePath { get; init; } = "";
    public string Group { get; init; } = "";
    public string Ports { get; set; } = "";

    public bool IsRunning => Status.Equals("Running", StringComparison.OrdinalIgnoreCase);
    public bool CanControl => !Group.Equals("驱动", StringComparison.Ordinal);

    public string StatusText => Status switch
    {
        "Running" => "正在运行",
        "Stopped" => "已停止",
        "StartPending" => "正在启动",
        "StopPending" => "正在停止",
        "Paused" => "已暂停",
        "PausePending" => "正在暂停",
        "ContinuePending" => "正在恢复",
        _ => Status
    };

    public string StartTypeText => StartType switch
    {
        "Automatic" => "自动",
        "Manual" => "手动",
        "Disabled" => "已禁用",
        "Boot" => "引导",
        "System" => "系统",
        _ => StartType
    };

    public string PidText => Pid > 0 ? Pid.ToString() : "-";

    private string? _blob;
    public string SearchBlob => _blob ??=
        $"{Name}\n{DisplayName}\n{Description}\n{Group}\n{ProcessName}\n{Ports}".ToLowerInvariant();
}

public enum PortKind
{
    Other,
    DevServer,   // 开发服务器（Vite / Next / Uvicorn…）
    Database,
    Remote,
    WindowsShare,
    SystemPort,
    Forwarder    // Docker / WSL / SSH 转发，真实服务不在本进程
}

public sealed class PortRow
{
    public string Protocol { get; init; } = "";
    public string LocalAddress { get; init; } = "";
    public int LocalPort { get; init; }
    public string RemoteAddress { get; init; } = "";
    public int RemotePort { get; init; }
    public string State { get; init; } = "";
    public int Pid { get; init; }
    public string ProcessName { get; set; } = "";
    public string Purpose { get; set; } = "";
    public PortKind Kind { get; set; } = PortKind.Other;

    /// <summary>进程可执行文件完整路径。</summary>
    public string ProcessPath { get; set; } = "";
    /// <summary>进程完整命令行（含启动参数）。</summary>
    public string CommandLine { get; set; } = "";
    /// <summary>从命令行推断出的项目目录（开发服务器的真实工作位置）。</summary>
    public string ProjectPath { get; set; } = "";

    public bool IsListening => State.Equals("LISTEN", StringComparison.OrdinalIgnoreCase);
    public bool IsForwarder => Kind == PortKind.Forwarder;

    public string StateText => State switch
    {
        "LISTEN" => "监听中",
        "ESTABLISHED" => "已连接",
        "TIME_WAIT" => "等待关闭",
        "CLOSE_WAIT" => "等待关闭",
        "SYN_SENT" => "连接中",
        "SYN_RECV" => "连接中",
        "FIN_WAIT1" => "断开中",
        "FIN_WAIT2" => "断开中",
        "CLOSING" => "断开中",
        "LAST_ACK" => "断开中",
        "-" => "—",
        _ => State
    };

    public string RemoteEndpoint => RemotePort > 0 ? $"{RemoteAddress}:{RemotePort}" : "-";

    /// <summary>绑在所有网卡上（同网段能连）还是只在本机回环。</summary>
    public bool Exposed { get; set; }

    /// <summary>对外 / 本机 —— 给界面显示用。</summary>
    public string ScopeText => Exposed ? "对外" : "本机";

    private string? _blob;
    public string SearchBlob => _blob ??=
        $"{Protocol} {LocalAddress} {LocalPort} {RemoteAddress} {RemotePort} {State} {StateText} {Pid} {ProcessName} {Purpose} {ScopeText} {ProcessPath} {CommandLine}"
            .ToLowerInvariant();

    public void InvalidateSearchBlob() => _blob = null;
}

public sealed class StartupRow
{
    public string Name { get; init; } = "";
    public string Command { get; init; } = "";
    public string Location { get; init; } = "";
    public string Publisher { get; init; } = "";
    public string ExePath { get; init; } = "";
    public bool Enabled { get; set; } = true;

    private string? _blob;
    public string SearchBlob => _blob ??=
        $"{Name}\n{Command}\n{Location}\n{Publisher}".ToLowerInvariant();
}
