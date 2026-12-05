using System.Diagnostics;
using WatchProgress.Core;
using WatchProgress.Models;

namespace WatchProgress.UI;

/// <summary>
/// 应用状态与刷新调度。采样在后台线程执行，结果回到 UI 线程后广播事件。
/// 各页面自行订阅 Updated 事件增量刷新，不依赖数据绑定。
/// </summary>
public sealed class AppState
{
    private readonly ProcessSampler _sampler = new();
    private readonly SystemMonitor _monitor = new();
    private readonly System.Windows.Forms.Timer _timer;
    private readonly SynchronizationContext _ctx;
    private bool _busy;
    private int _tick;

    public List<ProcessRow> Processes { get; } = new();
    public Dictionary<int, ProcessRow> ByPid { get; } = new();
    public List<ServiceRow> Services { get; private set; } = new();
    public List<PortRow> Ports { get; private set; } = new();
    public List<StartupRow> Startups { get; private set; } = new();
    public Dictionary<int, List<int>> PidPorts { get; private set; } = new();

    public double Cpu { get; private set; }
    public double CpuTotal { get; private set; }
    public double MemPercent { get; private set; }
    public double MemUsedGb { get; private set; }
    public double MemTotalGb { get; private set; }
    public double NetRx { get; private set; }
    public double NetTx { get; private set; }
    public double SampleMs { get; private set; }
    public string SelfMemText { get; private set; } = "-";
    public long HandleTotal { get; private set; }
    public int ThreadTotal { get; private set; }
    public List<DiskInfo> Disks { get; private set; } = new();

    public bool IsElevated { get; private set; }
    public bool Paused { get; set; }

    /// <summary>当前所在页面：0 概览 1 进程 2 服务 3 端口 4 启动项。</summary>
    public int CurrentPage { get; set; }

    public int IntervalSeconds
    {
        get => _interval;
        set { _interval = Math.Clamp(value, 1, 10); _timer.Interval = _interval * 1000; }
    }
    private int _interval = 2;

    public event Action? Updated;
    public event Action? PortsUpdated;
    public event Action? ServicesUpdated;
    public event Action? StartupsUpdated;

    public AppState()
    {
        _ctx = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        _timer = new System.Windows.Forms.Timer { Interval = 2000 };
        _timer.Tick += async (_, _) => await TickAsync();
        IsElevated = NativeMethods.IsElevated();
    }

    public void Start()
    {
        _ = RefreshAllAsync();
        _timer.Start();
    }

    public void Stop() => _timer.Stop();

    public async Task RefreshAllAsync()
    {
        await TickAsync();
        await RefreshServicesAsync();
        await RefreshStartupsAsync();
    }

    private async Task TickAsync()
    {
        if (_busy || Paused) return;
        if (MainForm.Instance is { WindowState: FormWindowState.Minimized }) return;

        _busy = true;
        try
        {
            var snap = await Task.Run(() => _sampler.Sample());

            // 合并到主列表
            foreach (var pid in snap.Removed)
            {
                if (ByPid.Remove(pid, out var old)) Processes.Remove(old);
            }
            foreach (var row in snap.Added)
            {
                ByPid[row.Pid] = row;
                Processes.Add(row);
            }

            long handles = 0; int threads = 0;
            foreach (var r in Processes) { handles += r.Handles; threads += r.Threads; }
            HandleTotal = handles;
            ThreadTotal = threads;

            await Task.Run(() => _monitor.Sample(sampleDisk: (_tick % 5) == 0));

            Cpu = _monitor.CpuPercent;
            CpuTotal = snap.TotalCpuPercent;
            MemPercent = _monitor.MemPercent;
            MemUsedGb = _monitor.MemUsedGb;
            MemTotalGb = _monitor.MemTotalGb;
            NetRx = _monitor.NetRxKbps;
            NetTx = _monitor.NetTxKbps;
            SampleMs = snap.ElapsedMs;
            Disks = _monitor.Disks;

            try
            {
                using var self = Process.GetCurrentProcess();
                SelfMemText = $"{self.WorkingSet64 / 1048576.0:F0} MB";
            }
            catch { }

            Updated?.Invoke();

            if (CurrentPage == 3 && (_tick % 2) == 0) await RefreshPortsAsync();
            if (CurrentPage == 2 && (_tick % 8) == 0) await RefreshServicesAsync();

            _tick++;
        }
        catch { }
        finally { _busy = false; }
    }

    public async Task RefreshPortsAsync()
    {
        try
        {
            var names = new Dictionary<int, string>(Processes.Count);
            foreach (var p in Processes) names[p.Pid] = p.Name;

            var (rows, listens) = await Task.Run(() =>
            {
                var r = PortSampler.Sample(names, out var lp);
                return (r, lp);
            });

            Ports = rows;
            PidPorts = listens;
            PortsUpdated?.Invoke();
        }
        catch { }
    }

    public async Task RefreshServicesAsync()
    {
        try
        {
            var names = new Dictionary<int, string>(Processes.Count);
            foreach (var p in Processes) names[p.Pid] = p.Name;
            var ports = PidPorts;

            Services = await Task.Run(() => ServiceSampler.Sample(names, ports));
            ServicesUpdated?.Invoke();
        }
        catch { }
    }

    public async Task RefreshStartupsAsync()
    {
        try
        {
            Startups = await Task.Run(StartupSampler.Sample);
            StartupsUpdated?.Invoke();
        }
        catch { }
    }

    // ==================== 操作 ====================
    public void Kill(ProcessRow row, bool tree, Action<string, bool> toast)
    {
        var (ok, msg) = tree
            ? ProcessActions.KillTree(row.Pid, row.Name)
            : ProcessActions.Kill(row.Pid, row.Name);
        toast(msg, !ok);
    }

    public void ToggleStartup(StartupRow row, Action<string, bool> toast)
    {
        if (row.Location.Contains("启动文件夹"))
        {
            toast("启动文件夹中的项目请通过「打开文件所在位置」自行管理", true);
            return;
        }
        bool target = !row.Enabled;
        if (StartupSampler.SetEnabled(row, target))
        {
            row.Enabled = target;
            toast($"已{(target ? "启用" : "禁用")}启动项：{row.Name}", false);
        }
        else toast("修改启动项失败（需要管理员权限）", true);
    }

    // ==================== 系统信息 ====================
    public string MachineText => Environment.MachineName;
    public string OsText
    {
        get
        {
            var v = Environment.OSVersion.Version;
            return $"{(v.Build >= 22000 ? "Windows 11" : "Windows 10")} · Build {v.Build}";
        }
    }
    public string UptimeText
    {
        get
        {
            var t = TimeSpan.FromMilliseconds(Environment.TickCount64);
            return t.Days > 0 ? $"{t.Days} 天 {t.Hours} 小时" : $"{t.Hours} 小时 {t.Minutes} 分";
        }
    }
}
