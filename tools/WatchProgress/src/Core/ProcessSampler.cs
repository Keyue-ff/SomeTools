using System.Diagnostics;
using System.Drawing;
using System.IO;
using WatchProgress.Models;

namespace WatchProgress.Core;

public sealed record ProcessSnapshot(
    IReadOnlyDictionary<int, ProcessRow> Rows,
    List<ProcessRow> Added,
    List<int> Removed,
    double ElapsedMs,
    double TotalCpuPercent);

/// <summary>
/// 进程采样器。
/// 关键设计：全部通过 Win32 API 直接读取，不创建 System.Diagnostics.Process 对象——
/// 后者在访问 Threads / HandleCount / WorkingSet 时会生成大量临时托管对象，导致 GC 堆持续膨胀。
/// </summary>
public sealed class ProcessSampler
{
    private readonly Dictionary<int, ProcessRow> _rows = new();
    private readonly Dictionary<int, double> _lastCpuMs = new();
    private readonly Dictionary<string, Icon?> _iconCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly int _coreCount = Environment.ProcessorCount;
    private DateTime _lastTick = DateTime.MinValue;

    public ProcessSampler()
    {
        IconsEnabled = Environment.GetEnvironmentVariable("WP_NOICON") != "1";
    }

    public bool IconsEnabled { get; set; }

    public ProcessSnapshot Sample()
    {
        var sw = Stopwatch.StartNew();
        var now = DateTime.UtcNow;
        double elapsedMs = _lastTick == DateTime.MinValue ? 0 : (now - _lastTick).TotalMilliseconds;
        _lastTick = now;

        var entries = NativeMethods.QueryAllProcesses();
        var alive = new HashSet<int>(entries.Count);
        var added = new List<ProcessRow>();
        double totalCpu = 0;

        foreach (var e in entries)
        {
            int pid = e.Pid;
            if (pid <= 0) continue;
            alive.Add(pid);

            string name = e.Name;
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];
            if (string.IsNullOrEmpty(name)) name = pid == 0 ? "System Idle Process" : pid == 4 ? "System" : $"PID {pid}";

            if (!_rows.TryGetValue(pid, out var row) || !row.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                row = new ProcessRow { Pid = pid, Name = name };
                FillStatic(row);
                _rows[pid] = row;
                _lastCpuMs.Remove(pid);
                added.Add(row);
            }

            if (e.Threads > 0) row.Threads = e.Threads;
            if (e.Handles > 0) row.Handles = e.Handles;
            row.MemMb = e.WorkingSetMb;
            row.PrivateMb = e.PrivateMb;
            if (row.StartTime is null && e.StartTime is { } st) row.StartTime = st;

            if (e.CpuMs >= 0 && elapsedMs > 50)
            {
                if (_lastCpuMs.TryGetValue(pid, out var prev))
                {
                    double delta = e.CpuMs - prev;
                    if (delta < 0) delta = 0;
                    double pct = delta / elapsedMs * 100.0 / _coreCount;
                    row.Cpu = Math.Round(Math.Min(pct, 100.0), 1);
                    totalCpu += row.Cpu;
                }
                _lastCpuMs[pid] = e.CpuMs;
            }
        }

        var removed = new List<int>();
        foreach (var pid in _rows.Keys)
        {
            if (!alive.Contains(pid))
            {
                removed.Add(pid);
                _lastCpuMs.Remove(pid);
            }
        }
        foreach (var pid in removed) _rows.Remove(pid);

        sw.Stop();
        return new ProcessSnapshot(_rows, added, removed, sw.Elapsed.TotalMilliseconds,
            Math.Round(Math.Min(totalCpu, 100), 1));
    }

    private void FillStatic(ProcessRow row)
    {
        string? path = null;
        try { path = NativeMethods.GetProcessPath(row.Pid); } catch { }

        var (group, sub) = ProcCatalog.Classify(row.Name, path, null);

        row.Path = path;
        row.Group = group;
        row.SubCategory = sub;

        if (IconsEnabled) row.Icon = LoadIcon(path);
    }

    private static readonly Dictionary<string, (string? Company, string? Description)> VersionCache
        = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>按需读取版本信息（只在查看详情时调用，避免批量读取拖累内存）。</summary>
    public static (string? Company, string? Description) ReadVersionInfo(string? path)
    {
        if (string.IsNullOrEmpty(path)) return (null, null);
        lock (VersionCache)
        {
            if (VersionCache.TryGetValue(path, out var cached)) return cached;
        }

        (string?, string?) result = (null, null);
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            var c = string.IsNullOrWhiteSpace(vi.CompanyName) ? null : vi.CompanyName.Trim();
            var d = string.IsNullOrWhiteSpace(vi.FileDescription) ? null : vi.FileDescription.Trim();
            result = (c, d);
        }
        catch { }

        lock (VersionCache)
        {
            if (VersionCache.Count > 500) VersionCache.Clear();
            VersionCache[path] = result;
        }
        return result;
    }

    private Icon? LoadIcon(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        lock (_iconCache)
        {
            if (_iconCache.TryGetValue(path, out var cached)) return cached;
        }

        Icon? result = null;
        IntPtr hIcon = IntPtr.Zero;
        try
        {
            hIcon = NativeMethods.GetSmallIconHandle(path);
            if (hIcon != IntPtr.Zero)
            {
                using var tmp = Icon.FromHandle(hIcon);
                result = (Icon)tmp.Clone();
            }
        }
        catch { result = null; }
        finally { NativeMethods.DestroyIconHandle(hIcon); }

        lock (_iconCache)
        {
            if (_iconCache.Count > 600) _iconCache.Clear();
            _iconCache[path] = result;
        }
        return result;
    }

    public ProcessRow? Get(int pid) => _rows.TryGetValue(pid, out var r) ? r : null;
}

/// <summary>单个磁盘卷的占用信息（用具名属性以便数据绑定）。</summary>
public sealed record DiskInfo(string Name, string Label, double UsedGb, double TotalGb, double Percent);

/// <summary>系统总体状态（CPU / 内存 / 磁盘 / 网络）。</summary>
public sealed class SystemMonitor
{
    private ulong _prevIdle, _prevKernel, _prevUser;
    private long _prevNetRx, _prevNetTx;
    private DateTime _prevTime = DateTime.MinValue;

    public double CpuPercent { get; private set; }
    public double MemTotalGb { get; private set; }
    public double MemUsedGb { get; private set; }
    public double MemPercent { get; private set; }
    public double NetRxKbps { get; private set; }
    public double NetTxKbps { get; private set; }
    public List<DiskInfo> Disks { get; } = new();

    public void Sample(bool sampleDisk = false)
    {
        if (NativeMethods.GetSystemTimes(out var idle, out var kernel, out var user))
        {
            ulong i = idle.ToUInt64(), k = kernel.ToUInt64(), u = user.ToUInt64();
            if (_prevKernel != 0)
            {
                ulong di = i - _prevIdle, dk = k - _prevKernel, du = u - _prevUser;
                ulong total = dk + du;
                if (total > 0)
                {
                    double busy = (double)(total - di) / total * 100.0;
                    CpuPercent = Math.Round(Math.Clamp(busy, 0, 100), 1);
                }
            }
            _prevIdle = i; _prevKernel = k; _prevUser = u;
        }

        var mem = NativeMethods.GetMemoryStatus();
        if (mem.ullTotalPhys > 0)
        {
            MemTotalGb = mem.ullTotalPhys / 1073741824.0;
            double avail = mem.ullAvailPhys / 1073741824.0;
            MemUsedGb = MemTotalGb - avail;
            MemPercent = Math.Round(MemUsedGb / MemTotalGb * 100, 1);
        }

        try
        {
            long rx = 0, tx = 0;
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                try
                {
                    var st = ni.GetIPStatistics();
                    rx += st.BytesReceived;
                    tx += st.BytesSent;
                }
                catch { }
            }

            var now = DateTime.UtcNow;
            if (_prevTime != DateTime.MinValue)
            {
                double sec = (now - _prevTime).TotalSeconds;
                if (sec > 0.2)
                {
                    NetRxKbps = Math.Max(0, (rx - _prevNetRx) / 1024.0 / sec);
                    NetTxKbps = Math.Max(0, (tx - _prevNetTx) / 1024.0 / sec);
                }
            }
            _prevNetRx = rx;
            _prevNetTx = tx;
            _prevTime = now;
        }
        catch { }

        if (sampleDisk) SampleDisks();
    }

    private void SampleDisks()
    {
        Disks.Clear();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                try
                {
                    double total = d.TotalSize / 1073741824.0;
                    double free = d.TotalFreeSpace / 1073741824.0;
                    if (total <= 0) continue;
                    double used = total - free;
                    Disks.Add(new DiskInfo(d.Name, $"{d.Name.TrimEnd('\\')} · {d.DriveFormat}",
                        Math.Round(used, 1), Math.Round(total, 1), Math.Round(used / total * 100, 1)));
                }
                catch { }
            }
        }
        catch { }
    }
}
