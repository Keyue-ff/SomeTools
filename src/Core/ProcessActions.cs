using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using Microsoft.Win32;
using WatchProgress.Models;

namespace WatchProgress.Core;

public static class ProcessActions
{
    /// <summary>结束单个进程。返回是否成功与提示信息。</summary>
    public static (bool Ok, string Message) Kill(int pid, string name)
    {
        if (ProcCatalog.IsCritical(name))
            return (false, $"「{name}」是系统关键进程，结束它会导致系统崩溃或立即重启，已阻止该操作。");

        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill();
            return (true, $"已结束 {name} (PID {pid})");
        }
        catch (ArgumentException)
        {
            return (false, $"进程 {pid} 已不存在");
        }
        catch (Exception ex)
        {
            return (false, $"无法结束 {name} (PID {pid})：{Explain(ex)}");
        }
    }

    /// <summary>结束进程及其全部子进程。</summary>
    public static (bool Ok, string Message) KillTree(int pid, string name)
    {
        if (ProcCatalog.IsCritical(name))
            return (false, $"「{name}」是系统关键进程，已阻止结束进程树。");

        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            return (true, $"已结束 {name} 及其子进程 (PID {pid})");
        }
        catch (ArgumentException)
        {
            return (false, $"进程 {pid} 已不存在");
        }
        catch (Exception ex)
        {
            return (false, $"无法结束进程树：{Explain(ex)}");
        }
    }

    private static string Explain(Exception ex)
    {
        // Win32 错误码 5 = 拒绝访问
        if (ex is System.ComponentModel.Win32Exception w32)
        {
            return w32.NativeErrorCode == 5
                ? "权限不足。请点击左上角「以管理员身份重启」后再试。"
                : w32.Message;
        }
        return ex.Message;
    }

    public static void OpenFileLocation(string? path) => OpenFileLocation(path, null);

    /// <summary>在资源管理器中定位文件；失败时通过 toast 给出明确原因，而不是静默无反应。</summary>
    public static void OpenFileLocation(string? path, Action<string, bool>? toast)
    {
        if (string.IsNullOrEmpty(path))
        {
            toast?.Invoke("没有可用的文件路径", true);
            return;
        }
        if (!File.Exists(path))
        {
            toast?.Invoke("文件不存在：" + path, true);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            toast?.Invoke("打开失败：" + ex.Message, true);
        }
    }

    public static void OpenInBrowser(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
    }

    /// <summary>把进程优先级调整为指定值。</summary>
    public static (bool Ok, string Message) SetPriority(int pid, ProcessPriorityClass priority)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.PriorityClass = priority;
            return (true, "优先级已调整");
        }
        catch (Exception ex) { return (false, Explain(ex)); }
    }
}

public static class ServiceActions
{
    public static (bool Ok, string Message) Start(string name)
    {
        try
        {
            using var sc = new ServiceController(name);
            if (sc.Status == ServiceControllerStatus.Running) return (true, "服务已在运行");
            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(8));
            return (true, $"服务 {name} 已启动");
        }
        catch (Exception ex) { return (false, $"启动失败：{Explain(ex)}"); }
    }

    public static (bool Ok, string Message) Stop(string name)
    {
        try
        {
            using var sc = new ServiceController(name);
            if (sc.Status == ServiceControllerStatus.Stopped) return (true, "服务已停止");
            sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(8));
            return (true, $"服务 {name} 已停止");
        }
        catch (Exception ex) { return (false, $"停止失败：{Explain(ex)}"); }
    }

    public static (bool Ok, string Message) Restart(string name)
    {
        var s = Stop(name);
        if (!s.Ok) return s;
        Thread.Sleep(300);
        return Start(name);
    }

    private static string Explain(Exception ex)
    {
        if (ex is InvalidOperationException) return "服务不可用或已被删除";
        if (ex is System.ComponentModel.Win32Exception w32)
            return w32.NativeErrorCode == 5 ? "权限不足，请以管理员身份重启后再试" : w32.Message;
        return ex.Message;
    }
}

/// <summary>开机启动项采集与管理（读取注册表 Run 键与启动文件夹）。</summary>
public static class StartupSampler
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ApprovedKey32 = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";

    public static List<StartupRow> Sample()
    {
        var list = new List<StartupRow>();

        ReadRun(Registry.CurrentUser, RunKey, "当前用户 (HKCU)", RegistryHive.CurrentUser, list, false);
        ReadRun(Registry.LocalMachine, RunKey, "本机 (HKLM)", RegistryHive.LocalMachine, list, false);
        ReadRun(Registry.LocalMachine, @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            "本机 32位 (HKLM)", RegistryHive.LocalMachine, list, true);

        // 启动文件夹
        AddStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "启动文件夹 (用户)", list);
        AddStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "启动文件夹 (公共)", list);

        return list.OrderBy(r => r.Location).ThenBy(r => r.Name).ToList();
    }

    private static void ReadRun(RegistryKey root, string path, string location, RegistryHive hive,
        List<StartupRow> list, bool is32)
    {
        try
        {
            using var key = root.OpenSubKey(path, false);
            if (key is null) return;

            var approved = ReadApproved(hive, is32 ? ApprovedKey32 : ApprovedKey);

            foreach (var name in key.GetValueNames())
            {
                var cmd = key.GetValue(name) as string ?? "";
                if (string.IsNullOrWhiteSpace(cmd)) continue;

                bool enabled = !approved.TryGetValue(name, out var b) || IsEnabled(b);

                list.Add(new StartupRow
                {
                    Name = name,
                    Command = cmd,
                    Location = location,
                    ExePath = ExtractExe(cmd),
                    Publisher = GuessPublisher(ExtractExe(cmd)),
                    Enabled = enabled
                });
            }
        }
        catch { }
    }

    private static Dictionary<string, byte[]> ReadApproved(RegistryHive hive, string subKey)
    {
        var dict = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var key = root.OpenSubKey(subKey, false);
            if (key is null) return dict;
            foreach (var n in key.GetValueNames())
                if (key.GetValue(n) is byte[] b) dict[n] = b;
        }
        catch { }
        return dict;
    }

    private static bool IsEnabled(byte[] b) => b.Length == 0 || (b[0] & 1) == 0;

    /// <summary>切换启动项启用状态（写入 StartupApproved，与任务管理器使用同一机制，可逆）。</summary>
    public static bool SetEnabled(StartupRow row, bool enable)
    {
        try
        {
            RegistryHive hive = row.Location.Contains("HKCU") || row.Location.Contains("用户")
                ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
            bool is32 = row.Location.Contains("32位");
            string sub = is32 ? ApprovedKey32 : ApprovedKey;

            using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var key = root.OpenSubKey(sub, writable: true) ?? root.CreateSubKey(sub);
            if (key is null) return false;

            var data = new byte[12];
            data[0] = enable ? (byte)0x02 : (byte)0x03;
            key.SetValue(row.Name, data, RegistryValueKind.Binary);
            return true;
        }
        catch { return false; }
    }

    private static void AddStartupFolder(string folder, string label, List<StartupRow> list)
    {
        try
        {
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) return;
            foreach (var file in Directory.GetFiles(folder))
            {
                var fn = Path.GetFileName(file);
                if (fn.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                list.Add(new StartupRow
                {
                    Name = Path.GetFileNameWithoutExtension(file),
                    Command = file,
                    Location = label,
                    ExePath = file,
                    Publisher = GuessPublisher(file),
                    Enabled = true
                });
            }
        }
        catch { }
    }

    private static string ExtractExe(string cmd)
    {
        if (string.IsNullOrWhiteSpace(cmd)) return "";
        cmd = cmd.Trim();
        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            return end > 1 ? cmd[1..end] : cmd;
        }
        int sp = cmd.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (sp > 0) return cmd[..(sp + 4)];
        int s2 = cmd.IndexOf(' ');
        return s2 > 0 ? cmd[..s2] : cmd;
    }

    private static string GuessPublisher(string exe)
    {
        try
        {
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) return "";
            var vi = FileVersionInfo.GetVersionInfo(exe);
            return vi.CompanyName?.Trim() ?? "";
        }
        catch { return ""; }
    }
}

/// <summary>资源管理器打开辅助。</summary>
public static class Shell
{
    public static void OpenFolder(string? path, Action<string, bool>? toast = null)
    {
        if (string.IsNullOrEmpty(path))
        {
            toast?.Invoke("没有可用的目录", true);
            return;
        }
        if (!Directory.Exists(path))
        {
            toast?.Invoke("目录不存在：" + path, true);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            toast?.Invoke("打开失败：" + ex.Message, true);
        }
    }
}
