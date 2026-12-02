using System.Runtime.InteropServices;
using Microsoft.Win32;
using WatchProgress.Models;

namespace WatchProgress.Core;

/// <summary>
/// 服务枚举：使用 SCM 的 EnumServicesStatusEx（一次调用即返回名称/状态/PID），
/// 启动类型与镜像路径走注册表读取，比逐个 QueryServiceConfig 快一个数量级。
/// </summary>
public static class ServiceSampler
{
    private const int SC_MANAGER_CONNECT = 0x0001;
    private const int SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const int SC_ENUM_PROCESS_INFO = 0;
    private const uint SERVICE_TYPE_ALL = 0x3F;
    private const uint SERVICE_STATE_ALL = 0x3;
    private const int ERROR_MORE_DATA = 234;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(IntPtr hSCManager, int infoLevel, uint serviceType,
        uint serviceState, IntPtr services, uint bufSize, out uint bytesNeeded, out uint servicesReturned,
        IntPtr resumeHandle, string? groupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    private static string StateName(uint state) => state switch
    {
        1 => "Stopped",
        2 => "StartPending",
        3 => "StopPending",
        4 => "Running",
        5 => "ContinuePending",
        6 => "PausePending",
        7 => "Paused",
        _ => "Unknown"
    };

    private static string StartTypeName(int v) => v switch
    {
        0 => "Boot",
        1 => "System",
        2 => "Automatic",
        3 => "Manual",
        4 => "Disabled",
        _ => "Unknown"
    };

    public static List<ServiceRow> Sample(IReadOnlyDictionary<int, string> pidToProcess,
        IReadOnlyDictionary<int, List<int>> pidToPorts)
    {
        var list = new List<ServiceRow>(320);
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return list;

        try
        {
            uint bufSize = 256 * 1024;
            IntPtr buffer = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                uint bytesNeeded, returned;
                bool ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL,
                    buffer, bufSize, out bytesNeeded, out returned, IntPtr.Zero, null);

                if (!ok && Marshal.GetLastWin32Error() == ERROR_MORE_DATA)
                {
                    Marshal.FreeHGlobal(buffer);
                    bufSize = Math.Max(bytesNeeded + 16384, bufSize);
                    buffer = Marshal.AllocHGlobal((int)bufSize);
                    ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL,
                        buffer, bufSize, out bytesNeeded, out returned, IntPtr.Zero, null);
                }

                if (!ok) return list;

                int structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESS>();

                using var servicesKey = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services", writable: false);

                for (int i = 0; i < returned; i++)
                {
                    IntPtr ptr = buffer + i * structSize;
                    var entry = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(ptr);
                    string name = Marshal.PtrToStringUni(entry.lpServiceName) ?? "";
                    string display = Marshal.PtrToStringUni(entry.lpDisplayName) ?? name;
                    var st = entry.ServiceStatusProcess;
                    int pid = (int)st.dwProcessId;

                    int startVal = 3;
                    string imagePath = "";
                    string description = "";

                    if (servicesKey is not null && !string.IsNullOrEmpty(name))
                    {
                        using var svcKey = servicesKey.OpenSubKey(name, false);
                        if (svcKey is not null)
                        {
                            startVal = svcKey.GetValue("Start") is int s ? s : 3;
                            imagePath = svcKey.GetValue("ImagePath") as string ?? "";
                            description = svcKey.GetValue("Description") as string ?? "";
                        }
                    }

                    bool isDriver = (st.dwServiceType & 0x0B) != 0;
                    string group;
                    if (isDriver) group = "驱动";
                    else if (LookingLikeMicrosoft(name, display, imagePath)) group = "Microsoft";
                    else group = "第三方";

                    if (description.StartsWith("@", StringComparison.Ordinal)) description = "";

                    pidToProcess.TryGetValue(pid, out var procName);
                    string ports = "";
                    if (pid > 0 && pidToPorts.TryGetValue(pid, out var plist) && plist.Count > 0)
                        ports = string.Join(", ", plist.Take(8)) + (plist.Count > 8 ? " …" : "");

                    if (display.StartsWith("@", StringComparison.Ordinal) || string.IsNullOrWhiteSpace(display))
                        display = name;

                    var row = new ServiceRow
                    {
                        Name = name,
                        DisplayName = display,
                        Description = description,
                        StartType = StartTypeName(startVal),
                        ExecutablePath = CleanImagePath(imagePath, pid, pidToProcess),
                        Group = group,
                        Pid = pid,
                        ProcessName = procName ?? "",
                        Ports = ports
                    };
                    row.Status = StateName(st.dwCurrentState);
                    list.Add(row);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch { }
        finally { CloseServiceHandle(scm); }

        return list;
    }

    private static string CleanImagePath(string imagePath, int pid, IReadOnlyDictionary<int, string> pidToProcess)
    {
        if (!string.IsNullOrEmpty(imagePath))
        {
            var p = imagePath.Trim().Trim('"');
            int idx = p.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (idx > 0) p = p[..(idx + 4)];
            return p;
        }
        if (pid > 0 && pidToProcess.ContainsKey(pid)) return pidToProcess[pid] + ".exe";
        return "";
    }

    private static bool LookingLikeMicrosoft(string name, string display, string imagePath)
    {
        if (imagePath.Contains(@"\System32\", StringComparison.OrdinalIgnoreCase) ||
            imagePath.Contains(@"\SysWOW64\", StringComparison.OrdinalIgnoreCase) ||
            imagePath.Contains(@"\WinSxS\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (imagePath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase)) return true;
        if (name.StartsWith("W32Time", StringComparison.OrdinalIgnoreCase)) return true;
        if (display.Contains("Microsoft", StringComparison.OrdinalIgnoreCase)) return true;
        // 常见的 Windows 内置服务前缀
        string[] msPrefixes =
        {
            "windefend", "wscsvc", "wuauserv", "bits", "dnscache", "dhcp", "nsi", "eventlog",
            "schedule", "themes", "audio", "cryptsvc", "trustedinstaller", "wsearch", "lanman",
            "netlogon", "plugplay", "power", "profsvc", "seclogon", "sysmain", "termservice",
            "vmcompute", "wbengine", "winrm", "wlan", "wpdbusenum", "wudfsvc"
        };
        foreach (var p in msPrefixes)
            if (name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}
