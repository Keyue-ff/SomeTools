using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace WatchProgress.Core;

/// <summary>
/// Win32 API 封装。全部为轻量同步调用，不依赖 WMI（WMI 首次查询需加载服务，内存与延迟都高）。
/// </summary>
internal static class NativeMethods
{
    // ---------------- 进程 ----------------
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint PROCESS_TERMINATE = 0x0001;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint flags,
        [Out] StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetSystemTimes(out FILETIME idle, out FILETIME kernel, out FILETIME user);

    [StructLayout(LayoutKind.Sequential)]
    public struct FILETIME
    {
        public uint Low;
        public uint High;
        public ulong ToUInt64() => ((ulong)High << 32) | Low;
    }

    /// <summary>取进程可执行文件全路径，失败返回 null（受保护进程或权限不足）。</summary>
    public static string? GetProcessPath(int pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageNameW(h, 0, sb, ref size))
                return sb.ToString(0, size);
            return null;
        }
        finally { CloseHandle(h); }
    }

    // ---------------- 命令行 / 项目目录 ----------------
    private const int ProcessCommandLineInformation = 60;

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr processHandle, int infoClass,
        IntPtr processInformation, int processInformationLength, out int returnLength);

    /// <summary>
    /// 读取进程完整命令行。走 NtQueryInformationProcess(ProcessCommandLineInformation)，
    /// 只需 PROCESS_QUERY_LIMITED_INFORMATION，普通权限即可读取大部分用户进程。
    /// </summary>
    public static string? GetProcessCommandLine(int pid)
    {
        if (pid <= 0) return null;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;

        try
        {
            int needed;
            int status = NtQueryInformationProcess(h, ProcessCommandLineInformation, IntPtr.Zero, 0, out needed);
            if (needed <= 0) return null;

            IntPtr buf = Marshal.AllocHGlobal(needed);
            try
            {
                status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, needed, out needed);
                if (status != 0) return null;

                int length = (ushort)Marshal.ReadInt16(buf);          // UNICODE_STRING.Length（字节）
                IntPtr strBuf = Marshal.ReadIntPtr(buf, IntPtr.Size == 8 ? 8 : 4);
                if (strBuf == IntPtr.Zero || length <= 0) return null;

                return Marshal.PtrToStringUni(strBuf, length / 2);
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch { return null; }
        finally { CloseHandle(h); }
    }

    // ---------------- 进程工作目录（用于解析相对路径脚本） ----------------
    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr baseAddress,
        byte[] buffer, int size, out IntPtr bytesRead);

    /// <summary>
    /// 读取进程当前工作目录：PEB → ProcessParameters → CurrentDirectory。
    /// 命令行里写相对路径（如 node server.js）时，只有靠它才能定位到真正的项目目录。
    /// 仅支持 64 位目标进程，失败返回 null。
    /// </summary>
    public static string? GetProcessWorkingDirectory(int pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return null;

        try
        {
            var pbi = new PROCESS_BASIC_INFORMATION();
            int size = Marshal.SizeOf<PROCESS_BASIC_INFORMATION>();
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                int status = NtQueryInformationProcess(h, 0, buf, size, out _);
                if (status != 0) return null;
                pbi = Marshal.PtrToStructure<PROCESS_BASIC_INFORMATION>(buf);
            }
            finally { Marshal.FreeHGlobal(buf); }

            if (pbi.PebBaseAddress == IntPtr.Zero) return null;

            // PEB.ProcessParameters（x64 偏移 0x20）
            if (!TryReadPtr(h, pbi.PebBaseAddress + 0x20, out IntPtr pp) || pp == IntPtr.Zero)
                return null;

            // RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath（x64 偏移 0x38）
            if (!TryReadUnicodeString(h, pp + 0x38, out string? cwd))
                return null;

            return string.IsNullOrWhiteSpace(cwd) ? null : cwd.TrimEnd('\\');
        }
        catch { return null; }
        finally { CloseHandle(h); }
    }

    private static bool TryReadPtr(IntPtr h, IntPtr addr, out IntPtr value)
    {
        value = IntPtr.Zero;
        var buf = new byte[IntPtr.Size];
        if (!ReadProcessMemory(h, addr, buf, buf.Length, out _)) return false;
        value = IntPtr.Size == 8 ? new IntPtr(BitConverter.ToInt64(buf, 0)) : new IntPtr(BitConverter.ToInt32(buf, 0));
        return true;
    }

    private static bool TryReadUnicodeString(IntPtr h, IntPtr addr, out string? text)
    {
        text = null;
        var head = new byte[16];
        if (!ReadProcessMemory(h, addr, head, head.Length, out _)) return false;

        int length = BitConverter.ToUInt16(head, 0);
        IntPtr strBuf = IntPtr.Size == 8
            ? new IntPtr(BitConverter.ToInt64(head, 8))
            : new IntPtr(BitConverter.ToInt32(head, 4));

        if (strBuf == IntPtr.Zero || length <= 0 || length > 8192) return false;

        var data = new byte[length];
        if (!ReadProcessMemory(h, strBuf, data, length, out _)) return false;
        text = System.Text.Encoding.Unicode.GetString(data);
        return true;
    }

    /// <summary>按 Windows 命令行规则拆分参数（支持双引号包裹）。</summary>
    public static List<string> SplitCommandLine(string commandLine)
    {
        var list = new List<string>(8);
        if (string.IsNullOrWhiteSpace(commandLine)) return list;

        var sb = new StringBuilder();
        bool inQuotes = false;

        foreach (char c in commandLine)
        {
            if (c == '"') { inQuotes = !inQuotes; continue; }
            if (c == ' ' && !inQuotes)
            {
                if (sb.Length > 0) { list.Add(sb.ToString()); sb.Clear(); }
                continue;
            }
            sb.Append(c);
        }
        if (sb.Length > 0) list.Add(sb.ToString());
        return list;
    }

    /// <summary>
    /// 从命令行里猜出真正的项目目录。
    /// 开发服务器常见形态：node.exe "C:\proj\server\index.js" --port 4173，
    /// 主程序在 nodejs 安装目录，项目其实在参数里 —— 这正是"找不到文件"的原因。
    /// </summary>
    public static string? TryGetProjectPath(string? commandLine, string? exePath, string? workingDir = null)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;

        var args = SplitCommandLine(commandLine);
        if (args.Count <= 1) return null;

        string? exeDir = null;
        try
        {
            if (!string.IsNullOrEmpty(exePath)) exeDir = Path.GetDirectoryName(exePath);
        }
        catch { }

        for (int i = 1; i < args.Count; i++)
        {
            string t = args[i];
            if (t.Length < 3 || t[0] == '-' || t[0] == '/') continue;

            bool looksLikePath = t.Contains('\\') || t.Contains('/') || t.EndsWith(".js", StringComparison.OrdinalIgnoreCase)
                || t.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase) || t.EndsWith(".cjs", StringComparison.OrdinalIgnoreCase)
                || t.EndsWith(".py", StringComparison.OrdinalIgnoreCase) || t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                || t.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
            if (!looksLikePath) continue;

            string full;
            try
            {
                full = Path.IsPathRooted(t)
                    ? Path.GetFullPath(t)
                    : !string.IsNullOrEmpty(workingDir)
                        ? Path.GetFullPath(Path.Combine(workingDir, t))
                        : Path.GetFullPath(t);
            }
            catch { continue; }

            if (!File.Exists(full) && !Directory.Exists(full)) continue;

            // 跳过解释器自身的安装目录
            if (exeDir is not null && full.StartsWith(exeDir, StringComparison.OrdinalIgnoreCase)) continue;

            return Directory.Exists(full) ? full : Path.GetDirectoryName(full);
        }
        return null;
    }


    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_VM_READ = 0x0010;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_MEMORY_COUNTERS_EX
    {
        public uint cb;
        public uint PageFaultCount;
        public UIntPtr PeakWorkingSetSize;
        public UIntPtr WorkingSetSize;
        public UIntPtr QuotaPeakPagedPoolUsage;
        public UIntPtr QuotaPagedPoolUsage;
        public UIntPtr QuotaPeakNonPagedPoolUsage;
        public UIntPtr QuotaNonPagedPoolUsage;
        public UIntPtr PagefileUsage;
        public UIntPtr PeakPagefileUsage;
        public UIntPtr PrivateUsage;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr snapshot, ref PROCESSENTRY32W entry);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr snapshot, ref PROCESSENTRY32W entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(IntPtr hProcess, out FILETIME creation,
        out FILETIME exit, out FILETIME kernel, out FILETIME user);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessHandleCount(IntPtr hProcess, out uint count);

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessMemoryInfo(IntPtr hProcess,
        ref PROCESS_MEMORY_COUNTERS_EX counters, uint size);

    public readonly record struct ProcEntry(int Pid, string Name, int Threads, int ParentPid);

    public struct ProcDetail
    {
        public double WorkingSetMb;
        public double PrivateMb;
        public double CpuMs;
        public DateTime? StartTime;
        public int Handles;
        public bool Ok;
    }

    /// <summary>一次 Toolhelp 快照取全部进程基础信息（PID / 名称 / 线程数 / 父进程）。</summary>
    public static List<ProcEntry> SnapshotProcesses()
    {
        var list = new List<ProcEntry>(400);
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return list;

        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(snap, ref entry)) return list;
            do
            {
                var name = entry.szExeFile;
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];
                list.Add(new ProcEntry((int)entry.th32ProcessID, name,
                    (int)entry.cntThreads, (int)entry.th32ParentProcessID));
            }
            while (Process32NextW(snap, ref entry));
        }
        finally { CloseHandle(snap); }

        return list;
    }

    /// <summary>单进程内存 / CPU / 句柄 / 启动时间，全程 P/Invoke，不创建托管 Process 对象。</summary>
    public static ProcDetail QueryProcessDetail(int pid)
    {
        var d = new ProcDetail { CpuMs = -1 };
        // 读取内存统计需要 QUERY_INFORMATION，受限进程回退到 LIMITED
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) h = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
        if (h == IntPtr.Zero) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return d;

        try
        {
            var mem = new PROCESS_MEMORY_COUNTERS_EX { cb = (uint)Marshal.SizeOf<PROCESS_MEMORY_COUNTERS_EX>() };
            if (GetProcessMemoryInfo(h, ref mem, mem.cb))
            {
                d.WorkingSetMb = Math.Round((ulong)mem.WorkingSetSize / 1048576.0, 1);
                d.PrivateMb = Math.Round((ulong)mem.PrivateUsage / 1048576.0, 1);
                d.Ok = true;
            }

            if (GetProcessTimes(h, out var creation, out _, out var kernel, out var user))
            {
                d.CpuMs = (kernel.ToUInt64() + user.ToUInt64()) / 10000.0;
                long ft = (long)creation.ToUInt64();
                if (ft > 0)
                {
                    try { d.StartTime = DateTime.FromFileTime(ft); } catch { }
                }
                d.Ok = true;
            }

            if (GetProcessHandleCount(h, out uint handles)) d.Handles = (int)handles;
        }
        finally { CloseHandle(h); }

        return d;
    }

    // ---------------- 系统级进程查询（NtQuerySystemInformation） ----------------
    private const int SystemProcessInformation = 5;
    private const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_PROCESS_INFORMATION
    {
        public uint NextEntryOffset;
        public uint NumberOfThreads;
        public long WorkingSetPrivateSize;
        public uint HardFaultCount;
        public uint NumberOfThreadsHighWatermark;
        public ulong CycleTime;
        public long CreateTime;
        public long UserTime;
        public long KernelTime;
        public UNICODE_STRING ImageName;
        public int BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
        public uint HandleCount;
        public uint SessionId;
        public IntPtr UniqueProcessKey;
        public IntPtr PeakVirtualSize;
        public IntPtr VirtualSize;
        public uint PageFaultCount;
        public IntPtr PeakWorkingSetSize;
        public IntPtr WorkingSetSize;
        public IntPtr QuotaPeakPagedPoolUsage;
        public IntPtr QuotaPagedPoolUsage;
        public IntPtr QuotaPeakNonPagedPoolUsage;
        public IntPtr QuotaNonPagedPoolUsage;
        public IntPtr PagefileUsage;
        public IntPtr PeakPagefileUsage;
        public IntPtr PrivatePageCount;
    }

    public sealed record SysProc(int Pid, int ParentPid, string Name, int Threads, int Handles,
        double WorkingSetMb, double PrivateMb, double CpuMs, DateTime? StartTime);

    /// <summary>
    /// 一次系统调用取回全部进程的线程/句柄/内存/CPU 时间。
    /// 相比逐进程 OpenProcess，既更快也不会因权限不足读到 0。
    /// </summary>
    public static List<SysProc> QueryAllProcesses()
    {
        var list = new List<SysProc>(400);
        int size = 1 << 20;
        IntPtr buffer = IntPtr.Zero;
        int status = STATUS_INFO_LENGTH_MISMATCH;

        for (int attempt = 0; attempt < 6; attempt++)
        {
            buffer = Marshal.AllocHGlobal(size);
            status = NtQuerySystemInformation(SystemProcessInformation, buffer, size, out int needed);
            if (status == 0) break;
            Marshal.FreeHGlobal(buffer);
            buffer = IntPtr.Zero;
            if (status != STATUS_INFO_LENGTH_MISMATCH) break;
            size = Math.Max(needed + 65536, size * 2);
        }

        if (buffer == IntPtr.Zero || status != 0) return list;

        try
        {
            IntPtr ptr = buffer;
            while (true)
            {
                var info = Marshal.PtrToStructure<SYSTEM_PROCESS_INFORMATION>(ptr);

                int pid = (int)info.UniqueProcessId.ToInt64();
                int ppid = (int)info.InheritedFromUniqueProcessId.ToInt64();
                string name = "";
                if (info.ImageName.Buffer != IntPtr.Zero && info.ImageName.Length > 0)
                    name = Marshal.PtrToStringUni(info.ImageName.Buffer, info.ImageName.Length / 2) ?? "";

                DateTime? start = null;
                try
                {
                    long ft = info.CreateTime;
                    if (ft > 0) start = DateTime.FromFileTime(ft);
                }
                catch { }

                list.Add(new SysProc(
                    pid, ppid, name,
                    (int)info.NumberOfThreads,
                    (int)info.HandleCount,
                    Math.Round((ulong)info.WorkingSetSize / 1048576.0, 1),
                    Math.Round((ulong)info.PrivatePageCount / 1048576.0, 1),
                    info.UserTime + info.KernelTime > 0 ? (info.UserTime + info.KernelTime) / 10000.0 : -1,
                    start));

                if (info.NextEntryOffset == 0) break;
                ptr += (int)info.NextEntryOffset;
            }
        }
        catch { }
        finally { Marshal.FreeHGlobal(buffer); }

        return list;
    }

    // ---------------- 内存 ----------------
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    public static MEMORYSTATUSEX GetMemoryStatus()
    {
        var m = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        GlobalMemoryStatusEx(ref m);
        return m;
    }

    // ---------------- 端口表 ----------------
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder,
        int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder,
        int ulAf, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint LocalAddr;
        public uint LocalPort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        public uint OwningPid;
    }

    public record RawPortEntry(string Protocol, string LocalAddress, int LocalPort,
        string RemoteAddress, int RemotePort, string State, int Pid);

    public static List<RawPortEntry> GetTcpConnections()
    {
        var list = new List<RawPortEntry>(512);
        ReadTcp4(list);
        ReadTcp6(list);
        return list;
    }

    public static List<RawPortEntry> GetUdpEndpoints()
    {
        var list = new List<RawPortEntry>(128);
        ReadUdp4(list);
        ReadUdp6(list);
        return list;
    }

    private static int Ntohs(uint netOrderPort)
    {
        // 端口在结构体里以网络字节序存放在 DWORD 的低 16 位
        uint p = netOrderPort & 0xFFFF;
        return (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));
    }

    private static string IPv4ToString(uint addr)
    {
        // addr 为网络字节序
        return $"{addr & 0xFF}.{(addr >> 8) & 0xFF}.{(addr >> 16) & 0xFF}.{(addr >> 24) & 0xFF}";
    }

    private static string IPv6ToString(byte[] addr, uint scopeId)
    {
        if (addr is null || addr.Length < 16) return "*";
        var parts = new string[8];
        for (int i = 0; i < 8; i++)
            parts[i] = ((addr[i * 2] << 8) | addr[i * 2 + 1]).ToString("x");
        var s = string.Join(":", parts);
        // 压缩连续零段（简单形式）
        s = s.Replace(":0:0:0:0:0:0:0:", "::").Replace(":0:0:0:0:0:0:", "::")
             .Replace(":0:0:0:0:0:", "::").Replace(":0:0:0:0:", "::")
             .Replace(":0:0:0:", "::").Replace(":0:0:", "::");
        if (scopeId != 0) s += "%" + scopeId;
        return s;
    }

    private static readonly string[] TcpStateNames =
    {
        "UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RECV", "ESTABLISHED",
        "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"
    };

    private static string TcpStateName(uint state) =>
        state < TcpStateNames.Length ? TcpStateNames[state] : "UNKNOWN";

    private static void ReadTcp4(List<RawPortEntry> list)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return;
            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = buf + 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                list.Add(new RawPortEntry("TCP", IPv4ToString(row.LocalAddr), Ntohs(row.LocalPort),
                    row.RemoteAddr == 0 ? "*" : IPv4ToString(row.RemoteAddr), Ntohs(row.RemotePort),
                    TcpStateName(row.State), (int)row.OwningPid));
                rowPtr += rowSize;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static void ReadTcp6(List<RawPortEntry> list)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return;
            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = buf + 4;
            int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                list.Add(new RawPortEntry("TCP6", IPv6ToString(row.LocalAddr, row.LocalScopeId),
                    Ntohs(row.LocalPort), IPv6ToString(row.RemoteAddr, row.RemoteScopeId),
                    Ntohs(row.RemotePort), TcpStateName(row.State), (int)row.OwningPid));
                rowPtr += rowSize;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static void ReadUdp4(List<RawPortEntry> list)
    {
        int size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (size <= 0) return;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buf, ref size, false, AF_INET, UDP_TABLE_OWNER_PID, 0) != 0) return;
            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = buf + 4;
            int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(rowPtr);
                list.Add(new RawPortEntry("UDP", IPv4ToString(row.LocalAddr), Ntohs(row.LocalPort),
                    "*", 0, "-", (int)row.OwningPid));
                rowPtr += rowSize;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static void ReadUdp6(List<RawPortEntry> list)
    {
        int size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, false, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        if (size <= 0) return;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buf, ref size, false, AF_INET6, UDP_TABLE_OWNER_PID, 0) != 0) return;
            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = buf + 4;
            int rowSize = Marshal.SizeOf<MIB_UDP6ROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDP6ROW_OWNER_PID>(rowPtr);
                list.Add(new RawPortEntry("UDP6", IPv6ToString(row.LocalAddr, row.LocalScopeId),
                    Ntohs(row.LocalPort), "*", 0, "-", (int)row.OwningPid));
                rowPtr += rowSize;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    // ---------------- 图标 ----------------
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFO
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
    }

    private const uint SHGFI_ICON = 0x100;
    private const uint SHGFI_SMALLICON = 0x1;
    private const uint SHGFI_USEFILEATTRIBUTES = 0x10;

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfo(string pszPath, uint dwFileAttributes,
        ref SHFILEINFO psfi, uint cbFileInfo, uint uFlags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    /// <summary>取文件的小图标句柄，调用方负责 DestroyIcon。</summary>
    public static IntPtr GetSmallIconHandle(string path)
    {
        var info = new SHFILEINFO();
        uint flags = SHGFI_ICON | SHGFI_SMALLICON;
        if (!System.IO.File.Exists(path)) flags |= SHGFI_USEFILEATTRIBUTES;
        SHGetFileInfo(path ?? "", 0, ref info, (uint)Marshal.SizeOf<SHFILEINFO>(), flags);
        return info.hIcon;
    }

    public static void DestroyIconHandle(IntPtr h) { if (h != IntPtr.Zero) DestroyIcon(h); }

    // ---------------- 权限 ----------------
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr tokenHandle, int tokenInformationClass,
        IntPtr tokenInformation, int tokenInformationLength, out int returnLength);

    [DllImport("shell32.dll", SetLastError = true)]
    private static extern IntPtr ShellExecuteW(IntPtr hwnd, string lpOperation, string lpFile,
        string lpParameters, string? lpDirectory, int nShowCmd);

    /// <summary>当前进程是否以管理员身份运行。</summary>
    public static bool IsElevated()
    {
        IntPtr token = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x0008, out token))
                return false;
            int size = sizeof(int);
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                if (!GetTokenInformation(token, 20 /*TokenElevation*/, buf, size, out _)) return false;
                return Marshal.ReadInt32(buf) != 0;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch { return false; }
        finally { if (token != IntPtr.Zero) CloseHandle(token); }
    }
}
