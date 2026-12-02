using WatchProgress.Models;

namespace WatchProgress.Core;

/// <summary>端口采集：直接读取 IP 帮助程序 API 的 TCP/UDP 表，毫秒级完成。</summary>
public static class PortSampler
{
    public static List<PortRow> Sample(IReadOnlyDictionary<int, string> pidToProcess,
        out Dictionary<int, List<int>> listenPortsByPid)
    {
        listenPortsByPid = new Dictionary<int, List<int>>();

        var raw = new List<NativeMethods.RawPortEntry>(1024);
        try { raw.AddRange(NativeMethods.GetTcpConnections()); } catch { }
        try { raw.AddRange(NativeMethods.GetUdpEndpoints()); } catch { }

        // 先收集涉及到的进程，每个进程只查一次路径与命令行
        var detail = new Dictionary<int, (string Path, string Cmd, string Cwd)>();
        foreach (var e in raw)
        {
            if (e.Pid <= 0 || detail.ContainsKey(e.Pid)) continue;
            string? path = null;
            string? cmd = null;
            string? cwd = null;
            try { path = NativeMethods.GetProcessPath(e.Pid); } catch { }
            try { cmd = NativeMethods.GetProcessCommandLine(e.Pid); } catch { }
            try { cwd = NativeMethods.GetProcessWorkingDirectory(e.Pid); } catch { }
            detail[e.Pid] = (path ?? "", cmd ?? "", cwd ?? "");
        }

        var rows = new List<PortRow>(raw.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var e in raw)
        {
            // 过滤系统残留的 TIME_WAIT 无主连接（PID=0），避免列表爆炸
            if (e.Pid == 0 && e.State is "TIME_WAIT" or "CLOSE_WAIT" or "CLOSED") continue;

            string key = $"{e.Protocol}|{e.LocalAddress}|{e.LocalPort}|{e.RemoteAddress}|{e.RemotePort}|{e.State}|{e.Pid}";
            if (!seen.Add(key)) continue;

            pidToProcess.TryGetValue(e.Pid, out var procName);
            detail.TryGetValue(e.Pid, out var d);

            var (label, kind) = PortClassifier.Classify(
                e.LocalPort, e.Protocol, procName ?? "", d.Cmd, d.Path);

            var row = new PortRow
            {
                Protocol = e.Protocol,
                LocalAddress = e.LocalAddress,
                LocalPort = e.LocalPort,
                RemoteAddress = e.RemoteAddress,
                RemotePort = e.RemotePort,
                State = e.State,
                Pid = e.Pid,
                ProcessName = procName ?? "",
                ProcessPath = d.Path,
                CommandLine = d.Cmd,
                Purpose = label,
                Kind = kind
            };

            // 只有开发服务器才谈得上"项目目录"
            if (kind == PortKind.DevServer && !string.IsNullOrEmpty(d.Cmd))
            {
                try { row.ProjectPath = NativeMethods.TryGetProjectPath(d.Cmd, d.Path, d.Cwd) ?? ""; }
                catch { }
            }

            rows.Add(row);

            if (e.State == "LISTEN" && e.Pid > 0)
            {
                if (!listenPortsByPid.TryGetValue(e.Pid, out var lst))
                {
                    lst = new List<int>();
                    listenPortsByPid[e.Pid] = lst;
                }
                if (!lst.Contains(e.LocalPort)) lst.Add(e.LocalPort);
            }
        }

        foreach (var kv in listenPortsByPid) kv.Value.Sort();
        return rows;
    }
}
