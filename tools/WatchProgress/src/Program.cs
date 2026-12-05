using WatchProgress.UI;

namespace WatchProgress;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        // 诊断模式：--dump-port 4173  把该端口的进程信息写到临时文件，便于排查
        var cli = Environment.GetCommandLineArgs();
        int di = Array.IndexOf(cli, "--dump-port");
        if (di >= 0 && di + 1 < cli.Length && int.TryParse(cli[di + 1], out int dumpPort))
        {
            DumpPort(dumpPort);
            return;
        }

        // 单实例
        using var mutex = new Mutex(true, @"Global\WatchProgress_SingleInstance", out bool created);
        if (!created)
        {
            MessageBox.Show("WatchProgress 已在运行中。", "WatchProgress",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        ApplicationConfiguration.Initialize();
        Application.SetCompatibleTextRenderingDefault(false);

        Application.ThreadException += (_, e) => LogError(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogError(e.ExceptionObject as Exception);

        Theme.Apply(Theme.DetectSystemDark());

        Application.Run(new MainForm());
    }

    private static void DumpPort(int port)
    {
        var sb = new System.Text.StringBuilder();
        try
        {
            var procs = Core.NativeMethods.QueryAllProcesses();
            var map = new Dictionary<int, string>();
            foreach (var p in procs)
            {
                if (p.Pid <= 0) continue;
                var n = p.Name;
                if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) n = n[..^4];
                map[p.Pid] = n;
            }

            var rows = Core.PortSampler.Sample(map, out _);
            var hits = rows.Where(r => r.LocalPort == port).ToList();

            sb.AppendLine($"端口 {port}：匹配 {hits.Count} 条");
            foreach (var r in hits)
            {
                sb.AppendLine(new string('-', 70));
                sb.AppendLine($"协议     : {r.Protocol}  {r.LocalAddress}:{r.LocalPort}  {r.StateText}");
                sb.AppendLine($"可达范围 : {r.ScopeText}（{(r.Exposed ? "绑在所有网卡上，同网段能连" : "只在本机回环")}）");
                sb.AppendLine($"PID      : {r.Pid}");
                sb.AppendLine($"进程     : {r.ProcessName}");
                sb.AppendLine($"识别结果 : {r.Purpose}   (Kind={r.Kind})");
                sb.AppendLine($"进程路径 : {(string.IsNullOrEmpty(r.ProcessPath) ? "(读取不到)" : r.ProcessPath)}");
                sb.AppendLine($"命令行   : {(string.IsNullOrEmpty(r.CommandLine) ? "(读取不到)" : r.CommandLine)}");
                sb.AppendLine($"项目目录 : {(string.IsNullOrEmpty(r.ProjectPath) ? "(未识别)" : r.ProjectPath)}");
                if (r.Kind == Models.PortKind.Forwarder)
                {
                    var (ok, msg) = Core.DockerProbe.FindContainerForPort(r.LocalPort);
                    sb.AppendLine($"容器查询 : [{ok}] {msg}");
                }
            }
        }
        catch (Exception ex)
        {
            sb.AppendLine("诊断失败: " + ex);
        }

        try
        {
            File.WriteAllText(Path.Combine(Path.GetTempPath(), "wp_port_dump.txt"),
                sb.ToString(), System.Text.Encoding.UTF8);
        }
        catch { }
    }

    private static void LogError(Exception? ex)
    {
        if (ex is null) return;
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WatchProgress");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "error.log"), $"[{DateTime.Now}] {ex}\n\n");
        }
        catch { }
        MessageBox.Show(ex.Message, "WatchProgress 出错", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}
