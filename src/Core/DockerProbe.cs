using System.Diagnostics;

namespace WatchProgress.Core;

/// <summary>
/// 按端口反查 Docker 容器。
/// 宿主机上看到的只是 com.docker.backend.exe 这类转发进程，
/// 真正的服务在容器里，只有问 Docker 才知道是哪个容器。
/// </summary>
public static class DockerProbe
{
    public static (bool Ok, string Message) FindContainerForPort(int port)
    {
        try
        {
            string args = "ps --filter publish=" + port +
                          " --format \"{{.Names}}|{{.Image}}|{{.Status}}\"";

            var psi = new ProcessStartInfo("docker", args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8
            };

            using var p = Process.Start(psi);
            if (p is null) return (false, "无法启动 docker 命令");

            string output = p.StandardOutput.ReadToEnd();
            string error = p.StandardError.ReadToEnd();

            if (!p.WaitForExit(5000))
            {
                try { p.Kill(true); } catch { }
                return (false, "docker 命令超时，请确认 Docker Desktop 正在运行");
            }

            var line = output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                             .Select(l => l.Trim())
                             .FirstOrDefault(l => l.Length > 0);

            if (line is null)
                return (false, error.Contains("error", StringComparison.OrdinalIgnoreCase)
                    ? "docker 返回错误：" + error.Trim()
                    : $"没有容器发布 {port} 端口（可能是 WSL 或其它转发方式）");

            var parts = line.Split('|');
            string name = parts.Length > 0 ? parts[0] : "?";
            string image = parts.Length > 1 ? parts[1] : "";
            string status = parts.Length > 2 ? parts[2] : "";

            string msg = $"容器 {name}";
            if (!string.IsNullOrEmpty(image)) msg += $" · 镜像 {image}";
            if (!string.IsNullOrEmpty(status)) msg += $" · {status}";
            return (true, msg);
        }
        catch (Exception)
        {
            return (false, "未找到 docker 命令，可能未安装或不在 PATH 中");
        }
    }
}
