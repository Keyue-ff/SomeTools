using WatchProgress.Models;

namespace WatchProgress.Core;

/// <summary>
/// 端口用途识别。
/// 优先级：进程/命令行特征（最准）→ 端口号约定 → 协议兜底。
/// 之所以要看命令行，是因为开发服务器的主程序往往是 node.exe / python.exe，
/// 只看进程名只能得到"Node.js"，看命令行才知道是 Vite、Next 还是某个自建脚本。
/// </summary>
public static class PortClassifier
{
    public static (string Label, PortKind Kind) Classify(
        int port, string protocol, string processName, string commandLine, string processPath)
    {
        string pn = (processName ?? "").ToLowerInvariant();
        if (pn.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) pn = pn[..^4];
        string cl = (commandLine ?? "").ToLowerInvariant();
        string pp = (processPath ?? "").ToLowerInvariant();
        string all = pn + " " + cl + " " + pp;

        // ---------- 1. 端口转发：真实服务不在本进程 ----------
        if (pn.StartsWith("com.docker") || pn.Contains("docker-proxy") || pn.Contains("vpnkit")
            || pp.Contains("docker\\resources") || pp.Contains("docker desktop"))
            return ("Docker 转发", PortKind.Forwarder);

        if (pn is "wslrelay" or "wslhost" or "wslservice" or "vmmem" or "vmmemwsl"
            || pp.Contains("\\wsl\\") || pp.Contains("windowssystem32\\lxss"))
            return ("WSL 转发", PortKind.Forwarder);

        if ((pn is "ssh" or "plink" or "autossh") && (cl.Contains(" -l ") || cl.Contains(" -r ") || cl.Contains(" -d ")))
            return ("SSH 隧道", PortKind.Forwarder);

        if (pn.Contains("ngrok") || pn.Contains("frpc") || pn.Contains("cloudflared"))
            return ("内网穿透", PortKind.Forwarder);

        // ---------- 2. 开发服务器（按命令行识别） ----------
        if (cl.Contains("vite"))
            return (cl.Contains("preview") ? "Vite 预览" : "Vite 开发", PortKind.DevServer);
        if (cl.Contains("next") && (cl.Contains(" dev") || cl.Contains(" start") || cl.Contains("next-server")))
            return ("Next.js", PortKind.DevServer);
        if (cl.Contains("nuxt")) return ("Nuxt", PortKind.DevServer);
        if (cl.Contains("react-scripts")) return ("CRA 开发服务", PortKind.DevServer);
        if (cl.Contains("webpack")) return ("Webpack", PortKind.DevServer);
        if (cl.Contains("ng serve") || cl.Contains("angular")) return ("Angular", PortKind.DevServer);
        if (cl.Contains("uvicorn")) return ("FastAPI", PortKind.DevServer);
        if (cl.Contains("gunicorn")) return ("Gunicorn", PortKind.DevServer);
        if (cl.Contains("flask")) return ("Flask", PortKind.DevServer);
        if (cl.Contains("manage.py") && cl.Contains("runserver")) return ("Django", PortKind.DevServer);
        if (cl.Contains("streamlit")) return ("Streamlit", PortKind.DevServer);
        if (cl.Contains("gradio")) return ("Gradio", PortKind.DevServer);
        if (cl.Contains("jupyter")) return ("Jupyter", PortKind.DevServer);
        if (cl.Contains("spring-boot") || cl.Contains("springframework")) return ("Spring Boot", PortKind.DevServer);
        if (pn is "dotnet" && (cl.Contains(" run") || cl.Contains(" watch"))) return ("ASP.NET Core", PortKind.DevServer);
        if (cl.Contains("ollama")) return ("Ollama", PortKind.DevServer);
        if (pn is "http-server" or "serve" or "live-server") return ("静态服务器", PortKind.DevServer);

        // ---------- 3. 数据库 / 中间件 ----------
        if (pn.StartsWith("mysqld") || pn.StartsWith("mysql")) return ("MySQL", PortKind.Database);
        if (pn.StartsWith("postgres")) return ("PostgreSQL", PortKind.Database);
        if (pn.StartsWith("redis")) return ("Redis", PortKind.Database);
        if (pn.StartsWith("mongod")) return ("MongoDB", PortKind.Database);
        if (pn.StartsWith("sqlservr")) return ("SQL Server", PortKind.Database);
        if (pn.StartsWith("elasticsearch")) return ("Elasticsearch", PortKind.Database);
        if (pn.StartsWith("clickhouse")) return ("ClickHouse", PortKind.Database);
        if (pn.StartsWith("memcached")) return ("Memcached", PortKind.Database);

        // ---------- 4. 运行时（认不出具体框架时的兜底） ----------
        if (pn is "node" or "nodejs") return ("Node.js", PortKind.DevServer);
        if (pn is "python" or "pythonw" or "python3") return ("Python", PortKind.DevServer);
        if (pn is "java" or "javaw") return ("Java", PortKind.DevServer);
        if (pn is "dotnet") return (".NET", PortKind.DevServer);
        if (pn is "php" or "php-cgi") return ("PHP", PortKind.DevServer);
        if (pn is "ruby") return ("Ruby", PortKind.DevServer);
        if (pn is "deno" or "bun") return ("Deno/Bun", PortKind.DevServer);

        // ---------- 5. 端口号约定 ----------
        var byPort = ByPortNumber(port, protocol);
        if (byPort is not null) return byPort.Value;

        // ---------- 6. 兜底 ----------
        if (protocol.StartsWith("UDP", StringComparison.OrdinalIgnoreCase)) return ("UDP 端口", PortKind.Other);
        if (port > 0 && port < 1024) return ("系统端口", PortKind.SystemPort);
        return ("应用端口", PortKind.Other);
    }

    private static (string, PortKind)? ByPortNumber(int port, string protocol)
    {
        switch (port)
        {
            case 80: case 8080: case 8888: case 8000: case 3000:
                return ("HTTP", PortKind.Other);
            case 443: case 8443:
                return ("HTTPS", PortKind.Other);
            case 5173: return ("Vite 默认端口", PortKind.DevServer);
            case 4173: return ("Vite 预览端口", PortKind.DevServer);
            case 4200: return ("Angular 默认端口", PortKind.DevServer);
            case 3306: return ("MySQL 端口", PortKind.Database);
            case 5432: return ("PostgreSQL 端口", PortKind.Database);
            case 6379: return ("Redis 端口", PortKind.Database);
            case 27017: return ("MongoDB 端口", PortKind.Database);
            case 1433: return ("SQL Server 端口", PortKind.Database);
            case 9200: return ("Elasticsearch 端口", PortKind.Database);
            case 22: return ("SSH", PortKind.Remote);
            case 3389: return ("远程桌面", PortKind.Remote);
            case 5900: return ("VNC", PortKind.Remote);
            case 25: case 465: case 587: return ("SMTP 邮件", PortKind.Other);
            case 110: case 995: return ("POP3 邮件", PortKind.Other);
            case 143: case 993: return ("IMAP 邮件", PortKind.Other);
            case 445: case 139: return ("SMB 共享", PortKind.WindowsShare);
            case 135: return ("RPC", PortKind.WindowsShare);
            case 137: case 138: return ("NetBIOS", PortKind.WindowsShare);
            case 1900: return ("SSDP 发现", PortKind.Other);
            case 53: return ("DNS", PortKind.SystemPort);
            case 123: return ("NTP 时间同步", PortKind.SystemPort);
            case 1080: return ("SOCKS 代理", PortKind.Remote);
            case 7890: case 7891: return ("代理端口", PortKind.Remote);
        }

        if (protocol.StartsWith("UDP", StringComparison.OrdinalIgnoreCase)) return null;
        if (port is > 0 and < 1024) return ("系统端口", PortKind.SystemPort);
        return null;
    }
}
