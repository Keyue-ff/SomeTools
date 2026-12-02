namespace WatchProgress.Models;

public enum ProcGroup
{
    System = 0,
    Application = 1,
    Unknown = 2
}

/// <summary>
/// 进程分类目录。规则为纯字符串匹配，新增分类只需在表中加一行，无需改动其它代码。
/// </summary>
public static class ProcCatalog
{
    // 一级分类名
    public const string GroupSystem = "系统";
    public const string GroupApp = "应用";
    public const string GroupUnknown = "未知";

    // 二级分类名
    public const string SubKernel = "内核与核心";
    public const string SubServiceHost = "服务宿主";
    public const string SubWindowsComponent = "系统组件";
    public const string SubSysTool = "系统工具";
    public const string SubBrowser = "浏览器";
    public const string SubDev = "开发工具";
    public const string SubOffice = "办公文档";
    public const string SubMedia = "影音娱乐";
    public const string SubComm = "通讯社交";
    public const string SubGame = "游戏";
    public const string SubSecurity = "安全防护";
    public const string SubVirt = "虚拟化与容器";
    public const string SubAppOther = "其它应用";
    public const string SubRestricted = "受限访问";

    /// <summary>绝不能结束的进程（结束会导致蓝屏 / 立即重启 / 系统不可用）。</summary>
    private static readonly HashSet<string> CriticalNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "system idle process", "registry", "memory compression",
        "secure system", "smss", "csrss", "wininit", "services", "lsass", "lsaiso",
        "winlogon", "fontdrvhost", "dwm", "svchost"
    };

    /// <summary>内核/核心级系统进程。</summary>
    private static readonly HashSet<string> KernelNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "system idle process", "registry", "memory compression", "secure system",
        "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
        "dwm", "fontdrvhost", "wudfhost", "audiodg", "spoolsv", "trustedinstaller",
        "sgrmbroker", "vmmem", "vmmemwsl", "vmwp", "msmpeng"
    };

    /// <summary>服务宿主类进程。</summary>
    private static readonly HashSet<string> ServiceHostNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "dllhost", "taskhostw", "sihost", "runtimebroker", "wmiprvse",
        "searchindexer", "searchhost", "searchapp", "searchprotocolhost", "searchfilterhost",
        "usocoreworker", "usoclient", "tiworker", "wuauclt", "mpdefendercoreservice",
        "nissrv", "securityhealthservice", "smartscreen", "securityhealthsystray"
    };

    /// <summary>Windows 自带小工具，仍属系统。</summary>
    private static readonly HashSet<string> SysToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "powershell_ise", "pwsh", "windowsterminal", "wt", "conhost",
        "openconsole", "regedit", "taskmgr", "msconfig", "control", "mmc", "notepad",
        "mspaint", "calc", "snippingtool", "magnify", "osk", "explorer", "dllhost",
        "tasklist", "wbemtest", "resmon", "perfmon", "eventvwr"
    };

    /// <summary>
    /// 应用二级分类规则表。顺序即优先级，靠前的先匹配。
    /// 想新增一类应用，直接在这里追加一行即可。
    /// </summary>
    public static readonly (string Category, string[] Keywords)[] AppRules =
    {
        (SubBrowser, new[]
        {
            "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "iexplore",
            "360se", "360chrome", "qqbrowser", "sogouexplorer", "2345explorer",
            "ucbrowser", "maxthon", "tor", "librewolf", "thorium", "arc", "waterfox"
        }),
        (SubDev, new[]
        {
            "code", "code - insiders", "devenv", "idea64", "idea", "pycharm64", "pycharm",
            "webstorm64", "goland64", "clion64", "rider64", "datagrip64", "studio64",
            "sublime_text", "notepad++", "gvim", "emacs", "git", "git-bash", "dotnet",
            "msbuild", "java", "javaw", "python", "pythonw", "py", "node", "npm", "npx",
            "pnpm", "yarn", "esbuild", "tsc", "vite", "webpack", "docker", "docker-desktop",
            "com.docker.backend", "wslhost", "vmmem", "adb", "gradle", "mvn", "cargo", "rustc",
            "gcc", "clang", "cl", "link", "make", "cmake", "ninja", "mysql", "mysqld",
            "postgres", "redis-server", "mongod", "sqlservr", "ssms", "dbeaver", "navicat",
            "postman", "apifox", "fiddler", "wireshark", "gitkraken", "sourcetree",
            "xshell", "xftp", "putty", "mobaxterm", "termius", "tabby", "alacritty",
            "wezterm", "unity", "unityhub", "blender", "unrealengine", "rider",
            "electron", "msedgewebview2", "webviewhost"
        }),
        (SubVirt, new[]
        {
            "vmware", "vmware-vmx", "virtualbox", "vboxsvc", "vboxheadless", "qemu",
            "hyperv", "vmwp", "vmmem", "vmmemwsl", "kitematic", "podman", "containerd",
            "dockerd", "wslservice", "vmcompute", "vmms"
        }),
        (SubOffice, new[]
        {
            "winword", "excel", "powerpnt", "outlook", "onenote", "msaccess", "mspub",
            "visio", "winproj", "wps", "et", "wpp", "pdf", "acrobat", "acrord32", "foxitreader",
            "sumatrapdf", "notion", "obsidian", "typora", "onenote", "evernote", "印象笔记",
            "youdaonote", "feishu", "lark", "dingtalk", "wemeet", "tencentmeeting", "zoom"
        }),
        (SubMedia, new[]
        {
            "vlc", "potplayermini64", "potplayermini", "mpc-hc", "mpc-be", "kmplayer",
            "foobar2000", "spotify", "music", "cloudmusic", "qqmusic", "kugou", "kuwo",
            "iqiyi", "qyclient", "youku", "bilibili", "douyin", "tiktok", "obs64", "obs32",
            "obs", "audition", "premiere", "photoshop", "illustrator", "aftereffects",
            "lightroom", "figma", "gimp", "inkscape", "krita", "davinci", "handbrake",
            "ffmpeg", "shotcut", "plex", "jellyfin", "emby"
        }),
        (SubComm, new[]
        {
            "wechat", "weixin", "qq", "tim", "telegram", "discord", "slack", "whatsapp",
            "signal", "skype", "line", "viber", "teams", "ms-teams", "thunderbird",
            "foxmail", "dingtalk", "feishu", "lark", "wecom", "wxwork", "kook", "yy"
        }),
        (SubGame, new[]
        {
            "steam", "steamwebhelper", "epicgameslauncher", "battle.net", "origin",
            "eadesktop", "ubisoftconnect", "goggalaxy", "wegame", "riotclient",
            "leagueclient", "valorant", "minecraft", "javaw", "genshinimpact", "yuanshen",
            "starrail", "hoyoplay", "launcher", "game"
        }),
        (SubSecurity, new[]
        {
            "msmpeng", "nissrv", "mpcmdrun", "avastui", "avastsvc", "avgui", "avgsvc",
            "bdagent", "360tray", "360safe", "360sd", "qqpcmgr", "huorong", "hipsdaemon",
            "wsctrl", "kavfs", "kxescore", "mcshield", "sophos", "eset", "ekrn",
            "malwarebytes", "ccsvchst", "nortonsecurity", "mcafee"
        }),
        (SubSysTool, new[]
        {
            "7zfm", "7zg", "winrar", "bandizip", "everything", "listary", "powertoys",
            "quicklook", "snipaste", "pixpin", "sharex", "greenshot", "ditto",
            "clover", "fences", "startallback", "translucenttb", "rime", "sogouinput",
            "qqpinyin", "wetype", "baidupinyin", "imebroker", "cursor", "autohotkey",
            "nircmd", "rufus", "ventoy", "cpuz", "gpuz", "hwinfo", "aida64", "crystaldiskinfo",
            "ccleaner", "geek", "revo", "processhacker", "systeminformer", "autoruns"
        }),
    };

    public static bool IsCritical(string name) => CriticalNames.Contains(StripExe(name));

    public static string StripExe(string name)
    {
        if (string.IsNullOrEmpty(name)) return string.Empty;
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? name[..^4] : name;
    }

    /// <summary>核心分类函数：进程名 + 路径 + 公司名 → 一级/二级分类。</summary>
    public static (ProcGroup Group, string Sub) Classify(string name, string? path, string? company)
    {
        var n = StripExe(name);

        if (KernelNames.Contains(n)) return (ProcGroup.System, SubKernel);
        if (ServiceHostNames.Contains(n)) return (ProcGroup.System, SubServiceHost);

        bool inWindows = !string.IsNullOrEmpty(path) &&
            path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                StringComparison.OrdinalIgnoreCase);

        if (inWindows)
        {
            if (SysToolNames.Contains(n)) return (ProcGroup.System, SubSysTool);
            return (ProcGroup.System, SubWindowsComponent);
        }

        // 应用规则匹配
        foreach (var (category, keywords) in AppRules)
        {
            foreach (var k in keywords)
            {
                if (n.Equals(k, StringComparison.OrdinalIgnoreCase))
                    return (ProcGroup.Application, category);
            }
        }
        foreach (var (category, keywords) in AppRules)
        {
            foreach (var k in keywords)
            {
                if (n.Contains(k, StringComparison.OrdinalIgnoreCase))
                    return (ProcGroup.Application, category);
            }
        }

        if (!string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(company))
            return (ProcGroup.Application, SubAppOther);

        if (!string.IsNullOrEmpty(path))
            return (ProcGroup.Application, SubAppOther);

        if (company?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true)
            return (ProcGroup.System, SubWindowsComponent);

        return (ProcGroup.Unknown, SubRestricted);
    }

    public static string GroupName(ProcGroup g) => g switch
    {
        ProcGroup.System => GroupSystem,
        ProcGroup.Application => GroupApp,
        _ => GroupUnknown
    };

    /// <summary>所有二级分类的去重有序列表（用于分类树构建）。</summary>
    public static readonly string[] AllSubCategories =
    {
        SubKernel, SubServiceHost, SubWindowsComponent, SubSysTool,
        SubBrowser, SubDev, SubOffice, SubMedia, SubComm, SubGame, SubVirt, SubSecurity,
        SubAppOther, SubRestricted
    };
}
