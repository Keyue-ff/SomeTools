using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.Models;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Controls;

/// <summary>
/// 端口详情条：展示选中端口背后进程的完整路径、命令行、项目目录和识别结果。
/// 开发服务器的主程序常常是 node.exe，真正的项目在命令行参数里，所以这一栏是定位问题的关键。
/// </summary>
public class PortDetailBar : Panel, IThemed
{
    private readonly UiButton _btnExe = new();
    private readonly UiButton _btnProject = new();
    private readonly UiButton _btnCopy = new();
    private readonly UiButton _btnDocker = new();
    private readonly Label _hint = new();

    public PortRow? Row { get; private set; }
    /// <summary>Docker / WSL 转发时查到的容器信息。</summary>
    public string ContainerInfo { get; set; } = "";

    public event Action? OpenExeRequested;
    public event Action? OpenProjectRequested;
    public event Action? CopyCommandRequested;
    public event Action? QueryContainerRequested;

    public PortDetailBar()
    {
        Dock = DockStyle.Bottom;
        Height = P(112);
        BackColor = Theme.SidebarBg;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);

        _btnExe.Text = "打开进程位置";
        _btnExe.Height = P(26);
        _btnExe.Font = Theme.F(8.5f);
        _btnExe.AutoFit();
        _btnExe.Click += (_, _) => OpenExeRequested?.Invoke();

        _btnProject.Text = "打开项目目录";
        _btnProject.Height = P(26);
        _btnProject.Font = Theme.F(8.5f);
        _btnProject.AutoFit();
        _btnProject.Click += (_, _) => OpenProjectRequested?.Invoke();

        _btnCopy.Text = "复制命令";
        _btnCopy.Height = P(26);
        _btnCopy.Font = Theme.F(8.5f);
        _btnCopy.AutoFit();
        _btnCopy.Click += (_, _) => CopyCommandRequested?.Invoke();

        _btnDocker.Text = "查询容器";
        _btnDocker.Height = P(26);
        _btnDocker.Font = Theme.F(8.5f);
        _btnDocker.Kind = ButtonKind.Primary;
        _btnDocker.AutoFit();
        _btnDocker.Click += (_, _) => QueryContainerRequested?.Invoke();
        _btnDocker.Visible = false;

        _hint.AutoSize = false;
        _hint.BackColor = Color.Transparent;
        _hint.Font = Theme.F(9f);
        _hint.ForeColor = Theme.TextMuted;
        _hint.TextAlign = ContentAlignment.MiddleLeft;

        Controls.AddRange(new Control[] { _btnExe, _btnProject, _btnCopy, _btnDocker, _hint });
        LayoutButtons();
    }

    public void SetRow(PortRow? row, string containerInfo = "")
    {
        Row = row;
        ContainerInfo = containerInfo;
        bool has = row is not null;

        _btnExe.Visible = has;
        _btnCopy.Visible = has;
        _btnProject.Visible = has && !row!.IsForwarder && !string.IsNullOrEmpty(row.ProjectPath);
        _btnDocker.Visible = has && row!.IsForwarder;

        _hint.Visible = !has;
        _hint.Text = "选择一条端口记录，可查看对应进程的完整路径、命令行与项目目录";
        LayoutButtons();
        Invalidate();
    }

    private void LayoutButtons()
    {
        int x = Width - P(14);
        int y = P(12);

        void Place(UiButton b, bool primary = false)
        {
            if (!b.Visible) return;
            x -= b.Width;
            b.Location = new Point(x, y);
            x -= primary ? P(10) : P(6);
        }

        Place(_btnDocker, primary: true);
        Place(_btnCopy);
        Place(_btnProject);
        Place(_btnExe);

        _hint.SetBounds(P(16), 0, Width - P(32), Height);
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        LayoutButtons();
    }

    public void ApplyTheme()
    {
        BackColor = Theme.SidebarBg;
        _hint.ForeColor = Theme.TextMuted;
        foreach (Control c in Controls) c.Invalidate();
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(Theme.SidebarBg)) g.FillRectangle(b, ClientRectangle);
        using (var p = new Pen(Theme.BorderSoft)) g.DrawLine(p, 0, 0, Width, 0);

        if (Row is null) return;

        var row = Row;
        int left = P(16);
        int right = P(14);

        // ---- 第一行：图标 + 进程名 + PID ----
        int y1 = P(10);
        if (row.Pid > 0)
        {
            var icons = ProcessIconCache.Get(row.Pid);
            if (icons is not null)
                g.DrawIcon(icons, new Rectangle(left, y1 + P(2), P(16), P(16)));
        }

        int textX = left + P(22);
        using (var nf = Theme.F(9.5f, FontStyle.Bold))
            Draw.Text(g, string.IsNullOrEmpty(row.ProcessName) ? "(未知进程)" : row.ProcessName, nf,
                Theme.TextPrimary, new Rectangle(textX, y1, P(240), P(20)));

        using (var pf = Theme.F(8.5f))
            Draw.Text(g, $"PID {row.Pid}", pf, Theme.TextMuted,
                new Rectangle(textX + P(246), y1, P(100), P(20)));

        // 识别结果标签（紧跟 PID 之后）
        var (bgc, fgc) = ColorsFor(row.Kind);
        using (var lf = Theme.F(8.5f))
        {
            int chipX = textX + P(246) + P(96);
            var size = TextRenderer.MeasureText(row.Purpose, lf);
            var chip = new Rectangle(chipX, y1 + P(1), Math.Min(size.Width + P(14), P(150)), P(19));
            Draw.FillRound(g, chip, P(4), bgc);
            TextRenderer.DrawText(g, row.Purpose, lf, chip, fgc,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }

        // ---- 后续三行 ----
        int y = P(36);
        int lineH = P(24);
        int labelW = P(48);
        int valueW = Width - left - labelW - right;

        Line(g, "路径", row.ProcessPath, left, y, labelW, valueW, Theme.TextSecondary);
        y += lineH;
        Line(g, "命令", row.CommandLine, left, y, labelW, valueW, Theme.TextSecondary);
        y += lineH;

        // 第四行：项目目录 / 转发说明 / 容器信息
        string lastLabel = "项目";
        string lastValue;
        Color lastColor = Theme.TextSecondary;

        if (row.IsForwarder)
        {
            lastLabel = "说明";
            if (!string.IsNullOrEmpty(ContainerInfo))
            {
                lastValue = ContainerInfo;
                lastColor = Theme.Accent;
            }
            else
            {
                lastValue = row.Purpose == "Docker 转发"
                    ? "此端口由 Docker 转发，服务实际运行在容器内 —— 点右侧「查询容器」定位"
                    : "此端口由转发程序代理，真实服务不在本进程内";
                lastColor = Theme.Warning;
            }
        }
        else if (!string.IsNullOrEmpty(row.ProjectPath))
        {
            lastValue = row.ProjectPath + "    （双击该行可直接打开）";
            lastColor = Theme.Accent;
        }
        else if (string.IsNullOrEmpty(row.CommandLine))
        {
            lastLabel = "说明";
            lastValue = "无法读取该进程的命令行（可能需要管理员权限）";
            lastColor = Theme.TextMuted;
        }
        else
        {
            lastValue = "未能从命令行中识别出项目路径";
            lastColor = Theme.TextMuted;
        }

        Line(g, lastLabel, lastValue, left, y, labelW, valueW, lastColor);
    }

    private static void Line(Graphics g, string label, string value, int x, int y, int labelW, int valueW, Color valueColor)
    {
        using var lf = Theme.F(8f);
        Draw.Text(g, label, lf, Theme.TextMuted, new Rectangle(x, y, labelW, P(20)));
        using var vf = Theme.F(8.5f);
        Draw.Text(g, string.IsNullOrEmpty(value) ? "—" : value, vf, valueColor,
            new Rectangle(x + labelW, y, valueW, P(20)));
    }

    private static (Color Bg, Color Fg) ColorsFor(PortKind kind) => kind switch
    {
        PortKind.DevServer => (Theme.TagNetBg, Theme.TagNetFg),
        PortKind.Database => (Theme.TagSvcBg, Theme.TagSvcFg),
        PortKind.Forwarder => (Theme.TagSysBg, Theme.TagSysFg),
        PortKind.Remote => (Theme.TagAppBg, Theme.TagAppFg),
        PortKind.SystemPort or PortKind.WindowsShare => (Theme.TagGrayBg, Theme.TagGrayFg),
        _ => (Theme.TagGrayBg, Theme.TagGrayFg)
    };
}

/// <summary>按 PID 缓存进程图标，供详情条使用。</summary>
public static class ProcessIconCache
{
    private static readonly Dictionary<int, System.Drawing.Icon?> Cache = new();

    public static System.Drawing.Icon? Get(int pid)
    {
        lock (Cache)
        {
            if (Cache.TryGetValue(pid, out var cached)) return cached;
        }

        System.Drawing.Icon? icon = null;
        try
        {
            var path = Core.NativeMethods.GetProcessPath(pid);
            if (!string.IsNullOrEmpty(path))
            {
                IntPtr h = Core.NativeMethods.GetSmallIconHandle(path);
                if (h != IntPtr.Zero)
                {
                    using var tmp = System.Drawing.Icon.FromHandle(h);
                    icon = (System.Drawing.Icon)tmp.Clone();
                }
                Core.NativeMethods.DestroyIconHandle(h);
            }
        }
        catch { }

        lock (Cache)
        {
            if (Cache.Count > 400) Cache.Clear();
            Cache[pid] = icon;
        }
        return icon;
    }
}
