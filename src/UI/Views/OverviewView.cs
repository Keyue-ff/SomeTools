using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.UI.Controls;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Views;

/// <summary>系统概览页：全自绘卡片，零子控件，资源占用最低。</summary>
public class OverviewView : ScrollableControl, IThemed
{
    private readonly AppState _state;
    private readonly MainForm _host;

    public OverviewView(AppState state, MainForm host)
    {
        _state = state;
        _host = host;
        Dock = DockStyle.Fill;
        AutoScroll = true;
        BackColor = Theme.WindowBg;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        Font = Theme.F(9f);
    }

    public void ApplyTheme()
    {
        BackColor = Theme.WindowBg;
        Invalidate();
    }

    public void RefreshData() => Invalidate();

    private static int CardTop => P(20);
    private static int CardH => P(132);
    private static int Gap => P(12);
    private static int Pad => P(20);

    private int DiskHeight() => Math.Max(P(120), P(46) + Math.Max(1, _state.Disks.Count) * P(46));

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        AutoScrollMinSize = new Size(0, CardTop + CardH + Gap + DiskHeight() + Gap + P(250) + P(20));
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(Theme.WindowBg)) g.FillRectangle(b, ClientRectangle);
        g.TranslateTransform(0, AutoScrollPosition.Y);

        int W = ClientSize.Width - Pad * 2;
        if (W < P(400)) return;
        int x = Pad, y = CardTop;

        // ---- 三张指标卡 ----
        int cw = (W - Gap * 2) / 3;
        Card(g, new Rectangle(x, y, cw, CardH));
        PaintCpu(g, new Rectangle(x + P(16), y, cw - P(32), CardH));

        Card(g, new Rectangle(x + cw + Gap, y, cw, CardH));
        PaintMem(g, new Rectangle(x + cw + Gap + P(16), y, cw - P(32), CardH));

        Card(g, new Rectangle(x + (cw + Gap) * 2, y, cw, CardH));
        PaintNet(g, new Rectangle(x + (cw + Gap) * 2 + P(16), y, cw - P(32), CardH));

        y += CardH + Gap;

        // ---- 磁盘 + 系统信息 ----
        int sysW = Math.Min(P(356), W / 3);
        int diskW = W - sysW - Gap;
        int diskH = DiskHeight();

        Card(g, new Rectangle(x, y, diskW, diskH));
        PaintDisks(g, new Rectangle(x + P(16), y + P(14), diskW - P(32), diskH - P(24)));

        Card(g, new Rectangle(x + diskW + Gap, y, sysW, diskH));
        PaintSysInfo(g, new Rectangle(x + diskW + Gap + P(16), y + P(14), sysW - P(32), diskH - P(24)));

        y += diskH + Gap;

        // ---- TOP 进程 ----
        int topH = P(250);
        Card(g, new Rectangle(x, y, W, topH));
        PaintTop(g, new Rectangle(x + P(16), y + P(14), W - P(32), topH - P(28)));
    }

    private static void Card(Graphics g, Rectangle r) =>
        Draw.FillRound(g, r, P(10), Theme.Surface, Theme.BorderSoft);

    private static void Head(Graphics g, Rectangle r, string glyph, string title)
    {
        Draw.Icon(g, glyph, 9.5f, Theme.Accent, new Rectangle(r.X, r.Y + P(13), P(16), P(16)));
        using var f = Theme.F(8.5f);
        Draw.Text(g, title, f, Theme.TextMuted, new Rectangle(r.X + P(20), r.Y + P(13), r.Width - P(20), P(16)));
    }

    private void PaintCpu(Graphics g, Rectangle r)
    {
        Head(g, r, "\uE950", "CPU 使用率");
        using var vf = Theme.F(20f);
        var color = _state.Cpu >= 70 ? Theme.Danger : _state.Cpu >= 35 ? Theme.Warning : Theme.TextPrimary;
        Draw.Text(g, $"{_state.Cpu:F1}%", vf, color, new Rectangle(r.X, r.Y + P(34), r.Width, P(40)));

        var bar = new Rectangle(r.X, r.Y + P(84), r.Width, P(5));
        Draw.FillRound(g, bar, P(3), Theme.BarTrack);
        int w = (int)(bar.Width * Math.Clamp(_state.Cpu, 0, 100) / 100.0);
        if (w > 2) Draw.FillRound(g, new Rectangle(bar.X, bar.Y, w, P(5)), P(3),
            _state.Cpu >= 70 ? Theme.Danger : _state.Cpu >= 35 ? Theme.Warning : Theme.Accent);

        using var cf = Theme.F(8f);
        Draw.Text(g, $"线程总数 {_state.ThreadTotal:N0}", cf, Theme.TextMuted,
            new Rectangle(r.X, r.Y + P(98), r.Width, P(16)));
    }

    private void PaintMem(Graphics g, Rectangle r)
    {
        Head(g, r, "\uE965", "内存");
        using var vf = Theme.F(16f);
        var color = _state.MemPercent >= 85 ? Theme.Danger : _state.MemPercent >= 65 ? Theme.Warning : Theme.TextPrimary;
        Draw.Text(g, $"{_state.MemUsedGb:F2} / {_state.MemTotalGb:F1} GB", vf, color,
            new Rectangle(r.X, r.Y + P(36), r.Width, P(34)));

        var bar = new Rectangle(r.X, r.Y + P(84), r.Width, P(5));
        Draw.FillRound(g, bar, P(3), Theme.BarTrack);
        int w = (int)(bar.Width * Math.Clamp(_state.MemPercent, 0, 100) / 100.0);
        if (w > 2) Draw.FillRound(g, new Rectangle(bar.X, bar.Y, w, P(5)), P(3), Theme.Accent);

        using var cf = Theme.F(8f);
        Draw.Text(g, $"已用 {_state.MemPercent:F1}%", cf, Theme.TextMuted,
            new Rectangle(r.X, r.Y + P(98), r.Width, P(16)));
    }

    private void PaintNet(Graphics g, Rectangle r)
    {
        Head(g, r, "\uE774", "网络吞吐");
        using var vf = Theme.F(13f);
        Draw.Text(g, $"↓ {Fmt(_state.NetRx)}", vf, Theme.TextPrimary, new Rectangle(r.X, r.Y + P(42), r.Width, P(26)));
        Draw.Text(g, $"↑ {Fmt(_state.NetTx)}", vf, Theme.TextPrimary, new Rectangle(r.X, r.Y + P(68), r.Width, P(26)));
        using var cf = Theme.F(8f);
        Draw.Text(g, "实时上传 / 下载速率", cf, Theme.TextMuted, new Rectangle(r.X, r.Y + P(98), r.Width, P(16)));
    }

    private static string Fmt(double kbps) =>
        kbps < 1024 ? $"{kbps:F0} KB/s" : $"{kbps / 1024:F2} MB/s";

    private void PaintDisks(Graphics g, Rectangle r)
    {
        using (var f = Theme.F(9.5f, FontStyle.Bold))
            Draw.Text(g, "磁盘使用情况", f, Theme.TextPrimary, new Rectangle(r.X, r.Y, r.Width, P(20)));

        int y = r.Y + P(30);
        if (_state.Disks.Count == 0)
        {
            using var cf = Theme.F(9f);
            Draw.Text(g, "正在读取磁盘信息…", cf, Theme.TextMuted, new Rectangle(r.X, y, r.Width, P(20)));
            return;
        }

        using var lf = Theme.F(8.5f);
        using var vf = Theme.F(8.5f);
        int rightW = P(240);
        foreach (var d in _state.Disks)
        {
            Draw.Text(g, d.Label, lf, Theme.TextSecondary, new Rectangle(r.X, y, r.Width - rightW - P(8), P(18)));
            Draw.Text(g, $"{d.UsedGb:F1} / {d.TotalGb:F0} GB   {d.Percent:F0}%", vf, Theme.TextMuted,
                new Rectangle(r.X + r.Width - rightW, y, rightW, P(18)), StringAlignment.Far);

            var bar = new Rectangle(r.X, y + P(22), r.Width, P(4));
            Draw.FillRound(g, bar, P(2), Theme.BarTrack);
            int w = (int)(bar.Width * Math.Clamp(d.Percent, 0, 100) / 100.0);
            if (w > 2)
            {
                var c = d.Percent >= 90 ? Theme.Danger : d.Percent >= 75 ? Theme.Warning : Theme.Accent;
                Draw.FillRound(g, new Rectangle(bar.X, bar.Y, w, P(4)), P(2), c);
            }
            y += P(46);
        }
    }

    private void PaintSysInfo(Graphics g, Rectangle r)
    {
        using (var f = Theme.F(9.5f, FontStyle.Bold))
            Draw.Text(g, "系统信息", f, Theme.TextPrimary, new Rectangle(r.X, r.Y, r.Width, P(20)));

        var items = new (string Label, string Value, Color Color)[]
        {
            ("计算机名", _state.MachineText, Theme.TextPrimary),
            ("系统版本", _state.OsText, Theme.TextPrimary),
            ("运行时长", _state.UptimeText, Theme.TextPrimary),
            ("进程 / 线程", $"{_state.Processes.Count} / {_state.ThreadTotal:N0}", Theme.TextPrimary),
            ("句柄总数", _state.HandleTotal.ToString("N0"), Theme.TextPrimary),
            ("本工具占用", _state.SelfMemText, Theme.Success),
        };

        int y = r.Y + P(30);
        using var lf = Theme.F(8.5f);
        using var vf = Theme.F(8.5f);
        foreach (var (label, value, color) in items)
        {
            Draw.Text(g, label, lf, Theme.TextMuted, new Rectangle(r.X, y, r.Width / 2, P(20)));
            Draw.Text(g, value, vf, color, new Rectangle(r.X + r.Width / 2, y, r.Width / 2, P(20)), StringAlignment.Far);
            y += P(26);
        }
    }

    private void PaintTop(Graphics g, Rectangle r)
    {
        using (var f = Theme.F(9.5f, FontStyle.Bold))
            Draw.Text(g, "资源占用 TOP 6", f, Theme.TextPrimary, new Rectangle(r.X, r.Y, P(200), P(20)));

        var btnRect = new Rectangle(r.Right - P(130), r.Y - P(2), P(130), P(22));
        using (var bf = Theme.F(8.5f))
            Draw.Text(g, "查看全部进程 →", bf, Theme.Accent, btnRect, StringAlignment.Far);

        if (_state.Processes.Count == 0)
        {
            using var cf = Theme.F(9f);
            Draw.Text(g, "正在采集进程数据…", cf, Theme.TextMuted, new Rectangle(r.X, r.Y + P(60), r.Width, P(20)));
            return;
        }

        var top = _state.Processes
            .Where(p => p.Pid > 4)
            .OrderByDescending(p => p.Cpu)
            .ThenByDescending(p => p.MemMb)
            .Take(6)
            .ToList();

        int y = r.Y + P(30);
        using var nf = Theme.F(9f);
        using var vf = Theme.F(8.5f);
        foreach (var p in top)
        {
            if (p.Icon is not null)
                g.DrawIcon(p.Icon, new Rectangle(r.X, y + P(6), P(16), P(16)));
            Draw.Text(g, p.Name, nf, Theme.TextPrimary, new Rectangle(r.X + P(24), y, r.Width - P(260), P(28)));
            Draw.Text(g, p.CpuText, vf,
                p.CpuLevel == 2 ? Theme.Danger : p.CpuLevel == 1 ? Theme.Warning : Theme.TextSecondary,
                new Rectangle(r.Right - P(230), y, P(100), P(28)), StringAlignment.Far);
            Draw.Text(g, p.MemText, vf, Theme.TextSecondary,
                new Rectangle(r.Right - P(120), y, P(120), P(28)), StringAlignment.Far);
            y += P(31);
        }
    }

    private Rectangle TopButtonRect()
    {
        int w = ClientSize.Width - Pad * 2;
        int topY = CardTop + CardH + Gap + DiskHeight() + Gap;
        return new Rectangle(Pad + w - P(130), topY + P(10), P(130), P(26));
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        var r = TopButtonRect();
        r.Offset(0, AutoScrollPosition.Y);
        Cursor = r.Contains(e.Location) ? Cursors.Hand : Cursors.Default;
        base.OnMouseMove(e);
    }

    protected override void OnMouseClick(MouseEventArgs e)
    {
        var r = TopButtonRect();
        r.Offset(0, AutoScrollPosition.Y);
        if (r.Contains(e.Location)) _host.ShowPage(1);
        base.OnMouseClick(e);
    }
}
