using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using WatchProgress.Core;
using WatchProgress.Models;
using WatchProgress.UI.Controls;
using WatchProgress.UI.Views;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI;

public class MainForm : Form
{
    public static MainForm? Instance { get; private set; }
    public AppState State { get; }

    private readonly Panel _navPanel = new();
    private readonly Panel _content = new();
    private readonly Panel _statusBar = new();
    private readonly Panel _navHost = new();
    private readonly Panel _navFooter = new();
    private readonly Panel _toast = new();
    private readonly SearchBox _search = new();
    private readonly CategoryList _categoryList = new();
    private readonly List<NavItem> _navItems = new();
    private readonly Dictionary<int, Control> _pages = new();
    private readonly UiButton _btnPause, _btnRefresh, _btnTheme, _btnMin, _btnMax, _btnClose;
    private readonly UiDropdown _intervalBox = new(new[] { "1 秒", "2 秒", "3 秒", "5 秒" }, 1);
    private readonly Label _toastLabel = new();
    private readonly System.Windows.Forms.Timer _toastTimer = new();
    private readonly UiButton _elevateBtn = new();
    private readonly Label _elevateText = new();

    // 逻辑像素（96 DPI 基准），实际使用一律走 P()
    private const int TitleH = 42;    // 标题栏高度
    private const int BorderS = 6;    // 可拖拽缩放的边框宽度
    private const int NavW = 178;
    private const int StatusH = 28;

    private static readonly string[] NavGlyphs = { "\uE80F", "\uE950", "\uE9F5", "\uE968", "\uE7B8" };
    private static readonly string[] NavTitles = { "系统概览", "进程", "服务", "端口", "开机启动" };

    public MainForm()
    {
        Instance = this;
        State = new AppState();

        // 所有尺寸以 96 DPI 为基准设计，OnLoad 时统一按 DPI 缩放一次
        AutoScaleMode = AutoScaleMode.None;

        FormBorderStyle = FormBorderStyle.None;
        MinimizeBox = true;   // 保留这两项，双击标题栏最大化才能生效
        MaximizeBox = true;
        StartPosition = FormStartPosition.CenterScreen;
        Size = new Size(1320, 850);
        MinimumSize = new Size(1060, 640);
        DoubleBuffered = true;
        KeyPreview = true;
        Text = "WatchProgress · 轻量进程管理";
        BackColor = Theme.WindowBg;
        Font = Theme.F(9f);

        _btnPause = MakeCaption("\uE769", "暂停 / 恢复实时刷新", (_, _) => TogglePause());
        _btnRefresh = MakeCaption("\uE72C", "立即刷新", (_, _) => RefreshNow());
        _btnTheme = MakeCaption("\uE793", "切换深色 / 浅色", (_, _) => ToggleTheme());
        _btnMin = MakeCaption("\uE921", "最小化", (_, _) => WindowState = FormWindowState.Minimized, ButtonKind.Caption);
        _btnMax = MakeCaption("\uE922", "最大化", (_, _) => ToggleMaximize(), ButtonKind.Caption);
        _btnClose = MakeCaption("\uE8BB", "关闭", (_, _) => Close(), ButtonKind.CaptionClose);

        BuildTitleBar();
        BuildNav();
        BuildStatusBar();
        BuildToast();

        // Dock 布局顺序：先 Fill，再 Left/Bottom
        _content.Dock = DockStyle.Fill;
        _content.BackColor = Theme.WindowBg;
        Controls.Add(_content);
        Controls.Add(_navPanel);
        Controls.Add(_statusBar);

        // 标题栏控件直接挂在窗体上（不用 Panel 承载，否则会挡住窗体的命中测试）
        Controls.AddRange(new Control[]
        {
            _search, _btnPause, _btnRefresh, _intervalBox, _btnTheme, _btnMin, _btnMax, _btnClose
        });
        foreach (Control c in new Control[] { _search, _btnPause, _btnRefresh, _intervalBox, _btnTheme, _btnMin, _btnMax, _btnClose })
            c.BringToFront();

        Resize += (_, _) => LayoutTitleBar();
        UpdateFramePadding();

        Load += OnLoaded;
        KeyDown += OnKeyDown;
        State.Updated += OnStateUpdated;
        State.ServicesUpdated += () => { if (PageOf<ServiceView>(2) is { } v) v.RefreshData(); };
        State.PortsUpdated += () => { if (PageOf<PortView>(3) is { } v) v.RefreshData(); };
        State.StartupsUpdated += () => { if (PageOf<StartupView>(4) is { } v) v.RefreshData(); };

        ShowPage(0);
    }

    private UiButton MakeCaption(string glyph, string tip, EventHandler click, ButtonKind kind = ButtonKind.Caption)
    {
        var b = new UiButton
        {
            Glyph = glyph,
            GlyphSize = 10f,
            Kind = kind,
            ShowBorder = false,
            Width = kind is ButtonKind.Caption or ButtonKind.CaptionClose ? 46 : 32,
            Height = 30,
            Radius = 4
        };
        var tt = new ToolTip();
        tt.SetToolTip(b, tip);
        b.Click += click;
        return b;
    }

    // ==================== 标题栏 ====================
    private void BuildTitleBar()
    {
        _search.Width = 400;
        _search.Height = 30;
        _search.Placeholder = "搜索进程 / 服务 / 端口…";
        _search.TextChanged2 += (_, _) => OnSearchChanged();

        _intervalBox.SelectionChanged += idx =>
        {
            State.IntervalSeconds = idx switch { 0 => 1, 1 => 2, 2 => 3, _ => 5 };
        };
    }

    /// <summary>标题栏区域（含顶部的缩放边框），全部以物理像素表示。</summary>
    private int TitleBandTop => WindowState == FormWindowState.Maximized ? 0 : P(BorderS);
    private int TitleBandHeight => P(TitleH);

    private void LayoutTitleBar()
    {
        int w = ClientSize.Width;
        int top = TitleBandTop;
        int h = TitleBandHeight;
        int cy = top + (h - P(30)) / 2;

        _btnClose.SetBounds(w - P(46) - BorderPad, cy, P(46), P(30));
        _btnMax.SetBounds(w - P(92) - BorderPad, cy, P(46), P(30));
        _btnMin.SetBounds(w - P(138) - BorderPad, cy, P(46), P(30));
        _btnTheme.SetBounds(w - P(186) - BorderPad, cy, P(32), P(30));
        _intervalBox.SetBounds(w - P(258) - BorderPad, cy, P(78), P(30));
        _btnRefresh.SetBounds(w - P(292) - BorderPad, cy, P(32), P(30));
        _btnPause.SetBounds(w - P(326) - BorderPad, cy, P(32), P(30));

        int searchW = Math.Min(P(420), Math.Max(P(220), w - P(700)));
        _search.SetBounds(Math.Max(P(210), (w - searchW) / 2), cy, searchW, P(30));

        Invalidate(new Rectangle(0, 0, w, top + h + 1));
    }

    private int BorderPad => WindowState == FormWindowState.Maximized ? 0 : P(BorderS);

    /// <summary>四周留出边框宽度，让窗体自己接管缩放命中区；顶部再留出标题栏高度。</summary>
    private void UpdateFramePadding()
    {
        if (WindowState == FormWindowState.Maximized)
            Padding = new Padding(0, P(TitleH), 0, 0);
        else
            Padding = new Padding(P(BorderS), P(BorderS) + P(TitleH), P(BorderS), P(BorderS));
        PerformLayout();
        LayoutTitleBar();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;

        // 窗体自身绘制整个客户区：边框条 + 标题栏一条是连续的
        using (var b = new SolidBrush(Theme.TitleBarBg)) g.FillRectangle(b, ClientRectangle);

        int top = TitleBandTop;
        int h = TitleBandHeight;
        using (var p = new Pen(Theme.BorderSoft))
            g.DrawLine(p, 0, top + h - 1, ClientSize.Width, top + h - 1);

        var logo = new Rectangle(P(14), top + (h - P(22)) / 2, P(22), P(22));
        Draw.FillRound(g, logo, P(6), Theme.Accent);
        Draw.Icon(g, "\uE9D9", 11f, Color.White, logo);

        using var f = Theme.F(9.5f, FontStyle.Bold);
        Draw.Text(g, "WatchProgress", f, Theme.TextPrimary, new Rectangle(P(44), top, P(200), h));

        // 窗口外框 1px 描边，无边框窗口也需要一条清晰的边
        using var border = new Pen(Theme.Border);
        g.DrawRectangle(border, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
    }

    // ==================== 导航 ====================
    private void BuildNav()
    {
        _navPanel.Dock = DockStyle.Left;
        _navPanel.Width = NavW;
        _navPanel.BackColor = Theme.SidebarBg;
        _navPanel.Paint += (_, e) =>
        {
            using var p = new Pen(Theme.BorderSoft);
            e.Graphics.DrawLine(p, _navPanel.Width - 1, 0, _navPanel.Width - 1, _navPanel.Height);
        };

        _navHost.Dock = DockStyle.Top;
        _navHost.Height = 5 * 38 + 12;
        _navHost.BackColor = Theme.SidebarBg;

        for (int i = 0; i < NavTitles.Length; i++)
        {
            int idx = i;
            var item = new NavItem
            {
                Text = NavTitles[i],
                Glyph = NavGlyphs[i],
                Left = 8,
                Top = 8 + i * 37,
                Width = NavW - 18,
                Selected = i == 0
            };
            item.Click += (_, _) => ShowPage(idx);
            _navItems.Add(item);
            _navHost.Controls.Add(item);
        }

        _categoryList.Dock = DockStyle.Fill;
        _categoryList.BackColor = Theme.SidebarBg;
        _categoryList.SelectionChanged += n => (_pages.TryGetValue(1, out var pv) ? pv as ProcessView : null)
            ?.SetCategory(n?.GroupFilter, n?.SubFilter);

        _navFooter.Dock = DockStyle.Bottom;
        _navFooter.Height = 66;
        _navFooter.BackColor = Theme.SidebarBg;
        _navFooter.Paint += (_, e) => PaintNavFooter(e.Graphics);

        _elevateText.AutoSize = false;
        _elevateText.Font = Theme.F(8.5f);
        _elevateText.ForeColor = Theme.TextSecondary;
        _elevateText.BackColor = Color.Transparent;
        _elevateText.SetBounds(26, 14, 140, 18);
        _elevateText.Text = State.IsElevated ? "管理员模式" : "标准用户";

        _elevateBtn.Text = "以管理员身份重启";
        _elevateBtn.Font = Theme.F(8.5f);
        _elevateBtn.Height = 24;
        _elevateBtn.SetBounds(14, 36, NavW - 28, 24);
        _elevateBtn.Visible = !State.IsElevated;
        _elevateBtn.Click += (_, _) => RestartAsAdmin();

        _navFooter.Controls.Add(_elevateText);
        _navFooter.Controls.Add(_elevateBtn);

        _navPanel.Controls.Add(_categoryList);
        _navPanel.Controls.Add(_navHost);
        _navPanel.Controls.Add(_navFooter);
    }

    private void PaintNavFooter(Graphics g)
    {
        using (var p = new Pen(Theme.BorderSoft)) g.DrawLine(p, P(12), 0, _navFooter.Width - P(12), 0);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var dot = new SolidBrush(State.IsElevated ? Theme.Success : Theme.Warning);
        g.FillEllipse(dot, P(14), P(21), P(7), P(7));
    }

    // ==================== 状态栏 ====================
    private void BuildStatusBar()
    {
        _statusBar.Dock = DockStyle.Bottom;
        _statusBar.Height = StatusH;
        _statusBar.BackColor = Theme.SidebarBg;
        _statusBar.Paint += (_, e) => PaintStatusBar(e.Graphics);
    }

    private void PaintStatusBar(Graphics g)
    {
        var sb = _statusBar;
        using (var b = new SolidBrush(Theme.SidebarBg)) g.FillRectangle(b, sb.ClientRectangle);
        using (var p = new Pen(Theme.BorderSoft)) g.DrawLine(p, 0, 0, sb.Width, 0);

        using var f = Theme.F(8.5f);
        int x = P(14);

        void Seg(string label, string value, Color? vc = null, bool sep = true)
        {
            Draw.Text(g, label, f, Theme.TextMuted, new Rectangle(x, 0, P(200), sb.Height));
            x += TextRenderer.MeasureText(label, f).Width + P(4);
            Draw.Text(g, value, f, vc ?? Theme.TextSecondary, new Rectangle(x, 0, P(200), sb.Height));
            x += TextRenderer.MeasureText(value, f).Width + P(10);
            if (sep)
            {
                using var pen = new Pen(Theme.Border);
                g.DrawLine(pen, x, P(9), x, P(20));
                x += P(10);
            }
        }

        Seg("进程", State.Processes.Count.ToString());
        Seg("CPU", $"{State.Cpu:F1}%");
        Seg("采样", $"{State.SampleMs:F0} ms");
        Seg("本工具内存", State.SelfMemText, Theme.Success, sep: false);

        const string right = "不依赖 WMI · 直读系统表";
        var rs = TextRenderer.MeasureText(right, f);
        Draw.Text(g, right, f, Theme.TextMuted, new Rectangle(sb.Width - rs.Width - P(14), 0, rs.Width + P(4), sb.Height));
    }

    // ==================== Toast ====================
    private void BuildToast()
    {
        _toast.Size = new Size(520, 38);
        _toast.BackColor = Theme.IsDark ? Color.FromArgb(0x2E, 0x33, 0x3A) : Color.FromArgb(0x1F, 0x29, 0x37);
        _toast.Visible = false;

        _toastLabel.Dock = DockStyle.Fill;
        _toastLabel.ForeColor = Color.White;
        _toastLabel.Font = Theme.F(9f);
        _toastLabel.TextAlign = ContentAlignment.MiddleCenter;
        _toast.Controls.Add(_toastLabel);

        _toastTimer.Interval = 2600;
        _toastTimer.Tick += (_, _) => { _toastTimer.Stop(); _toast.Visible = false; };

        Controls.Add(_toast);
        _toast.BringToFront();
    }

    public void Toast(string text, bool error = false)
    {
        _toastLabel.Text = text;
        _toast.BackColor = error ? Color.FromArgb(0x8B, 0x1A, 0x1A) : Color.FromArgb(0x1F, 0x29, 0x37);
        _toastLabel.ForeColor = Color.White;

        using var g = CreateGraphics();
        var size = TextRenderer.MeasureText(text, _toastLabel.Font);
        _toast.Width = Math.Min(Math.Max(size.Width + 40, 220), 700);
        _toast.Height = 38;

        _toast.Left = _content.Left + (_content.Width - _toast.Width) / 2;
        _toast.Top = _content.Bottom - _toast.Height - 24;
        _toast.Visible = true;
        _toast.BringToFront();
        _toastTimer.Interval = error ? 5000 : 2600;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    // ==================== 页面 ====================
    public void ShowPage(int index)
    {
        State.CurrentPage = index;

        foreach (var item in _navItems) item.Selected = false;
        if (index >= 0 && index < _navItems.Count) _navItems[index].Selected = true;
        _navItems.ForEach(i => i.Invalidate());

        _categoryList.Visible = index == 1;

        foreach (var kv in _pages)
        {
            if (kv.Key != index) kv.Value.Visible = false;
        }

        if (!_pages.TryGetValue(index, out var page))
        {
            page = CreatePage(index);
            _pages[index] = page;
            _content.Controls.Add(page);
        }

        page.Dock = DockStyle.Fill;
        page.Visible = true;
        page.BringToFront();
        page.Invalidate(true);

        if (index == 2) _ = State.RefreshServicesAsync();
        if (index == 3) _ = State.RefreshPortsAsync();
    }

    public T? PageOf<T>(int index) where T : Control =>
        _pages.TryGetValue(index, out var p) ? p as T : null;

    public void GoToPorts(string processName)
    {
        ShowPage(3);
        PageOf<PortView>(3)?.SetFilter(processName);
    }

    public void SetProcessSearch(string text)
    {
        _search.Text = text;
        PageOf<ProcessView>(1)?.SetFilter(text);
    }

    private Control CreatePage(int index) => index switch
    {
        0 => new OverviewView(State, this),
        1 => new ProcessView(State, this),
        2 => new ServiceView(State, this),
        3 => new PortView(State, this),
        4 => new StartupView(State, this),
        _ => new Panel()
    };

    // ==================== 事件 ====================
    private bool _dpiScaled;

    private void OnLoaded(object? sender, EventArgs e)
    {
        float scale = DeviceDpi / 96f;
        Theme.SetScale(scale);
        if (!_dpiScaled && Math.Abs(scale - 1f) > 0.01f)
        {
            _dpiScaled = true;
            SuspendLayout();
            Scale(new SizeF(scale, scale));
            ResumeLayout(true);
        }

        MaximizedBounds = Screen.FromControl(this).WorkingArea;
        UpdateFramePadding();
        EnsureOnScreen();
        State.Start();

        // 允许通过环境变量或命令行指定启动页：--page 0..4
        string? pageArg = Environment.GetEnvironmentVariable("WP_PAGE");
        var args = Environment.GetCommandLineArgs();
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i] is "--page" or "-p") pageArg = args[i + 1];
        if (int.TryParse(pageArg, out int pg) && pg is >= 0 and <= 4) ShowPage(pg);
    }

    /// <summary>
    /// 缩放后窗体可能超出工作区（CenterScreen 是按缩放前的尺寸算的），
    /// 这里重新居中并夹到可见区域内，避免按钮跑到屏幕外。
    /// </summary>
    private void EnsureOnScreen()
    {
        var wa = Screen.FromControl(this).WorkingArea;

        int w = Math.Min(Width, wa.Width);
        int h = Math.Min(Height, wa.Height);
        if (w != Width || h != Height) Size = new Size(w, h);

        int left = wa.Left + Math.Max(0, (wa.Width - Width) / 2);
        int top = wa.Top + Math.Max(0, (wa.Height - Height) / 2);
        Location = new Point(left, top);
    }

    private void OnStateUpdated()
    {
        _categoryList.UpdateCounts(State.Processes);
        _statusBar.Invalidate();

        if (PageOf<OverviewView>(0) is { Visible: true } ov) ov.RefreshData();
        if (PageOf<ProcessView>(1) is { Visible: true } pv) pv.RefreshData();
    }

    private void OnSearchChanged()
    {
        if (_pages.TryGetValue(State.CurrentPage, out var p))
        {
            switch (p)
            {
                case ProcessView pv: pv.SetFilter(_search.Text); break;
                case ServiceView sv: sv.SetFilter(_search.Text); break;
                case PortView pt: pt.SetFilter(_search.Text); break;
                case StartupView st: st.SetFilter(_search.Text); break;
            }
        }
    }

    private void TogglePause()
    {
        State.Paused = !State.Paused;
        _btnPause.Glyph = State.Paused ? "\uE768" : "\uE769";
        _btnPause.Invalidate();
        Toast(State.Paused ? "已暂停刷新，进一步降低占用" : "已恢复实时刷新");
    }

    private void RefreshNow()
    {
        State.Paused = false;
        _btnPause.Glyph = "\uE769";
        _ = State.RefreshAllAsync();
        Toast("已刷新");
    }

    private void ToggleTheme()
    {
        Theme.Apply(!Theme.IsDark);
        BackColor = Theme.WindowBg;
        Invalidate();
        _navPanel.BackColor = Theme.SidebarBg;
        _navHost.BackColor = Theme.SidebarBg;
        _navFooter.BackColor = Theme.SidebarBg;
        _statusBar.BackColor = Theme.SidebarBg;
        _search.ApplyTheme();
        _elevateBtn.BackColor = Theme.Surface;
        _elevateBtn.ForeColor = Theme.TextSecondary;

        foreach (var n in _navItems) n.ApplyTheme();
        _categoryList.ApplyTheme();
        _statusBar.Invalidate();
        _navFooter.Invalidate();

        foreach (var kv in _pages)
            if (kv.Value is IThemed t) t.ApplyTheme();

        Theme.RefreshAll(this);
    }

    private void ToggleMaximize()
    {
        if (WindowState == FormWindowState.Maximized) WindowState = FormWindowState.Normal;
        else
        {
            MaximizedBounds = Screen.FromControl(this).WorkingArea;
            WindowState = FormWindowState.Maximized;
        }
        UpdateFramePadding();
    }

    private void RestartAsAdmin()
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = Environment.ProcessPath!,
                UseShellExecute = true,
                Verb = "runas"
            };
            System.Diagnostics.Process.Start(psi);
            Close();
        }
        catch { }
    }

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Control && e.KeyCode >= Keys.D1 && e.KeyCode <= Keys.D5)
        {
            ShowPage(e.KeyCode - Keys.D1);
            e.Handled = true;
        }
        else if (e.Control && e.KeyCode == Keys.F)
        {
            _search.Inner.Focus();
            e.Handled = true;
        }
        else if (e.KeyCode == Keys.F5)
        {
            RefreshNow();
            e.Handled = true;
        }
    }

    private FormWindowState _lastWindowState = FormWindowState.Normal;

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);

        // 双击标题栏、系统菜单等路径也会改变窗口状态，需要同步内边距
        if (_lastWindowState != WindowState)
        {
            _lastWindowState = WindowState;
            UpdateFramePadding();
        }

        if (_toast.Visible) Toast(_toastLabel.Text);
        _statusBar.Invalidate();
        Invalidate(new Rectangle(0, 0, ClientSize.Width, TitleBandTop + TitleBandHeight + 1));
    }

    // ==================== 无边框窗口行为 ====================
    private const int WM_NCHITTEST = 0x0084;
    private const int HTCLIENT = 1, HTCAPTION = 2;
    private const int HTLEFT = 10, HTRIGHT = 11, HTTOP = 12, HTTOPLEFT = 13,
        HTTOPRIGHT = 14, HTBOTTOM = 15, HTBOTTOMLEFT = 16, HTBOTTOMRIGHT = 17;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        try
        {
            int pref = 2;            // DWMWCP_ROUND 圆角
            DwmSetWindowAttribute(Handle, 33, ref pref, sizeof(int));
            int border = unchecked((int)0xFFFFFFFE); // DWMWA_COLOR_NONE，隐藏系统边框，用自绘的
            DwmSetWindowAttribute(Handle, 34, ref border, sizeof(int));
        }
        catch { }
    }

    private const int WM_SETCURSOR = 0x0020;
    private const int WM_LBUTTONDOWN = 0x0201;
    private const int WM_MOUSEMOVE = 0x0200;
    private const int WM_LBUTTONUP = 0x0202;

    private bool _resizing;
    private int _resizeZone;
    private Point _resizeStartCursor;
    private Rectangle _resizeStartBounds;

    [DllImport("user32.dll")]
    private static extern IntPtr SetCapture(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    /// <summary>判断点是否落在窗体的缩放热区内，返回对应的 HT* 代码，0 表示不在。</summary>
    private int HitBorder(Point p)
    {
        if (WindowState != FormWindowState.Normal) return 0;

        int e = P(BorderS) + P(2);
        bool l = p.X <= e;
        bool r = p.X >= ClientSize.Width - e - 1;
        bool t = p.Y <= e;
        bool b = p.Y >= ClientSize.Height - e - 1;

        if (t && l) return HTTOPLEFT;
        if (t && r) return HTTOPRIGHT;
        if (b && l) return HTBOTTOMLEFT;
        if (b && r) return HTBOTTOMRIGHT;
        if (l) return HTLEFT;
        if (r) return HTRIGHT;
        if (t) return HTTOP;
        if (b) return HTBOTTOM;
        return 0;
    }

    private static Cursor CursorFor(int zone) => zone switch
    {
        HTLEFT or HTRIGHT => Cursors.SizeWE,
        HTTOP or HTBOTTOM => Cursors.SizeNS,
        HTTOPLEFT or HTBOTTOMRIGHT => Cursors.SizeNWSE,
        HTTOPRIGHT or HTBOTTOMLEFT => Cursors.SizeNESW,
        _ => Cursors.Default
    };

    private void BeginResize(int zone)
    {
        _resizing = true;
        _resizeZone = zone;
        _resizeStartCursor = Cursor.Position;
        _resizeStartBounds = Bounds;
        SetCapture(Handle);
    }

    private void PerformResize()
    {
        var cur = Cursor.Position;
        int dx = cur.X - _resizeStartCursor.X;
        int dy = cur.Y - _resizeStartCursor.Y;
        var b = _resizeStartBounds;

        bool left = _resizeZone is HTLEFT or HTTOPLEFT or HTBOTTOMLEFT;
        bool right = _resizeZone is HTRIGHT or HTTOPRIGHT or HTBOTTOMRIGHT;
        bool top = _resizeZone is HTTOP or HTTOPLEFT or HTTOPRIGHT;
        bool bottom = _resizeZone is HTBOTTOM or HTBOTTOMLEFT or HTBOTTOMRIGHT;

        int minW = Math.Max(MinimumSize.Width, P(560));
        int minH = Math.Max(MinimumSize.Height, P(400));

        if (left)
        {
            int newLeft = Math.Min(b.Right - minW, b.Left + dx);
            b.Width = b.Right - newLeft;
            b.X = newLeft;
        }
        else if (right)
        {
            b.Width = Math.Max(minW, b.Width + dx);
        }

        if (top)
        {
            int newTop = Math.Min(b.Bottom - minH, b.Top + dy);
            b.Height = b.Bottom - newTop;
            b.Y = newTop;
        }
        else if (bottom)
        {
            b.Height = Math.Max(minH, b.Height + dy);
        }

        Bounds = b;
    }

    private void EndResize()
    {
        _resizing = false;
        _resizeZone = 0;
        ReleaseCapture();
    }

    protected override void WndProc(ref Message m)
    {
        switch (m.Msg)
        {
            case WM_NCHITTEST:
                base.WndProc(ref m);
                if ((int)m.Result == HTCLIENT)
                {
                    long lp = m.LParam.ToInt64();
                    var screen = new Point((short)(lp & 0xFFFF), (short)((lp >> 16) & 0xFFFF));
                    var p = PointToClient(screen);
                    int bandTop = TitleBandTop;

                    // 标题栏空白处 → 交给系统做拖动 / 双击最大化
                    if (p.Y >= bandTop - 2 && p.Y < bandTop + TitleBandHeight && !IsOverTitleControl(screen))
                        m.Result = HTCAPTION;
                }
                return;

            case WM_SETCURSOR:
                if (!_resizing)
                {
                    int zone = HitBorder(PointToClient(Cursor.Position));
                    if (zone != 0)
                    {
                        Cursor.Current = CursorFor(zone);
                        m.Result = (IntPtr)1;
                        return;
                    }
                }
                break;

            case WM_LBUTTONDOWN:
                if (!_resizing)
                {
                    int zone = HitBorder(PointToClient(Cursor.Position));
                    if (zone != 0)
                    {
                        BeginResize(zone);
                        return;
                    }
                }
                break;

            case WM_MOUSEMOVE:
                if (_resizing)
                {
                    PerformResize();
                    return;
                }
                break;

            case WM_LBUTTONUP:
                if (_resizing)
                {
                    EndResize();
                    return;
                }
                break;
        }

        base.WndProc(ref m);
    }

    /// <summary>标题栏上的按钮 / 搜索框不参与拖动。</summary>
    private bool IsOverTitleControl(Point screenPoint)
    {
        foreach (Control c in Controls)
        {
            if (!c.Visible || ReferenceEquals(c, _content) || ReferenceEquals(c, _navPanel)
                || ReferenceEquals(c, _statusBar) || ReferenceEquals(c, _toast)) continue;

            var screenRect = c.RectangleToScreen(c.ClientRectangle);
            if (screenRect.Contains(screenPoint)) return true;
        }
        return false;
    }
}
