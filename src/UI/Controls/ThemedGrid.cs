using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace WatchProgress.UI.Controls;

/// <summary>主题化表格：无边框、淡分隔线、自绘表头与滚动条配色。</summary>
public class ThemedGrid : DataGridView, IThemed
{
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hWnd, string? appName, string? idList);

    [DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr hWnd, EnumWindowsProc lpEnumFunc, IntPtr lParam);

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    public ThemedGrid()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);

        BorderStyle = BorderStyle.None;
        CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
        RowHeadersVisible = false;
        EnableHeadersVisualStyles = false;
        AllowUserToAddRows = false;
        AllowUserToDeleteRows = false;
        AllowUserToResizeRows = false;
        AllowUserToOrderColumns = false;
        ReadOnly = true;
        AutoGenerateColumns = false;
        SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        MultiSelect = true;
        StandardTab = true;
        BackgroundColor = Theme.Surface;
        Font = Theme.F(9f);
        RowTemplate.Height = 29;
        ColumnHeadersHeight = 32;
        ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        ScrollBars = ScrollBars.Both;
        AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None;

        ApplyTheme();
    }

    private bool _scrollThemeApplied;

    private System.Windows.Forms.Timer? _themeTimer;

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (_scrollThemeApplied || !IsHandleCreated) return;
        _scrollThemeApplied = true;
        // 滚动条是延迟创建的子窗口，稍后再下发主题
        _themeTimer = new System.Windows.Forms.Timer { Interval = 250 };
        _themeTimer.Tick += (_, _) =>
        {
            _themeTimer?.Stop();
            _themeTimer?.Dispose();
            _themeTimer = null;
            ApplyScrollbarTheme();
        };
        _themeTimer.Start();
    }

    public void ApplyTheme()
    {
        BackgroundColor = Theme.Surface;
        GridColor = Theme.BorderSoft;

        DefaultCellStyle.BackColor = Theme.Surface;
        DefaultCellStyle.ForeColor = Theme.TextPrimary;
        DefaultCellStyle.SelectionBackColor = Theme.SelectionBg;
        DefaultCellStyle.SelectionForeColor = Theme.TextPrimary;
        DefaultCellStyle.Padding = new Padding(10, 0, 8, 0);
        DefaultCellStyle.Font = Theme.F(9f);

        ColumnHeadersDefaultCellStyle.BackColor = Theme.SurfaceAlt;
        ColumnHeadersDefaultCellStyle.ForeColor = Theme.TextSecondary;
        ColumnHeadersDefaultCellStyle.SelectionBackColor = Theme.SurfaceAlt;
        ColumnHeadersDefaultCellStyle.SelectionForeColor = Theme.TextSecondary;
        ColumnHeadersDefaultCellStyle.Font = Theme.F(8.5f, FontStyle.Bold);
        ColumnHeadersDefaultCellStyle.Padding = new Padding(10, 0, 8, 0);
        ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;

        AlternatingRowsDefaultCellStyle.BackColor = Theme.Surface;

        Invalidate();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ApplyScrollbarTheme();
    }

    /// <summary>DataGridView 的滚动条是独立子窗口，需递归下发给所有子窗口设置视觉样式。</summary>
    public void ApplyScrollbarTheme()
    {
        if (!IsHandleCreated) return;
        string theme = Theme.IsDark ? "DarkMode_Explorer" : "Explorer";
        try { SetWindowTheme(Handle, theme, null); } catch { }
        try
        {
            EnumChildWindows(Handle, (h, _) =>
            {
                try { SetWindowTheme(h, theme, null); } catch { }
                return true;
            }, IntPtr.Zero);
        }
        catch { }
    }

    public void RefreshScrollbarTheme() => ApplyScrollbarTheme();

    /// <summary>绘制彩色胶囊标签（用于分类列）。</summary>
    public static void PaintTag(Graphics g, Rectangle cell, string text, Color bg, Color fg)
    {
        using var f = Theme.F(8f);
        var size = TextRenderer.MeasureText(text, f);
        int w = Math.Min(size.Width + 12, cell.Width - 6);
        if (w < 20) return;
        var r = new Rectangle(cell.X + 8, cell.Y + (cell.Height - 18) / 2, w, 18);
        Draw.FillRound(g, r, 4, bg);
        TextRenderer.DrawText(g, text, f, r, fg,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
    }
}
