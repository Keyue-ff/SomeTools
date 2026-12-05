using System.Drawing;
using Microsoft.Win32;

namespace WatchProgress.UI;

/// <summary>全局配色与字体的唯一来源，切换主题时整窗重绘。</summary>
public static class Theme
{
    public static bool IsDark { get; private set; }

    /// <summary>DPI 缩放系数（96 DPI = 1.0）。自绘尺寸常量统一乘它。</summary>
    public static float Scale { get; private set; } = 1f;

    public static void SetScale(float s) => Scale = s <= 0 ? 1f : s;

    /// <summary>逻辑像素 → 物理像素。</summary>
    public static int P(int v) => (int)Math.Round(v * Scale);
    public static float P(float v) => v * Scale;
    public static Rectangle R(int x, int y, int w, int h) => new(P(x), P(y), P(w), P(h));

    // 基础底色
    public static Color WindowBg { get; private set; }
    public static Color Surface { get; private set; }
    public static Color SurfaceAlt { get; private set; }
    public static Color SurfaceHover { get; private set; }
    public static Color SidebarBg { get; private set; }
    public static Color TitleBarBg { get; private set; }

    // 描边
    public static Color BorderSoft { get; private set; }
    public static Color Border { get; private set; }
    public static Color BorderStrong { get; private set; }

    // 文本
    public static Color TextPrimary { get; private set; }
    public static Color TextSecondary { get; private set; }
    public static Color TextMuted { get; private set; }
    public static Color TextOnAccent { get; private set; }

    // 强调
    public static Color Accent { get; private set; }
    public static Color AccentHover { get; private set; }
    public static Color AccentSubtle { get; private set; }
    public static Color SelectionBg { get; private set; }

    // 语义
    public static Color Danger { get; private set; }
    public static Color DangerSubtle { get; private set; }
    public static Color Success { get; private set; }
    public static Color SuccessSubtle { get; private set; }
    public static Color Warning { get; private set; }
    public static Color WarningSubtle { get; private set; }

    // 分类标签
    public static Color TagSysFg { get; private set; }
    public static Color TagSysBg { get; private set; }
    public static Color TagAppFg { get; private set; }
    public static Color TagAppBg { get; private set; }
    public static Color TagSvcFg { get; private set; }
    public static Color TagSvcBg { get; private set; }
    public static Color TagNetFg { get; private set; }
    public static Color TagNetBg { get; private set; }
    public static Color TagGrayFg { get; private set; }
    public static Color TagGrayBg { get; private set; }

    public static Color BarTrack { get; private set; }
    public static Color ScrollThumb { get; private set; }

    // 字体
    public const string FontName = "Microsoft YaHei UI";
    public const string IconFont = "Segoe MDL2 Assets";
    public const string MonoFont = "Consolas";

    public static Font F(float size, FontStyle style = FontStyle.Regular) => new(FontName, size, style);
    public static Font Mono(float size) => new(MonoFont, size);
    public static Font Icon(float size) => new(IconFont, size);
    public static Font IconLarge(float size) => new(IconFont, size);

    public static bool DetectSystemDark()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            if (key?.GetValue("AppsUseLightTheme") is int v) return v == 0;
        }
        catch { }
        return false;
    }

    public static void Apply(bool dark)
    {
        IsDark = dark;
        if (dark)
        {
            WindowBg = C(0x1B1C1F); Surface = C(0x232428); SurfaceAlt = C(0x282A2E);
            SurfaceHover = C(0x2F3238); SidebarBg = C(0x1E2023); TitleBarBg = C(0x202226);
            BorderSoft = C(0x303338); Border = C(0x3A3E45); BorderStrong = C(0x4A4F58);
            TextPrimary = C(0xF0F1F3); TextSecondary = C(0xAAB1BC); TextMuted = C(0x7C8492);
            TextOnAccent = C(0x0B1B29);
            Accent = C(0x4FA8E8); AccentHover = C(0x74BCEF); AccentSubtle = C(0x1E3346);
            SelectionBg = C(0x203A50);
            Danger = C(0xFF7B72); DangerSubtle = C(0x3A2020);
            Success = C(0x6CCB5F); SuccessSubtle = C(0x1B2E1B);
            Warning = C(0xE8A33D); WarningSubtle = C(0x3A2D16);
            TagSysFg = C(0xF0B465); TagSysBg = C(0x3A2D16);
            TagAppFg = C(0x79BFF0); TagAppBg = C(0x1E3346);
            TagSvcFg = C(0xC0A0F0); TagSvcBg = C(0x2C2340);
            TagNetFg = C(0x5FD6BC); TagNetBg = C(0x16332E);
            TagGrayFg = C(0xAAB1BC); TagGrayBg = C(0x2E3136);
            BarTrack = C(0x303338); ScrollThumb = C(0x454A52);
        }
        else
        {
            WindowBg = C(0xF3F4F6); Surface = C(0xFFFFFF); SurfaceAlt = C(0xFAFAFB);
            SurfaceHover = C(0xF0F1F3); SidebarBg = C(0xF7F8FA); TitleBarBg = C(0xFAFAFB);
            BorderSoft = C(0xEDEEF0); Border = C(0xDFE1E5); BorderStrong = C(0xC8CBD0);
            TextPrimary = C(0x1B1D21); TextSecondary = C(0x5C6270); TextMuted = C(0x9199A6);
            TextOnAccent = C(0xFFFFFF);
            Accent = C(0x0F6CBD); AccentHover = C(0x115EA3); AccentSubtle = C(0xE7F1FA);
            SelectionBg = C(0xE7F1FA);
            Danger = C(0xC42B1C); DangerSubtle = C(0xFDECEA);
            Success = C(0x0F7B0F); SuccessSubtle = C(0xEAF6EA);
            Warning = C(0x9D5D00); WarningSubtle = C(0xFFF4E0);
            TagSysFg = C(0x8A4B00); TagSysBg = C(0xFFF1DE);
            TagAppFg = C(0x1B5FA8); TagAppBg = C(0xE7F1FA);
            TagSvcFg = C(0x6A3EA1); TagSvcBg = C(0xF2EBFB);
            TagNetFg = C(0x0F6E60); TagNetBg = C(0xE4F5F1);
            TagGrayFg = C(0x5C6270); TagGrayBg = C(0xEEEFF2);
            BarTrack = C(0xEDEEF0); ScrollThumb = C(0xC3C7CE);
        }
    }

    private static Color C(int rgb) => Color.FromArgb(255, (rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);

    public static Color Muted(Color c, int alpha) => Color.FromArgb(alpha, c.R, c.G, c.B);

    /// <summary>递归通知所有支持主题刷新的控件重绘。</summary>
    public static void RefreshAll(Control root)
    {
        root.Invalidate(true);
        foreach (Control child in root.Controls) RefreshAll(child);
    }
}

/// <summary>可实现主题联动的控件接口。</summary>
public interface IThemed
{
    void ApplyTheme();
}

/// <summary>绘图小工具：圆角矩形路径、文字绘制。</summary>
public static class Draw
{
    public static void FillRound(Graphics g, Rectangle r, int radius, Color fill)
    {
        using var path = RoundPath(r, radius);
        using var b = new SolidBrush(fill);
        g.FillPath(b, path);
    }

    public static void FillRound(Graphics g, Rectangle r, int radius, Color fill, Color border, float borderWidth = 1f)
    {
        using var path = RoundPath(r, radius);
        using var b = new SolidBrush(fill);
        g.FillPath(b, path);
        using var p = new Pen(border, borderWidth);
        g.DrawPath(p, path);
    }

    public static void DrawRound(Graphics g, Rectangle r, int radius, Color border, float width = 1f)
    {
        using var path = RoundPath(r, radius);
        using var p = new Pen(border, width);
        g.DrawPath(p, path);
    }

    public static System.Drawing.Drawing2D.GraphicsPath RoundPath(Rectangle r, int radius)
    {
        var path = new System.Drawing.Drawing2D.GraphicsPath();
        if (radius <= 0)
        {
            path.AddRectangle(r);
            return path;
        }
        int d = Math.Min(radius * 2, Math.Min(r.Width, r.Height));
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d - 1, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d - 1, r.Bottom - d - 1, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d - 1, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    public static void Text(Graphics g, string text, Font font, Color color, Rectangle bounds,
        StringAlignment h = StringAlignment.Near, StringAlignment v = StringAlignment.Center,
        bool ellipsis = true)
    {
        using var b = new SolidBrush(color);
        using var sf = new StringFormat(StringFormat.GenericTypographic)
        {
            Alignment = h,
            LineAlignment = v,
            Trimming = ellipsis ? StringTrimming.EllipsisCharacter : StringTrimming.None,
            FormatFlags = StringFormatFlags.NoWrap
        };
        g.DrawString(text, font, b, bounds, sf);
    }

    public static void Icon(Graphics g, string glyph, float size, Color color, Rectangle bounds,
        StringAlignment h = StringAlignment.Center)
    {
        var old = g.TextRenderingHint;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        using var f = Theme.Icon(size);
        Text(g, glyph, f, color, bounds, h);
        g.TextRenderingHint = old;
    }
}
