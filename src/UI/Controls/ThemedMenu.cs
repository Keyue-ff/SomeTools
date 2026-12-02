using System.Drawing;
using System.Windows.Forms;

namespace WatchProgress.UI.Controls;

/// <summary>主题化右键菜单渲染器。</summary>
public class ThemedMenuRenderer : ToolStripProfessionalRenderer
{
    public ThemedMenuRenderer() : base(new Table()) { RoundedEdges = false; }

    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    {
        using var b = new SolidBrush(Theme.Surface);
        e.Graphics.FillRectangle(b, e.AffectedBounds);
        if (e.ToolStrip is ToolStripDropDown)
            e.Graphics.FillRectangle(b, new Rectangle(Point.Empty, e.ToolStrip.Size));
    }

    protected override void OnRenderImageMargin(ToolStripRenderEventArgs e) { }

    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        if (!e.Item.Selected)
        {
            using var b = new SolidBrush(Theme.Surface);
            e.Graphics.FillRectangle(b, new Rectangle(Point.Empty, e.Item.Size));
            return;
        }
        var r = new Rectangle(3, 1, e.Item.Width - 6, e.Item.Height - 2);
        Draw.FillRound(e.Graphics, r, 4, Theme.SurfaceHover);
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        e.TextColor = e.Item.Enabled ? Theme.TextPrimary : Theme.TextMuted;
        base.OnRenderItemText(e);
    }

    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    {
        using var p = new Pen(Theme.BorderSoft);
        int y = e.Item.Height / 2;
        e.Graphics.DrawLine(p, 8, y, e.Item.Width - 8, y);
    }

    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        using var p = new Pen(Theme.Border);
        var r = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        e.Graphics.DrawRectangle(p, r);
    }

    private sealed class Table : ProfessionalColorTable
    {
        public override Color ToolStripDropDownBackground => Theme.Surface;
        public override Color MenuItemSelected => Theme.SurfaceHover;
        public override Color MenuItemBorder => Theme.BorderSoft;
        public override Color ImageMarginGradientBegin => Theme.Surface;
        public override Color ImageMarginGradientMiddle => Theme.Surface;
        public override Color ImageMarginGradientEnd => Theme.Surface;
        public override Color SeparatorDark => Theme.BorderSoft;
        public override Color SeparatorLight => Theme.BorderSoft;
    }

    public static ContextMenuStrip CreateMenu()
    {
        var m = new ContextMenuStrip
        {
            Renderer = new ThemedMenuRenderer(),
            Font = Theme.F(9f),
            BackColor = Theme.Surface,
            ForeColor = Theme.TextPrimary,
            ShowImageMargin = false,
            Padding = new Padding(2),
            DropShadowEnabled = true
        };
        return m;
    }

    public static ToolStripMenuItem Item(string text, EventHandler? click, string? glyph = null)
    {
        var i = new ToolStripMenuItem(text)
        {
            ForeColor = Theme.TextPrimary,
            BackColor = Theme.Surface,
            Padding = new Padding(4, 4, 4, 4)
        };
        if (click is not null) i.Click += click;
        if (glyph is not null) i.Image = GlyphImage(glyph);
        return i;
    }

    private static Image? GlyphImage(string glyph)
    {
        var bmp = new Bitmap(16, 16);
        using var g = Graphics.FromImage(bmp);
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        using var f = Theme.Icon(10f);
        using var b = new SolidBrush(Theme.TextSecondary);
        g.DrawString(glyph, f, b, new PointF(1, 0));
        return bmp;
    }
}
