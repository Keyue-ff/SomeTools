using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.UI;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Controls;

public enum ButtonKind { Ghost, Normal, Primary, Danger, Caption, CaptionClose }

/// <summary>轻量自绘按钮：支持图标字形 + 文字、圆角、悬停与选中态。</summary>
public class UiButton : Control, IThemed
{
    private bool _hover;
    private bool _pressed;

    public ButtonKind Kind { get; set; } = ButtonKind.Normal;
    public string Glyph { get; set; } = "";
    public float GlyphSize { get; set; } = 11f;
    public int Radius { get; set; } = 5;
    public bool Selected { get; set; }
    public bool ShowBorder { get; set; } = true;
    public int Gap { get; set; } = 6;
    public StringAlignment Align { get; set; } = StringAlignment.Center;
    public string TrailingGlyph { get; set; } = "";

    public UiButton()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw
                 | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Font = Theme.F(9f);
        Height = 30;
        Cursor = Cursors.Hand;
        ApplyTheme();
    }

    public void ApplyTheme()
    {
        ForeColor = Kind switch
        {
            ButtonKind.Primary or ButtonKind.Danger => Color.White,
            ButtonKind.Ghost => Theme.TextSecondary,
            _ => Theme.TextPrimary
        };
        Invalidate();
    }

    /// <summary>根据文字与图标自动计算宽度。</summary>
    public void AutoFit(int extra = 0)
    {
        int w = string.IsNullOrEmpty(Glyph) ? 0 : P(16);
        if (!string.IsNullOrEmpty(Text))
        {
            if (w > 0) w += Gap;
            w += TextRenderer.MeasureText(Text, Font).Width;
        }
        if (!string.IsNullOrEmpty(TrailingGlyph)) w += P(14);
        Width = w + P(22) + extra;
    }

    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { _pressed = true; Invalidate(); base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { _pressed = false; Invalidate(); base.OnMouseUp(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;

        Color bg, fg, border = Color.Empty;
        bool drawBorder = ShowBorder;

        switch (Kind)
        {
            case ButtonKind.Primary:
                bg = _hover ? Theme.AccentHover : Theme.Accent;
                fg = Theme.TextOnAccent;
                break;
            case ButtonKind.Danger:
                bg = Theme.Danger;
                fg = Color.White;
                break;
            case ButtonKind.Ghost:
                bg = _hover ? Theme.SurfaceHover : Color.Transparent;
                fg = _hover ? Theme.TextPrimary : Theme.TextSecondary;
                drawBorder = false;
                break;
            case ButtonKind.Caption:
            case ButtonKind.CaptionClose:
                bg = _hover ? (Kind == ButtonKind.CaptionClose ? Color.FromArgb(0xC4, 0x2B, 0x1C) : Theme.SurfaceHover)
                            : Color.Transparent;
                fg = (_hover && Kind == ButtonKind.CaptionClose) ? Color.White : Theme.TextSecondary;
                drawBorder = false;
                break;
            default:
                bg = _hover ? Theme.SurfaceHover : Theme.Surface;
                fg = Theme.TextPrimary;
                border = Theme.Border;
                break;
        }

        if (Selected)
        {
            bg = Theme.AccentSubtle;
            fg = Theme.Accent;
        }

        var r = new Rectangle(0, 0, Width - 1, Height - 1);
        if (bg.A > 0)
            Draw.FillRound(g, r, Radius, bg);
        if (drawBorder && border.A > 0)
            Draw.DrawRound(g, r, Radius, border);

        if (_pressed) { using var b = new SolidBrush(Color.FromArgb(28, 0, 0, 0)); g.FillPath(b, Draw.RoundPath(r, Radius)); }

        // 内容排布
        int contentW = 0;
        SizeF glyphSize = SizeF.Empty, textSize = SizeF.Empty;
        using (var gf = Theme.Icon(GlyphSize))
        {
            if (!string.IsNullOrEmpty(Glyph))
                glyphSize = g.MeasureString(Glyph, gf, int.MaxValue, StringFormat.GenericTypographic);
            if (!string.IsNullOrEmpty(Text))
                textSize = g.MeasureString(Text, Font, int.MaxValue, StringFormat.GenericTypographic);
            contentW = (int)Math.Ceiling(glyphSize.Width) + (int)Math.Ceiling(textSize.Width);
            if (glyphSize.Width > 0 && textSize.Width > 0) contentW += Gap;
        }

        int x = Align == StringAlignment.Center ? (Width - contentW) / 2 : 10;

        if (!string.IsNullOrEmpty(Glyph))
        {
            var gb = new Rectangle(x, 0, (int)Math.Ceiling(glyphSize.Width) + 2, Height);
            Draw.Icon(g, Glyph, GlyphSize, fg, gb, StringAlignment.Near);
            x += (int)Math.Ceiling(glyphSize.Width) + (textSize.Width > 0 ? Gap : 0);
        }
        if (!string.IsNullOrEmpty(Text))
        {
            int trailing = string.IsNullOrEmpty(TrailingGlyph) ? 0 : P(16);
            var tb = new Rectangle(x, 0, Width - x - P(4) - trailing, Height);
            Draw.Text(g, Text, Font, fg, tb, StringAlignment.Near, StringAlignment.Center, false);
        }
        if (!string.IsNullOrEmpty(TrailingGlyph))
        {
            Draw.Icon(g, TrailingGlyph, 7f, Theme.TextMuted,
                new Rectangle(Width - P(20), 0, P(14), Height), StringAlignment.Center);
        }
    }
}

/// <summary>侧边导航项。</summary>
public class NavItem : Control, IThemed
{
    private bool _hover;
    public string Glyph { get; set; } = "";
    public bool Selected { get; set; }

    public NavItem()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw
                 | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Font = Theme.F(9.5f);
        Height = 36;
        Cursor = Cursors.Hand;
    }

    public void ApplyTheme() => Invalidate();
    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;

        var r = new Rectangle(0, 1, Width - 1, Height - 3);
        if (Selected) Draw.FillRound(g, r, 6, Theme.AccentSubtle);
        else if (_hover) Draw.FillRound(g, r, 6, Theme.SurfaceHover);

        var fg = Selected ? Theme.Accent : (_hover ? Theme.TextPrimary : Theme.TextSecondary);
        var ib = new Rectangle(10, 0, 20, Height);
        Draw.Icon(g, Glyph, 13f, fg, ib, StringAlignment.Near);

        var font = Selected ? Theme.F(9.5f, FontStyle.Bold) : Font;
        using var tb = new SolidBrush(fg);
        using var sf = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter };
        g.DrawString(Text, font, tb, new RectangleF(36, 0, Width - 44, Height), sf);
        if (!ReferenceEquals(font, Font)) font.Dispose();
    }
}

/// <summary>圆角卡片容器。</summary>
public class CardPanel : Panel, IThemed
{
    public int Radius { get; set; } = 10;
    public bool DrawBorder { get; set; } = true;

    public CardPanel()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = Color.Transparent;
        Padding = new Padding(16);
    }

    public void ApplyTheme() => Invalidate();

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var r = new Rectangle(0, 0, Width - 1, Height - 1);
        if (DrawBorder)
            Draw.FillRound(g, r, Radius, Theme.Surface, Theme.BorderSoft);
        else
            Draw.FillRound(g, r, Radius, Theme.Surface);
    }
}

/// <summary>细进度条。</summary>
public class ThinBar : Control, IThemed
{
    private double _value;
    public double Value
    {
        get => _value;
        set { _value = Math.Clamp(value, 0, 100); Invalidate(); }
    }
    public Color? BarColor { get; set; }

    public ThinBar()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw
                 | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Height = 5;
    }

    public void ApplyTheme() => Invalidate();

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        int h = Height;
        Draw.FillRound(g, new Rectangle(0, 0, Width, h), h / 2, Theme.BarTrack);
        int w = (int)(Width * _value / 100.0);
        if (w > 2)
            Draw.FillRound(g, new Rectangle(0, 0, w, h), h / 2, BarColor ?? Theme.Accent);
    }
}

/// <summary>带图标与占位提示的搜索框。</summary>
public class SearchBox : Panel, IThemed
{
    private readonly TextBox _box;
    public event EventHandler? TextChanged2;

    public string Placeholder
    {
        get => _box.PlaceholderText;
        set => _box.PlaceholderText = value;
    }

    public override string Text
    {
        get => _box.Text;
        set { _box.Text = value; }
    }

    public TextBox Inner => _box;

    public SearchBox()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = Color.Transparent;
        Height = 32;

        _box = new TextBox
        {
            BorderStyle = BorderStyle.None,
            Font = Theme.F(9.5f),
            BackColor = Theme.Surface,
            ForeColor = Theme.TextPrimary,
            Left = 30,
            Top = 8,
            Width = 100,
            Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top
        };
        _box.TextChanged += (_, _) => { Invalidate(); TextChanged2?.Invoke(this, EventArgs.Empty); };
        Controls.Add(_box);
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        if (_box is null) return;
        _box.Width = Math.Max(20, Width - 46);
        _box.Top = (Height - _box.Height) / 2;
    }

    public void ApplyTheme()
    {
        _box.BackColor = Theme.Surface;
        _box.ForeColor = Theme.TextPrimary;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var r = new Rectangle(0, 0, Width - 1, Height - 1);
        bool focused = _box.Focused;
        Draw.FillRound(g, r, 6, Theme.Surface, focused ? Theme.Accent : Theme.Border);

        Draw.Icon(g, "\uE721", 10f, Theme.TextMuted, new Rectangle(9, 0, 16, Height), StringAlignment.Center);
    }
}

/// <summary>自绘下拉选择：按钮 + 上下文菜单，避免系统 ComboBox 在深色下的白底问题。</summary>
public class UiDropdown : UiButton
{
    private readonly string[] _items;
    private readonly ContextMenuStrip _menu;

    public event Action<int>? SelectionChanged;
    public int SelectedIndex { get; private set; }

    public UiDropdown(string[] items, int selected = 0)
    {
        _items = items;
        SelectedIndex = selected;
        Kind = ButtonKind.Normal;
        Height = 30;
        TrailingGlyph = "\uE70D";
        Text = items[selected];
        Align = StringAlignment.Near;

        _menu = ThemedMenuRenderer.CreateMenu();
        for (int i = 0; i < items.Length; i++)
        {
            int idx = i;
            var item = ThemedMenuRenderer.Item(items[i], (_, _) => Select(idx));
            _menu.Items.Add(item);
        }
        Click += (_, _) => _menu.Show(this, new Point(0, Height + P(2)));
        AutoFit(P(12));
    }

    private void Select(int idx)
    {
        SelectedIndex = idx;
        Text = _items[idx];
        Invalidate();
        SelectionChanged?.Invoke(idx);
    }

    public void SetIndexSilently(int idx)
    {
        SelectedIndex = idx;
        Text = _items[idx];
        Invalidate();
    }
}

/// <summary>自绘复选框，避免系统控件在深色主题下的白底。</summary>
public class UiCheckBox : Control, IThemed
{
    private bool _checked;
    private bool _hover;

    public bool Checked
    {
        get => _checked;
        set
        {
            if (_checked == value) return;
            _checked = value;
            Invalidate();
            CheckedChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public event EventHandler? CheckedChanged;

    public UiCheckBox()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw
                 | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Font = Theme.F(9f);
        Height = P(20);
        Cursor = Cursors.Hand;
    }

    public void AutoFit()
    {
        using var g = CreateGraphics();
        Width = (int)g.MeasureString(Text, Font).Width + P(28);
    }

    public void ApplyTheme() => Invalidate();
    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseClick(MouseEventArgs e) { Checked = !Checked; base.OnMouseClick(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(Theme.WindowBg)) g.FillRectangle(b, ClientRectangle);

        int boxSize = P(15);
        var box = new Rectangle(P(1), (Height - boxSize) / 2, boxSize, boxSize);
        if (_checked)
        {
            Draw.FillRound(g, box, (int)P(3.5f), Theme.Accent);
            Draw.Icon(g, "\uE73E", 7.5f, Color.White, box);
        }
        else
        {
            Draw.FillRound(g, box, (int)P(3.5f), Theme.Surface, _hover ? Theme.Accent : Theme.BorderStrong);
        }

        Draw.Text(g, Text, Font, _hover ? Theme.TextPrimary : Theme.TextSecondary,
            new Rectangle(box.Right + P(7), 0, Width - box.Right - P(7), Height));
    }
}
