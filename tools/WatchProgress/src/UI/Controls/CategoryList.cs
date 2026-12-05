using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.Models;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Controls;

public sealed class CatNode
{
    public string Title = "";
    public string Glyph = "";
    public string? GroupFilter;
    public string? SubFilter;
    public bool Expanded = true;
    public int Count;
    public readonly List<CatNode> Children = new();
    public CatNode? Parent;
}

/// <summary>自绘分类树：展开 / 折叠 / 选中 / 计数，比系统 TreeView 更贴合主题。</summary>
public class CategoryList : ScrollableControl, IThemed
{
    private static int RowH => P(27);
    private readonly List<(CatNode Node, int Level)> _flat = new();
    private CatNode? _selected;
    private CatNode? _hover;
    private readonly CatNode _root;

    public event Action<CatNode?>? SelectionChanged;

    public CategoryList()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        AutoScroll = true;
        BackColor = Theme.SidebarBg;
        Font = Theme.F(9f);
        _root = BuildTree();
        Rebuild();
    }

    private CatNode BuildTree()
    {
        var root = new CatNode { Title = "全部进程", Glyph = "\uE71D" };

        var sys = new CatNode { Title = ProcCatalog.GroupSystem, Glyph = "\uE770", GroupFilter = ProcCatalog.GroupSystem };
        var app = new CatNode { Title = ProcCatalog.GroupApp, Glyph = "\uE71D", GroupFilter = ProcCatalog.GroupApp };
        var unk = new CatNode { Title = ProcCatalog.GroupUnknown, Glyph = "\uE9CE", GroupFilter = ProcCatalog.GroupUnknown };

        Add(sys, ProcCatalog.SubKernel, "\uE7EF");
        Add(sys, ProcCatalog.SubServiceHost, "\uE968");
        Add(sys, ProcCatalog.SubWindowsComponent, "\uE74C");
        Add(sys, ProcCatalog.SubSysTool, "\uE90F");

        Add(app, ProcCatalog.SubBrowser, "\uE774");
        Add(app, ProcCatalog.SubDev, "\uE943");
        Add(app, ProcCatalog.SubOffice, "\uE8A5");
        Add(app, ProcCatalog.SubMedia, "\uE8D6");
        Add(app, ProcCatalog.SubComm, "\uE8BD");
        Add(app, ProcCatalog.SubGame, "\uE7FC");
        Add(app, ProcCatalog.SubVirt, "\uE950");
        Add(app, ProcCatalog.SubSecurity, "\uE72E");
        Add(app, ProcCatalog.SubAppOther, "\uE71D");

        Add(unk, ProcCatalog.SubRestricted, "\uE72E");

        root.Children.Add(sys);
        root.Children.Add(app);
        root.Children.Add(unk);
        _selected = root;

        static void Add(CatNode p, string title, string glyph)
        {
            var c = new CatNode { Title = title, Glyph = glyph, GroupFilter = p.GroupFilter, SubFilter = title, Parent = p };
            p.Children.Add(c);
        }
        return root;
    }

    public CatNode? SelectedNode => _selected;
    public string? SelectedGroup => _selected?.GroupFilter;
    public string? SelectedSub => _selected?.SubFilter;

    public void ApplyTheme() => Invalidate();

    private void Rebuild()
    {
        _flat.Clear();
        AddFlat(_root, 0);
        AutoScrollMinSize = new Size(0, _flat.Count * RowH + P(4));
        Invalidate();

        void AddFlat(CatNode n, int level)
        {
            _flat.Add((n, level));
            if (n.Expanded)
                foreach (var c in n.Children) AddFlat(c, level + 1);
        }
    }

    /// <summary>按当前进程集合刷新各节点计数。</summary>
    public void UpdateCounts(IReadOnlyList<ProcessRow> rows)
    {
        var byGroup = new Dictionary<string, int>();
        var bySub = new Dictionary<string, int>();

        foreach (var r in rows)
        {
            byGroup[r.GroupText] = byGroup.GetValueOrDefault(r.GroupText) + 1;
            bySub[r.SubCategory] = bySub.GetValueOrDefault(r.SubCategory) + 1;
        }

        _root.Count = rows.Count;
        foreach (var g in _root.Children)
        {
            g.Count = byGroup.GetValueOrDefault(g.Title);
            foreach (var c in g.Children) c.Count = bySub.GetValueOrDefault(c.SubFilter ?? "");
        }
        Invalidate();
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        var hit = HitTest(e.Location);
        if (!ReferenceEquals(hit, _hover))
        {
            _hover = hit;
            Cursor = hit is not null && hit.Children.Count > 0 ? Cursors.Hand : Cursors.Default;
            Invalidate();
        }
        base.OnMouseMove(e);
    }

    protected override void OnMouseLeave(EventArgs e) { _hover = null; Invalidate(); base.OnMouseLeave(e); }

    protected override void OnMouseClick(MouseEventArgs e)
    {
        var hit = HitTest(e.Location);
        if (hit is not null)
        {
            int y = (e.Y - AutoScrollPosition.Y) % RowH;
            int x = e.X;
            int level = _flat.FirstOrDefault(t => t.Node == hit).Level;
            bool onArrow = x >= level * P(13) + P(2) && x <= level * P(13) + P(18) && hit.Children.Count > 0;

            if (onArrow)
            {
                hit.Expanded = !hit.Expanded;
                Rebuild();
            }
            else
            {
                _selected = hit;
                Invalidate();
                SelectionChanged?.Invoke(hit);
            }
        }
        base.OnMouseClick(e);
    }

    private CatNode? HitTest(Point p)
    {
        int idx = (p.Y - AutoScrollPosition.Y) / RowH;
        if (idx < 0 || idx >= _flat.Count) return null;
        return _flat[idx].Node;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Theme.SidebarBg);
        g.TranslateTransform(0, AutoScrollPosition.Y);

        int y = 0;
        foreach (var (node, level) in _flat)
        {
            var row = new Rectangle(P(4) + level * P(13), y + 1, Width - P(10) - level * P(13), RowH - 2);
            bool sel = ReferenceEquals(node, _selected);
            bool hov = ReferenceEquals(node, _hover);

            if (sel) Draw.FillRound(g, row, P(5), Theme.AccentSubtle);
            else if (hov) Draw.FillRound(g, row, P(5), Theme.SurfaceHover);

            var fg = sel ? Theme.Accent : (hov ? Theme.TextPrimary : Theme.TextSecondary);

            int x = row.X + P(4);
            // 展开箭头
            if (node.Children.Count > 0)
            {
                Draw.Icon(g, node.Expanded ? "\uE70D" : "\uE76C", 7f,
                    sel ? Theme.Accent : Theme.TextMuted, new Rectangle(x, y, P(13), RowH), StringAlignment.Center);
            }
            x += P(15);

            Draw.Icon(g, node.Glyph, 10.5f, sel ? Theme.Accent : Theme.TextMuted,
                new Rectangle(x, y, P(16), RowH), StringAlignment.Center);
            x += P(19);

            var font = sel ? Theme.F(9f, FontStyle.Bold) : Font;
            using var b = new SolidBrush(fg);
            using var sf = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };
            g.DrawString(node.Title, font, b, new RectangleF(x, y, row.Width - (x - row.X) - 34, RowH), sf);
            if (!ReferenceEquals(font, Font)) font.Dispose();

            if (node.Count > 0)
            {
                var cf = Theme.F(8f);
                using var cb = new SolidBrush(sel ? Theme.Accent : Theme.TextMuted);
                using var csf = new StringFormat { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center };
                g.DrawString(node.Count.ToString(), cf, cb, new RectangleF(row.X, y, row.Width - 8, RowH), csf);
                cf.Dispose();
            }

            y += RowH;
        }
    }
}
