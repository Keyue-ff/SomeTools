using System.Drawing;
using System.Windows.Forms;
using WatchProgress.Core;
using WatchProgress.Models;
using WatchProgress.UI.Controls;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Views;

public class StartupView : Panel, IThemed
{
    private readonly AppState _state;
    private readonly MainForm _host;
    private readonly Panel _toolbar = new();
    private readonly ThemedGrid _grid = new();
    private readonly UiButton _btnRefresh = new();

    private List<StartupRow> _view = new();
    private string _search = "";

    public StartupView(AppState state, MainForm host)
    {
        _state = state;
        _host = host;
        Dock = DockStyle.Fill;
        BackColor = Theme.WindowBg;

        BuildToolbar();
        BuildGrid();

        Controls.Add(_grid);
        Controls.Add(_toolbar);

        RefreshData();
    }

    private void BuildToolbar()
    {
        _toolbar.Dock = DockStyle.Top;
        _toolbar.Height = 48;
        _toolbar.Paint += (_, e) =>
        {
            var g = e.Graphics;
            using var f = Theme.F(11f, FontStyle.Bold);
            Draw.Text(g, "开机启动", f, Theme.TextPrimary, new Rectangle(P(16), 0, P(90), _toolbar.Height));
            using var cf = Theme.F(9f);
            int x = P(16) + TextRenderer.MeasureText("开机启动", f).Width + P(8);
            Draw.Text(g, $"{_view.Count} 项", cf, Theme.TextMuted, new Rectangle(x, 0, P(80), _toolbar.Height));
            Draw.Text(g, "点击「已启用 / 已禁用」即时切换", cf, Theme.TextMuted,
                new Rectangle(x + P(70), 0, P(300), _toolbar.Height));
        };

        _btnRefresh.Text = "重新扫描";
        _btnRefresh.Glyph = "\uE72C";
        _btnRefresh.GlyphSize = 9f;
        _btnRefresh.Height = 30;
        _btnRefresh.AutoFit();
        _btnRefresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _btnRefresh.Click += (_, _) => _ = _state.RefreshStartupsAsync();

        _toolbar.Controls.Add(_btnRefresh);
        _toolbar.Resize += (_, _) =>
        {
            _btnRefresh.Left = _toolbar.Width - _btnRefresh.Width - P(16);
            _btnRefresh.Top = (_toolbar.Height - _btnRefresh.Height) / 2;
        };
    }

    private void BuildGrid()
    {
        _grid.Dock = DockStyle.Fill;
        _grid.VirtualMode = true;
        _grid.RowCount = 0;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.ShowCellToolTips = false;

        void Col(string name, string header, float weight, bool mono = false)
        {
            var c = new DataGridViewTextBoxColumn
            {
                Name = name,
                HeaderText = header,
                FillWeight = weight,
                SortMode = DataGridViewColumnSortMode.Programmatic,
                MinimumWidth = 50
            };
            if (mono) c.DefaultCellStyle.Font = Theme.Mono(8.5f);
            _grid.Columns.Add(c);
        }

        Col("name", "名称", 22);
        Col("state", "状态", 10);
        Col("loc", "来源位置", 15);
        Col("cmd", "启动命令", 35, mono: true);
        Col("pub", "发布者", 18);

        _grid.CellValueNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];
            e.Value = e.ColumnIndex switch
            {
                0 => r.Name,
                1 => "",
                2 => r.Location,
                3 => r.Command,
                _ => r.Publisher
            };
        };

        _grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            if (e.ColumnIndex == 2) e.CellStyle.ForeColor = Theme.TextMuted;
            if (e.ColumnIndex is 3 or 4) e.CellStyle.ForeColor = Theme.TextSecondary;
        };

        _grid.CellPainting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            if (e.ColumnIndex != 1) return;

            var r = _view[e.RowIndex];
            var g = e.Graphics!;
            e.PaintBackground(e.ClipBounds, true);
            bool selected = (e.State & DataGridViewElementStates.Selected) != 0;
            using (var b = new SolidBrush(selected ? Theme.SelectionBg : Theme.Surface))
                g.FillRectangle(b, e.CellBounds);

            var (bg, fg) = r.Enabled ? (Theme.SuccessSubtle, Theme.Success) : (Theme.TagGrayBg, Theme.TextMuted);
            var pill = new Rectangle(e.CellBounds.X + 8, e.CellBounds.Y + (e.CellBounds.Height - 20) / 2, 58, 20);
            Draw.FillRound(g, pill, 4, bg, fg);
            using var f = Theme.F(8f);
            TextRenderer.DrawText(g, r.Enabled ? "已启用" : "已禁用", f, pill, fg,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            e.Handled = true;
        };

        _grid.CellClick += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            if (e.ColumnIndex != 1) return;
            _state.ToggleStartup(_view[e.RowIndex], _host.Toast);
            _grid.Invalidate();
        };

        _grid.ColumnHeaderMouseClick += (_, e) =>
        {
            var key = e.ColumnIndex;
            _view.Sort((a, b) => key switch
            {
                0 => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
                1 => a.Enabled.CompareTo(b.Enabled),
                2 => string.Compare(a.Location, b.Location, StringComparison.Ordinal),
                3 => string.Compare(a.Command, b.Command, StringComparison.OrdinalIgnoreCase),
                _ => string.Compare(a.Publisher, b.Publisher, StringComparison.OrdinalIgnoreCase)
            });
            _grid.Invalidate();
        };

        var menu = ThemedMenuRenderer.CreateMenu();
        menu.Items.Add(ThemedMenuRenderer.Item("切换启用状态", (_, _) =>
        {
            var r = Selected;
            if (r is not null) { _state.ToggleStartup(r, _host.Toast); _grid.Invalidate(); }
        }));
        menu.Items.Add(ThemedMenuRenderer.Item("打开文件所在位置", (_, _) =>
        {
            var r = Selected;
            if (r is not null) ProcessActions.OpenFileLocation(string.IsNullOrEmpty(r.ExePath) ? r.Command : r.ExePath);
        }, "\uE8DA"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("复制启动命令", (_, _) =>
        {
            var r = Selected;
            if (r is not null) { Clipboard.SetText(r.Command); _host.Toast("启动命令已复制"); }
        }, "\uE8C8"));
        _grid.ContextMenuStrip = menu;

        _grid.MouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
            {
                int idx = _grid.HitTest(e.X, e.Y).RowIndex;
                if (idx >= 0 && idx < _view.Count)
                {
                    _grid.ClearSelection();
                    _grid.CurrentCell = _grid.Rows[idx].Cells[0];
                }
            }
        };
    }

    public void RefreshData()
    {
        var q = _search.Trim().ToLowerInvariant();
        bool hasQ = q.Length > 0;

        var list = new List<StartupRow>(_state.Startups.Count);
        foreach (var s in _state.Startups)
        {
            if (hasQ && !s.SearchBlob.Contains(q)) continue;
            list.Add(s);
        }

        _view = list;
        if (_grid.RowCount != list.Count) _grid.RowCount = list.Count;
        _grid.Invalidate();
        _toolbar.Invalidate();
    }

    public void SetFilter(string text)
    {
        _search = text ?? "";
        RefreshData();
    }

    private StartupRow? Selected
    {
        get
        {
            int idx = _grid.CurrentCell?.RowIndex ?? -1;
            return idx >= 0 && idx < _view.Count ? _view[idx] : null;
        }
    }

    public void ApplyTheme()
    {
        BackColor = Theme.WindowBg;
        _toolbar.BackColor = Theme.WindowBg;
        _grid.ApplyTheme();
        _grid.RefreshScrollbarTheme();
        _toolbar.Invalidate();
    }
}
