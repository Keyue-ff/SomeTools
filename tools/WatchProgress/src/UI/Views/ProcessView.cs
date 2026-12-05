using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.Core;
using WatchProgress.Models;
using WatchProgress.UI.Controls;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Views;

public class ProcessView : Panel, IThemed
{
    private readonly AppState _state;
    private readonly MainForm _host;
    private readonly Panel _toolbar = new();
    private readonly ThemedGrid _grid = new();
    private readonly UiCheckBox _hideSys = new();
    private readonly UiButton _killBtn = new();
    private readonly Panel _detailHost = new();
    private readonly DetailPanel _detail = new();

    private List<ProcessRow> _view = new();
    private string _search = "";
    private string? _group;
    private string? _sub;
    private int _sortCol = 2;
    private bool _sortDesc = true;

    public ProcessView(AppState state, MainForm host)
    {
        _state = state;
        _host = host;
        Dock = DockStyle.Fill;
        BackColor = Theme.WindowBg;

        BuildToolbar();
        BuildGrid();

        _detailHost.Dock = DockStyle.Right;
        _detailHost.Width = 278;
        _detailHost.Padding = new Padding(0);
        _detailHost.BackColor = Theme.SidebarBg;
        _detail.Dock = DockStyle.Fill;
        _detailHost.Paint += (_, e) =>
        {
            using var p = new Pen(Theme.BorderSoft);
            e.Graphics.DrawLine(p, 0, 0, 0, _detailHost.Height);
        };

        _detailHost.Controls.Add(_detail);
        Controls.Add(_grid);
        Controls.Add(_detailHost);
        Controls.Add(_toolbar);

        RefreshData();
    }

    // ==================== 工具条 ====================
    private void BuildToolbar()
    {
        _toolbar.Dock = DockStyle.Top;
        _toolbar.Height = 48;
        _toolbar.Paint += (_, e) =>
        {
            var g = e.Graphics;
            using var f = Theme.F(11f, FontStyle.Bold);
            Draw.Text(g, "进程", f, Theme.TextPrimary, new Rectangle(P(16), 0, P(60), _toolbar.Height));
            using var cf = Theme.F(9f);
            int x = P(16) + TextRenderer.MeasureText("进程", f).Width + P(8);
            Draw.Text(g, $"{_view.Count} 个", cf, Theme.TextMuted, new Rectangle(x, 0, P(120), _toolbar.Height));
        };

        _hideSys.Text = "隐藏系统进程";
        _hideSys.AutoFit();
        _hideSys.Location = new Point(P(130), (_toolbar.Height - _hideSys.Height) / 2);
        _hideSys.CheckedChanged += (_, _) => RefreshData();

        _killBtn.Text = "结束进程";
        _killBtn.Glyph = "\uE711";
        _killBtn.Kind = ButtonKind.Danger;
        _killBtn.GlyphSize = 9f;
        _killBtn.Height = 30;
        _killBtn.AutoFit();
        _killBtn.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _killBtn.Click += (_, _) => KillSelected();

        _toolbar.Controls.Add(_hideSys);
        _toolbar.Controls.Add(_killBtn);
        _toolbar.Resize += (_, _) =>
        {
            _killBtn.Left = _toolbar.Width - _killBtn.Width - P(16);
            _killBtn.Top = (_toolbar.Height - _killBtn.Height) / 2;
        };
    }

    // ==================== 表格 ====================
    private void BuildGrid()
    {
        _grid.Dock = DockStyle.Fill;
        _grid.VirtualMode = true;
        _grid.RowCount = 0;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.EditMode = DataGridViewEditMode.EditProgrammatically;
        _grid.ShowCellToolTips = false;

        void Col(string name, string header, float weight, bool right = false)
        {
            var c = new DataGridViewTextBoxColumn
            {
                Name = name,
                HeaderText = header,
                FillWeight = weight,
                SortMode = DataGridViewColumnSortMode.Programmatic,
                MinimumWidth = 52
            };
            if (right)
            {
                c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
                c.DefaultCellStyle.Padding = new Padding(0, 0, 10, 0);
            }
            _grid.Columns.Add(c);
        }

        Col("name", "进程名称", 34);
        Col("pid", "PID", 8, true);
        Col("cpu", "CPU", 10, true);
        Col("mem", "内存", 12, true);
        Col("thread", "线程", 8, true);
        Col("cat", "分类", 15);
        Col("start", "启动时间", 14);

        _grid.CellValueNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];
            e.Value = e.ColumnIndex switch
            {
                0 => r.Name,
                1 => r.Pid,
                2 => r.Cpu <= 0 ? "-" : $"{r.Cpu:F1}%",
                3 => r.MemText,
                4 => r.Threads,
                5 => r.SubCategory,
                _ => r.StartText
            };
        };

        _grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];

            if (e.ColumnIndex == 2)
            {
                e.CellStyle.ForeColor = r.CpuLevel switch
                {
                    2 => Theme.Danger,
                    1 => Theme.Warning,
                    0 => Theme.TextMuted,
                    _ => Theme.TextPrimary
                };
                e.CellStyle.Font = r.CpuLevel == 2 ? Theme.F(9f, FontStyle.Bold) : Theme.F(9f);
            }
            else if (e.ColumnIndex is 1 or 4)
            {
                e.CellStyle.ForeColor = Theme.TextSecondary;
                e.CellStyle.Font = Theme.Mono(8.5f);
            }
            else if (e.ColumnIndex is 3 or 6)
            {
                e.CellStyle.ForeColor = Theme.TextSecondary;
            }
        };

        _grid.CellPainting += Grid_CellPainting;
        _grid.ColumnHeaderMouseClick += (_, e) => SortBy(e.ColumnIndex);
        _grid.SelectionChanged += (_, _) => UpdateDetail();
        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && e.RowIndex < _view.Count)
                ProcessActions.OpenFileLocation(_view[e.RowIndex].Path);
        };
        _grid.MouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
            {
                int idx = _grid.HitTest(e.X, e.Y).RowIndex;
                if (idx >= 0 && idx < _view.Count)
                {
                    _grid.ClearSelection();
                    _grid.Rows[idx].Selected = true;
                    _grid.CurrentCell = _grid.Rows[idx].Cells[0];
                }
            }
        };
        _grid.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Delete) { KillSelected(); e.Handled = true; }
            else if (e.KeyCode == Keys.Enter) OpenLocation();
        };

        BuildMenu();
    }

    private void BuildMenu()
    {
        var menu = ThemedMenuRenderer.CreateMenu();
        menu.Items.Add(ThemedMenuRenderer.Item("结束进程", (_, _) => KillSelected(), "\uE711"));
        menu.Items.Add(ThemedMenuRenderer.Item("结束进程树", (_, _) => KillTree(), "\uE8E6"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("打开文件所在位置", (_, _) => OpenLocation(), "\uE8DA"));
        menu.Items.Add(ThemedMenuRenderer.Item("复制文件路径", (_, _) => CopyPath(), "\uE8C8"));
        menu.Items.Add(ThemedMenuRenderer.Item("复制进程信息", (_, _) => CopyInfo(), "\uE8C8"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("查看该进程占用的端口", (_, _) => ShowPorts(), "\uE968"));
        _grid.ContextMenuStrip = menu;
    }

    private void Grid_CellPainting(object? sender, DataGridViewCellPaintingEventArgs e)
    {
        if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
        var r = _view[e.RowIndex];
        var g = e.Graphics!;
        bool selected = (e.State & DataGridViewElementStates.Selected) != 0;
        Color back = selected ? Theme.SelectionBg : Theme.Surface;

        if (e.ColumnIndex == 0)
        {
            e.PaintBackground(e.ClipBounds, true);
            using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
            if (selected)
            {
                using var accent = new SolidBrush(Theme.Accent);
                g.FillRectangle(accent, new Rectangle(e.CellBounds.X, e.CellBounds.Y, 2, e.CellBounds.Height));
            }

            int x = e.CellBounds.X + 12;
            if (r.Icon is not null)
            {
                g.DrawIcon(r.Icon, new Rectangle(x, e.CellBounds.Y + (e.CellBounds.Height - 16) / 2, 16, 16));
            }
            x += 23;

            var f = Theme.F(9f);
            var color = selected ? Theme.Accent : Theme.TextPrimary;
            TextRenderer.DrawText(g, r.Name, f, new Rectangle(x, e.CellBounds.Y, e.CellBounds.Width - 30, e.CellBounds.Height),
                color, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            f.Dispose();
            e.Handled = true;
        }
        else if (e.ColumnIndex == 5)
        {
            e.PaintBackground(e.ClipBounds, true);
            using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
            var (bg, fg) = r.GroupText switch
            {
                "系统" => (Theme.TagSysBg, Theme.TagSysFg),
                "应用" => (Theme.TagAppBg, Theme.TagAppFg),
                _ => (Theme.TagGrayBg, Theme.TagGrayFg)
            };
            ThemedGrid.PaintTag(g, e.CellBounds, r.SubCategory, bg, fg);
            e.Handled = true;
        }
    }

    private void SortBy(int col)
    {
        if (col < 0) return;
        if (_sortCol == col) _sortDesc = !_sortDesc;
        else { _sortCol = col; _sortDesc = col is 2 or 3 or 4; }

        foreach (DataGridViewColumn c in _grid.Columns)
            c.HeaderCell.SortGlyphDirection = SortOrder.None;

        if (col < _grid.Columns.Count)
            _grid.Columns[col].HeaderCell.SortGlyphDirection =
                _sortDesc ? SortOrder.Descending : SortOrder.Ascending;

        RefreshData();
    }

    // ==================== 数据 ====================
    public void RefreshData()
    {
        int selPid = SelectedRow?.Pid ?? 0;
        int scroll = _grid.FirstDisplayedScrollingRowIndex;

        var q = _search.Trim().ToLowerInvariant();
        bool hasQ = q.Length > 0;
        bool hideSys = _hideSys.Checked;

        var list = new List<ProcessRow>(_state.Processes.Count);
        foreach (var r in _state.Processes)
        {
            if (_group is not null && r.GroupText != _group) continue;
            if (_sub is not null && r.SubCategory != _sub) continue;
            if (hideSys && r.Group == ProcGroup.System) continue;
            if (hasQ && !r.SearchBlob.Contains(q) && r.Pid.ToString() != q) continue;
            list.Add(r);
        }

        Comparison<ProcessRow> cmp = _sortCol switch
        {
            0 => (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
            1 => (a, b) => a.Pid.CompareTo(b.Pid),
            2 => (a, b) => a.Cpu.CompareTo(b.Cpu),
            3 => (a, b) => a.MemMb.CompareTo(b.MemMb),
            4 => (a, b) => a.Threads.CompareTo(b.Threads),
            5 => (a, b) => string.Compare(a.SubCategory, b.SubCategory, StringComparison.OrdinalIgnoreCase),
            _ => (a, b) => Nullable.Compare(a.StartTime, b.StartTime)
        };
        list.Sort(cmp);
        if (_sortDesc) list.Reverse();

        _view = list;
        _toolbar.Invalidate();

        if (_grid.RowCount != list.Count)
        {
            int keepScroll = scroll;
            _grid.RowCount = list.Count;
            if (keepScroll >= 0 && keepScroll < _grid.RowCount)
            {
                try { _grid.FirstDisplayedScrollingRowIndex = keepScroll; } catch { }
            }
        }
        else
        {
            _grid.Invalidate();
        }

        // 按 PID 恢复选中
        if (selPid > 0)
        {
            int idx = list.FindIndex(r => r.Pid == selPid);
            if (idx >= 0 && idx < _grid.RowCount)
            {
                try
                {
                    if (_grid.CurrentCell?.RowIndex != idx)
                        _grid.CurrentCell = _grid.Rows[idx].Cells[0];
                }
                catch { }
            }
        }

        UpdateDetail();
    }

    private ProcessRow? SelectedRow
    {
        get
        {
            int idx = _grid.CurrentCell?.RowIndex ?? -1;
            if (idx < 0 || idx >= _view.Count) return null;
            return _view[idx];
        }
    }

    public void SetFilter(string text)
    {
        _search = text ?? "";
        RefreshData();
    }

    public void SetCategory(string? group, string? sub)
    {
        _group = group;
        _sub = sub;
        RefreshData();
    }

    private void UpdateDetail()
    {
        var row = SelectedRow;
        _detail.Row = row;
        _detail.Invalidate();

        if (row is not null && row.Company is null && !string.IsNullOrEmpty(row.Path))
        {
            var path = row.Path;
            var target = row;
            int pid = row.Pid;
            Task.Run(() =>
            {
                var (c, d) = ProcessSampler.ReadVersionInfo(path);
                var cmd = NativeMethods.GetProcessCommandLine(pid);
                var proj = NativeMethods.TryGetProjectPath(cmd, path);
                try
                {
                    BeginInvoke(new Action(() =>
                    {
                        target.Company = c;
                        target.Description = d;
                        target.CommandLine = cmd;
                        target.ProjectPath = proj;
                        if (ReferenceEquals(_detail.Row, target)) _detail.Invalidate();
                    }));
                }
                catch { }
            });
        }
    }

    // ==================== 操作 ====================
    private void KillSelected()
    {
        var row = SelectedRow;
        if (row is null) return;

        if (_grid.SelectedRows.Count > 1)
        {
            var rows = new List<ProcessRow>();
            foreach (DataGridViewRow gr in _grid.SelectedRows)
                if (gr.Index >= 0 && gr.Index < _view.Count) rows.Add(_view[gr.Index]);

            if (MessageBox.Show($"确定要结束选中的 {rows.Count} 个进程吗？\n\n未保存的数据将会丢失。",
                    "结束进程", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
                return;

            foreach (var r in rows) _state.Kill(r, false, _host.Toast);
        }
        else
        {
            _state.Kill(row, false, _host.Toast);
        }
        RefreshData();
    }

    private void KillTree()
    {
        var row = SelectedRow;
        if (row is null) return;
        if (MessageBox.Show($"确定要结束「{row.Name}」(PID {row.Pid}) 及其所有子进程吗？",
                "结束进程树", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
            return;
        _state.Kill(row, true, _host.Toast);
        RefreshData();
    }

    private void OpenLocation()
    {
        var row = SelectedRow;
        if (row is not null) ProcessActions.OpenFileLocation(row.Path);
    }

    private void CopyPath()
    {
        var row = SelectedRow;
        if (row?.Path is { Length: > 0 } p)
        {
            Clipboard.SetText(p);
            _host.Toast("文件路径已复制");
        }
    }

    private void CopyInfo()
    {
        var row = SelectedRow;
        if (row is null) return;
        Clipboard.SetText(
            $"进程: {row.Name}\tPID: {row.Pid}\tCPU: {row.CpuText}\t内存: {row.MemText}\t" +
            $"分类: {row.GroupText}/{row.SubCategory}\t路径: {row.Path}");
        _host.Toast("进程信息已复制");
    }

    private void ShowPorts()
    {
        var row = SelectedRow;
        if (row is not null) _host.GoToPorts(row.Name);
    }

    public void ApplyTheme()
    {
        BackColor = Theme.WindowBg;
        _toolbar.BackColor = Theme.WindowBg;
                _detailHost.BackColor = Theme.SidebarBg;
        _grid.ApplyTheme();
        _grid.RefreshScrollbarTheme();
        _toolbar.Invalidate();
        _detail.Invalidate();
    }
}

/// <summary>右侧进程详情面板（全自绘）。</summary>
public class DetailPanel : Control, IThemed
{
    public ProcessRow? Row { get; set; }

    public DetailPanel()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        Font = Theme.F(9f);
    }

    public void ApplyTheme() => Invalidate();

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(Theme.SidebarBg)) g.FillRectangle(b, ClientRectangle);

        if (Row is null)
        {
            Draw.Icon(g, "\uE8A5", 20f, Theme.TextMuted, new Rectangle(0, Height / 2 - 40, Width, 30));
            Draw.Text(g, "选择一个进程查看详情", Theme.F(9f), Theme.TextMuted,
                new Rectangle(0, Height / 2 - 12, Width, 24), StringAlignment.Center);
            return;
        }

        int x = 16, y = 16;
        int w = Width - 32;

        // 头部
        if (Row.Icon is not null)
        {
            var box = new Rectangle(x, y, 38, 38);
            Draw.FillRound(g, box, 8, Theme.Surface, Theme.BorderSoft);
            g.DrawIcon(Row.Icon, new Rectangle(x + 11, y + 11, 16, 16));
        }
        using (var nf = Theme.F(10f, FontStyle.Bold))
            Draw.Text(g, Row.Name, nf, Theme.TextPrimary, new Rectangle(x + 48, y + 2, w - 48, 20), ellipsis: true);
        using (var pf = Theme.F(8.5f))
            Draw.Text(g, $"PID {Row.Pid}", pf, Theme.TextMuted, new Rectangle(x + 48, y + 22, w - 48, 16));

        y += 52;
        using (var p = new Pen(Theme.BorderSoft)) g.DrawLine(p, x, y, x + w, y);
        y += 12;

        // 四个指标
        int cw = (w - 8) / 2;
        Metric(g, new Rectangle(x, y, cw, 52), "CPU", Row.CpuText,
            Row.CpuLevel == 2 ? Theme.Danger : Row.CpuLevel == 1 ? Theme.Warning : Theme.TextPrimary);
        Metric(g, new Rectangle(x + cw + 8, y, cw, 52), "内存", Row.MemText, Theme.TextPrimary);
        y += 60;
        Metric(g, new Rectangle(x, y, cw, 52), "线程", Row.Threads.ToString(), Theme.TextPrimary);
        Metric(g, new Rectangle(x + cw + 8, y, cw, 52), "句柄", Row.Handles.ToString(), Theme.TextPrimary);
        y += 66;

        // 分类
        var (bg, fg) = Row.GroupText switch
        {
            "系统" => (Theme.TagSysBg, Theme.TagSysFg),
            "应用" => (Theme.TagAppBg, Theme.TagAppFg),
            _ => (Theme.TagGrayBg, Theme.TagGrayFg)
        };
        using (var lf = Theme.F(8f)) Draw.Text(g, "分类", lf, Theme.TextMuted, new Rectangle(x, y, w, 16));
        y += 20;
        ThemedGrid.PaintTag(g, new Rectangle(x - 8, y, w + 8, 20), $"{Row.GroupText} / {Row.SubCategory}", bg, fg);
        y += 30;

        // 文本信息
        y = Field(g, x, y, w, "公司", Row.Company ?? "—");
        y = Field(g, x, y, w, "描述", Row.Description ?? "—");
        y = Field(g, x, y, w, "启动时间", Row.StartTime?.ToString("yyyy-MM-dd HH:mm:ss") ?? "—");
        y = Field(g, x, y, w, "文件路径", Row.Path ?? "（无权限读取）");

        if (!string.IsNullOrEmpty(Row.CommandLine))
            y = Field(g, x, y, w, "命令行", Row.CommandLine);

        if (!string.IsNullOrEmpty(Row.ProjectPath))
            y = Field(g, x, y, w, "项目目录", Row.ProjectPath);
    }

    private static void Metric(Graphics g, Rectangle r, string label, string value, Color valueColor)
    {
        Draw.FillRound(g, r, 6, Theme.Surface);
        using var lf = Theme.F(8f);
        using var vf = Theme.F(11.5f);
        Draw.Text(g, label, lf, Theme.TextMuted, new Rectangle(r.X + 10, r.Y + 7, r.Width - 20, 14));
        Draw.Text(g, value, vf, valueColor, new Rectangle(r.X + 10, r.Y + 22, r.Width - 20, 22));
    }

    private static int Field(Graphics g, int x, int y, int w, string label, string value)
    {
        using var lf = Theme.F(8f);
        using var vf = Theme.F(8.5f);
        Draw.Text(g, label, lf, Theme.TextMuted, new Rectangle(x, y, w, 15));
        y += 17;
        var sz = g.MeasureString(value, vf, w);
        int lines = Math.Max(1, (int)Math.Ceiling(sz.Height / vf.GetHeight()));
        var rect = new Rectangle(x, y, w, (int)(lines * vf.GetHeight()) + 2);
        using (var b = new SolidBrush(Theme.TextSecondary))
        using (var sf = new StringFormat { Trimming = StringTrimming.Character })
            g.DrawString(value, vf, b, rect, sf);
        return y + rect.Height + 10;
    }
}
