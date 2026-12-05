using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.Core;
using WatchProgress.Models;
using WatchProgress.UI.Controls;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Views;

public class ServiceView : Panel, IThemed
{
    private readonly AppState _state;
    private readonly MainForm _host;
    private readonly Panel _toolbar = new();
    private readonly ThemedGrid _grid = new();
    private readonly UiDropdown _filter = new(new[] { "全部服务", "正在运行", "已停止", "Microsoft", "第三方", "驱动" });
    private readonly UiButton _btnStart = new(), _btnStop = new(), _btnRestart = new(), _btnRefresh = new();
    private readonly Label _operationStatus = new()
    {
        Dock = DockStyle.Top,
        AutoEllipsis = true,
        TextAlign = ContentAlignment.MiddleLeft,
        Visible = false
    };

    private List<ServiceRow> _view = new();
    private string _search = "";
    private int _sortCol = 0;
    private bool _sortDesc;
    private bool _operationInProgress;

    public ServiceView(AppState state, MainForm host)
    {
        _state = state;
        _host = host;
        Dock = DockStyle.Fill;
        BackColor = Theme.WindowBg;

        BuildToolbar();
        BuildGrid();

        _operationStatus.Height = P(28);
        _operationStatus.Padding = new Padding(P(16), 0, P(16), 0);
        Controls.Add(_grid);
        Controls.Add(_operationStatus);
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
            Draw.Text(g, "服务", f, Theme.TextPrimary, new Rectangle(P(16), 0, P(60), _toolbar.Height));
            using var cf = Theme.F(9f);
            int x = P(16) + TextRenderer.MeasureText("服务", f).Width + P(8);
            Draw.Text(g, $"{_view.Count} 个", cf, Theme.TextMuted, new Rectangle(x, 0, P(120), _toolbar.Height));
        };

        _filter.SelectionChanged += _ => RefreshData();
        _filter.Location = new Point(P(150), (48 - P(30)) / 2);

        _btnRefresh.Text = "刷新";
        _btnRefresh.Glyph = "\uE72C";
        _btnRefresh.GlyphSize = 9f;
        _btnRefresh.Height = 30;
        _btnRefresh.AutoFit();
        _btnRefresh.Click += (_, _) => { _ = _state.RefreshServicesAsync(); _ = _state.RefreshPortsAsync(); };

        _btnStart.Text = "启动";
        _btnStart.Glyph = "\uE768";
        _btnStart.Kind = ButtonKind.Primary;
        _btnStart.GlyphSize = 9f;
        _btnStart.Height = 30;
        _btnStart.AutoFit();
        _btnStart.Click += async (_, _) => await ControlServiceAsync("start");

        _btnStop.Text = "停止";
        _btnStop.Glyph = "";
        _btnStop.GlyphSize = 9f;
        _btnStop.Height = 30;
        _btnStop.AutoFit();
        _btnStop.Click += async (_, _) => await ControlServiceAsync("stop");

        _btnRestart.Text = "重启";
        _btnRestart.Glyph = "\uE777";
        _btnRestart.GlyphSize = 9f;
        _btnRestart.Height = 30;
        _btnRestart.AutoFit();
        _btnRestart.Click += async (_, _) => await ControlServiceAsync("restart");

        _toolbar.Controls.AddRange(new Control[] { _filter, _btnStart, _btnStop, _btnRestart, _btnRefresh });
        _toolbar.Resize += (_, _) => LayoutButtons();
        LayoutButtons();
    }

    private void LayoutButtons()
    {
        int y = (_toolbar.Height - P(30)) / 2;
        int x = _toolbar.Width - P(16);

        void Place(UiButton b)
        {
            x -= b.Width;
            b.Location = new Point(x, y);
            x -= P(6);
        }

        Place(_btnRefresh);
        Place(_btnRestart);
        Place(_btnStop);
        Place(_btnStart);
    }

    private void BuildGrid()
    {
        _grid.Dock = DockStyle.Fill;
        _grid.VirtualMode = true;
        _grid.RowCount = 0;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.ShowCellToolTips = false;

        void Col(string name, string header, float weight, bool right = false, bool mono = false)
        {
            var c = new DataGridViewTextBoxColumn
            {
                Name = name,
                HeaderText = header,
                FillWeight = weight,
                SortMode = DataGridViewColumnSortMode.Programmatic,
                MinimumWidth = 50
            };
            if (right)
            {
                c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
                c.DefaultCellStyle.Padding = new Padding(0, 0, 10, 0);
            }
            if (mono) c.DefaultCellStyle.Font = Theme.Mono(8.5f);
            _grid.Columns.Add(c);
        }

        Col("disp", "显示名称", 30);
        Col("name", "服务名", 18, mono: true);
        Col("status", "状态", 11);
        Col("start", "启动类型", 10);
        Col("pid", "PID", 7, true, mono: true);
        Col("proc", "宿主进程", 14);
        Col("ports", "监听端口", 14, mono: true);
        Col("group", "归属", 10);

        _grid.CellValueNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];
            e.Value = e.ColumnIndex switch
            {
                0 => r.DisplayName,
                1 => r.Name,
                2 => r.StatusText,
                3 => r.StartTypeText,
                4 => r.PidText,
                5 => r.ProcessName,
                6 => r.Ports,
                _ => r.Group
            };
        };

        _grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            if (e.ColumnIndex is 1 or 4 or 6) e.CellStyle.ForeColor = Theme.TextSecondary;
            else if (e.ColumnIndex is 3 or 5) e.CellStyle.ForeColor = Theme.TextMuted;
        };

        _grid.CellPainting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];
            var g = e.Graphics!;
            bool selected = (e.State & DataGridViewElementStates.Selected) != 0;
            Color back = selected ? Theme.SelectionBg : Theme.Surface;

            if (e.ColumnIndex == 2)
            {
                e.PaintBackground(e.ClipBounds, true);
                using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using var dot = new SolidBrush(r.IsRunning ? Theme.Success : Theme.TextMuted);
                g.FillEllipse(dot, e.CellBounds.X + 12, e.CellBounds.Y + (e.CellBounds.Height - 7) / 2, 7, 7);
                using var f = Theme.F(9f);
                TextRenderer.DrawText(g, r.StatusText, f,
                    new Rectangle(e.CellBounds.X + 24, e.CellBounds.Y, e.CellBounds.Width - 26, e.CellBounds.Height),
                    r.IsRunning ? Theme.TextPrimary : Theme.TextMuted,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                e.Handled = true;
            }
            else if (e.ColumnIndex == 7)
            {
                e.PaintBackground(e.ClipBounds, true);
                using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
                var (bg, fg) = r.Group switch
                {
                    "Microsoft" => (Theme.TagAppBg, Theme.TagAppFg),
                    "驱动" => (Theme.TagSysBg, Theme.TagSysFg),
                    _ => (Theme.TagGrayBg, Theme.TagGrayFg)
                };
                ThemedGrid.PaintTag(g, e.CellBounds, r.Group, bg, fg);
                e.Handled = true;
            }
        };

        _grid.ColumnHeaderMouseClick += (_, e) =>
        {
            if (_sortCol == e.ColumnIndex) _sortDesc = !_sortDesc;
            else { _sortCol = e.ColumnIndex; _sortDesc = false; }
            foreach (DataGridViewColumn c in _grid.Columns) c.HeaderCell.SortGlyphDirection = SortOrder.None;
            if (e.ColumnIndex < _grid.Columns.Count)
                _grid.Columns[e.ColumnIndex].HeaderCell.SortGlyphDirection =
                    _sortDesc ? SortOrder.Descending : SortOrder.Ascending;
            RefreshData();
        };

        var menu = ThemedMenuRenderer.CreateMenu();
        menu.Items.Add(ThemedMenuRenderer.Item("启动服务", async (_, _) => await ControlServiceAsync("start")));
        menu.Items.Add(ThemedMenuRenderer.Item("停止服务", async (_, _) => await ControlServiceAsync("stop")));
        menu.Items.Add(ThemedMenuRenderer.Item("重启服务", async (_, _) => await ControlServiceAsync("restart")));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("复制服务名", (_, _) => CopyName(), "\uE8C8"));
        menu.Items.Add(ThemedMenuRenderer.Item("复制可执行路径", (_, _) => CopyPath(), "\uE8C8"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("结束该服务所在进程", (_, _) => KillHost(), "\uE711"));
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

        var list = new List<ServiceRow>(_state.Services.Count);
        foreach (var s in _state.Services)
        {
            switch (_filter.SelectedIndex)
            {
                case 1: if (!s.IsRunning) continue; break;
                case 2: if (s.IsRunning) continue; break;
                case 3: if (s.Group != "Microsoft") continue; break;
                case 4: if (s.Group != "第三方") continue; break;
                case 5: if (s.Group != "驱动") continue; break;
            }
            if (hasQ && !s.SearchBlob.Contains(q)) continue;
            list.Add(s);
        }

        Comparison<ServiceRow> cmp = _sortCol switch
        {
            0 => (a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase),
            1 => (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
            2 => (a, b) => string.Compare(a.StatusText, b.StatusText, StringComparison.Ordinal),
            3 => (a, b) => string.Compare(a.StartTypeText, b.StartTypeText, StringComparison.Ordinal),
            4 => (a, b) => a.Pid.CompareTo(b.Pid),
            5 => (a, b) => string.Compare(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase),
            6 => (a, b) => string.Compare(a.Ports, b.Ports, StringComparison.Ordinal),
            _ => (a, b) => string.Compare(a.Group, b.Group, StringComparison.Ordinal)
        };
        list.Sort(cmp);
        if (_sortDesc) list.Reverse();

        _view = list;
        _grid.RowCount = list.Count;
        _grid.Invalidate();
        _toolbar.Invalidate();
    }

    public void SetFilter(string text)
    {
        _search = text ?? "";
        RefreshData();
    }

    private ServiceRow? Selected
    {
        get
        {
            int idx = _grid.CurrentCell?.RowIndex ?? -1;
            return idx >= 0 && idx < _view.Count ? _view[idx] : null;
        }
    }

    private async Task ControlServiceAsync(string action)
    {
        var s = Selected;
        if (s is null || _operationInProgress) return;

        if (action == "stop" && s.IsRunning)
        {
            if (MessageBox.Show($"确定要停止服务「{s.DisplayName}」吗？\n\n依赖该服务的功能可能立即不可用。",
                    "停止服务", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
                return;
        }

        string verb = action switch { "start" => "启动", "stop" => "停止", _ => "重启" };
        SetOperationStatus($"正在{verb}「{s.DisplayName}」…");
        try
        {
            var (ok, msg) = await Task.Run(() => action switch
            {
                "start" => ServiceActions.Start(s.Name),
                "stop" => ServiceActions.Stop(s.Name),
                _ => ServiceActions.Restart(s.Name)
            });
            if (IsDisposed || Disposing) return;
            _host.Toast(msg, !ok);
            await _state.RefreshServicesAsync();
        }
        finally
        {
            if (!IsDisposed && !Disposing) SetOperationStatus("");
        }
    }

    private void SetOperationStatus(string message)
    {
        _operationInProgress = message.Length > 0;
        _btnStart.Enabled = _btnStop.Enabled = _btnRestart.Enabled = !_operationInProgress;
        _operationStatus.ForeColor = Theme.TextPrimary;
        _operationStatus.Text = message;
        _operationStatus.Visible = _operationInProgress;
    }

    private void CopyName()
    {
        var s = Selected;
        if (s is null) return;
        Clipboard.SetText(s.Name);
        _host.Toast("服务名已复制");
    }

    private void CopyPath()
    {
        var s = Selected;
        if (s is null || string.IsNullOrEmpty(s.ExecutablePath)) return;
        Clipboard.SetText(s.ExecutablePath);
        _host.Toast("路径已复制");
    }

    private void KillHost()
    {
        var s = Selected;
        if (s is null) return;
        if (s.Pid <= 0) { _host.Toast("该服务当前没有运行中的宿主进程", true); return; }

        if (MessageBox.Show($"结束 {s.ProcessName} (PID {s.Pid}) 可能同时影响其它共享该进程的服务。\n继续吗？",
                "结束进程", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
            return;

        var (ok, msg) = ProcessActions.Kill(s.Pid, s.ProcessName);
        _host.Toast(msg, !ok);
        _ = _state.RefreshServicesAsync();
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
