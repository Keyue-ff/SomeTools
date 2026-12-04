using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WatchProgress.Core;
using WatchProgress.Models;
using WatchProgress.UI.Controls;
using static WatchProgress.UI.Theme;

namespace WatchProgress.UI.Views;

public class PortView : Panel, IThemed
{
    private readonly AppState _state;
    private readonly MainForm _host;
    private readonly Panel _toolbar = new();
    private readonly ThemedGrid _grid = new();
    private readonly UiCheckBox _onlyListen = new();
    private readonly UiDropdown _filter = new(new[]
    {
        "全部用途", "仅监听", "已建立连接", "开发服务器", "数据库 / 缓存",
        "端口转发", "系统端口 ≤1024", "对外开放的"
    });
    private readonly PortDetailBar _detail = new();

    private List<PortRow> _view = new();
    private string _search = "";
    private int _sortCol = 1;
    private bool _sortDesc;
    private string _selectedKey = "";
    private bool _userSelected;   // 用户是否主动选中过（用于决定要不要清掉自动选中）

    public PortView(AppState state, MainForm host)
    {
        _state = state;
        _host = host;
        Dock = DockStyle.Fill;
        BackColor = Theme.WindowBg;

        BuildToolbar();
        BuildGrid();
        BuildDetail();

        Controls.Add(_grid);
        Controls.Add(_detail);
        Controls.Add(_toolbar);

        RefreshData();
    }

    private void BuildToolbar()
    {
        _toolbar.Dock = DockStyle.Top;
        _toolbar.Height = P(48);
        _toolbar.Paint += (_, e) =>
        {
            var g = e.Graphics;
            using var f = Theme.F(11f, FontStyle.Bold);
            Draw.Text(g, "端口", f, Theme.TextPrimary, new Rectangle(P(16), 0, P(60), _toolbar.Height));
            using var cf = Theme.F(9f);
            int x = P(16) + TextRenderer.MeasureText("端口", f).Width + P(8);
            Draw.Text(g, $"{_view.Count} 条", cf, Theme.TextMuted, new Rectangle(x, 0, P(100), _toolbar.Height));
            Draw.Text(g, $"共 {_state.Ports.Count} 条连接记录", cf, Theme.TextMuted,
                new Rectangle(_toolbar.Width - P(210), 0, P(194), _toolbar.Height), StringAlignment.Far);
        };

        _onlyListen.Text = "只看监听端口";
        _onlyListen.AutoFit();
        _onlyListen.Location = new Point(P(130), (_toolbar.Height - _onlyListen.Height) / 2);
        _onlyListen.CheckedChanged += (_, _) => RefreshData();

        _filter.SelectionChanged += _ => RefreshData();
        _filter.Location = new Point(P(242), (P(48) - P(30)) / 2);

        _toolbar.Controls.Add(_onlyListen);
        _toolbar.Controls.Add(_filter);
    }

    private void BuildDetail()
    {
        _detail.OpenExeRequested += OpenExeLocation;
        _detail.OpenProjectRequested += OpenProjectDir;
        _detail.CopyCommandRequested += CopyCommand;
        _detail.QueryContainerRequested += QueryContainer;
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

        Col("proto", "协议", 7, mono: true);
        Col("lport", "本地端口", 9, right: true, mono: true);
        Col("laddr", "本地地址", 15, mono: true);
        Col("state", "状态", 10);
        Col("raddr", "远程地址", 15, mono: true);
        Col("pid", "PID", 7, right: true, mono: true);
        Col("proc", "进程", 15);
        Col("purpose", "用途 / 识别", 19);
        Col("scope", "可达", 8);

        _grid.CellValueNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];
            e.Value = e.ColumnIndex switch
            {
                0 => r.Protocol,
                1 => r.LocalPort,
                2 => r.LocalAddress,
                3 => r.StateText,
                4 => r.RemoteEndpoint,
                5 => r.Pid,
                6 => r.ProcessName,
                7 => r.Purpose,
                _ => r.ScopeText
            };
        };

        _grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            if (e.ColumnIndex is 0 or 2 or 4 or 5) e.CellStyle.ForeColor = Theme.TextSecondary;
            if (e.ColumnIndex == 6) e.CellStyle.ForeColor = Theme.TextPrimary;
        };

        _grid.CellPainting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _view.Count) return;
            var r = _view[e.RowIndex];
            var g = e.Graphics!;
            bool selected = (e.State & DataGridViewElementStates.Selected) != 0;
            Color back = selected ? Theme.SelectionBg : Theme.Surface;

            if (e.ColumnIndex == 3)
            {
                e.PaintBackground(e.ClipBounds, true);
                using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
                using var f = Theme.F(9f);
                var color = r.State switch
                {
                    "LISTEN" => Theme.Success,
                    "ESTABLISHED" => Theme.Accent,
                    _ => Theme.TextMuted
                };
                TextRenderer.DrawText(g, r.StateText, f,
                    new Rectangle(e.CellBounds.X + 10, e.CellBounds.Y, e.CellBounds.Width - 12, e.CellBounds.Height),
                    color, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                e.Handled = true;
            }
            else if (e.ColumnIndex == 7)
            {
                e.PaintBackground(e.ClipBounds, true);
                using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
                var (bg, fg) = r.Kind switch
                {
                    PortKind.DevServer => (Theme.TagNetBg, Theme.TagNetFg),
                    PortKind.Database => (Theme.TagSvcBg, Theme.TagSvcFg),
                    PortKind.Forwarder => (Theme.TagSysBg, Theme.TagSysFg),
                    PortKind.Remote => (Theme.TagAppBg, Theme.TagAppFg),
                    _ => (Theme.TagGrayBg, Theme.TagGrayFg)
                };
                ThemedGrid.PaintTag(g, e.CellBounds, r.Purpose, bg, fg);
                e.Handled = true;
            }
            else if (e.ColumnIndex == 8)
            {
                // 对外开放是安全上该留意的那一类，用醒目色标出来
                e.PaintBackground(e.ClipBounds, true);
                using (var b = new SolidBrush(back)) g.FillRectangle(b, e.CellBounds);
                var (bg, fg) = r.Exposed
                    ? (Theme.TagSysBg, Theme.TagSysFg)
                    : (Theme.TagGrayBg, Theme.TagGrayFg);
                ThemedGrid.PaintTag(g, e.CellBounds, r.ScopeText, bg, fg);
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

        _grid.SelectionChanged += (_, _) => UpdateDetail();
        _grid.KeyDown += (_, _) => _userSelected = true;
        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && e.RowIndex < _view.Count)
                OpenPrimaryTarget(_view[e.RowIndex]);
        };

        var menu = ThemedMenuRenderer.CreateMenu();
        menu.Items.Add(ThemedMenuRenderer.Item("打开进程所在位置", (_, _) => OpenExeLocation(), "\uE8DA"));
        menu.Items.Add(ThemedMenuRenderer.Item("打开项目目录", (_, _) => OpenProjectDir(), "\uE8B7"));
        menu.Items.Add(ThemedMenuRenderer.Item("复制命令行", (_, _) => CopyCommand(), "\uE8C8"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("在进程页中查找", (_, _) => FindInProcess(), "\uE721"));
        menu.Items.Add(ThemedMenuRenderer.Item("结束该进程", (_, _) => KillProcess(), "\uE711"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ThemedMenuRenderer.Item("复制端口信息", (_, _) => CopyInfo(), "\uE8C8"));
        _grid.ContextMenuStrip = menu;

        _grid.MouseDown += (_, e) =>
        {
            _userSelected = true;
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

    // ==================== 数据 ====================
    public void RefreshData()
    {
        string keepKey = _userSelected ? _selectedKey : "";
        int scroll = _grid.FirstDisplayedScrollingRowIndex;

        var q = _search.Trim().ToLowerInvariant();
        bool hasQ = q.Length > 0;
        bool onlyListen = _onlyListen.Checked;

        var list = new List<PortRow>(_state.Ports.Count);
        foreach (var p in _state.Ports)
        {
            if (onlyListen && !p.IsListening) continue;

            switch (_filter.SelectedIndex)
            {
                case 1: if (!p.IsListening) continue; break;
                case 2: if (!p.State.Equals("ESTABLISHED", StringComparison.OrdinalIgnoreCase)) continue; break;
                case 3: if (p.Kind != PortKind.DevServer) continue; break;
                case 4: if (p.Kind != PortKind.Database) continue; break;
                case 5: if (p.Kind != PortKind.Forwarder) continue; break;
                case 6: if (p.LocalPort > 1024) continue; break;
                case 7: if (!p.Exposed) continue; break;
            }

            if (hasQ && !p.SearchBlob.Contains(q)) continue;
            list.Add(p);
        }

        Comparison<PortRow> cmp = _sortCol switch
        {
            0 => (a, b) => string.Compare(a.Protocol, b.Protocol, StringComparison.Ordinal),
            1 => (a, b) => a.LocalPort.CompareTo(b.LocalPort),
            2 => (a, b) => string.Compare(a.LocalAddress, b.LocalAddress, StringComparison.Ordinal),
            3 => (a, b) => string.Compare(a.StateText, b.StateText, StringComparison.Ordinal),
            4 => (a, b) => string.Compare(a.RemoteEndpoint, b.RemoteEndpoint, StringComparison.Ordinal),
            5 => (a, b) => a.Pid.CompareTo(b.Pid),
            6 => (a, b) => string.Compare(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase),
            7 => (a, b) => string.Compare(a.Purpose, b.Purpose, StringComparison.Ordinal),
            _ => (a, b) => a.Exposed.CompareTo(b.Exposed)
        };
        list.Sort(cmp);
        if (_sortDesc) list.Reverse();

        _view = list;
        if (_grid.RowCount != list.Count)
        {
            _grid.RowCount = list.Count;
            if (scroll >= 0 && scroll < _grid.RowCount)
            {
                try { _grid.FirstDisplayedScrollingRowIndex = scroll; } catch { }
            }
        }
        _grid.Invalidate();
        _toolbar.Invalidate();

        // 用户没主动选过时，不要让首行自动高亮（DataGridView 设置 RowCount 后会补一个 CurrentCell）
        if (!_userSelected && IsHandleCreated) ClearSelectionDeferred();

        // 恢复选中行
        if (keepKey.Length > 0)
        {
            int idx = list.FindIndex(r => KeyOf(r) == keepKey);
            if (idx >= 0 && idx < _grid.RowCount)
            {
                try { _grid.CurrentCell = _grid.Rows[idx].Cells[0]; } catch { }
            }
        }

        UpdateDetail();
    }

    private void ClearSelectionDeferred()
    {
        BeginInvoke(new Action(() =>
        {
            if (_userSelected) return;
            try
            {
                _grid.ClearSelection();
                _grid.CurrentCell = null;
            }
            catch { }
        }));
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        if (!_userSelected) ClearSelectionDeferred();
    }

    private static string KeyOf(PortRow r) =>
        $"{r.Protocol}|{r.LocalAddress}|{r.LocalPort}|{r.RemoteAddress}|{r.RemotePort}|{r.State}|{r.Pid}";

    public void SetFilter(string text)
    {
        _search = text ?? "";
        RefreshData();
    }

    private PortRow? Selected
    {
        get
        {
            int idx = _grid.CurrentCell?.RowIndex ?? -1;
            return idx >= 0 && idx < _view.Count ? _view[idx] : null;
        }
    }

    private void UpdateDetail()
    {
        var row = Selected;
        if (row is not null) _selectedKey = KeyOf(row);
        _detail.SetRow(row);
    }

    // ==================== 操作 ====================
    /// <summary>双击：优先打开项目目录（开发服务器真正想看的地方），否则打开可执行文件位置。</summary>
    private void OpenPrimaryTarget(PortRow row)
    {
        if (!string.IsNullOrEmpty(row.ProjectPath) && Directory.Exists(row.ProjectPath))
        {
            Shell.OpenFolder(row.ProjectPath, _host.Toast);
            return;
        }

        if (!string.IsNullOrEmpty(row.ProcessPath))
        {
            ProcessActions.OpenFileLocation(row.ProcessPath, _host.Toast);
            return;
        }

        _host.Toast("无法读取该进程的文件位置（可能是受保护进程或权限不足）", true);
    }

    private void OpenExeLocation()
    {
        var p = Selected;
        if (p is null) return;

        if (string.IsNullOrEmpty(p.ProcessPath))
        {
            _host.Toast("读取不到进程路径，请尝试以管理员身份重启后再试", true);
            return;
        }
        if (!File.Exists(p.ProcessPath))
        {
            _host.Toast("进程路径已不存在：" + p.ProcessPath, true);
            return;
        }
        ProcessActions.OpenFileLocation(p.ProcessPath, _host.Toast);
    }

    private void OpenProjectDir()
    {
        var p = Selected;
        if (p is null) return;

        if (string.IsNullOrEmpty(p.ProjectPath))
        {
            _host.Toast(p.IsForwarder
                ? "这是转发端口，项目不在本机进程里，试试右侧「查询容器」"
                : "未能从命令行识别出项目目录", true);
            return;
        }

        Shell.OpenFolder(p.ProjectPath, _host.Toast);
    }

    private void CopyCommand()
    {
        var p = Selected;
        if (p is null) return;

        string text = string.IsNullOrEmpty(p.CommandLine) ? p.ProcessPath : p.CommandLine;
        if (string.IsNullOrEmpty(text))
        {
            _host.Toast("没有可复制的命令信息", true);
            return;
        }
        Clipboard.SetText(text);
        _host.Toast("命令行已复制");
    }

    private void QueryContainer()
    {
        var p = Selected;
        if (p is null || !p.IsForwarder) return;

        _host.Toast("正在查询 Docker 容器…");
        int port = p.LocalPort;
        int pid = p.Pid;

        Task.Run(() =>
        {
            var (ok, msg) = DockerProbe.FindContainerForPort(port);
            try
            {
                BeginInvoke(new Action(() =>
                {
                    var cur = Selected;
                    if (cur is not null && cur.Pid == pid && cur.LocalPort == port)
                        _detail.SetRow(cur, ok ? msg : "查询失败：" + msg);
                    _host.Toast(ok ? msg : msg, !ok);
                }));
            }
            catch { }
        });
    }

    private void FindInProcess()
    {
        var p = Selected;
        if (p is null) return;
        _host.ShowPage(1);
        _host.SetProcessSearch(string.IsNullOrEmpty(p.ProcessName) ? p.Pid.ToString() : p.ProcessName);
    }

    private void KillProcess()
    {
        var p = Selected;
        if (p is null) return;
        if (p.Pid <= 0) { _host.Toast("该端口属于系统内核，无法结束", true); return; }
        if (string.IsNullOrEmpty(p.ProcessName)) { _host.Toast("未找到占用该端口的进程", true); return; }

        if (p.IsForwarder)
        {
            if (MessageBox.Show($"{p.ProcessName} 是端口转发程序，结束它可能影响所有已转发的端口。\n继续吗？",
                    "结束进程", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
                return;
        }
        else if (MessageBox.Show($"确定结束占用端口 {p.LocalPort} 的进程「{p.ProcessName}」(PID {p.Pid}) 吗？",
                     "结束进程", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
        {
            return;
        }

        var (ok, msg) = ProcessActions.Kill(p.Pid, p.ProcessName);
        _host.Toast(msg, !ok);
    }

    private void CopyInfo()
    {
        var p = Selected;
        if (p is null) return;
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"{p.Protocol}\t{p.LocalAddress}:{p.LocalPort}\t{p.StateText}\t{p.RemoteEndpoint}");
        sb.AppendLine($"PID {p.Pid}\t{p.ProcessName}\t{p.Purpose}");
        if (!string.IsNullOrEmpty(p.ProcessPath)) sb.AppendLine("路径: " + p.ProcessPath);
        if (!string.IsNullOrEmpty(p.CommandLine)) sb.AppendLine("命令: " + p.CommandLine);
        if (!string.IsNullOrEmpty(p.ProjectPath)) sb.AppendLine("项目: " + p.ProjectPath);
        Clipboard.SetText(sb.ToString().TrimEnd());
        _host.Toast("端口信息已复制");
    }

    public void ApplyTheme()
    {
        BackColor = Theme.WindowBg;
        _toolbar.BackColor = Theme.WindowBg;
        _onlyListen.ApplyTheme();
        _grid.ApplyTheme();
        _grid.RefreshScrollbarTheme();
        _detail.ApplyTheme();
        _toolbar.Invalidate();
    }
}
