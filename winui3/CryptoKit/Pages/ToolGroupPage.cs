using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>
/// 一个导航分组对应一个页面：左侧工具列表，右侧通用工具面板。
/// 工具面板实例会被缓存，切换工具时保留输入与结果。
/// </summary>
public sealed class ToolGroupPage : Page
{
    private readonly GroupSpec _group;
    private readonly EngineClient _engine;
    private readonly Action<ToolSpec, IReadOnlyDictionary<string, string>>? _sendTo;
    private readonly List<ToolSpec> _tools;

    private readonly ListBox _list = new();
    private readonly ScrollViewer _scroll = new();
    private readonly StackPanel _host = new();
    private readonly Dictionary<string, ToolView> _views = new();

    private ToolSpec? _current;
    private bool _suppress;

    /// <summary>当前工具面板（供全局 Ctrl+Shift+C 复制结果）。</summary>
    public ToolView? CurrentView
        => _current is not null && _views.TryGetValue(_current.Method, out var view) ? view : null;

    public ToolGroupPage(GroupSpec group, EngineClient engine, Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo = null)
    {
        _group = group;
        _engine = engine;
        _sendTo = sendTo;
        _tools = ToolCatalog.ByGroup(group.Tag).ToList();

        Content = Build();
        if (_tools.Count > 0) SelectTool(_tools[0]);
    }

    private FrameworkElement Build()
    {
        var root = new Grid { Margin = new Thickness(16, 10, 16, 12) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var header = new StackPanel { Spacing = 3, Margin = new Thickness(0, 0, 0, 8) };
        header.Children.Add(Ui.Title(_group.Title, 18));
        header.Children.Add(Ui.Subtitle(_group.Description));
        header.Children.Add(Ui.Hint($"共 {_tools.Count} 个工具 · Ctrl+Enter 执行 · 结果可复制或保存"));
        Grid.SetRow(header, 0);
        root.Children.Add(header);

        var body = new Grid { ColumnSpacing = 12 };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(180) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetRow(body, 1);
        root.Children.Add(body);

        // ── 左侧工具列表 ──
        var left = new Grid { RowSpacing = 8 };
        left.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        left.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var filter = new TextBox { PlaceholderText = "筛选工具…" };
        filter.TextChanged += (_, __) => Populate(filter.Text);
        left.Children.Add(filter);

        _list.SelectionChanged += OnSelectionChanged;
        _list.HorizontalAlignment = HorizontalAlignment.Stretch;
        _list.VerticalAlignment = VerticalAlignment.Stretch;
        Grid.SetRow(_list, 1);
        left.Children.Add(_list);

        body.Children.Add(left);

        // ── 右侧工具面板 ──
        _host.Spacing = 10;
        _host.HorizontalAlignment = HorizontalAlignment.Stretch;
        _host.Margin = new Thickness(0, 0, 0, 16);

        _scroll.Content = _host;
        _scroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        _scroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
        Grid.SetColumn(_scroll, 1);
        body.Children.Add(_scroll);

        Populate("");
        return root;
    }

    private void Populate(string filter)
    {
        _suppress = true;
        _list.Items.Clear();

        var query = (filter ?? "").Trim();
        foreach (var tool in _tools)
        {
            if (query.Length > 0 &&
                !tool.SearchText.Contains(query, StringComparison.OrdinalIgnoreCase))
                continue;

            _list.Items.Add(new ListBoxItem
            {
                Content = tool.Title,
                Tag = tool,
                Padding = new Thickness(10, 8, 10, 8),
            });
        }

        _suppress = false;

        var restored = false;
        if (_current is not null)
        {
            foreach (var item in _list.Items.OfType<ListBoxItem>())
            {
                if (ReferenceEquals(item.Tag, _current))
                {
                    _suppress = true;
                    _list.SelectedItem = item;
                    _suppress = false;
                    restored = true;
                    break;
                }
            }
        }

        if (!restored && _list.Items.Count > 0)
        {
            _suppress = true;
            _list.SelectedIndex = 0;
            _suppress = false;
            if (_list.Items[0] is ListBoxItem { Tag: ToolSpec first })
                ShowTool(first);
        }
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppress) return;
        if (_list.SelectedItem is ListBoxItem { Tag: ToolSpec spec })
            ShowTool(spec);
    }

    private void ShowTool(ToolSpec spec)
    {
        _current = spec;

        if (!_views.TryGetValue(spec.Method, out var view))
        {
            view = new ToolView(spec, _engine, _sendTo);
            _views[spec.Method] = view;
        }

        if (_host.Children.Count != 1 || !ReferenceEquals(_host.Children[0], view))
        {
            _host.Children.Clear();
            _host.Children.Add(view);
        }

        try { _scroll.ChangeView(null, 0, null, disableAnimation: true); }
        catch { /* 控件尚未加载时忽略 */ }
    }

    /// <summary>供全局搜索 / 发送到直接跳转到某个工具，并可预填首个参数。</summary>
    public void SelectTool(ToolSpec spec, IReadOnlyDictionary<string, string>? payload = null)
    {
        foreach (var item in _list.Items.OfType<ListBoxItem>())
        {
            if (ReferenceEquals(item.Tag, spec))
            {
                _suppress = true;
                _list.SelectedItem = item;
                _suppress = false;
                break;
            }
        }

        ShowTool(spec);
        if (payload is not null && payload.Count > 0 && _views.TryGetValue(spec.Method, out var view))
            view.ApplyResult(payload);
    }
}
