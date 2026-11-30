using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>
/// 分组工具页：左侧工具列表（最近使用置顶 + 筛选），右侧工具面板。
/// 工具面板按方法缓存，切换工具保留输入与结果。
/// </summary>
public sealed class ToolGroupPage : Page
{
    private readonly GroupSpec _group;
    private readonly EngineClient _engine;
    private readonly AppSettings _settings;
    private readonly List<ToolSpec> _tools;
    private readonly Action<ToolSpec, IReadOnlyDictionary<string, string>>? _sendTo;

    private readonly ListBox _list = new();
    private readonly ScrollViewer _scroll = new();
    private readonly StackPanel _host = new();
    private readonly Dictionary<string, ToolView> _views = new();

    private ToolSpec? _current;
    private bool _suppress;

    public ToolGroupPage(GroupSpec group, EngineClient engine, AppSettings settings,
        Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo = null)
    {
        _group = group;
        _engine = engine;
        _settings = settings;
        _sendTo = sendTo;
        _tools = ToolCatalog.ByGroup(group.Tag).ToList();

        Content = Build();
        if (_tools.Count > 0) SelectTool(_tools[0]);
    }

    /// <summary>当前工具面板（供全局 Ctrl+Shift+C 复制结果）。</summary>
    public ToolView? CurrentView
        => _current is not null && _views.TryGetValue(_current.Method, out var view) ? view : null;

    private FrameworkElement Build()
    {
        var root = new Grid { Margin = new Thickness(16, 10, 16, 12) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var header = new StackPanel { Spacing = 2, Margin = new Thickness(0, 0, 0, 8) };
        header.Children.Add(Ui.Title(_group.Title, 18));
        header.Children.Add(Ui.Subtitle($"{_group.Description} · {_tools.Count} 个工具"));
        Grid.SetRow(header, 0);
        root.Children.Add(header);

        var body = new Grid { ColumnSpacing = 12 };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(240) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetRow(body, 1);
        root.Children.Add(body);

        // ── 左侧：最近使用 + 筛选 + 工具列表 ──
        var left = new StackPanel { Spacing = 8 };

        var recent = BuildRecent();
        if (recent is not null) left.Children.Add(recent);

        var filter = new TextBox { PlaceholderText = "筛选工具…", FontSize = 13 };
        filter.TextChanged += (_, __) => Populate(filter.Text);
        left.Children.Add(filter);

        _list.SelectionChanged += OnSelectionChanged;
        _list.HorizontalAlignment = HorizontalAlignment.Stretch;
        _list.VerticalAlignment = VerticalAlignment.Stretch;
        left.Children.Add(_list);
        Grid.SetColumn(left, 0);
        body.Children.Add(left);

        // ── 右侧：工具面板 ──
        _host.Spacing = 10;
        _host.HorizontalAlignment = HorizontalAlignment.Stretch;
        _scroll.Content = _host;
        _scroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        _scroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
        Grid.SetColumn(_scroll, 1);
        body.Children.Add(_scroll);

        Populate("");
        return root;
    }

    /// <summary>本组内最近使用的工具，最多 5 个，作为一行快捷入口。</summary>
    private FrameworkElement? BuildRecent()
    {
        var methods = _settings.RecentTools
            .Where(m => _tools.Any(t => t.Method.Equals(m, StringComparison.OrdinalIgnoreCase)))
            .Take(5)
            .ToList();
        if (methods.Count == 0) return null;

        var panel = new StackPanel { Spacing = 6 };
        panel.Children.Add(Ui.Hint("最近使用"));
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach (var method in methods)
        {
            var spec = ToolCatalog.Find(method);
            if (spec is null) continue;
            var b = new Button { Content = spec.Title, FontSize = 12, Padding = new Thickness(10, 4, 10, 4) };
            b.Click += (_, __) => SelectTool(spec);
            row.Children.Add(b);
        }
        panel.Children.Add(new ScrollViewer
        {
            Content = row,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
        });
        return Ui.Card(panel, 10);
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

            var item = new ListBoxItem
            {
                Tag = tool,
                Padding = new Thickness(10, 7, 10, 7),
                Content = new StackPanel
                {
                    Spacing = 2,
                    Children =
                    {
                        new TextBlock { Text = tool.Title, FontSize = 13 },
                        new TextBlock
                        {
                            Text = tool.Method,
                            FontSize = 11,
                            FontFamily = Ui.Mono,
                            Opacity = 0.5,
                        },
                    },
                },
            };
            _list.Items.Add(item);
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

    /// <summary>供全局搜索 / 发送到直接跳转到某个工具，并可预填结果字段。</summary>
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
