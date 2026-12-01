using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>同一算法的操作选择与工作区；操作字段不同，切换时显示对应的专用表单。</summary>
public sealed class ToolFamilyPage : Page
{
    private readonly EngineClient _engine;
    private readonly Action<ToolSpec, IReadOnlyDictionary<string, string>>? _sendTo;
    private readonly ComboBox _operation = new() { MinWidth = 260 };
    private readonly StackPanel _host = new() { Spacing = 16 };
    private readonly Dictionary<string, ToolView> _views = new(StringComparer.OrdinalIgnoreCase);
    private readonly ToolSpec[] _tools;

    public ToolFamilyPage(ToolFamily family, EngineClient engine,
        Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo, string? initialMethod = null)
    {
        _engine = engine;
        _sendTo = sendTo;
        _tools = family.Tools;

        var intro = new StackPanel { Spacing = 8 };
        intro.Children.Add(Ui.PageHeader(family.Title, "选择要执行的操作。密钥生成、加解密与签名操作集中在此工作区。", ToolCatalog.Group(family.Group).Glyph));
        if (_tools.Length > 1)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(Ui.Title("操作", 14));
            foreach (var spec in _tools) _operation.Items.Add(spec.Title);
            _operation.SelectionChanged += (_, __) => ShowSelected();
            row.Children.Add(_operation);
            intro.Children.Add(row);
        }

        _host.Children.Add(intro);
        Content = new ScrollViewer
        {
            Content = _host,
            Padding = new Thickness(24, 20, 24, 28),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };

        var index = initialMethod is null ? 0 : Array.FindIndex(_tools, t => t.Method.Equals(initialMethod, StringComparison.OrdinalIgnoreCase));
        _operation.SelectedIndex = index >= 0 ? index : 0;
        if (_tools.Length == 1) Show(_tools[0]);
    }

    public void SelectTool(string method, IReadOnlyDictionary<string, string>? payload = null)
    {
        var index = Array.FindIndex(_tools, t => t.Method.Equals(method, StringComparison.OrdinalIgnoreCase));
        if (index < 0) return;
        if (_tools.Length > 1) _operation.SelectedIndex = index;
        else Show(_tools[index]);
        if (payload is not null && _views.TryGetValue(method, out var view)) view.ApplyResult(payload);
    }

    private void ShowSelected()
    {
        var index = _operation.SelectedIndex;
        if ((uint)index < (uint)_tools.Length) Show(_tools[index]);
    }

    private void Show(ToolSpec spec)
    {
        if (!_views.TryGetValue(spec.Method, out var view))
        {
            view = new ToolView(spec, _engine, _sendTo) { HorizontalAlignment = HorizontalAlignment.Stretch };
            _views[spec.Method] = view;
        }
        foreach (var child in _host.Children.Skip(1).ToArray()) _host.Children.Remove(child);
        _host.Children.Add(view);
    }
}
