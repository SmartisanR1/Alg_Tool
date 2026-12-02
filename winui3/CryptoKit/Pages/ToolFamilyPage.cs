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
    private readonly StackPanel _operationBar = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
    private readonly StackPanel _host = new() { Spacing = 16 };
    private readonly Dictionary<string, ToolView> _views = new(StringComparer.OrdinalIgnoreCase);
    private readonly ToolSpec[] _tools;
    private readonly ToolSpec? _pairedOperation;
    private ToolView? _pairedView;

    public ToolFamilyPage(ToolFamily family, EngineClient engine,
        Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo, string? initialMethod = null)
    {
        _engine = engine;
        _sendTo = sendTo;
        _tools = family.Tools;
        if (_tools.Length == 2 && _tools.Any(t => t.Method.EndsWith("Encrypt", StringComparison.OrdinalIgnoreCase))
            && _tools.Any(t => t.Method.EndsWith("Decrypt", StringComparison.OrdinalIgnoreCase))
            && _tools[0].Fields.Select(f => f.Name).SequenceEqual(_tools[1].Fields.Select(f => f.Name), StringComparer.OrdinalIgnoreCase))
        {
            var encrypt = _tools.First(t => t.Method.EndsWith("Encrypt", StringComparison.OrdinalIgnoreCase));
            _pairedOperation = _tools.First(t => t.Method.EndsWith("Decrypt", StringComparison.OrdinalIgnoreCase));
            _tools = new[] { encrypt };
        }

        var intro = new StackPanel { Spacing = 8 };
        intro.Children.Add(Ui.PageHeader(family.Title, "选择要执行的操作。密钥生成、加解密与签名操作集中在此工作区。", ToolCatalog.Group(family.Group).Glyph));
        if (_pairedOperation is not null)
        {
            intro.Children.Add(Ui.Hint("加密与解密共用同一组参数，使用下方按钮选择操作。"));
        }
        else if (_tools.Length > 1)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(Ui.Title("操作", 14));
            for (var i = 0; i < _tools.Length; i++)
            {
                var operationIndex = i;
                var button = Ui.Button(_tools[i].Title, (_, __) => Show(_tools[operationIndex]), accent: i == 0);
                button.MinWidth = 0;
                _operationBar.Children.Add(button);
            }
            row.Children.Add(_operationBar);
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
        Show(_tools[index >= 0 ? index : 0]);
    }

    public void SelectTool(string method, IReadOnlyDictionary<string, string>? payload = null)
    {
        if (_pairedOperation?.Method.Equals(method, StringComparison.OrdinalIgnoreCase) == true && _pairedView is not null)
        {
            _pairedView.SelectPairedOperation(method);
            if (payload is not null) _pairedView.ApplyResult(payload);
            return;
        }
        var index = Array.FindIndex(_tools, t => t.Method.Equals(method, StringComparison.OrdinalIgnoreCase));
        if (index < 0) return;
        Show(_tools[index]);
        if (payload is not null && _views.TryGetValue(method, out var view)) view.ApplyResult(payload);
    }

    private void Show(ToolSpec spec)
    {
        if (!_views.TryGetValue(spec.Method, out var view))
        {
            view = new ToolView(spec, _engine, _sendTo, _pairedOperation) { HorizontalAlignment = HorizontalAlignment.Stretch };
            _views[spec.Method] = view;
            if (_pairedOperation is not null) _pairedView = view;
        }
        foreach (var child in _host.Children.Skip(1).ToArray()) _host.Children.Remove(child);
        _host.Children.Add(view);
    }
}
