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
    private readonly StackPanel _operationBar = new() { Orientation = Orientation.Horizontal, Spacing = 12 };
    private readonly Grid _host = new();
    private readonly Dictionary<string, ToolView> _views = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Button> _operationButtons = new(StringComparer.OrdinalIgnoreCase);
    private readonly ToolSpec[] _tools;
    private readonly ToolSpec? _pairedOperation;
    private ToolView? _pairedView;
    private ToolView? _currentView;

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

        _host.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _host.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        _host.RowSpacing = 18;
        _host.Margin = new Thickness(16, 12, 16, 16);

        var intro = new StackPanel { Spacing = 6 };
        if (_pairedOperation is null && _tools.Length > 1)
        {
            var row = new StackPanel { Spacing = 6 };
            for (var i = 0; i < _tools.Length; i++)
            {
                var operationIndex = i;
                var title = _tools[i].Title;
                var familyPrefix = family.Title + " ";
                var buttonTitle = title.StartsWith(familyPrefix, StringComparison.OrdinalIgnoreCase) ? title[familyPrefix.Length..] : title;
                var button = Ui.Button(buttonTitle, (_, __) => Show(_tools[operationIndex]), accent: i == 0);
                button.MinWidth = 0;
                _operationBar.Children.Add(button);
                _operationButtons[_tools[i].Method] = button;
            }
            row.Children.Add(_operationBar);
            intro.Children.Add(row);
        }

        _host.Children.Add(intro);
        Content = new ScrollViewer
        {
            Content = _host,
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

    public void CopyLastResult() => _currentView?.CopyLastResult();

    private void Show(ToolSpec spec)
    {
        if (!_views.TryGetValue(spec.Method, out var view))
        {
            view = new ToolView(spec, _engine, _sendTo, _pairedOperation) { HorizontalAlignment = HorizontalAlignment.Stretch };
            _views[spec.Method] = view;
            if (_pairedOperation is not null) _pairedView = view;
        }
        foreach (var child in _host.Children.Where(c => c is FrameworkElement element && Grid.GetRow(element) == 1).ToArray())
            _host.Children.Remove(child);
        Grid.SetRow(view, 1);
        _host.Children.Add(view);
        _currentView = view;
        foreach (var (method, button) in _operationButtons)
        {
            var active = method.Equals(spec.Method, StringComparison.OrdinalIgnoreCase);
            button.Background = active ? Ui.ThemeBrush("AccentFillColorDefaultBrush") : Ui.ThemeBrush("SubtleFillColorSecondaryBrush", "CardBackgroundFillColorDefaultBrush");
            button.Foreground = active ? Ui.ThemeBrush("TextOnAccentFillColorPrimaryBrush") : Ui.ThemeBrush("TextFillColorPrimaryBrush");
            button.BorderBrush = active ? Ui.ThemeBrush("AccentFillColorDefaultBrush") : Ui.ThemeBrush("CardStrokeColorDefaultBrush");
            button.BorderThickness = new Thickness(1);
        }
    }
}
