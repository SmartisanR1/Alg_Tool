using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using CryptoKit.Catalog;
using CryptoKit.Services;

namespace CryptoKit.Controls;

/// <summary>
/// 一个引擎方法的工具面板：左侧参数、右侧结果。
/// 简单单步方法全部复用它；布局遵循「参数 → 执行 → 结果 → 下一步」的操作流。
/// </summary>
public sealed class ToolView : Grid
{
    private readonly ToolSpec _spec;
    private readonly EngineClient _engine;
    private readonly Action<ToolSpec, IReadOnlyDictionary<string, string>>? _sendTo;
    private readonly List<FormField> _fields = new();

    private readonly Button _runButton;
    private readonly ProgressRing _progress;
    private readonly InfoBar _status;
    private readonly ResultPanel _results;

    private string _lastPrimary = "";
    private readonly Dictionary<string, string> _lastResultFields = new(StringComparer.OrdinalIgnoreCase);
    private bool _busy;

    public ToolSpec Spec => _spec;

    public ToolView(ToolSpec spec, EngineClient engine, Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo = null)
    {
        _spec = spec;
        _engine = engine;
        _sendTo = sendTo;

        ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(400) });
        ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        ColumnSpacing = 12;

        _runButton = Ui.Button("执行", OnRunClick, accent: true);
        AutomationProperties.SetName(_runButton, $"执行 {_spec.Title}");
        _progress = new ProgressRing
        {
            IsActive = false,
            Visibility = Visibility.Collapsed,
            Width = 18,
            Height = 18,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _status = new InfoBar { IsOpen = false, IsClosable = true, Severity = InfoBarSeverity.Informational };
        _results = new ResultPanel();

        var formScroll = new ScrollViewer
        {
            Content = BuildFormCard(),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        Grid.SetColumn(formScroll, 0);
        Children.Add(formScroll);

        var right = new Grid { RowSpacing = 10 };
        right.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        right.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        right.Children.Add(_status);

        var resultCard = BuildResultCard();
        Grid.SetRow(resultCard, 1);
        right.Children.Add(resultCard);

        var resultScroll = new ScrollViewer
        {
            Content = right,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        Grid.SetColumn(resultScroll, 1);
        Children.Add(resultScroll);

        var accelerator = new KeyboardAccelerator
        {
            Key = Windows.System.VirtualKey.Enter,
            Modifiers = Windows.System.VirtualKeyModifiers.Control,
        };
        accelerator.Invoked += async (_, e) => { e.Handled = true; await RunAsync(); };
        KeyboardAccelerators.Add(accelerator);
    }

    private FrameworkElement BuildFormCard()
    {
        var form = Ui.Stack(12);

        var head = new StackPanel { Spacing = 3 };
        head.Children.Add(Ui.Title(_spec.Title, 18));
        head.Children.Add(new TextBlock
        {
            Text = _spec.Method,
            FontFamily = Ui.Mono,
            FontSize = 12,
            Opacity = 0.5,
        });
        if (!string.IsNullOrWhiteSpace(_spec.Description))
            head.Children.Add(Ui.Subtitle(_spec.Description));
        form.Children.Add(head);

        if (!string.IsNullOrWhiteSpace(_spec.Note))
        {
            form.Children.Add(new InfoBar
            {
                Severity = InfoBarSeverity.Warning,
                IsOpen = true,
                IsClosable = false,
                Message = _spec.Note,
            });
        }

        if (_spec.Fields.Length == 0)
        {
            form.Children.Add(Ui.Subtitle("此方法不需要参数，直接点击「执行」。"));
        }
        else
        {
            form.Children.Add(BuildFieldsGrid());
        }

        var clear = Ui.Button("清空", (_, __) => Reset());
        form.Children.Add(Ui.ButtonRow(_runButton, clear, _progress));
        return Ui.Card(form);
    }

    /// <summary>
    /// 参数横向网格：下拉/数字/开关等短控件一行放 2-3 个，
    /// Hex/多行/文件等长控件独占整行。避免长表单竖排占满屏幕。
    /// </summary>
    private FrameworkElement BuildFieldsGrid()
    {
        var grid = new Grid { ColumnSpacing = 10, RowSpacing = 10 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var pending = new List<(FrameworkElement View, bool Wide)>();
        foreach (var fieldSpec in _spec.Fields)
        {
            var field = new FormField(fieldSpec);
            _fields.Add(field);
            var wide = fieldSpec.Kind is FieldKind.Hex or FieldKind.Multiline
                or FieldKind.File or FieldKind.SaveFile or FieldKind.StringList;
            pending.Add((field.Build(), wide));
        }

        var row = 0;
        var col = 0;
        foreach (var (view, wide) in pending)
        {
            if (wide && col > 0)
            {
                // 结束当前短字段行，长字段另起一行独占
                col = 0;
                row++;
            }

            while (grid.RowDefinitions.Count <= row)
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Grid.SetRow(view, row);
            if (wide)
            {
                Grid.SetColumnSpan(view, 2);
                col = 0;
                row++;
            }
            else
            {
                Grid.SetColumn(view, col);
                col++;
                if (col >= 2) { col = 0; row++; }
            }
            grid.Children.Add(view);
        }

        return grid;
    }

    private FrameworkElement BuildResultCard()
    {
        var body = Ui.Stack(10);

        var header = Ui.Row(
            new TextBlock { Text = "结果", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
            Ui.ButtonRow(
                Ui.CopyButton(() => _lastPrimary, "复制结果"),
                Ui.Button("保存…", OnSaveResult)));

        body.Children.Add(header);
        body.Children.Add(_results);

        var next = ToolFlows.For(_spec.Method);
        if (next.Count > 0 && _sendTo is not null)
        {
            var flow = Ui.Stack(6);
            flow.Children.Add(Ui.Hint("下一步：把结果带入"));
            flow.Children.Add(Ui.ButtonRow(next.Select(t => BuildNextButton(t)).ToArray()));
            body.Children.Add(Ui.Subtle(flow));
        }

        return Ui.Card(body);
    }

    private Button BuildNextButton(ToolSpec target)
    {
        var button = Ui.Button($"用于 {target.Title}", (_, __) =>
        {
            if (_lastResultFields.Count > 0) _sendTo?.Invoke(target, _lastResultFields);
        });
        button.FontSize = 12;
        button.MinWidth = 0;
        button.Padding = new Thickness(12, 6, 12, 6);
        AutomationProperties.SetName(button, $"把结果用于 {target.Title}");
        return button;
    }

    private async void OnRunClick(object sender, RoutedEventArgs e) => await RunAsync();

    public async Task RunAsync()
    {
        if (_busy) return;

        foreach (var field in _fields)
        {
            var problem = field.Validate();
            if (problem is null) continue;
            _status.Severity = InfoBarSeverity.Error;
            _status.Title = "输入有误";
            _status.Message = problem;
            _status.IsOpen = true;
            _results.ShowError(problem);
            return;
        }

        _busy = true;
        _runButton.IsEnabled = false;
        _progress.IsActive = true;
        _progress.Visibility = Visibility.Visible;
        _status.IsOpen = false;

        try
        {
            var args = BuildArgs();
            var seconds = _spec.TimeoutSeconds > 0 ? _spec.TimeoutSeconds : 60;
            var element = await _engine.CallRawAsync(_spec.Method, TimeSpan.FromSeconds(seconds), args);

            _lastPrimary = ExtractPrimary(element, out var fields);
            _lastResultFields.Clear();
            foreach (var kv in fields) _lastResultFields[kv.Key] = kv.Value;
            _results.Show(element);

            _status.Severity = InfoBarSeverity.Success;
            _status.Title = "执行成功";
            _status.Message = $"{_spec.Title}（{_spec.Method}）";
            _status.IsOpen = true;
        }
        catch (Exception ex)
        {
            _lastPrimary = "";
            _lastResultFields.Clear();
            _results.ShowError(ErrorText.Friendly(ex.Message));
            _status.Severity = InfoBarSeverity.Error;
            _status.Title = "执行失败";
            _status.Message = ErrorText.Friendly(ex.Message);
            _status.IsOpen = true;
        }
        finally
        {
            _busy = false;
            _runButton.IsEnabled = true;
            _progress.IsActive = false;
            _progress.Visibility = Visibility.Collapsed;
        }
    }

    /// <summary>取结果中最适合继续使用的主值（等宽文本，不含 JSON 包装）。</summary>
    private static string ExtractPrimary(JsonElement element, out Dictionary<string, string> allFields)
    {
        allFields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (element.ValueKind != JsonValueKind.Object) return element.GetRawText();
        foreach (var p in element.EnumerateObject())
        {
            if (p.Name is "success" or "error" or "extra") continue;
            if (p.Value.ValueKind == JsonValueKind.String)
            {
                var text = p.Value.GetString() ?? "";
                if (text.Length > 0) allFields[p.Name] = text;
            }
        }
        string[] preferred =
        {
            "privateKey", "publicKey", "data", "key", "sharedSecret", "ciphertext", "cipher",
            "csr", "cert", "signature", "block", "out", "response",
        };
        foreach (var name in preferred)
            if (allFields.TryGetValue(name, out var text) && text.Length > 0) return text;
        return "";
    }

    /// <summary>供 Ctrl+Shift+C 复制当前结果主值。</summary>
    public void CopyLastResult() => Ui.CopyToClipboard(_lastPrimary);

    private async void OnSaveResult(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_lastPrimary)) return;
        var path = await FileDialogs.PickSaveAsync("保存结果", $"{_spec.Method}-result", ".txt");
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            await File.WriteAllTextAsync(path, _lastPrimary);
            _status.Severity = InfoBarSeverity.Success;
            _status.Title = "已保存";
            _status.Message = path;
            _status.IsOpen = true;
        }
        catch (Exception ex)
        {
            _status.Severity = InfoBarSeverity.Error;
            _status.Title = "保存失败";
            _status.Message = ErrorText.Friendly(ex.Message);
            _status.IsOpen = true;
        }
    }

    private object?[] BuildArgs()
    {
        if (_spec.Mode == ArgMode.None) return Array.Empty<object?>();
        if (_spec.Mode == ArgMode.Positional) return _fields.Select(f => f.GetValue()).ToArray();

        var request = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var field in _fields)
            request[field.Spec.Name] = field.GetValue();
        return new object?[] { request };
    }

    /// <summary>由 ToolGroupPage 在跳转后把结果填入目标工具的合适字段。</summary>
    public void ApplyResult(IReadOnlyDictionary<string, string> fields)
    {
        foreach (var field in _fields)
        {
            foreach (var alias in Aliases(field.Spec.Name))
            {
                if (fields.TryGetValue(alias, out var value) && value.Length > 0)
                {
                    field.SetValue(value);
                    break;
                }
            }
        }
    }

    private static string[] Aliases(string targetField)
    {
        if (targetField.Equals("publicKey", StringComparison.OrdinalIgnoreCase))
            return new[] { "publicKey", "pubHex", "pub", "masterPublicKey" };
        if (targetField.Equals("privateKey", StringComparison.OrdinalIgnoreCase))
            return new[] { "privateKey", "privHex", "priv", "masterPrivateKey" };
        if (targetField.Equals("masterPublicKey", StringComparison.OrdinalIgnoreCase))
            return new[] { "masterPublicKey", "publicKey" };
        if (targetField.Equals("masterPriv", StringComparison.OrdinalIgnoreCase))
            return new[] { "masterPrivateKey", "privateKey" };
        if (targetField.Equals("ciphertext", StringComparison.OrdinalIgnoreCase))
            return new[] { "ciphertext", "cipher", "data" };
        if (targetField.Equals("key", StringComparison.OrdinalIgnoreCase))
            return new[] { "sharedSecret", "key", "keyPem" };
        return new[] { targetField };
    }

    private void Reset()
    {
        foreach (var field in _fields) field.Reset();
        _results.Clear();
        _status.IsOpen = false;
        _lastPrimary = "";
        _lastResultFields.Clear();
    }
}
