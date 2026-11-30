using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using CryptoKit.Catalog;
using CryptoKit.Services;

namespace CryptoKit.Controls;

/// <summary>
/// 一个引擎方法对应的通用工具面板：参数表单 + 执行 + 统一结果区。
/// 简单单步方法全部复用它，只有多步骤流程才需要单独页面。
/// </summary>
public sealed class ToolView : StackPanel
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    private readonly ToolSpec _spec;
    private readonly EngineClient _engine;
    private readonly Action<ToolSpec, string>? _sendTo;
    private readonly List<FormField> _fields = new();

    private readonly Button _runButton;
    private readonly ProgressRing _progress;
    private readonly InfoBar _status;
    private readonly ResultPanel _results;

    private string _lastResultJson = "";
    private bool _busy;

    public ToolSpec Spec => _spec;

    public ToolView(ToolSpec spec, EngineClient engine, Action<ToolSpec, string>? sendTo = null)
    {
        _spec = spec;
        _engine = engine;
        _sendTo = sendTo;
        Spacing = 10;

        _runButton = Ui.Button("执行", OnRunClick, accent: true);
        AutomationProperties.SetName(_runButton, $"执行 {_spec.Title}");
        _progress = new ProgressRing
        {
            IsActive = false,
            Visibility = Visibility.Collapsed,
            Width = 20,
            Height = 20,
            VerticalAlignment = VerticalAlignment.Center,
        };

        _status = new InfoBar
        {
            IsOpen = false,
            IsClosable = true,
            Severity = InfoBarSeverity.Informational,
        };

        _results = new ResultPanel();

        Children.Add(BuildFormCard());
        Children.Add(_status);
        Children.Add(BuildResultCard());

        var accelerator = new KeyboardAccelerator
        {
            Key = Windows.System.VirtualKey.Enter,
            Modifiers = Windows.System.VirtualKeyModifiers.Control,
        };
        accelerator.Invoked += async (_, e) =>
        {
            e.Handled = true;
            await RunAsync();
        };
        KeyboardAccelerators.Add(accelerator);
    }

    private FrameworkElement BuildFormCard()
    {
        var form = Ui.Stack(10);

        var head = new StackPanel { Spacing = 4 };
        head.Children.Add(Ui.Title(_spec.Title, 15));
        head.Children.Add(new TextBlock
        {
            Text = _spec.Method,
            FontFamily = Ui.Mono,
            FontSize = 11,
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
            foreach (var fieldSpec in _spec.Fields)
            {
                var field = new FormField(fieldSpec);
                _fields.Add(field);
                form.Children.Add(field.Build());
            }
        }

        var clear = Ui.Button("清空", (_, __) => Reset());
        form.Children.Add(Ui.ButtonRow(_runButton, clear, _progress));

        return Ui.Card(form);
    }

    private FrameworkElement BuildResultCard()
    {
        var body = Ui.Stack(8);

        var save = Ui.Button("保存 JSON", OnSaveResult);
        save.FontSize = 12;
        save.MinWidth = 0;
        save.Padding = new Thickness(10, 4, 10, 4);
        AutomationProperties.SetName(save, $"保存 {_spec.Title} 的结果为 JSON 文件");

        var actions = Ui.ButtonRow(Ui.CopyButton(() => _lastResultJson, "复制 JSON"), save, BuildSendButton());
        var header = Ui.Row(
            new TextBlock { Text = "结果", FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
            actions);

        body.Children.Add(header);
        body.Children.Add(_results);

        return Ui.Card(body);
    }

    private async void OnRunClick(object sender, RoutedEventArgs e) => await RunAsync();

    public async Task RunAsync()
    {
        if (_busy) return;

        // 本地先做格式校验，避免用户看到引擎返回的英文底层错误。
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

            _lastResultJson = JsonSerializer.Serialize(element, Indented);
            _results.Show(element);

            _status.Severity = InfoBarSeverity.Success;
            _status.Title = "执行成功";
            _status.Message = $"{_spec.Title}（{_spec.Method}）";
            _status.IsOpen = true;
        }
        catch (Exception ex)
        {
            _lastResultJson = "";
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

    /// <summary>把结果主值填入另一个工具的第一个参数（密钥生成 → 加解密/签名等）。</summary>
    private FrameworkElement BuildSendButton()
    {
        var button = new DropDownButton
        {
            Content = "发送到…",
            FontSize = 12,
            Padding = new Thickness(10, 4, 10, 4),
            MinWidth = 0,
            IsEnabled = _sendTo is not null,
        };
        AutomationProperties.SetName(button, $"把 {_spec.Title} 的结果发送到其他工具");

        var menu = new MenuFlyout();
        var targets = ToolCatalog.ByGroup(_spec.Group)
            .Where(t => t.Method != _spec.Method)
            .Take(24)
            .ToList();
        foreach (var method in new[] { "StringToHex", "Base64Encode", "Hash" })
        {
            var extra = ToolCatalog.Find(method);
            if (extra is not null && !targets.Any(t => t.Method == extra.Method))
                targets.Add(extra);
        }

        foreach (var target in targets)
        {
            var item = new MenuFlyoutItem { Text = target.Title };
            item.Click += (_, __) =>
            {
                var payload = ExtractPrimaryResult();
                if (payload.Length > 0)
                    _sendTo?.Invoke(target, payload);
            };
            menu.Items.Add(item);
        }
        button.Flyout = menu;
        return button;
    }

    /// <summary>从结果 JSON 中挑出最适合继续使用的主值。</summary>
    private string ExtractPrimaryResult()
    {
        if (string.IsNullOrEmpty(_lastResultJson)) return "";
        try
        {
            using var doc = JsonDocument.Parse(_lastResultJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return _lastResultJson;

            string[] preferred =
            {
                "data", "privateKey", "publicKey", "key", "csr", "cert", "sharedSecret",
                "signature", "ciphertext", "cipher", "block", "out", "response",
            };
            foreach (var name in preferred)
            {
                if (root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String)
                {
                    var text = value.GetString() ?? "";
                    if (text.Length > 0) return text;
                }
            }
        }
        catch { /* 解析失败时回退为原始 JSON */ }
        return _lastResultJson;
    }

    /// <summary>由 ToolGroupPage 在跳转后把主值填入目标工具首个参数。</summary>
    public void SetFirstField(string value)
    {
        if (_fields.Count == 0) return;
        _fields[0].SetValue(value);
    }

    /// <summary>供 Ctrl+Shift+C 复制当前结果（JSON）。</summary>
    public void CopyLastResult() => Ui.CopyToClipboard(_lastResultJson);

    private async void OnSaveResult(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_lastResultJson)) return;
        var path = await FileDialogs.PickSaveAsync("保存结果", $"{_spec.Method}-result", ".json");
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            await File.WriteAllTextAsync(path, _lastResultJson);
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
        if (_spec.Mode == ArgMode.None)
            return Array.Empty<object?>();

        if (_spec.Mode == ArgMode.Positional)
            return _fields.Select(f => f.GetValue()).ToArray();

        var request = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var field in _fields)
            request[field.Spec.Name] = field.GetValue();

        return new object?[] { request };
    }

    private void Reset()
    {
        foreach (var field in _fields) field.Reset();
        _results.Clear();
        _status.IsOpen = false;
        _lastResultJson = "";
    }
}
