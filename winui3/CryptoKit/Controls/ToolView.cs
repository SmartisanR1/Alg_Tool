using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using CryptoKit.Catalog;
using CryptoKit.Services;

namespace CryptoKit.Controls;

/// <summary>
/// 一个引擎方法的工具面板。视觉参照 Windows 11 设置 / PowerToys：
/// 页面标题 → 分组的设置行（左标签右控件）→ 执行按钮 → 结果卡片。
///
/// 短控件（文本/数字/下拉/开关）用「左标签右控件」，长控件（Hex/多行/文件）
/// 用「标签在上、编辑器占满」。字段支持条件显隐：报文以 plain 方式发送时，
/// 证书参数整组折叠——只改 Visibility，不重建视觉树（重建会让控件换父级）。
/// </summary>
public sealed class ToolView : Grid
{
    /// <summary>一组字段（同一 Section），标题与行容器一起显隐。</summary>
    private sealed class FieldGroup
    {
        public string Title = "";
        public TextBlock? Header;
        public StackPanel Rows = new() { Spacing = 4 };
        public List<(FieldSpec Spec, FrameworkElement Row)> Items = new();
    }

    private readonly ToolSpec _spec;
    private readonly ToolSpec? _pairedSpec;
    private bool _pairedOperation;
    private readonly EngineClient _engine;
    private readonly Action<ToolSpec, IReadOnlyDictionary<string, string>>? _sendTo;
    private readonly List<FormField> _fields = new();
    private readonly List<FieldGroup> _groups = new();
    private readonly StackPanel _fieldsHost = new() { Spacing = 8 };

    private readonly Button _runButton;
    private Grid? _compactFieldsGrid;
    private readonly ProgressRing _progress;
    private readonly InfoBar _status;
    private readonly ResultPanel _results;
    private readonly StackPanel _hashHistoryRows = new() { Spacing = 8 };
    private readonly Queue<(string Algorithm, DateTime Time, string Digest)> _hashHistory = new();

    private string _lastPrimary = "";
    private readonly Dictionary<string, string> _lastResultFields = new(StringComparer.OrdinalIgnoreCase);
    private bool _busy;
    private bool UseCompactSymmetricLayout => _spec.Group is "symmetric" or "finance"
        || _spec.Method.StartsWith("SM4", StringComparison.OrdinalIgnoreCase)
        || _spec.Method.StartsWith("ZUC", StringComparison.OrdinalIgnoreCase);

    public ToolSpec Spec => _spec;

    public void SelectPairedOperation(string method)
    {
        if (_pairedSpec is not null)
            _pairedOperation = _pairedSpec.Method.Equals(method, StringComparison.OrdinalIgnoreCase);
    }

    public ToolView(ToolSpec spec, EngineClient engine, Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo = null, ToolSpec? pairedSpec = null)
    {
        _spec = spec;
        _pairedSpec = pairedSpec;
        _engine = engine;
        _sendTo = sendTo;

        HorizontalAlignment = HorizontalAlignment.Stretch;
        SizeChanged += OnSizeChanged;

        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        foreach (var fieldSpec in _spec.Fields)
            _fields.Add(new FormField(fieldSpec));

        _runButton = Ui.Button("执行", OnRunClick, accent: true);
        _runButton.MinWidth = 96;
        _runButton.Padding = new Thickness(16, 6, 16, 6);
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

        var header = BuildHeader();
        Children.Add(header);
        var workspace = BuildWorkspace();
        Grid.SetRow(workspace, 1);
        Children.Add(workspace);

        // 依赖字段变化时只更新显隐，不动视觉树
        foreach (var field in _fields.Where(f => IsController(f.Spec.Name)))
            field.ValueChanged += UpdateFieldVisibility;
        UpdateFieldVisibility();

        var accelerator = new KeyboardAccelerator
        {
            Key = Windows.System.VirtualKey.Enter,
            Modifiers = Windows.System.VirtualKeyModifiers.Control,
        };
        accelerator.Invoked += async (_, e) => { e.Handled = true; await RunAsync(); };
        KeyboardAccelerators.Add(accelerator);
    }

    private void UpdateCompactFieldLayout(double width)
    {
        if (_compactFieldsGrid is null) return;
        var visible = _fields.Where(f => f.Spec.Compact && IsVisible(f.Spec)).ToArray();
        foreach (var child in _compactFieldsGrid.Children)
            child.Visibility = Visibility.Collapsed;
        var columns = UseCompactSymmetricLayout && width >= 380 ? 2 : 1;
        while (_compactFieldsGrid.ColumnDefinitions.Count < columns)
            _compactFieldsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        while (_compactFieldsGrid.ColumnDefinitions.Count > columns)
            _compactFieldsGrid.ColumnDefinitions.RemoveAt(_compactFieldsGrid.ColumnDefinitions.Count - 1);
        for (var i = 0; i < visible.Length; i++)
        {
            var row = (FrameworkElement)_compactFieldsGrid.Children[_fields.Where(f => f.Spec.Compact).ToList().IndexOf(visible[i])];
            row.Visibility = Visibility.Visible;
            Grid.SetColumn(row, i % columns);
            Grid.SetRow(row, i / columns);
        }
        _compactFieldsGrid.RowDefinitions.Clear();
        for (var i = 0; i < (visible.Length + columns - 1) / columns; i++)
            _compactFieldsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
    }

    /// <summary>Use compact single column on narrow windows and a balanced input/result split on wide windows.</summary>
    private FrameworkElement BuildWorkspace()
    {
        var complexity = _spec.Group == "network" || _spec.Group == "cert" || _spec.Group == "pqc"
            ? WorkspaceComplexity.Expanded
            : _fields.Count(f => f.Spec.Kind is FieldKind.Hex or FieldKind.Multiline or FieldKind.File or FieldKind.SaveFile) >= 2
                ? WorkspaceComplexity.Standard : WorkspaceComplexity.Compact;
        var grid = new Grid { ColumnSpacing = 20, RowSpacing = 16, Tag = complexity };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var input = new StackPanel { Spacing = 8 };
        input.Children.Add(BuildForm());
        input.Children.Add(_status);
        var inputScroll = new ScrollViewer
        {
            Content = input,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalAlignment = VerticalAlignment.Stretch,
        };
        grid.Children.Add(inputScroll);
        var result = BuildResultCard();
        result.VerticalAlignment = VerticalAlignment.Stretch;
        Grid.SetColumn(result, 1);
        grid.Children.Add(result);
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        return grid;
    }

    private enum WorkspaceComplexity { Compact, Standard, Expanded }

    private void OnSizeChanged(object sender, SizeChangedEventArgs e)
    {
        UpdateCompactFieldLayout(e.NewSize.Width * 0.5);
        if (Children.Count < 2 || Children[1] is not Grid grid || grid.Tag is not WorkspaceComplexity complexity || grid.Children.Count < 2 || grid.Children[1] is not FrameworkElement result) return;
        var required = complexity switch
        {
            WorkspaceComplexity.Compact => 680,
            WorkspaceComplexity.Standard => 820,
            _ => 1020,
        };
        if (UseCompactSymmetricLayout && complexity == WorkspaceComplexity.Standard)
            required = 760;
        var wide = e.NewSize.Width >= required;
        if (wide)
        {
            grid.ColumnDefinitions[0].Width = new GridLength(1, GridUnitType.Star);
            grid.ColumnDefinitions[1].Width = new GridLength(1, GridUnitType.Star);
            grid.RowDefinitions.Clear();
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            Grid.SetColumn(result, 1);
            Grid.SetRow(result, 0);
            grid.ColumnSpacing = complexity == WorkspaceComplexity.Compact ? 12 : 16;
        }
        else
        {
            grid.ColumnDefinitions[0].Width = new GridLength(1, GridUnitType.Star);
            grid.ColumnDefinitions[1].Width = new GridLength(0);
            grid.RowDefinitions.Clear();
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.2, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            Grid.SetColumn(result, 0);
            Grid.SetRow(result, 1);
            grid.ColumnSpacing = 0;
            grid.RowSpacing = 20;
        }
    }

    // ── 页头 ──────────────────────────────────────────────────────────

    private FrameworkElement BuildHeader()
    {
        var head = new StackPanel { Spacing = 6 };
        head.Children.Add(Ui.PageHeader(
            _spec.Title,
            _spec.Description,
            ToolCatalog.Group(_spec.Group).Glyph,
            Ui.Chip(_spec.Method)));

        if (!string.IsNullOrWhiteSpace(_spec.Note))
        {
            head.Children.Add(new InfoBar
            {
                Severity = InfoBarSeverity.Warning,
                IsOpen = true,
                IsClosable = false,
                Title = "注意",
                Message = _spec.Note,
                Margin = new Thickness(50, 6, 0, 0),
            });
        }

        return head;
    }

    // ── 参数区 ────────────────────────────────────────────────────────

    private FrameworkElement BuildForm()
    {
        var body = new StackPanel { Spacing = 8 };

        if (_fields.Count == 0)
        {
            body.Children.Add(Ui.Subtitle("此方法不需要参数，直接点击「执行」。"));
        }
        else
        {
            var compactFields = _fields.Where(f => f.Spec.Compact).ToArray();
            if (compactFields.Length > 0)
            {
                var compactGrid = new Grid
                {
                    ColumnSpacing = UseCompactSymmetricLayout ? 8 : 12,
                    RowSpacing = UseCompactSymmetricLayout ? 4 : 10,
                };
                for (var i = 0; i < compactFields.Length; i++)
                {
                    var row = BuildRow(compactFields[i]);
                    compactGrid.Children.Add(row);
                }
                _compactFieldsGrid = compactGrid;
                UpdateCompactFieldLayout(500);
                body.Children.Add(compactGrid);
            }

            var sectionGroups = _fields.Where(f => !f.Spec.Compact).GroupBy(f => f.Spec.Section);
            foreach (var group in sectionGroups)
            {
                var remaining = group.ToArray();
                var block = new FieldGroup { Title = group.Key };
                if (!string.IsNullOrEmpty(group.Key))
                {
                    block.Header = Ui.SectionHeader(group.Key);
                    _fieldsHost.Children.Add(block.Header);
                }

                foreach (var field in remaining)
                {
                    var row = BuildRow(field);
                    block.Items.Add((field.Spec, row));
                    block.Rows.Children.Add(row);
                }

                _fieldsHost.Children.Add(block.Rows);
                _groups.Add(block);
            }

            body.Children.Add(_fieldsHost);
        }

        body.Children.Add(BuildActions());
        return Ui.Card(body, 12);
    }

    private FrameworkElement BuildActions()
    {
        var left = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        if (_pairedSpec is not null)
        {
            var pairedButton = Ui.Button("解密", async (_, __) => { _pairedOperation = true; await RunAsync(); });
            var encryptButton = Ui.Button("加密", async (_, __) => { _pairedOperation = false; await RunAsync(); }, accent: true);
            encryptButton.MinWidth = pairedButton.MinWidth = 96;
            left.Children.Add(encryptButton);
            left.Children.Add(pairedButton);
        }
        else
        {
        left.Children.Add(_runButton);
        }
        left.Children.Add(Ui.LinkButton("清空", (_, __) => Reset()));
        left.Children.Add(_progress);

        var hint = Ui.Hint("Ctrl + Enter 执行 · Ctrl + Shift + C 复制结果");
        hint.VerticalAlignment = VerticalAlignment.Center;
        hint.TextWrapping = TextWrapping.NoWrap;

        var grid = new Grid { ColumnSpacing = 12, Margin = new Thickness(0, 4, 0, 0) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(left);
        Grid.SetColumn(hint, 1);
        grid.Children.Add(hint);
        return grid;
    }

    private bool IsController(string fieldName)
        => _spec.Fields.Any(f => f.ShowWhenField.Length > 0 && f.ShowWhenField == fieldName);

    private bool IsVisible(FieldSpec spec)
    {
        if (spec.ShowWhenField.Length == 0) return true;

        var controller = _fields.FirstOrDefault(f => f.Spec.Name == spec.ShowWhenField);
        if (controller is null) return true;

        var current = controller.ValueText;
        return spec.ShowWhenValues.Any(v => string.Equals(v, current, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>按依赖字段的当前值折叠/展开设置行与分组标题。</summary>
    private void UpdateFieldVisibility()
    {
        foreach (var group in _groups)
        {
            var anyVisible = false;
            foreach (var (spec, row) in group.Items)
            {
                var visible = IsVisible(spec);
                row.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
                anyVisible |= visible;
            }

            if (group.Header is not null)
                group.Header.Visibility = anyVisible ? Visibility.Visible : Visibility.Collapsed;
            group.Rows.Visibility = anyVisible ? Visibility.Visible : Visibility.Collapsed;
        }
        var compactWidth = _compactFieldsGrid?.ActualWidth ?? 0;
        UpdateCompactFieldLayout(compactWidth > 0 ? compactWidth : UseCompactSymmetricLayout ? 500 : 1000);
    }

    private FrameworkElement BuildRow(FormField field)
    {
        var spec = field.Spec;
        var label = spec.HexOnly && spec.Name.Equals("data", StringComparison.OrdinalIgnoreCase)
            ? "数据（Hex）" : spec.Label;
        var control = field.Build();
        if (spec.Compact)
        {
            control.MinWidth = 0;
            control.HorizontalAlignment = HorizontalAlignment.Stretch;
            return new Border
            {
                Child = new StackPanel
                {
                    Spacing = 4,
                    Children =
                    {
                        new TextBlock { Text = label, FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis },
                        control,
                    },
                },
                Padding = UseCompactSymmetricLayout ? new Thickness(4, 2, 4, 2) : new Thickness(8, 7, 8, 7),
            };
        }
        var wide = spec.Kind is FieldKind.Multiline or FieldKind.Hex
            or FieldKind.File or FieldKind.SaveFile or FieldKind.StringList;

        if (wide)
        {
            var stack = new StackPanel { Spacing = 6 };
            stack.Children.Add(new TextBlock
            {
                Text = label,
                FontSize = 14,
                TextWrapping = TextWrapping.Wrap,
            });
            if (!string.IsNullOrEmpty(spec.Hint))
                stack.Children.Add(Ui.Hint(spec.Hint));
            stack.Children.Add(control);
            return new Border { Child = stack, Padding = UseCompactSymmetricLayout ? new Thickness(8, 5, 8, 5) : new Thickness(12, 10, 12, 10) };
        }

        var text = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 14,
            TextWrapping = TextWrapping.Wrap,
        });
        if (!string.IsNullOrEmpty(spec.Hint))
            text.Children.Add(Ui.Hint(spec.Hint));

        // 短控件右对齐定宽，形成「标签左 / 控件右」的设置行节奏
        switch (spec.Kind)
        {
            case FieldKind.Combo:
                control.Width = 200;
                break;
            case FieldKind.Int:
                control.Width = 110;
                break;
            case FieldKind.Text:
                control.Width = 260;
                break;
        }
        control.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

        var grid = new Grid { ColumnSpacing = 16 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(text);
        control.SetValue(Grid.ColumnProperty, 1);
        grid.Children.Add(control);

        return new Border { Child = grid, Padding = UseCompactSymmetricLayout ? new Thickness(8, 5, 8, 5) : new Thickness(12, 10, 12, 10) };
    }

    // ── 结果区 ────────────────────────────────────────────────────────

    private FrameworkElement BuildResultCard()
    {
        var header = Ui.Row(
            Ui.Styled(new TextBlock { Text = "结果" }, "CkCardTitle"),
            Ui.ButtonRow(
                Ui.CopyButton(() => _lastPrimary, "复制结果"),
                Ui.LinkButton("保存…", OnSaveResult)));

        if (_spec.Method.Equals("Hash", StringComparison.OrdinalIgnoreCase))
        {
            var hashBody = new Grid { RowSpacing = 12 };
            hashBody.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            hashBody.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            hashBody.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            hashBody.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            hashBody.Children.Add(header);
            Grid.SetRow(_results, 1);
            hashBody.Children.Add(_results);
            var historyHeader = Ui.SectionHeader("最近计算");
            Grid.SetRow(historyHeader, 2);
            hashBody.Children.Add(historyHeader);
            var historyScroll = new ScrollViewer
            {
                Content = _hashHistoryRows,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            };
            Grid.SetRow(historyScroll, 3);
            hashBody.Children.Add(historyScroll);
            _hashHistoryRows.Children.Add(Ui.Hint("执行摘要计算后，这里会保留最近 10 条结果。"));
            return Ui.Card(hashBody, 14);
        }

        var resultBody = new StackPanel { Spacing = 14 };
        resultBody.Children.Add(header);
        resultBody.Children.Add(_results);

        var next = ToolFlows.For(_spec.Method);
        if (next.Count > 0 && _sendTo is not null)
        {
            var flow = new StackPanel { Spacing = 8 };
            flow.Children.Add(Ui.Hint("把这份结果直接带入下一步："));
            flow.Children.Add(Ui.ButtonRow(next.Select(BuildNextButton).ToArray()));
            resultBody.Children.Add(flow);
        }

        return Ui.Card(resultBody, 14);
    }

    private Button BuildNextButton(ToolSpec target)
    {
        var button = Ui.Button($"用于 {target.Title}", (_, __) =>
        {
            if (_lastResultFields.Count > 0) _sendTo?.Invoke(target, _lastResultFields);
        });
        button.FontSize = 12;
        button.MinWidth = 0;
        AutomationProperties.SetName(button, $"把结果用于 {target.Title}");
        return button;
    }

    // ── 执行 ──────────────────────────────────────────────────────────

    private async void OnRunClick(object sender, RoutedEventArgs e) => await RunAsync();

    public async Task RunAsync()
    {
        if (_busy) return;

        foreach (var field in _fields.Where(f => IsVisible(f.Spec)))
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
            var method = _pairedOperation ? _pairedSpec?.Method ?? _spec.Method : _spec.Method;
            var element = await _engine.CallRawAsync(method, TimeSpan.FromSeconds(seconds), args);

            _lastPrimary = ExtractPrimary(element, _spec.ResultFields, out var fields);
            _lastResultFields.Clear();
            foreach (var kv in fields) _lastResultFields[kv.Key] = kv.Value;
            _results.Show(element, _spec.ResultFields);
            if (_spec.Method.Equals("Hash", StringComparison.OrdinalIgnoreCase))
                AddHashHistory(_fields.FirstOrDefault(f => f.Spec.Name == "algorithm")?.ValueText ?? "Hash", _lastPrimary);

            // 成功不再插入提示条：结果卡片本身就是反馈，页面高度也不会跳动
            _status.IsOpen = false;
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

    private void AddHashHistory(string algorithm, string digest)
    {
        if (string.IsNullOrWhiteSpace(digest)) return;
        _hashHistory.Enqueue((algorithm, DateTime.Now, digest));
        while (_hashHistory.Count > 10) _hashHistory.Dequeue();

        _hashHistoryRows.Children.Clear();
        foreach (var item in _hashHistory.Reverse())
        {
            var copy = Ui.LinkButton("复制", (_, _) => Ui.CopyToClipboard(item.Digest));
            var row = new Grid { ColumnSpacing = 10 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var content = new StackPanel { Spacing = 4 };
            content.Children.Add(Ui.Hint($"{item.Algorithm} · {item.Time:HH:mm:ss}"));
            var value = new TextBlock
            {
                Text = item.Digest,
                FontFamily = Ui.Mono,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                IsTextSelectionEnabled = true,
                MaxHeight = 56,
            };
            content.Children.Add(value);
            row.Children.Add(content);
            Grid.SetColumn(copy, 1);
            row.Children.Add(copy);
            _hashHistoryRows.Children.Add(Ui.Inset(row, 8));
        }
    }

    /// <summary>取结果中最适合继续使用的主值（等宽文本，不含 JSON 包装）。</summary>
    private static string ExtractPrimary(JsonElement element, string[]? onlyFields, out Dictionary<string, string> allFields)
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
        string[] preferred = onlyFields is { Length: > 0 }
            ? onlyFields
            : new[]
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

    /// <summary>由工作区在“下一步”跳转后把结果填入目标工具的合适字段。</summary>
    public void ApplyResult(IReadOnlyDictionary<string, string> fields)
    {
        foreach (var field in _fields)
        {
            foreach (var alias in Aliases(field.Spec))
            {
                if (fields.TryGetValue(alias, out var value) && value.Length > 0)
                {
                    field.SetValue(value);
                    break;
                }
            }
        }
    }

    private static string[] Aliases(FieldSpec target)
    {
        var name = target.Name;
        // SM2 的加解密字段都叫 key，必须按标签区分公私，否则会把裸私钥
        // 填进公钥框（rawPriv 与 rawPub 同时存在于生成结果中）。
        if (name.Equals("masterPriv", StringComparison.OrdinalIgnoreCase))
            return new[] { "masterPriv", "masterPrivateKey", "privateKey", "rawPriv" };
        var wantsPublic = name.Contains("public", StringComparison.OrdinalIgnoreCase)
            || target.Label.Contains("公钥");
        var wantsPrivate = name.Contains("private", StringComparison.OrdinalIgnoreCase)
            || name.Contains("priv", StringComparison.OrdinalIgnoreCase)
            || target.Label.Contains("私钥");
        if (wantsPublic)
            return name.Equals("key", StringComparison.OrdinalIgnoreCase)
                ? new[] { "rawPub", "pubHex", "publicKey", "masterPublicKey", "key" }
                : new[] { name, "rawPub", "pubHex", "publicKey", "masterPublicKey" };
        if (wantsPrivate)
            return name.Equals("key", StringComparison.OrdinalIgnoreCase)
                ? new[] { "rawPriv", "privHex", "privateKey", "masterPrivateKey", "key" }
                : new[] { name, "rawPriv", "privHex", "privateKey", "masterPrivateKey" };
        if (name.Equals("key", StringComparison.OrdinalIgnoreCase))
            return new[] { "key", "sharedSecret", "keyPem" };
        if (name.Equals("ciphertext", StringComparison.OrdinalIgnoreCase))
            return new[] { "ciphertext", "cipher", "data" };
        return new[] { name };
    }

    private void Reset()
    {
        foreach (var field in _fields) field.Reset();
        _results.Clear();
        _results.ShowEmpty("执行后在这里查看结果");
        _status.IsOpen = false;
        _lastPrimary = "";
        _lastResultFields.Clear();
        UpdateFieldVisibility();
    }
}
