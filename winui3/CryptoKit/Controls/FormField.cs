using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Services;

namespace CryptoKit.Controls;

/// <summary>
/// 根据 <see cref="FieldSpec"/> 生成一个参数输入控件，并负责取值/重置。
/// Hex 字段支持「文本输入 ⇄ Hex 输入」切换，避免用户手工转换。
/// </summary>
public sealed class FormField
{
    public FieldSpec Spec { get; }

    private TextBox? _text;
    private ComboBox? _combo;
    private CheckBox? _check;
    private ToggleSwitch? _textMode;
    private TextBlock? _meta;
    private FrameworkElement? _view;
    private bool _syncing;

    public FormField(FieldSpec spec) => Spec = spec;

    public FrameworkElement Build()
    {
        if (_view is not null) return _view;

        if (Spec.Kind == FieldKind.Bool)
        {
            _check = new CheckBox
            {
                Content = Spec.Label,
                IsChecked = Spec.Default == "true",
            };
            var sp = Ui.Stack(4);
            sp.Children.Add(_check);
            if (!string.IsNullOrEmpty(Spec.Hint)) sp.Children.Add(Ui.Hint(Spec.Hint));
            return _view = sp;
        }

        var panel = Ui.Stack(6);

        // 标签 + 实时字节数（借鉴 Cryptomanager 的输入长度提示）
        var labelRow = new Grid { ColumnSpacing = 8 };
        labelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        labelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        labelRow.Children.Add(new TextBlock
        {
            Text = Spec.Label,
            FontSize = 13,
            Opacity = 0.75,
            VerticalAlignment = VerticalAlignment.Center,
        });
        var lengthBadge = new TextBlock
        {
            Text = "",
            FontSize = 11,
            FontFamily = Ui.Mono,
            Opacity = 0.55,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Grid.SetColumn(lengthBadge, 1);
        labelRow.Children.Add(lengthBadge);
        panel.Children.Add(labelRow);

        var input = CreateInput();
        panel.Children.Add(input);

        if (_text is not null)
        {
            void UpdateLength()
            {
                var raw = _text.Text ?? "";
                var bytes = Spec.Kind == FieldKind.Hex && HexUtil.TryParse(raw, out var parsed)
                    ? parsed.Length
                    : System.Text.Encoding.UTF8.GetByteCount(raw);
                lengthBadge.Text = bytes == 0 ? "" : $"{bytes} B";
            }
            _text.TextChanged += (_, __) => UpdateLength();
            UpdateLength();
        }

        if (!string.IsNullOrEmpty(Spec.Hint))
            panel.Children.Add(Ui.Hint(Spec.Hint));
        return _view = panel;
    }

    private FrameworkElement CreateInput()
    {
        switch (Spec.Kind)
        {
            case FieldKind.Int:
                _text = Ui.Box(Spec.Default);
                return _text;

            case FieldKind.Combo:
                _combo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
                foreach (var option in Spec.Options) _combo.Items.Add(option);
                var index = Array.IndexOf(Spec.Options, Spec.Default);
                _combo.SelectedIndex = index >= 0 ? index : (Spec.Options.Length > 0 ? 0 : -1);
                return _combo;

            case FieldKind.Hex:
                return CreateHexInput();

            case FieldKind.File:
            case FieldKind.SaveFile:
                return CreateFileInput();

            case FieldKind.StringList:
                _text = Ui.Box(Spec.Default, multiline: true, rows: 2);
                _text.PlaceholderText = "每行一个，或用逗号分隔";
                return _text;

            case FieldKind.Multiline:
                // 密钥类字段常用多行输入框（标签里带 Hex）；取值时会智能归一化换行。
                _text = Ui.Box(Spec.Default, multiline: true, rows: Spec.Rows, mono: true);
                return _text;

            default:
                _text = Ui.Box(Spec.Default);
                return _text;
        }
    }

    private FrameworkElement CreateHexInput()
    {
        var sp = Ui.Stack(6);

        _textMode = new ToggleSwitch
        {
            IsOn = Spec.TextDefault,
            OnContent = "文本输入",
            OffContent = "Hex 输入",
            MinWidth = 0,
        };
        _textMode.Toggled += OnTextModeToggled;
        sp.Children.Add(_textMode);

        _text = Ui.Box(Spec.Default, multiline: true, rows: Spec.Rows, mono: true);
        _text.TextChanged += (_, __) =>
        {
            if (!_syncing) UpdateMeta();
        };
        sp.Children.Add(_text);

        _meta = new TextBlock { FontSize = 11, Opacity = 0.5, TextWrapping = TextWrapping.Wrap };
        sp.Children.Add(_meta);
        UpdateMeta();

        return sp;
    }

    private void OnTextModeToggled(object sender, RoutedEventArgs e)
    {
        if (_syncing || _text is null || _textMode is null) return;

        _syncing = true;
        try
        {
            if (_textMode.IsOn)
            {
                // Hex → 文本
                if (HexUtil.TryToText(_text.Text, out var text))
                    _text.Text = text;
            }
            else
            {
                // 文本 → Hex
                _text.Text = HexUtil.FromText(_text.Text);
            }
        }
        finally
        {
            _syncing = false;
        }

        UpdateMeta();
    }

    private FrameworkElement CreateFileInput()
    {
        var grid = new Grid { ColumnSpacing = 8 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _text = Ui.Box(Spec.Default);
        _text.PlaceholderText = Spec.Kind == FieldKind.SaveFile ? "选择保存位置…" : "选择文件…";
        grid.Children.Add(_text);

        var button = new Button { Content = "浏览…" };
        button.Click += async (_, __) =>
        {
            var path = Spec.Kind == FieldKind.SaveFile
                ? await FileDialogs.PickSaveAsync(Spec.Label, "output", ".bin")
                : await FileDialogs.PickOpenAsync(Spec.Label);
            if (!string.IsNullOrEmpty(path))
                _text!.Text = path;
        };
        Grid.SetColumn(button, 1);
        grid.Children.Add(button);

        return grid;
    }

    private void UpdateMeta()
    {
        if (_meta is null || _text is null) return;

        if (_textMode?.IsOn == true)
        {
            _meta.Text = $"{Encoding.UTF8.GetByteCount(_text.Text)} 字节（UTF-8 文本）";
            return;
        }

        if (HexUtil.TryParse(_text.Text, out var bytes))
            _meta.Text = $"{bytes.Length} 字节 Hex";
        else
            _meta.Text = "Hex 格式无效：长度需为偶数且只含 0-9 / A-F";
    }

    /// <summary>按引擎字段类型返回 object：int / bool / string / string[]。</summary>
    public object? GetValue()
    {
        switch (Spec.Kind)
        {
            case FieldKind.Bool:
                return _check?.IsChecked == true;

            case FieldKind.Int:
                return int.TryParse((_text?.Text ?? "").Trim(), out var i) ? i : 0;

            case FieldKind.Combo:
                var selected = _combo?.SelectedItem?.ToString() ?? Spec.Default;
                return Spec.Numeric
                    ? (int.TryParse(selected, out var n) ? n : 0)
                    : selected;

            case FieldKind.StringList:
                return SplitList(_text?.Text ?? "");

            case FieldKind.Multiline:
                var raw = _text?.Text ?? "";
                return LooksLikeHex(raw) ? HexUtil.Normalize(raw) : raw;

            case FieldKind.Hex:
                return _textMode?.IsOn == true
                    ? HexUtil.FromText(_text?.Text ?? "")
                    : HexUtil.Normalize(_text?.Text ?? "");

            default:
                return _text?.Text ?? "";
        }
    }

    /// <summary>填入外部传入的值。Hex 字段会按当前模式智能转换，避免二次编码。</summary>
    public void SetValue(string value)
    {
        if (_text is null) return;
        _syncing = true;
        try
        {
            if (_textMode?.IsOn == true &&
                HexUtil.TryParse(value, out var bytes) && bytes.Length > 0)
            {
                var text = Encoding.UTF8.GetString(bytes);
                if (text.All(ch => !char.IsControl(ch) || ch is '\r' or '\n' or '\t'))
                {
                    _text.Text = text;
                }
                else
                {
                    // 二进制内容不适合文本模式：切回 Hex 并原样填入
                    _textMode.IsOn = false;
                    _text.Text = HexUtil.Normalize(value);
                }
            }
            else
            {
                _text.Text = value;
            }
        }
        finally { _syncing = false; }
        UpdateMeta();
    }

    public void Reset()
    {
        if (_check is not null) _check.IsChecked = Spec.Default == "true";
        if (_combo is not null)
        {
            var index = Array.IndexOf(Spec.Options, Spec.Default);
            _combo.SelectedIndex = index >= 0 ? index : (Spec.Options.Length > 0 ? 0 : -1);
        }
        if (_text is not null)
        {
            _text.Text = Spec.Default;
            UpdateMeta();
        }
    }

    /// <summary>执行前校验：Hex 字段非法时直接给中文提示，不送进引擎。</summary>
    public string? Validate()
    {
        if (Spec.Kind == FieldKind.Hex && _textMode?.IsOn != true)
        {
            var raw = (_text?.Text ?? "").Trim();
            if (raw.Length > 0 && !HexUtil.TryParse(raw, out _))
                return $"「{Spec.Label}」不是有效的 Hex：请只输入 0-9 / A-F，且字符数为偶数。";
        }
        return null;
    }

    /// <summary>判断多行内容是否是粘贴进来的 Hex（PEM 等含 ----- 的内容不算）。</summary>
    private static bool LooksLikeHex(string text)
    {
        var s = text.Trim();
        if (s.Length == 0 || s.Contains("-----", StringComparison.Ordinal)) return false;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        var hasHex = false;
        foreach (var ch in s)
        {
            if (Uri.IsHexDigit(ch)) { hasHex = true; continue; }
            if (char.IsWhiteSpace(ch) || ch is ':' or '-' or '_') continue;
            return false;
        }
        return hasHex;
    }

    private static string[] SplitList(string text)
        => text.Split(new[] { ',', ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries)
               .Select(s => s.Trim())
               .Where(s => s.Length > 0)
               .ToArray();
}
