using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Services;

namespace CryptoKit.Controls;

/// <summary>
/// 根据 <see cref="FieldSpec"/> 生成参数输入控件，并负责取值/重置/校验。
///
/// 只产出「控件本身」，标签、说明、卡片外框由 <see cref="ToolView"/> 统一排版；
/// Hex 字段额外带「文本 ⇄ Hex」切换与实时字节数，避免用户手工转换。
/// </summary>
public sealed class FormField
{
    public FieldSpec Spec { get; }

    private TextBox? _text;
    private ComboBox? _combo;
    private ToggleSwitch? _toggle;
    private ToggleSwitch? _textMode;
    private TextBlock? _meta;
    private FrameworkElement? _view;
    private bool _syncing;

    /// <summary>值发生变化（用于驱动「显隐依赖」字段重新排版）。</summary>
    public event Action? ValueChanged;

    public FormField(FieldSpec spec) => Spec = spec;

    /// <summary>当前值的字符串表示，只用于显隐判断。</summary>
    public string ValueText => Spec.Kind switch
    {
        FieldKind.Bool => _toggle?.IsOn == true ? "true" : "false",
        FieldKind.Combo => SelectedOption,
        _ => (_text?.Text ?? Spec.Default).Trim(),
    };

    private string SelectedOption
        => _combo is { SelectedIndex: >= 0 } combo && combo.SelectedIndex < Spec.Options.Length
            ? Spec.Options[combo.SelectedIndex]
            : Spec.Default;

    public FrameworkElement Build()
    {
        if (_view is not null) return _view;

        switch (Spec.Kind)
        {
            case FieldKind.Bool:
                _toggle = new ToggleSwitch
                {
                    IsOn = Spec.Default == "true",
                    OnContent = "",
                    OffContent = "",
                    MinWidth = 0,
                    HorizontalAlignment = HorizontalAlignment.Right,
                };
                _toggle.Toggled += (_, __) => ValueChanged?.Invoke();
                return _view = _toggle;

            case FieldKind.Combo:
            {
                _combo = new ComboBox
                {
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    MinWidth = 140,
                };
                for (var i = 0; i < Spec.Options.Length; i++)
                    _combo.Items.Add(i < Spec.DisplayOptions.Length ? Spec.DisplayOptions[i] : Spec.Options[i]);
                var index = Array.IndexOf(Spec.Options, Spec.Default);
                _combo.SelectedIndex = index >= 0 ? index : (Spec.Options.Length > 0 ? 0 : -1);
                _combo.SelectionChanged += (_, __) => ValueChanged?.Invoke();
                return _view = _combo;
            }

            case FieldKind.Hex:
                return _view = CreateHexInput();

            case FieldKind.File:
            case FieldKind.SaveFile:
                return _view = CreateFileInput();

            case FieldKind.StringList:
                _text = Ui.Box(Spec.Default, multiline: true, rows: 2);
                _text.PlaceholderText = "每行一个，或用逗号分隔";
                _text.TextChanged += OnTextChanged;
                return _view = _text;

            case FieldKind.Multiline:
                _text = Ui.Box(Spec.Default, multiline: true, rows: Spec.Rows, mono: true);
                _text.TextChanged += OnTextChanged;
                return _view = WrapWithMeta(_text);

            default: // Text / Int
                _text = Ui.Box(Spec.Default);
                _text.TextChanged += OnTextChanged;
                return _view = _text;
        }
    }

    private void OnTextChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        UpdateMeta();
        ValueChanged?.Invoke();
    }

    /// <summary>等宽文本区下方补一行字节数/格式提示，避免用户误判长度。</summary>
    private FrameworkElement WrapWithMeta(TextBox box)
    {
        var sp = Ui.Stack(4);
        sp.Children.Add(box);
        _meta = new TextBlock();
        Ui.Styled(_meta, "CkHint");
        sp.Children.Add(_meta);
        UpdateMeta();
        return sp;
    }

    private FrameworkElement CreateHexInput()
    {
        var sp = Ui.Stack(6);

        if (!Spec.HexOnly)
        {
            _textMode = new ToggleSwitch
            {
                IsOn = Spec.TextDefault,
                OnContent = "按文本输入",
                OffContent = "按 Hex 输入",
                MinWidth = 0,
            };
            _textMode.Toggled += OnTextModeToggled;
            sp.Children.Add(_textMode);
        }

        var keyField = Spec.Name.Contains("key", StringComparison.OrdinalIgnoreCase)
            || Spec.Name.Contains("priv", StringComparison.OrdinalIgnoreCase)
            || Spec.Name.Contains("pub", StringComparison.OrdinalIgnoreCase);
        var compactKey = keyField && (Spec.Label.Contains("字节") || Spec.Label.Contains("bit", StringComparison.OrdinalIgnoreCase));
        var compactToken = Spec.Compact || Spec.Name.Equals("iv", StringComparison.OrdinalIgnoreCase)
            || Spec.Name.Equals("nonce", StringComparison.OrdinalIgnoreCase)
            || compactKey;
        var rows = compactToken ? 1 : Spec.Name.Equals("data", StringComparison.OrdinalIgnoreCase)
            ? Math.Clamp(Spec.Rows, 2, 3) : Math.Clamp(Spec.Rows, 1, 2);
        _text = Ui.Box(Spec.Default, multiline: !compactToken, rows: rows, mono: true);
        _text.TextChanged += OnTextChanged;
        sp.Children.Add(_text);

        _meta = new TextBlock();
        Ui.Styled(_meta, "CkHint");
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
        _text.TextChanged += OnTextChanged;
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

        if (_textMode is not null && _textMode.IsOn)
        {
            _meta.Text = $"{Encoding.UTF8.GetByteCount(_text.Text)} 字节（UTF-8 文本）";
            return;
        }

        if (_textMode is not null)
        {
            _meta.Text = HexUtil.TryParse(_text.Text, out var bytes)
                ? $"{bytes.Length} 字节 Hex"
                : "Hex 格式无效：长度需为偶数且只含 0-9 / A-F";
            return;
        }

        _meta.Text = _text.Text.Length == 0
            ? ""
            : $"{Encoding.UTF8.GetByteCount(_text.Text)} 字节";
    }

    /// <summary>按引擎字段类型返回 object：int / bool / string / string[]。</summary>
    public object? GetValue()
    {
        switch (Spec.Kind)
        {
            case FieldKind.Bool:
                return _toggle?.IsOn == true;

            case FieldKind.Int:
                return int.TryParse((_text?.Text ?? "").Trim(), out var i) ? i : 0;

            case FieldKind.Combo:
                var selected = SelectedOption;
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
        _syncing = true;
        try
        {
            if (_toggle is not null) _toggle.IsOn = Spec.Default == "true";
            if (_combo is not null)
            {
                var index = Array.IndexOf(Spec.Options, Spec.Default);
                _combo.SelectedIndex = index >= 0 ? index : (Spec.Options.Length > 0 ? 0 : -1);
            }
            if (_text is not null) _text.Text = Spec.Default;
        }
        finally { _syncing = false; }
        UpdateMeta();
        ValueChanged?.Invoke();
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
