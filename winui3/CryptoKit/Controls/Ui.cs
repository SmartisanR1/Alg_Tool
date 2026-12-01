using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;

namespace CryptoKit.Controls;

/// <summary>
/// 统一视觉与控件工厂。
///
/// 颜色/字体/圆角一律来自 App.xaml 里的 Ck* 样式（内部引用 Fluent 主题资源），
/// 这样浅色/深色/高对比度切换时由主题引擎自动重解析，页面不必重建。
/// 只有在样式资源缺失（理论上不会发生）时才退回中性灰兜底画刷。
/// </summary>
public static class Ui
{
    public static readonly FontFamily Mono = new("Consolas");
    public static readonly FontFamily IconFont = new("Segoe MDL2 Assets");

    private static readonly SolidColorBrush CardBg = new(Windows.UI.Color.FromArgb(20, 128, 128, 128));
    private static readonly SolidColorBrush CardLine = new(Windows.UI.Color.FromArgb(30, 128, 128, 128));
    private static readonly SolidColorBrush SubtleBg = new(Windows.UI.Color.FromArgb(12, 128, 128, 128));
    private static readonly SolidColorBrush TransparentBrush = new(Windows.UI.Color.FromArgb(0, 0, 0, 0));

    // ── 样式解析 ──────────────────────────────────────────────────────

    /// <summary>按 key 取 App.xaml 里的样式；缺失时返回 null 由调用方兜底。</summary>
    public static Style? Res(string key)
    {
        try { return Application.Current?.Resources[key] as Style; }
        catch { return null; }
    }

    /// <summary>给元素套样式；样式存在则返回同一元素，便于链式写法。</summary>
    public static T Styled<T>(T element, string key) where T : FrameworkElement
    {
        if (Res(key) is { } style) element.Style = style;
        return element;
    }

    // ── 文本 ──────────────────────────────────────────────────────────

    public static TextBlock Text(string text, double size = 13, bool secondary = false)
    {
        var tb = new TextBlock { Text = text, FontSize = size, TextWrapping = TextWrapping.Wrap };
        if (secondary) Styled(tb, "CkDesc");
        return tb;
    }

    /// <summary>卡片内的小标题（15px 半粗）。</summary>
    public static TextBlock Title(string text, double size = 15)
        => new()
        {
            Text = text,
            FontSize = size,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
        };

    /// <summary>页面级标题（26px Display 字体）。</summary>
    public static TextBlock PageTitle(string text)
    {
        var tb = new TextBlock { Text = text };
        return Styled(tb, "CkPageTitle");
    }

    public static TextBlock HeroTitle(string text)
    {
        var tb = new TextBlock { Text = text };
        return Styled(tb, "CkHeroTitle");
    }

    public static TextBlock Subtitle(string text)
    {
        var tb = new TextBlock { Text = text };
        return Styled(tb, "CkDesc");
    }

    public static TextBlock Hint(string text)
    {
        var tb = new TextBlock { Text = text };
        return Styled(tb, "CkHint");
    }

    /// <summary>表单分组标题（12px 半粗、次级色），如「连接」「TLS 证书」。</summary>
    public static TextBlock SectionHeader(string text)
    {
        var tb = new TextBlock { Text = text, Margin = new Thickness(0, 6, 0, 0) };
        return Styled(tb, "CkSectionHeader");
    }

    public static FontIcon Icon(string glyph, double size = 16)
        => new() { Glyph = glyph, FontFamily = IconFont, FontSize = size, VerticalAlignment = VerticalAlignment.Center };

    public static Brush ThemeBrush(string key, string fallbackKey = "AccentFillColorDefaultBrush")
    {
        try
        {
            if (Application.Current.Resources.TryGetValue(key, out var value) && value is Brush brush) return brush;
            if (Application.Current.Resources.TryGetValue(fallbackKey, out value) && value is Brush fallback) return fallback;
        }
        catch { /* theme resources can be unavailable during early startup */ }
        return TransparentBrush;
    }

    /// <summary>方法名/参数值的小胶囊（等宽 11px + 圆角描边）。</summary>
    public static Border Chip(string text)
    {
        var tb = new TextBlock { Text = text };
        Styled(tb, "CkChipText");
        var border = new Border { Child = tb };
        if (Res("CkChip") is null)
        {
            border.Background = SubtleBg;
            border.Padding = new Thickness(8, 2, 8, 2);
            border.CornerRadius = new CornerRadius(4);
            border.BorderThickness = new Thickness(1);
            border.BorderBrush = CardLine;
            border.VerticalAlignment = VerticalAlignment.Center;
        }
        return Styled(border, "CkChip");
    }

    /// <summary>
    /// 页面头部（Windows 设置模块页的版式）：图标徽章 + 26px 标题 + 方法名胶囊 + 一行说明。
    /// </summary>
    public static FrameworkElement PageHeader(string title, string description, string glyph,
        FrameworkElement? trailing = null)
    {
        var line = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 10,
            VerticalAlignment = VerticalAlignment.Center,
        };
        line.Children.Add(PageTitle(title));
        if (trailing is not null)
        {
            trailing.Margin = new Thickness(2, 6, 0, 0);
            line.Children.Add(trailing);
        }

        var titles = new StackPanel { Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
        titles.Children.Add(line);
        if (!string.IsNullOrEmpty(description))
            titles.Children.Add(Subtitle(description));

        var icon = new FontIcon
        {
            Glyph = glyph,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Styled(icon, "CkBadgeIcon");

        var badge = new Border { Child = icon };
        if (Res("CkBadge") is null)
        {
            badge.Width = 36;
            badge.Height = 36;
            badge.CornerRadius = new CornerRadius(8);
            badge.Background = SubtleBg;
            badge.VerticalAlignment = VerticalAlignment.Top;
        }
        Styled(badge, "CkBadge");

        var row = new Grid { ColumnSpacing = 14 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.Children.Add(badge);
        Grid.SetColumn(titles, 1);
        row.Children.Add(titles);
        return row;
    }

    // ── 容器 ──────────────────────────────────────────────────────────

    public static StackPanel Stack(double spacing = 6)
        => new() { Spacing = spacing };

    /// <summary>卡片：一组内容的独立表面（Fluent CardBackground + 1px 描边）。</summary>
    public static Border Card(UIElement child, double padding = 16)
    {
        var border = new Border { Child = child, Padding = new Thickness(padding) };
        if (Res("CkCard") is null) FallbackSurface(border, 6);
        return Styled(border, "CkCard");
    }

    /// <summary>表单行：比卡片更密、圆角更小，用于单个字段。</summary>
    public static Border Row(UIElement child, double padH = 14, double padV = 12)
    {
        var border = new Border { Child = child, Padding = new Thickness(padH, padV, padH, padV) };
        if (Res("CkRow") is null) FallbackSurface(border, 4);
        return Styled(border, "CkRow");
    }

    /// <summary>内嵌表面：等宽文本块、结果行，比卡片低一层。</summary>
    public static Border Inset(UIElement child, double padding = 12)
    {
        var border = new Border { Child = child, Padding = new Thickness(padding) };
        if (Res("CkInset") is null)
        {
            border.Background = SubtleBg;
            border.CornerRadius = new CornerRadius(4);
        }
        return Styled(border, "CkInset");
    }

    public static Border Subtle(UIElement child, double padding = 10)
    {
        var border = new Border { Child = child, Padding = new Thickness(padding) };
        if (Res("CkSubtle") is null)
        {
            border.Background = SubtleBg;
            border.CornerRadius = new CornerRadius(4);
        }
        return Styled(border, "CkSubtle");
    }

    private static void FallbackSurface(Border border, double radius)
    {
        border.Background = CardBg;
        border.BorderBrush = CardLine;
        border.BorderThickness = new Thickness(1);
        border.CornerRadius = new CornerRadius(radius);
    }

    /// <summary>带标题与说明的卡片。</summary>
    public static Border Section(string title, string description, UIElement content, double spacing = 12)
    {
        var sp = Stack(spacing);
        sp.Children.Add(Title(title));
        if (!string.IsNullOrEmpty(description))
            sp.Children.Add(Subtitle(description));
        sp.Children.Add(content);
        return Card(sp);
    }

    // ── 按钮 ──────────────────────────────────────────────────────────

    public static Button Button(string text, RoutedEventHandler onClick, bool accent = false)
    {
        var b = new Button
        {
            Content = text,
            MinWidth = 76,
            HorizontalAlignment = HorizontalAlignment.Left,
        };
        if (accent)
        {
            try { b.Style = (Style)Application.Current.Resources["AccentButtonStyle"]; }
            catch { /* 主题资源缺失时用默认样式 */ }
        }
        b.Click += onClick;
        return b;
    }

    /// <summary>次级按钮：无底色，仅 hover 反馈。用于「复制」「清空」「保存」。</summary>
    public static Button LinkButton(string text, RoutedEventHandler onClick)
    {
        // 只覆盖属性、不替换 Style：Button 的普通态直接取模板绑定，因此透明底 + hover 态都正常
        var b = new Button
        {
            Content = text,
            HorizontalAlignment = HorizontalAlignment.Left,
            Background = TransparentBrush,
            BorderBrush = TransparentBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(10, 4, 10, 4),
            MinWidth = 0,
            FontSize = 12,
        };
        b.Click += onClick;
        return b;
    }

    /// <summary>把文本复制到系统剪贴板；失败时静默忽略（剪贴板可能被占用）。</summary>
    public static void CopyToClipboard(string text)
    {
        if (string.IsNullOrEmpty(text)) return;
        try
        {
            var dp = new DataPackage();
            dp.SetText(text);
            Clipboard.SetContent(dp);
        }
        catch { /* 剪贴板被占用时忽略 */ }
    }

    /// <summary>复制按钮：复制成功后短暂显示「已复制」。</summary>
    public static Button CopyButton(Func<string> getText, string label = "复制")
    {
        Button? b = null;
        b = LinkButton(label, (_, __) =>
        {
            var text = getText() ?? "";
            CopyToClipboard(text);
            if (text.Length == 0 || b is null) return;

            b.Content = "已复制";
            try
            {
                var timer = b.DispatcherQueue.CreateTimer();
                timer.Interval = TimeSpan.FromSeconds(1.2);
                timer.IsRepeating = false;
                timer.Tick += (_, __) => b.Content = label;
                timer.Start();
            }
            catch { b.Content = label; }
        });
        return b;
    }

    // ── 输入 ──────────────────────────────────────────────────────────

    public static TextBox Box(string text = "", bool multiline = false, int rows = 4, bool mono = false)
    {
        var tb = new TextBox
        {
            Text = text,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            IsSpellCheckEnabled = false,
            IsTextPredictionEnabled = false,
            CornerRadius = new CornerRadius(4),
        };
        if (multiline)
        {
            tb.AcceptsReturn = true;
            tb.TextWrapping = TextWrapping.Wrap;
            tb.MinHeight = 32 + rows * 16;
            tb.MaxHeight = 220;
        }
        if (mono)
        {
            tb.FontFamily = Mono;
            tb.FontSize = 14;
        }
        return tb;
    }

    /// <summary>标签 + 控件 + 提示的纵向组合。</summary>
    public static StackPanel Field(string label, UIElement control, string hint = "")
    {
        var sp = Stack(6);
        sp.Children.Add(Text(label, 13));
        sp.Children.Add(control);
        if (!string.IsNullOrEmpty(hint))
            sp.Children.Add(Hint(hint));
        return sp;
    }

    /// <summary>一行：左侧标题、右侧操作。</summary>
    public static Grid Row(UIElement left, UIElement right)
    {
        var g = new Grid { ColumnSpacing = 12 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.Children.Add(left);
        right.SetValue(Grid.ColumnProperty, 1);
        right.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        g.Children.Add(right);
        return g;
    }

    /// <summary>
    /// 设置行（PowerToys 式）：左侧标题+说明，右侧控件。
    /// 用于「开关/按钮/下拉」这类一句话能说清的设置项。
    /// </summary>
    public static Border SettingRow(string title, string description, UIElement control)
    {
        var text = Stack(2);
        text.VerticalAlignment = VerticalAlignment.Center;
        text.Children.Add(Text(title, 13));
        if (!string.IsNullOrEmpty(description))
            text.Children.Add(Subtitle(description));

        var grid = new Grid { ColumnSpacing = 16 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(text);
        control.SetValue(Grid.ColumnProperty, 1);
        control.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        grid.Children.Add(control);
        return Row(grid);
    }

    /// <summary>横向按钮组。</summary>
    public static StackPanel ButtonRow(params UIElement[] items)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var item in items)
        {
            item.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            sp.Children.Add(item);
        }
        return sp;
    }

    public static string FormatBytes(int bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KiB",
        _ => $"{bytes / (1024.0 * 1024.0):0.#} MiB",
    };
}
