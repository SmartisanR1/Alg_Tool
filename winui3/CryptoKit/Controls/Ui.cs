using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;

namespace CryptoKit.Controls;

/// <summary>
/// 统一视觉与控件工厂。刻意不使用显式主题画刷：卡片用半透明中性色，
/// 文字用默认前景 + Opacity，这样浅色/深色/高对比度切换时无需重建页面。
/// </summary>
public static class Ui
{
    public static readonly FontFamily Mono = new("Consolas");
    public static readonly FontFamily IconFont = new("Segoe MDL2 Assets");

    private static readonly SolidColorBrush CardBg = new(Windows.UI.Color.FromArgb(14, 128, 128, 128));
    private static readonly SolidColorBrush CardLine = new(Windows.UI.Color.FromArgb(26, 128, 128, 128));
    private static readonly SolidColorBrush SubtleBg = new(Windows.UI.Color.FromArgb(10, 128, 128, 128));

    // ── 文本 ──────────────────────────────────────────────────────────
    public static TextBlock Text(string text, double size = 14, bool secondary = false, bool wrap = false)
    {
        var tb = new TextBlock
        {
            Text = text,
            FontSize = size,
            TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
        };
        if (secondary) tb.Opacity = 0.66;
        return tb;
    }

    public static TextBlock Title(string text, double size = 22)
        => new() { Text = text, FontSize = size, FontWeight = Windows.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };

    public static TextBlock Subtitle(string text)
        => new() { Text = text, FontSize = 13, Opacity = 0.66, TextWrapping = TextWrapping.Wrap };

    public static TextBlock Hint(string text)
        => new() { Text = text, FontSize = 11, Opacity = 0.5, TextWrapping = TextWrapping.Wrap };

    public static FontIcon Icon(string glyph, double size = 16)
        => new() { Glyph = glyph, FontFamily = IconFont, FontSize = size };

    // ── 容器 ──────────────────────────────────────────────────────────
    public static StackPanel Stack(double spacing = 8)
        => new() { Spacing = spacing };

    public static Border Card(UIElement child, double padding = 18)
        => new()
        {
            Background = CardBg,
            BorderBrush = CardLine,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(padding),
            Child = child,
        };

    public static Border Subtle(UIElement child, double padding = 10)
        => new()
        {
            Background = SubtleBg,
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(padding),
            Child = child,
        };

    /// <summary>带标题与说明的卡片。</summary>
    public static Border Section(string title, string description, UIElement content, double spacing = 12)
    {
        var sp = Stack(spacing);
        sp.Children.Add(Title(title, 17));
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
            MinWidth = 92,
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
        var b = new Button
        {
            Content = label,
            FontSize = 12,
            Padding = new Thickness(10, 4, 10, 4),
            MinWidth = 0,
        };

        b.Click += (_, __) =>
        {
            var text = getText() ?? "";
            CopyToClipboard(text);
            if (text.Length == 0) return;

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
        };

        return b;
    }

    // ── 输入 ──────────────────────────────────────────────────────────
    public static TextBox Box(string text = "", bool multiline = false, int rows = 4, bool mono = false)
    {
        var tb = new TextBox
        {
            Text = text,
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        if (multiline)
        {
            tb.AcceptsReturn = true;
            tb.TextWrapping = TextWrapping.Wrap;
            tb.MinHeight = 40 + rows * 18;
            tb.MaxHeight = 320;
            tb.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        }
        if (mono)
        {
            tb.FontFamily = Mono;
            tb.FontSize = 13;
        }
        tb.IsSpellCheckEnabled = false;
        tb.IsTextPredictionEnabled = false;
        return tb;
    }

    /// <summary>标签 + 控件 + 提示的纵向组合。</summary>
    public static StackPanel Field(string label, UIElement control, string hint = "")
    {
        var sp = Stack(5);
        sp.Children.Add(new TextBlock { Text = label, FontSize = 12, Opacity = 0.7 });
        sp.Children.Add(control);
        if (!string.IsNullOrEmpty(hint))
            sp.Children.Add(Hint(hint));
        return sp;
    }

    /// <summary>一行：左侧标题、右侧操作。</summary>
    public static Grid Row(UIElement left, UIElement right)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.Children.Add(left);
        Grid.SetColumn(right, 1);
        g.Children.Add(right);
        return g;
    }

    /// <summary>横向按钮组。</summary>
    public static StackPanel ButtonRow(params UIElement[] items)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        foreach (var item in items) sp.Children.Add(item);
        return sp;
    }

    public static string FormatBytes(int bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KiB",
        _ => $"{bytes / (1024.0 * 1024.0):0.#} MiB",
    };
}
