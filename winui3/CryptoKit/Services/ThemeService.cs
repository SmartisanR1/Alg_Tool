using Microsoft.UI.Xaml;

namespace CryptoKit.Services;

/// <summary>
/// 主题辅助：WinUI3 的 Fluent 2 主题资源（颜色/字体/圆角）与系统强调色
/// 均由内置 ResourceDictionary 自动跟随；应用提供浅色/深色两态切换。
/// </summary>
public static class ThemeService
{
    /// <summary>把浅色或深色主题应用到窗口根元素。</summary>
    public static void Apply(ElementTheme mode, FrameworkElement? root)
    {
        if (root is not null)
            root.RequestedTheme = mode;
    }

    /// <summary>两态切换：浅色与深色。</summary>
    public static ElementTheme Cycle(ElementTheme current)
        => current == ElementTheme.Dark ? ElementTheme.Light : ElementTheme.Dark;
}
