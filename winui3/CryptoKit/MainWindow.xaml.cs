using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Pages;
using CryptoKit.Services;
using Windows.Graphics;
using Windows.System;
using System.Runtime.InteropServices;

namespace CryptoKit;

/// <summary>
/// 主窗口：WinUI3 原生 Mica 后层 + 延伸标题栏 + 分组 NavigationView。
///
/// 导航项由 ToolCatalog.Groups 生成；页面按 Tag 缓存，切页不丢输入与结果。
/// 关闭时保存设置并释放引擎进程，不残留任何临时文件。
/// </summary>
public sealed partial class MainWindow : Window
{
    private readonly EngineClient _engine;
    private readonly AppSettings _settings;
    private readonly Dictionary<string, object> _pages = new();
    private ElementTheme _theme;
    private bool _navigating;

    public MainWindow(EngineClient engine, AppSettings settings)
    {
        _engine = engine;
        _settings = settings;
        _theme = settings.Theme;

        InitializeComponent();

        Title = "CryptoKit";

        // 应用初始主题到窗口根元素
        ThemeService.Apply(_theme, Content as FrameworkElement);
        UpdateThemeButton();

        // Mica 后层：WinUI3 原生，自动跟随系统主题采样桌面壁纸。
        // 根容器不再铺不透明背景，让 Mica 覆盖整窗（与 Windows 11 设置一致）；
        // 个别环境（远程桌面/精简显卡/不支持合成器）拿不到 Mica 时补一层纯色底，
        // 保证卡片与文字始终有足够对比度。
        var micaReady = false;
        try
        {
            SystemBackdrop = new MicaBackdrop { Kind = MicaKind.Base };
            micaReady = MicaController.IsSupported();
        }
        catch { /* 忽略：降级为纯色背景 */ }

        if (!micaReady)
        {
            try
            {
                RootGrid.Background = (Brush)Application.Current.Resources["SolidBackgroundFillColorBaseBrush"];
            }
            catch { /* 资源缺失时保持透明 */ }
        }

        // 标题栏延伸到内容区。失败则退回系统默认标题栏，绝不因此丢掉窗口。
        try
        {
            AppWindow.TitleBar.ExtendsContentIntoTitleBar = true;
            AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
            SetTitleBar(AppTitleBar);

            // 为主题按钮让出右侧系统标题栏按钮（最小化/最大化/关闭）的空间
            var rightInset = Math.Max(AppWindow.TitleBar.RightInset, 138);
            ThemeButton.Margin = new Thickness(0, 0, rightInset + 8, 0);
        }
        catch { /* 忽略：退回系统默认标题栏 */ }

        // 恢复窗口：保存过最大化状态才最大化；首次启动以适中窗口呈现工作区。
        // 尺寸按当前显示器工作区比例钳制，避免小屏或高 DPI 下窗口被裁切。
        if (_settings.IsMaximized)
        {
            try { if (AppWindow.Presenter is OverlappedPresenter op) op.Maximize(); }
            catch { /* 忽略：最大化失败则用默认尺寸 */ }
        }
        else
        {
            var scale = GetWindowScale();
            var w = _settings.WindowWidth * scale;
            var h = _settings.WindowHeight * scale;
            try
            {
                var work = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
                var maxW = Math.Max(1, (int)(work.Width * 0.94));
                var maxH = Math.Max(1, (int)(work.Height * 0.92));
                var minW = Math.Min(900 * scale, maxW);
                var minH = Math.Min(600 * scale, maxH);
                w = Math.Min(Math.Max(w, minW), maxW);
                h = Math.Min(Math.Max(h, minH), maxH);
            }
            catch { /* 忽略：钳制失败则按原尺寸 */ }
            if (w > 0 && h > 0)
                AppWindow.Resize(new SizeInt32((int)w, (int)h));
        }

        Closed += OnClosed;
        _engine.Crashed += OnEngineCrashed;

        _navigating = true;
        try { BuildNavigation(); }
        finally { _navigating = false; }

        WireSearch();
        WireShortcuts();

        // 直接进入最近使用的工具；首次启动进入第一个算法工具，不增加首页中转。
        var firstTool = _settings.RecentTools.Select(ToolCatalog.Find).FirstOrDefault(t => t is not null)
            ?? ToolCatalog.All.FirstOrDefault();
        Navigate(firstTool is null ? "recent" : $"tool:{firstTool.Method}");
    }

    // ── 导航 ──────────────────────────────────────────────────────────

    private void BuildNavigation()
    {
        NavView.MenuItems.Clear();
        NavView.FooterMenuItems.Clear();

        NavView.MenuItems.Add(NavItem("最近使用", "recent", "\uE823"));
        NavView.MenuItems.Add(new NavigationViewItemSeparator());

        // 常用的协议联调入口
        NavView.MenuItems.Add(NavItem("报文收发", "tool:SendPacket", "\uE774"));
        NavView.MenuItems.Add(new NavigationViewItemSeparator());

        // 算法树：分组作为父节点（点击只展开/收起），工具作为子节点
        foreach (var group in ToolCatalog.Groups)
        {
            var parent = NavItem(group.Title, $"group:{group.Tag}", group.Glyph);
            parent.SelectsOnInvoked = false;
            ToolTipService.SetToolTip(parent, group.Description);
            foreach (var tool in ToolCatalog.ByGroup(group.Tag))
            {
                var child = NavItem(tool.Title, $"tool:{tool.Method}", "");
                ToolTipService.SetToolTip(child, tool.Description);
                parent.MenuItems.Add(child);
            }
            NavView.MenuItems.Add(parent);
        }

        NavView.FooterMenuItems.Add(NavItem("设置 · 关于", "settings", "\uE713"));
    }

    private static NavigationViewItem NavItem(string content, string tag, string glyph)
    {
        var item = new NavigationViewItem { Content = content, Tag = tag };
        if (!string.IsNullOrEmpty(glyph))
            item.Icon = new FontIcon { Glyph = glyph, FontFamily = Ui.IconFont };
        return item;
    }

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_navigating) return;
        if (args.SelectedItem is NavigationViewItem { Tag: string tag })
            Navigate(tag);
    }

    private void Navigate(string tag)
    {
        if (!_pages.TryGetValue(tag, out var page))
        {
            page = CreatePage(tag);
            _pages[tag] = page;
        }

        ContentFrame.Content = page;
        SyncNavSelection(tag);
        RememberTool(tag);
    }

    private object CreatePage(string tag) => tag switch
    {
        "recent" => new RecentToolsPage(_settings, spec => OpenTool(spec)),
        _ when tag.StartsWith("group:", StringComparison.Ordinal) && ToolCatalog.Groups.FirstOrDefault(g => g.Tag == tag[6..]) is { } group
            => new ToolGroupPage(group, ToolCatalog.ByGroup(group.Tag), spec => OpenTool(spec)),
        "settings" => new SettingsPage(_engine, _settings, CycleTheme),
        _ when tag.StartsWith("tool:", StringComparison.Ordinal) && ToolCatalog.Find(tag[5..]) is { } spec
            => new ToolWorkspacePage(spec, _engine, SendTo),
        _ => new PlaceholderPage(TitleFor(tag)),
    };

    private static string TitleFor(string tag) => tag switch
    {
        "settings" => "设置 · 关于",
        _ when tag.StartsWith("tool:", StringComparison.Ordinal) => tag[5..],
        _ => tag,
    };

    private void RememberTool(string tag)
    {
        if (!tag.StartsWith("tool:", StringComparison.Ordinal)) return;
        var method = tag[5..];
        _settings.RecentTools.RemoveAll(m => m.Equals(method, StringComparison.OrdinalIgnoreCase));
        _settings.RecentTools.Insert(0, method);
        if (_settings.RecentTools.Count > 8)
            _settings.RecentTools.RemoveRange(8, _settings.RecentTools.Count - 8);
        _settings.Save();
    }

    private void SyncNavSelection(string tag)
    {
        _navigating = true;
        try
        {
            foreach (var top in NavView.MenuItems.Concat(NavView.FooterMenuItems).OfType<NavigationViewItem>())
            {
                if ((top.Tag as string) == tag)
                {
                    NavView.SelectedItem = top;
                    return;
                }

                foreach (var child in top.MenuItems.OfType<NavigationViewItem>())
                {
                    if ((child.Tag as string) != tag) continue;
                    // 选中子项时展开父分组，否则用户看不到当前选中项
                    top.IsExpanded = true;
                    NavView.SelectedItem = child;
                    return;
                }
            }
        }
        finally { _navigating = false; }
    }

    /// <summary>全局搜索 / 下一步跳转：直接打开工具工作区。</summary>
    private void SendTo(ToolSpec target, IReadOnlyDictionary<string, string> payload) => OpenTool(target, payload);

    private void OpenTool(ToolSpec spec, IReadOnlyDictionary<string, string>? payload = null)
    {
        Navigate($"tool:{spec.Method}");
        if (payload is not null && ContentFrame.Content is ToolWorkspacePage workspace)
            workspace.ApplyResult(payload);
        ToolSearch.Text = "";
    }

    // ── 全局搜索与快捷键 ─────────────────────────────────────────────

    private void WireSearch()
    {
        ToolSearch.TextChanged += OnSearchTextChanged;
        ToolSearch.SuggestionChosen += OnSuggestionChosen;
        ToolSearch.QuerySubmitted += OnQuerySubmitted;
    }

    private void OnSuggestionChosen(AutoSuggestBox sender, AutoSuggestBoxSuggestionChosenEventArgs args)
    {
        if (args.SelectedItem is ToolSpec spec)
            OpenTool(spec);
    }

    private void OnQuerySubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args)
    {
        var spec = args.ChosenSuggestion as ToolSpec;
        if (spec is null && sender.ItemsSource is IEnumerable<ToolSpec> candidates)
            spec = candidates.FirstOrDefault();
        if (spec is not null)
            OpenTool(spec);
    }

    private void WireShortcuts()
    {
        if (Content is not FrameworkElement root) return;

        var search = new KeyboardAccelerator
        {
            Key = VirtualKey.K,
            Modifiers = VirtualKeyModifiers.Control,
        };
        search.Invoked += (_, e) =>
        {
            e.Handled = true;
            ToolSearch.Focus(FocusState.Programmatic);
        };
        root.KeyboardAccelerators.Add(search);

        var copy = new KeyboardAccelerator
        {
            Key = VirtualKey.C,
            Modifiers = VirtualKeyModifiers.Control | VirtualKeyModifiers.Shift,
        };
        copy.Invoked += (_, e) =>
        {
            e.Handled = true;
            (ContentFrame.Content as ToolWorkspacePage)?.CopyLastResult();
        };
        root.KeyboardAccelerators.Add(copy);
    }

    // ── 主题 / 引擎事件 ──────────────────────────────────────────────

    private void OnThemeClick(object sender, RoutedEventArgs e) => CycleTheme();

    private void CycleTheme()
    {
        _theme = ThemeService.Cycle(_theme);
        _settings.Theme = _theme;
        ThemeService.Apply(_theme, Content as FrameworkElement);
        UpdateThemeButton();
        _settings.Save();
    }

    private void UpdateThemeButton()
    {
        var label = _theme switch
        {
            ElementTheme.Default => "跟随系统主题（点击切换）",
            ElementTheme.Light => "浅色模式（点击切换）",
            _ => "深色模式（点击切换）",
        };
        ToolTipService.SetToolTip(ThemeButton, label);
    }

    private async void OnEngineCrashed(object? sender, string message)
    {
        if (Content is not FrameworkElement root) return;
        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = root.XamlRoot,
                Title = "密码引擎已退出",
                Content = message + "\n\n可到「设置 · 关于」重启引擎后继续计算。",
                CloseButtonText = "知道了",
            };
            await dialog.ShowAsync();
        }
        catch { /* 已有对话框/窗口关闭时忽略 */ }
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        // 记录窗口几何供下次恢复（失败不影响退出）。
        // 最大化时保存最大化状态、保留上一份普通尺寸；普通尺寸时保存当前尺寸。
        try
        {
            var isMaximized = AppWindow.Presenter is OverlappedPresenter p && p.State == OverlappedPresenterState.Maximized;
            _settings.IsMaximized = isMaximized;
            if (!isMaximized)
            {
                var size = AppWindow.Size;
                var scale = GetWindowScale();
                _settings.WindowWidth = size.Width / scale;
                _settings.WindowHeight = size.Height / scale;
            }
            _settings.Save();
        }
        catch { /* 忽略 */ }

        _engine.Crashed -= OnEngineCrashed;

        // 释放引擎子进程：关闭 stdin 让引擎 EOF 退出并兜底 Kill，杜绝孤儿进程
        _engine.Dispose();
    }

    private void OnSearchTextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        var query = sender.Text.Trim();
        sender.ItemsSource = query.Length == 0 ? null : ToolCatalog.All
            .Where(t => t.SearchText.Contains(query, StringComparison.OrdinalIgnoreCase))
            .Take(30).ToArray();
    }

    private double GetWindowScale()
    {
        try
        {
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            var dpi = GetDpiForWindow(hwnd);
            return dpi > 0 ? dpi / 96d : 1d;
        }
        catch { return 1d; }
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);
}
