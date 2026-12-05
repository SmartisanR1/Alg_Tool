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
/// 主窗口：WinUI3 原生标题栏 + 分组 NavigationView。
///
/// 导航项由 ToolCatalog.Groups 生成；页面按 Tag 缓存，切页不丢输入与结果。
/// 关闭时保存设置并释放引擎进程，不残留任何临时文件。
/// </summary>
public sealed partial class MainWindow : Window
{
    private readonly EngineClient _engine;
    private readonly AppSettings _settings;
    private readonly Dictionary<string, object> _pages = new();
    private readonly HashSet<string> _expandedGroups = new(StringComparer.Ordinal);
    private bool _navigating;

    public MainWindow(EngineClient engine, AppSettings settings)
    {
        _engine = engine;
        _settings = settings;
        InitializeComponent();

        // Keep the entire workspace in the requested light appearance.
        ThemeService.Apply(ElementTheme.Light, RootGrid);

        Title = "CryptoKit";
        NavView.ItemInvoked += OnNavItemInvoked;

        RootGrid.Background = (Brush)Application.Current.Resources["SolidBackgroundFillColorBaseBrush"];

        // Keep the standard WinUI 3 title bar and expose the packaged app icon in the caption.
        try
        {
            var titleBar = AppWindow.TitleBar;
            titleBar.IconShowOptions = IconShowOptions.ShowIconAndSystemMenu;
            AppWindow.SetIcon("Assets/appicon.ico");
            ExtendsContentIntoTitleBar = false;
            var white = Windows.UI.Color.FromArgb(255, 255, 255, 255);
            titleBar.BackgroundColor = white;
            titleBar.ButtonBackgroundColor = white;
            titleBar.ButtonInactiveBackgroundColor = white;
        }
        catch { /* packaged icon may be unavailable during development */ }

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

        // Build the first useful page immediately, then populate the larger navigation tree
        // after the window has rendered so startup stays responsive.
        var packetPage = CreatePage("tool:SendPacket");
        _pages["tool:SendPacket"] = packetPage;
        ContentFrame.Content = packetPage;
        RootGrid.Loaded += OnRootLoaded;
    }

    private void OnRootLoaded(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnRootLoaded;
        DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
        {
            _navigating = true;
            try { BuildNavigation(); }
            finally { _navigating = false; }
            SyncNavSelection("tool:SendPacket");
            WireShortcuts();
        });
    }

    // ── 导航 ──────────────────────────────────────────────────────────

    private void BuildNavigation()
    {
        NavView.MenuItems.Clear();
        NavView.FooterMenuItems.Clear();

        // 常用的协议联调入口
        NavView.MenuItems.Add(NavItem("报文收发", "tool:SendPacket", "\uE774"));
        NavView.MenuItems.Add(new NavigationViewItemSeparator());

        // 算法树：分组作为父节点（点击只展开/收起），算法工作区作为子节点
        foreach (var group in ToolCatalog.Groups)
        {
            var parent = NavItem(group.Title, $"group:{group.Tag}", group.Glyph);
            parent.SelectsOnInvoked = false;
            parent.IsExpanded = _expandedGroups.Contains((string)parent.Tag);
            ToolTipService.SetToolTip(parent, group.Description);
            foreach (var family in ToolFamilies.ByGroup(group.Tag))
            {
                var child = NavItem(family.Title, $"family:{family.Key}", "");
                ToolTipService.SetToolTip(child, family.Description);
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

    private void OnNavItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        if (args.InvokedItemContainer is not NavigationViewItem { Tag: string tag }
            || !tag.StartsWith("group:", StringComparison.Ordinal))
            return;

        if (!_expandedGroups.Add(tag))
            _expandedGroups.Remove(tag);

        // NavigationView may close the previously expanded group itself. Reapply our
        // remembered set after its own invoke handling so multiple algorithm groups stay open.
        DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
        {
            foreach (var item in NavView.MenuItems.OfType<NavigationViewItem>())
            {
                if (item.Tag is string groupTag && groupTag.StartsWith("group:", StringComparison.Ordinal))
                    item.IsExpanded = _expandedGroups.Contains(groupTag);
            }
        });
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
    }

    private object CreatePage(string tag) => tag switch
    {
        _ when tag.StartsWith("group:", StringComparison.Ordinal) && ToolCatalog.Groups.FirstOrDefault(g => g.Tag == tag[6..]) is { } group
            => new ToolGroupPage(group, ToolFamilies.ByGroup(group.Tag), OpenToolFamily),
        _ when tag.StartsWith("family:", StringComparison.Ordinal) && ToolFamilies.Find(tag[7..]) is { } family
            => new ToolFamilyPage(family, _engine, SendTo),
        "settings" => new SettingsPage(_engine, _settings),
        _ when tag.StartsWith("tool:", StringComparison.Ordinal) && ToolCatalog.Find(tag[5..]) is { } spec
            => new ToolWorkspacePage(spec, _engine, SendTo),
        _ => new PlaceholderPage(TitleFor(tag)),
    };

    private static string TitleFor(string tag) => tag switch
    {
        "settings" => "设置 · 关于",
        _ when tag.StartsWith("family:", StringComparison.Ordinal) => ToolFamilies.Find(tag[7..])?.Title ?? tag[7..],
        _ when tag.StartsWith("tool:", StringComparison.Ordinal) => tag[5..],
        _ => tag,
    };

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
                    var selected = string.Equals(child.Tag as string, tag, StringComparison.Ordinal)
                        || (tag.StartsWith("family:", StringComparison.Ordinal)
                            && ToolFamilies.Find(tag[7..])?.Tools.Any(t => $"tool:{t.Method}" == child.Tag as string) == true);
                    child.IsSelected = selected;
                    if (!selected) continue;
                    top.IsExpanded = true;
                    if (top.Tag is string groupTag && groupTag.StartsWith("group:", StringComparison.Ordinal))
                        _expandedGroups.Add(groupTag);
                    NavView.SelectedItem = child;
                    return;
                }
            }
        }
        finally { _navigating = false; }
    }

    /// <summary>全局搜索 / 下一步跳转：直接打开工具工作区。</summary>
    private void SendTo(ToolSpec target, IReadOnlyDictionary<string, string> payload) => OpenTool(target, payload);

    private void OpenToolFamily(ToolFamily family) => Navigate($"family:{family.Key}");

    private void OpenTool(ToolSpec spec, IReadOnlyDictionary<string, string>? payload = null)
    {
        var family = ToolFamilies.ForMethod(spec.Method);
        if (family is null) return;
        Navigate($"family:{family.Key}");
        if (ContentFrame.Content is ToolFamilyPage workspace)
            workspace.SelectTool(spec.Method, payload);
    }

    // ── 快捷键 ──────────────────────────────────────────────────────

    private void WireShortcuts()
    {
        if (Content is not FrameworkElement root) return;

        var copy = new KeyboardAccelerator
        {
            Key = VirtualKey.C,
            Modifiers = VirtualKeyModifiers.Control | VirtualKeyModifiers.Shift,
        };
        copy.Invoked += (_, e) =>
        {
            e.Handled = true;
            if (ContentFrame.Content is ToolFamilyPage familyPage) familyPage.CopyLastResult();
            else (ContentFrame.Content as ToolWorkspacePage)?.CopyLastResult();
        };
        root.KeyboardAccelerators.Add(copy);
    }

    // ── 引擎事件 ─────────────────────────────────────────────────────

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
