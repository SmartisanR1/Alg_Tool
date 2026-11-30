using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>工作台：引擎状态、算法分组入口与常用工具快捷入口。</summary>
public sealed class WorkbenchPage : Page
{
    private readonly EngineClient _engine;
    private readonly AppSettings _settings;
    private readonly Action<string> _navigate;
    private readonly Action<ToolSpec> _openTool;

    private readonly TextBlock _engineState = Ui.Subtitle("正在检测…");
    private readonly TextBlock _engineDetail = Ui.Hint("");
    private bool _loadedOnce;

    public WorkbenchPage(EngineClient engine, AppSettings settings, Action<string> navigate, Action<ToolSpec> openTool)
    {
        _engine = engine;
        _settings = settings;
        _navigate = navigate;
        _openTool = openTool;

        Content = Build();
        Loaded += OnLoaded;
    }

    private FrameworkElement Build()
    {
        var root = new StackPanel
        {
            Spacing = 18,
            Margin = new Thickness(28, 18, 28, 28),
            MaxWidth = 1180,
            HorizontalAlignment = HorizontalAlignment.Left,
        };

        root.Children.Add(BuildHero());
        root.Children.Add(BuildEngineCard());
        if (_settings.RecentTools.Count > 0)
            root.Children.Add(BuildRecentTools());
        root.Children.Add(BuildQuickTools());
        root.Children.Add(BuildGroups());
        root.Children.Add(BuildSecurityNote());

        return new ScrollViewer
        {
            Content = root,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
    }

    private FrameworkElement BuildHero()
    {
        var sp = Ui.Stack(8);
        sp.Children.Add(new TextBlock
        {
            Text = "CryptoKit",
            FontSize = 34,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        });
        sp.Children.Add(new TextBlock
        {
            Text = "本地密码算法工具箱 · 国密 / 国际 / 后量子 / 金融密码",
            FontSize = 15,
            Opacity = 0.7,
            TextWrapping = TextWrapping.Wrap,
        });

        var badges = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 0, 0) };
        badges.Children.Add(Badge("全部计算在本地完成"));
        badges.Children.Add(Badge("引擎纯静态 · 零残留"));
        badges.Children.Add(Badge($"{ToolCatalog.All.Length} 个工具入口"));
        sp.Children.Add(badges);

        return Ui.Card(sp, 24);
    }

    private static Border Badge(string text)
        => new()
        {
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Windows.UI.Color.FromArgb(18, 128, 128, 128)),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(10, 4, 10, 4),
            Child = new TextBlock { Text = text, FontSize = 12 },
        };

    private FrameworkElement BuildEngineCard()
    {
        var sp = Ui.Stack(8);
        sp.Children.Add(new TextBlock { Text = "引擎状态", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        sp.Children.Add(_engineState);
        sp.Children.Add(_engineDetail);

        var refresh = Ui.Button("重新检测", async (_, __) => await CheckEngineAsync());
        var settings = Ui.Button("打开设置", (_, __) => _navigate("settings"));
        sp.Children.Add(Ui.ButtonRow(refresh, settings));

        return Ui.Card(sp);
    }

    private FrameworkElement BuildRecentTools()
    {
        var sp = Ui.Stack(10);
        sp.Children.Add(new TextBlock
        {
            Text = "最近使用",
            FontSize = 16,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        });

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var method in _settings.RecentTools)
        {
            var spec = ToolCatalog.Find(method);
            if (spec is null) continue;
            var button = new Button { Content = spec.Title, FontSize = 12 };
            button.Click += (_, __) => _openTool(spec);
            row.Children.Add(button);
        }

        if (row.Children.Count == 0)
            return Ui.Card(sp);

        sp.Children.Add(new ScrollViewer
        {
            Content = row,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
        });
        return Ui.Card(sp);
    }

    private FrameworkElement BuildQuickTools()
    {
        var sp = Ui.Stack(10);
        sp.Children.Add(new TextBlock { Text = "常用工具", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var method in new[] { "Hash", "AESEncrypt", "SM2Sign", "SM4Encrypt", "MLKEMKeyGen", "GenerateRandom", "TLSConnect", "GeneratePINBlock" })
        {
            var spec = ToolCatalog.Find(method);
            if (spec is null) continue;
            var button = new Button { Content = spec.Title };
            button.Click += (_, __) => _openTool(spec);
            row.Children.Add(button);
        }

        var scroll = new ScrollViewer
        {
            Content = row,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        sp.Children.Add(scroll);
        return Ui.Card(sp);
    }

    private FrameworkElement BuildGroups()
    {
        var sp = Ui.Stack(10);
        sp.Children.Add(new TextBlock { Text = "算法分组", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });

        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var index = 0;
        foreach (var group in ToolCatalog.Groups)
        {
            var count = ToolCatalog.ByGroup(group.Tag).Count();
            var card = Ui.Card(BuildGroupCard(group, count), 16);
            card.MinHeight = 96;

            Grid.SetRow(card, index / 2);
            Grid.SetColumn(card, index % 2);
            if (index % 2 == 0)
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            grid.Children.Add(card);
            index++;
        }

        sp.Children.Add(grid);
        return Ui.Card(sp);
    }

    private FrameworkElement BuildGroupCard(GroupSpec group, int count)
    {
        var sp = Ui.Stack(6);
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        head.Children.Add(new FontIcon
        {
            Glyph = group.Glyph,
            FontFamily = Ui.IconFont,
            FontSize = 16,
            Opacity = 0.8,
            VerticalAlignment = VerticalAlignment.Center,
        });
        head.Children.Add(new TextBlock
        {
            Text = group.Title,
            FontSize = 15,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        });
        sp.Children.Add(head);
        sp.Children.Add(Ui.Subtitle(group.Description));

        var footer = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        footer.Children.Add(Ui.Hint($"{count} 个工具"));
        var open = new Button { Content = "打开", FontSize = 12, Padding = new Thickness(12, 4, 12, 4), MinWidth = 0 };
        open.Click += (_, __) => _navigate(group.Tag);
        footer.Children.Add(open);
        sp.Children.Add(footer);

        return sp;
    }

    private FrameworkElement BuildSecurityNote()
    {
        var sp = Ui.Stack(6);
        sp.Children.Add(new TextBlock { Text = "安全说明", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        sp.Children.Add(Ui.Subtitle(
            "所有密钥、口令与明文只在内存中处理，不写入磁盘、不上传网络。关闭窗口即结束引擎进程。" +
            "ECB 模式与 RSA-1024 仅用于兼容旧系统，生产环境请使用 AEAD 模式与 2048 位以上密钥。"));
        return Ui.Card(sp);
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_loadedOnce) return;
        _loadedOnce = true;
        await Task.Delay(600); // 引擎在窗口创建后启动，稍等再检测
        await CheckEngineAsync();
    }

    private async Task CheckEngineAsync()
    {
        if (!_engine.IsRunning)
        {
            _engineState.Text = "引擎未运行";
            _engineState.Opacity = 0.9;
            _engineDetail.Text = "请确认 CryptoKitEngine.exe 与主程序位于同一目录，然后到设置页重启引擎。";
            return;
        }

        try
        {
            var info = await _engine.CallRawAsync("Version", TimeSpan.FromSeconds(10), Array.Empty<object?>());
            var version = info.TryGetProperty("version", out var v) ? v.GetString() : "?";
            var methods = info.TryGetProperty("methods", out var m) ? m.GetInt32() : 0;
            var go = info.TryGetProperty("go", out var g) ? g.GetString() : "?";
            var arch = info.TryGetProperty("arch", out var a) ? a.GetString() : "?";

            _engineState.Text = "引擎运行中";
            _engineDetail.Text = $"版本 {version} · {methods} 个方法 · {go} / {arch}";
        }
        catch (Exception ex)
        {
            _engineState.Text = "引擎通信失败";
            _engineDetail.Text = ex.Message;
        }
    }
}
