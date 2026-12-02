using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Controls;
using CryptoKit.Services;
using Windows.Storage;
using Windows.System;

namespace CryptoKit.Pages;

/// <summary>
/// 设置 · 关于：引擎状态与重启、调用日志、版本信息、主题、安全说明与相关文件。
/// 日志只记录方法名/耗时/成败，不记录任何请求体或密钥。
/// 版式沿用工具页：页面标题 → 分组标题 → 设置卡片。
/// </summary>
public sealed class SettingsPage : Page
{
    private readonly EngineClient _engine;
    private readonly AppSettings _settings;
    private readonly Action<ElementTheme> _applyTheme;
    private readonly ComboBox _themePicker;

    private readonly TextBlock _engineState;
    private readonly TextBlock _engineDetail;
    private readonly TextBlock _versionInfo;
    private readonly ListView _logList = new();
    private readonly InfoBar _notice;

    public SettingsPage(EngineClient engine, AppSettings settings, Action<ElementTheme> applyTheme)
    {
        _engine = engine;
        _settings = settings;
        _applyTheme = applyTheme;
        _themePicker = new ComboBox { MinWidth = 160, HorizontalAlignment = HorizontalAlignment.Right };
        _themePicker.Items.Add("跟随系统");
        _themePicker.Items.Add("浅色");
        _themePicker.Items.Add("深色");
        _themePicker.SelectedIndex = settings.Theme switch
        {
            ElementTheme.Light => 1,
            ElementTheme.Dark => 2,
            _ => 0,
        };
        _themePicker.SelectionChanged += OnThemeChanged;

        _engineState = Ui.Text("检测中…", 14);
        _engineDetail = Ui.Hint("");
        _versionInfo = Ui.Hint("");
        _notice = new InfoBar
        {
            IsOpen = false,
            IsClosable = true,
            Severity = InfoBarSeverity.Informational,
        };

        Content = new ScrollViewer
        {
            Content = Build(),
            Padding = new Thickness(32, 18, 32, 32),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };

        Loaded += OnLoaded;
    }

    private FrameworkElement Build()
    {
        var root = new StackPanel
        {
            Spacing = 18,
            MaxWidth = 1280,
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };

        var head = new StackPanel { Spacing = 6 };
        head.Children.Add(Ui.PageHeader(
            "设置 · 关于",
            "CryptoKit 1.0.0 · WinUI3 前端 + Go 独立引擎。所有计算都在本机完成，密钥不落盘、不出网。",
            "\uE713"));
        root.Children.Add(head);

        root.Children.Add(BuildGroup("外观", BuildAppearanceCard()));
        root.Children.Add(BuildGroup("运行状态", BuildEngineCard()));
        root.Children.Add(BuildGroup("调用日志", BuildLogCard()));
        root.Children.Add(BuildGroup("安全说明", BuildSecurityCard()));
        root.Children.Add(BuildGroup("相关文件", BuildFilesRow()));
        root.Children.Add(_notice);

        return root;
    }

    private FrameworkElement BuildAppearanceCard()
    {
        var row = Ui.SettingRow("应用主题", "跟随 Windows 设置，或为 CryptoKit 单独选择浅色或深色。", _themePicker);
        return Ui.Card(row);
    }

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        _settings.Theme = _themePicker.SelectedIndex switch
        {
            1 => ElementTheme.Light,
            2 => ElementTheme.Dark,
            _ => ElementTheme.Default,
        };
        _applyTheme(_settings.Theme);
        _settings.Save();
    }

    private static FrameworkElement BuildGroup(string title, UIElement content)
    {
        var sp = new StackPanel { Spacing = 8 };
        sp.Children.Add(Ui.SectionHeader(title));
        sp.Children.Add(content);
        return sp;
    }

    private FrameworkElement BuildEngineCard()
    {
        var sp = new StackPanel { Spacing = 6 };
        sp.Children.Add(_engineState);
        sp.Children.Add(_engineDetail);
        sp.Children.Add(_versionInfo);
        sp.Children.Add(Spacer(4));
        sp.Children.Add(Ui.ButtonRow(
            Ui.Button("重新检测", (_, __) => _ = RefreshAsync()),
            Ui.Button("重启引擎", OnRestart)));
        return Ui.Card(sp);
    }

    private static FrameworkElement Spacer(double height) => new Border { Height = height };

    private FrameworkElement BuildLogCard()
    {
        var sp = new StackPanel { Spacing = 10 };
        sp.Children.Add(Ui.Subtitle("最近 200 次调用，仅记录方法、耗时与成败，不含密钥与请求内容。"));

        _logList.MaxHeight = 300;
        _logList.SelectionMode = ListViewSelectionMode.None;
        _logList.FontSize = 12;
        sp.Children.Add(_logList);

        sp.Children.Add(Ui.ButtonRow(
            Ui.LinkButton("刷新", (_, __) => RefreshLog()),
            Ui.LinkButton("清空", OnClearLog),
            Ui.LinkButton("导出 TXT", OnExportLog)));
        return Ui.Card(sp);
    }

    private FrameworkElement BuildSecurityCard()
    {
        var sp = new StackPanel { Spacing = 8 };
        sp.Children.Add(Ui.Text(
            "所有计算在本机完成，密钥、口令与明文只在内存中处理，不上传网络；" +
            "程序不持久化任何私钥或会话密钥，关闭窗口即结束引擎进程。", 13));
        sp.Children.Add(Ui.Hint(
            "ECB 模式与 RSA-1024 仅用于兼容旧系统；生产环境请使用 GCM/CCM 等 AEAD 模式与 2048 位以上密钥。" +
            "证书页由内置测试 CA 签发，不能用于生产环境。"));
        return Ui.Card(sp);
    }

    private FrameworkElement BuildFilesRow()
    {
        var buttons = Ui.ButtonRow(
            Ui.Button("打开设置文件", OnOpenSettingsFile),
            Ui.Button("打开日志目录", OnOpenLogFolder));
        return Ui.SettingRow("本机文件", _settings.SettingsPath, buttons);
    }

    // ── 行为 ──────────────────────────────────────────────────────────

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        await Task.Delay(300); // 引擎在窗口创建后启动，稍等再检测
        await RefreshAsync();
        RefreshLog();
    }

    private async Task RefreshAsync()
    {
        if (!_engine.IsRunning)
        {
            _engineState.Text = "引擎未运行";
            _engineDetail.Text = "请确认 CryptoKitEngine.exe 与主程序在同一目录，或点击「重启引擎」。";
            _versionInfo.Text = "";
            return;
        }

        try
        {
            var info = await _engine.CallRawAsync("Version", TimeSpan.FromSeconds(5));
            var version = ReadString(info, "version");
            var go = ReadString(info, "go");
            var os = ReadString(info, "os");
            var arch = ReadString(info, "arch");
            var methods = info.TryGetProperty("methods", out var m) && m.TryGetInt32(out var n) ? n : 0;

            _engineState.Text = "引擎运行中";
            _engineDetail.Text = "进程正常，可通过 stdio JSON-RPC 调用。";
            _versionInfo.Text = $"引擎 {version} · {methods} 个可调用方法 · {go} / {os} / {arch}";
        }
        catch (Exception ex)
        {
            _engineState.Text = "引擎通信失败";
            _engineDetail.Text = ex.Message;
            _versionInfo.Text = "";
        }
    }

    private static string ReadString(System.Text.Json.JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == System.Text.Json.JsonValueKind.String
            ? value.GetString() ?? ""
            : "?";

    private void RefreshLog()
    {
        var calls = _engine.RecentCalls;
        _logList.ItemsSource = calls.Count == 0
            ? new[] { "（暂无调用记录）" }
            : calls.Select(c => c.Summary).ToArray();
    }

    private void Notify(string title, string message, bool error = false)
    {
        _notice.Severity = error ? InfoBarSeverity.Error : InfoBarSeverity.Success;
        _notice.Title = title;
        _notice.Message = message;
        _notice.IsOpen = true;
    }

    private void OnRestart(object sender, RoutedEventArgs e)
    {
        try
        {
            _engine.Restart();
            Notify("引擎已重启", "现在可以重新执行工具。");
        }
        catch (Exception ex)
        {
            Notify("重启失败", ex.Message, error: true);
        }
        _ = RefreshAsync();
    }

    private void OnClearLog(object sender, RoutedEventArgs e)
    {
        _engine.ClearLog();
        RefreshLog();
        Notify("已清空", "调用日志已清空。");
    }

    private async void OnExportLog(object sender, RoutedEventArgs e)
    {
        var path = await FileDialogs.PickSaveAsync("导出调用日志", "cryptokit-calls", ".txt");
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            var lines = _engine.RecentCalls.Select(c =>
                $"{c.Time:yyyy-MM-dd HH:mm:ss}\t{c.Method}\t{c.ElapsedMs} ms\t{(c.Success ? "成功" : "失败")}\t{c.Error}");
            await File.WriteAllLinesAsync(path, lines);
            Notify("已导出", path);
        }
        catch (Exception ex)
        {
            Notify("导出失败", ex.Message, error: true);
        }
    }

    private async void OnOpenSettingsFile(object sender, RoutedEventArgs e)
    {
        try
        {
            var file = await StorageFile.GetFileFromPathAsync(_settings.SettingsPath);
            await Launcher.LaunchFileAsync(file);
        }
        catch (Exception ex)
        {
            Notify("打开失败", ex.Message, error: true);
        }
    }

    private async void OnOpenLogFolder(object sender, RoutedEventArgs e)
    {
        try
        {
            var dir = Path.GetDirectoryName(_settings.SettingsPath);
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir))
            {
                Notify("目录不存在", "尚未生成日志文件。");
                return;
            }
            var folder = await StorageFolder.GetFolderFromPathAsync(dir);
            await Launcher.LaunchFolderAsync(folder);
        }
        catch (Exception ex)
        {
            Notify("打开失败", ex.Message, error: true);
        }
    }
}
