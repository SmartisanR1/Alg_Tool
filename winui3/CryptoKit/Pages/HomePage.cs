using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>Welcome screen with clear starting points, recent work and algorithm families.</summary>
public sealed class HomePage : Page
{
    public HomePage(AppSettings settings, Action<ToolSpec> openTool, Action<GroupSpec> openGroup)
    {
        var content = new StackPanel { Spacing = 28, MaxWidth = 1120, HorizontalAlignment = HorizontalAlignment.Center };
        content.Children.Add(BuildWelcome(settings, openTool));
        content.Children.Add(BuildQuickStarts(openTool));
        content.Children.Add(BuildFamilies(openGroup));

        Content = new ScrollViewer
        {
            Content = content,
            Padding = new Thickness(44, 36, 44, 40),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
    }

    private static FrameworkElement BuildWelcome(AppSettings settings, Action<ToolSpec> openTool)
    {
        var body = new Grid { ColumnSpacing = 40 };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(300) });

        var intro = new StackPanel { Spacing = 14, VerticalAlignment = VerticalAlignment.Center, Padding = new Thickness(8, 12, 0, 12) };
        intro.Children.Add(Ui.Chip("CRYPTOKIT  /  LOCAL CRYPTOGRAPHY"));
        intro.Children.Add(Ui.HeroTitle("让密码工具\n回到清晰、可靠。"));
        intro.Children.Add(Ui.Subtitle("加密、摘要、密钥与协议调试，一处完成。数据只在本机处理。"));
        var searchHint = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 10, 0, 0) };
        searchHint.Children.Add(Ui.Icon("\uE721", 14));
        searchHint.Children.Add(Ui.Text("Ctrl + K  搜索 150+ 个算法工具", 12, secondary: true));
        intro.Children.Add(searchHint);
        body.Children.Add(intro);

        var recent = new StackPanel { Spacing = 12 };
        var recentHead = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        recentHead.Children.Add(Ui.Icon("\uE823", 16));
        recentHead.Children.Add(Ui.Title("继续使用", 14));
        recent.Children.Add(recentHead);
        var last = settings.RecentTools.Select(ToolCatalog.Find).FirstOrDefault(t => t is not null);
        if (last is not null)
        {
            recent.Children.Add(Ui.Subtitle(last.Title));
            recent.Children.Add(Ui.Text(last.Description, 12, secondary: true));
            recent.Children.Add(Ui.Button("打开工具", (_, __) => openTool(last), accent: true));
        }
        else
        {
            recent.Children.Add(Ui.Subtitle("还没有最近使用的工具"));
            recent.Children.Add(Ui.Text("从下面选择一个常用工具，或浏览算法分类。", 12, secondary: true));
        }
        var recentCard = Ui.Card(recent, 20);
        recentCard.MaxWidth = 360;
        body.Children.Add(recentCard);
        Grid.SetColumn(recentCard, 1);
        bool? stackedLayout = null;
        body.SizeChanged += (_, e) =>
        {
            var stacked = e.NewSize.Width < 700;
            if (stackedLayout == stacked) return;
            stackedLayout = stacked;
            body.ColumnDefinitions[1].Width = stacked ? new GridLength(0) : new GridLength(300);
            body.RowDefinitions.Clear();
            if (stacked)
            {
                body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                body.ColumnSpacing = 0;
                Grid.SetColumn(recentCard, 0);
                Grid.SetRow(recentCard, 1);
                recentCard.Margin = new Thickness(0, 18, 0, 0);
                recentCard.MaxWidth = double.PositiveInfinity;
            }
            else
            {
                body.ColumnSpacing = 40;
                Grid.SetColumn(recentCard, 1);
                Grid.SetRow(recentCard, 0);
                recentCard.Margin = new Thickness(0);
                recentCard.MaxWidth = 360;
            }
        };
        return Ui.Card(body, 24);
    }

    private static FrameworkElement BuildQuickStarts(Action<ToolSpec> openTool)
    {
        var section = new StackPanel { Spacing = 12 };
        section.Children.Add(Ui.Title("从常用操作开始", 18));
        var grid = new Grid { ColumnSpacing = 12 };
        var methods = new[] { "Hash", "AESEncrypt", "DeriveKey", "SendPacket" };
        var icons = new[] { "\uE8A5", "\uE72E", "\uE8D7", "\uE774" };
        for (var i = 0; i < methods.Length; i++)
        {
            var spec = ToolCatalog.Find(methods[i]);
            if (spec is null) continue;
            var stack = new StackPanel { Spacing = 12 };
            var icon = new Border { Width = 34, Height = 34, CornerRadius = new CornerRadius(10), Background = Ui.ThemeBrush("AccentFillColorTertiaryBrush") };
            icon.Child = new FontIcon { Glyph = icons[i], FontFamily = Ui.IconFont, FontSize = 16, Foreground = Ui.ThemeBrush("AccentTextFillColorPrimaryBrush"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            stack.Children.Add(icon);
            stack.Children.Add(Ui.Title(spec.Title, 14));
            stack.Children.Add(Ui.Hint(spec.Group == "network" ? "协议与报文" : ToolCatalog.Group(spec.Group).Title));
            var card = new Button
            {
                Content = Ui.Card(stack, 16),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(0), BorderThickness = new Thickness(0), Background = null,
                MinHeight = 132,
            };
            card.Click += (_, __) => openTool(spec);
            Grid.SetColumn(card, i);
            Grid.SetRow(card, 0);
            grid.Children.Add(card);
        }
        var currentColumns = 0;
        grid.SizeChanged += (_, e) =>
        {
            var columns = e.NewSize.Width >= 940 ? 4 : e.NewSize.Width >= 560 ? 2 : 1;
            if (columns == currentColumns) return;
            currentColumns = columns;
            grid.ColumnDefinitions.Clear();
            grid.RowDefinitions.Clear();
            for (var i = 0; i < columns; i++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var rows = (grid.Children.Count + columns - 1) / columns;
            for (var i = 0; i < rows; i++) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            for (var i = 0; i < grid.Children.Count; i++)
            {
                if (grid.Children[i] is not FrameworkElement child) continue;
                Grid.SetColumn(child, i % columns);
                Grid.SetRow(child, i / columns);
            }
        };
        section.Children.Add(grid);
        return section;
    }

    private static FrameworkElement BuildFamilies(Action<GroupSpec> openGroup)
    {
        var section = new StackPanel { Spacing = 12 };
        section.Children.Add(Ui.Title("按类别浏览", 18));
        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        for (var i = 0; i < ToolCatalog.Groups.Length; i++)
        {
            var group = ToolCatalog.Groups[i];
            var tools = ToolCatalog.ByGroup(group.Tag).ToArray();
            var stack = new StackPanel { Spacing = 6 };
            var heading = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            heading.Children.Add(Ui.Icon(group.Glyph, 18));
            heading.Children.Add(Ui.Title(group.Title, 15));
            stack.Children.Add(heading);
            stack.Children.Add(Ui.Text(group.Description, 12, secondary: true));
            stack.Children.Add(Ui.Hint($"{tools.Length} 个工具"));
            var card = new Button
            {
                Content = Ui.Card(stack, 16),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(0),
                BorderThickness = new Thickness(0),
                Background = null,
                MinHeight = 108,
            };
            card.Click += (_, __) => openGroup(group);
            ToolTipService.SetToolTip(card, "浏览此分类下的全部工具");
            Grid.SetColumn(card, i);
            grid.Children.Add(card);
        }
        var currentColumns = 0;
        grid.SizeChanged += (_, e) =>
        {
            var columns = e.NewSize.Width >= 720 ? 2 : 1;
            if (columns == currentColumns) return;
            currentColumns = columns;
            grid.ColumnDefinitions.Clear();
            grid.RowDefinitions.Clear();
            for (var i = 0; i < columns; i++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var rows = (grid.Children.Count + columns - 1) / columns;
            for (var i = 0; i < rows; i++) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            for (var i = 0; i < grid.Children.Count; i++)
            {
                if (grid.Children[i] is not FrameworkElement child) continue;
                Grid.SetColumn(child, i % columns);
                Grid.SetRow(child, i / columns);
            }
        };
        section.Children.Add(grid);
        return section;
    }
}
