using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

public sealed class RecentToolsPage : Page
{
    public RecentToolsPage(AppSettings settings, Action<ToolSpec> openTool)
    {
        var stack = new StackPanel { Spacing = 14, MaxWidth = 980, HorizontalAlignment = HorizontalAlignment.Stretch };
        stack.Children.Add(Ui.PageHeader("最近使用", "快速回到最近打开的算法工具。", "\uE823"));
        var recent = settings.RecentTools.Select(ToolCatalog.Find).Where(t => t is not null).Cast<ToolSpec>().ToArray();
        if (recent.Length == 0)
        {
            stack.Children.Add(Ui.Card(Ui.Subtitle("还没有使用记录。打开任意工具后，它会出现在这里。")));
        }
        else
        {
            foreach (var tool in recent)
            {
                var row = new Grid { ColumnSpacing = 16 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var label = new StackPanel { Spacing = 4 };
                label.Children.Add(Ui.Title(tool.Title, 14));
                label.Children.Add(Ui.Text(tool.Description, 12, secondary: true));
                row.Children.Add(label);
                var button = Ui.Button("打开", (_, __) => openTool(tool));
                Grid.SetColumn(button, 1);
                row.Children.Add(button);
                stack.Children.Add(Ui.Card(row, 14));
            }
        }
        Content = new ScrollViewer { Content = stack, Padding = new Thickness(40, 32, 40, 32), VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    }
}
