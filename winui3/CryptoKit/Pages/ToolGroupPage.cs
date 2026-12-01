using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;

namespace CryptoKit.Pages;

/// <summary>Overview for one algorithm family, with direct and clearly labelled tool entry points.</summary>
public sealed class ToolGroupPage : Page
{
    public ToolGroupPage(GroupSpec group, IEnumerable<ToolFamily> items, Action<ToolFamily> openFamily)
    {
        var tools = items.ToArray();
        var content = new StackPanel { Spacing = 18, MaxWidth = 1040, HorizontalAlignment = HorizontalAlignment.Stretch };
        content.Children.Add(Ui.PageHeader(group.Title, group.Description, group.Glyph));
        content.Children.Add(Ui.Hint($"此分类包含 {tools.Length} 个算法工作区。相关操作会集中在同一工作区内。"));

        var list = new StackPanel { Spacing = 8 };
        foreach (var family in tools)
        {
            var row = new Grid { ColumnSpacing = 18 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var text = new StackPanel { Spacing = 4 };
            text.Children.Add(Ui.Title(family.Title, 14));
            text.Children.Add(Ui.Text(family.Description, 12, secondary: true));
            row.Children.Add(text);
            var method = Ui.Chip($"{family.Tools.Length} 项操作");
            Grid.SetColumn(method, 1);
            row.Children.Add(method);
            var button = new Button
            {
                Content = row,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(14, 12, 14, 12),
            };
            button.Click += (_, __) => openFamily(family);
            list.Children.Add(button);
        }
        content.Children.Add(list);
        Content = new ScrollViewer
        {
            Content = content,
            Padding = new Thickness(40, 34, 40, 40),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
    }
}
