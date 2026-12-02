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
        var content = new StackPanel { Spacing = 16, MaxWidth = 1180, HorizontalAlignment = HorizontalAlignment.Stretch };
        content.Children.Add(Ui.PageHeader(group.Title, group.Description, group.Glyph));
        content.Children.Add(Ui.Hint($"{tools.Length} 个工作区 · 选择一个算法开始操作"));

        var list = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        var cards = new List<Button>();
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
            cards.Add(button);
        }
        void LayoutCards(double width)
        {
            var columns = width >= 920 ? 2 : 1;
            list.Children.Clear();
            list.ColumnDefinitions.Clear();
            list.RowDefinitions.Clear();
            for (var col = 0; col < columns; col++)
                list.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var rows = (int)Math.Ceiling(cards.Count / (double)columns);
            for (var rowIndex = 0; rowIndex < rows; rowIndex++)
                list.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            for (var i = 0; i < cards.Count; i++)
            {
                Grid.SetColumn(cards[i], i % columns);
                Grid.SetRow(cards[i], i / columns);
                list.Children.Add(cards[i]);
            }
        }
        list.SizeChanged += (_, args) => LayoutCards(args.NewSize.Width);
        Loaded += (_, __) => LayoutCards(list.ActualWidth);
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
