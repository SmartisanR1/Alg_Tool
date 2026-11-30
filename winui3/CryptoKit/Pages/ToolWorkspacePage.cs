using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>
/// 单工具工作区：左侧算法树选中工具后，右侧显示这个工具的
/// 参数区（上）+ 结果区（下），一屏内完成输入、执行、查看结果。
/// 内容限宽居中，超宽屏不会把设置行拉成一条长带。
/// </summary>
public sealed class ToolWorkspacePage : Page
{
    private readonly ToolView _view;

    public ToolWorkspacePage(ToolSpec spec, EngineClient engine,
        Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo)
    {
        _view = new ToolView(spec, engine, sendTo);

        var host = new StackPanel
        {
            MaxWidth = 1280,
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        host.Children.Add(_view);

        Content = new ScrollViewer
        {
            Content = host,
            Padding = new Thickness(32, 18, 32, 32),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
    }

    /// <summary>把上一步结果按字段名填入本工具参数。</summary>
    public void ApplyResult(IReadOnlyDictionary<string, string> payload) => _view.ApplyResult(payload);

    /// <summary>供 Ctrl+Shift+C 复制当前结果主值。</summary>
    public void CopyLastResult() => _view.CopyLastResult();
}
