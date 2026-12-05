using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>
/// 单工具工作区：工具面板填满导航右侧的可用空间；输入与结果按窗口宽度自适应。
/// </summary>
public sealed class ToolWorkspacePage : Page
{
    private readonly ToolView _view;

    public ToolWorkspacePage(ToolSpec spec, EngineClient engine,
        Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo)
    {
        _view = new ToolView(spec, engine, sendTo);
        _view.HorizontalAlignment = HorizontalAlignment.Stretch;
        Content = new ScrollViewer
        {
            Content = _view,
            Padding = new Thickness(20, 16, 20, 20),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
    }

    /// <summary>把上一步结果按字段名填入本工具参数。</summary>
    public void ApplyResult(IReadOnlyDictionary<string, string> payload) => _view.ApplyResult(payload);

    /// <summary>供 Ctrl+Shift+C 复制当前结果主值。</summary>
    public void CopyLastResult() => _view.CopyLastResult();
}
