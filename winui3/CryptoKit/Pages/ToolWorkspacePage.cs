using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using CryptoKit.Catalog;
using CryptoKit.Controls;
using CryptoKit.Services;

namespace CryptoKit.Pages;

/// <summary>
/// 单工具工作区：左侧算法树选中工具后，右侧显示这个工具的
/// 依复杂度选择内容宽度；输入与结果是否并排由 ToolView 按可用窗口宽度响应。
/// </summary>
public sealed class ToolWorkspacePage : Page
{
    private readonly ToolView _view;

    public ToolWorkspacePage(ToolSpec spec, EngineClient engine,
        Action<ToolSpec, IReadOnlyDictionary<string, string>>? sendTo)
    {
        _view = new ToolView(spec, engine, sendTo);
        var complexity = spec.Group == "network" || spec.Group == "cert" || spec.Group == "pqc"
            ? WorkspaceComplexity.Expanded
            : spec.Fields.Count(f => f.Kind is FieldKind.Hex or FieldKind.Multiline or FieldKind.File or FieldKind.SaveFile) >= 2
                ? WorkspaceComplexity.Standard : WorkspaceComplexity.Compact;
        _view.MaxWidth = complexity switch
        {
            WorkspaceComplexity.Compact => 880,
            WorkspaceComplexity.Standard => 1320,
            _ => 1580,
        };
        _view.HorizontalAlignment = HorizontalAlignment.Stretch;

        var host = new Grid();
        host.Children.Add(_view);
        Content = new ScrollViewer
        {
            Content = host,
            Padding = new Thickness(complexity == WorkspaceComplexity.Compact ? 48 : 36, 32,
                complexity == WorkspaceComplexity.Compact ? 48 : 36, 40),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
    }

    private enum WorkspaceComplexity { Compact, Standard, Expanded }

    /// <summary>把上一步结果按字段名填入本工具参数。</summary>
    public void ApplyResult(IReadOnlyDictionary<string, string> payload) => _view.ApplyResult(payload);

    /// <summary>供 Ctrl+Shift+C 复制当前结果主值。</summary>
    public void CopyLastResult() => _view.CopyLastResult();
}
