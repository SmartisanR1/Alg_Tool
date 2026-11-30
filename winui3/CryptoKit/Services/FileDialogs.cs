using Windows.Storage.Pickers;

namespace CryptoKit.Services;

/// <summary>
/// WinUI3 原生文件选择。选择/保存由前端完成，引擎只接收路径或文件内容，
/// 不参与任何窗口/对话框逻辑。
/// </summary>
public static class FileDialogs
{
    /// <summary>打开单个文件，返回完整路径；取消返回 null。</summary>
    public static async Task<string?> PickOpenAsync(string title, params string[] extensions)
    {
        try
        {
            var picker = new FileOpenPicker
            {
                SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            };
            WinRT.Interop.InitializeWithWindow.Initialize(picker, App.WindowHandle);
            picker.FileTypeFilter.Clear();
            if (extensions.Length == 0)
            {
                picker.FileTypeFilter.Add("*");
            }
            else
            {
                foreach (var ext in extensions)
                    picker.FileTypeFilter.Add(ext.StartsWith('.') ? ext : "." + ext);
            }

            var file = await picker.PickSingleFileAsync();
            return file?.Path;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>选择保存位置，返回完整路径；取消返回 null。</summary>
    public static async Task<string?> PickSaveAsync(string title, string suggestedName, string extension)
    {
        try
        {
            var picker = new FileSavePicker
            {
                SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
                SuggestedFileName = suggestedName,
            };
            WinRT.Interop.InitializeWithWindow.Initialize(picker, App.WindowHandle);
            var ext = extension.StartsWith('.') ? extension : "." + extension;
            picker.FileTypeChoices.Clear();
            picker.FileTypeChoices.Add($"{ext.TrimStart('.').ToUpperInvariant()} 文件", new List<string> { ext });
            var file = await picker.PickSaveFileAsync();
            return file?.Path;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>读取文本文件（证书 / PEM / ASN.1 等）。失败返回 null。</summary>
    public static string? ReadText(string path)
    {
        try { return File.ReadAllText(path); }
        catch { return null; }
    }
}
