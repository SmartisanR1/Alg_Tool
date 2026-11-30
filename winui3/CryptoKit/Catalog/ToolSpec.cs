namespace CryptoKit.Catalog;

/// <summary>字段控件类型。决定了通用表单如何渲染与取值。</summary>
public enum FieldKind
{
    Text,       // 单行文本
    Multiline,  // 多行文本
    Hex,        // Hex（可切换为文本自动转 Hex）
    Int,        // 整数
    Combo,      // 下拉选择
    Bool,       // 复选框
    File,       // 打开文件
    SaveFile,   // 保存文件
    StringList, // 逗号/换行分隔的字符串数组
}

/// <summary>参数如何传给 Go 引擎方法。</summary>
public enum ArgMode
{
    Object,     // 单个请求对象：params:[{...}]
    Positional, // 多个位置参数：params:[a,b]
    None,       // 无参数：params:[]
}

/// <summary>
/// 一个引擎参数的声明。Name 必须与 Go 结构体的 json tag 完全一致，
/// 否则引擎收到空值。
/// </summary>
public sealed class FieldSpec
{
    public required string Name { get; init; }
    public required string Label { get; init; }
    public FieldKind Kind { get; init; } = FieldKind.Text;
    public string Default { get; init; } = "";
    public string[] Options { get; init; } = Array.Empty<string>();
    public string Hint { get; init; } = "";
    public int Rows { get; init; } = 4;
    /// <summary>Hex 字段默认是否以「文本」模式输入（自动 UTF-8 转 Hex）。</summary>
    public bool TextDefault { get; init; }
    public bool Save { get; init; }
    /// <summary>下拉框的值是否为整数（引擎字段为 int 时必须置 true）。</summary>
    public bool Numeric { get; init; }

    public static FieldSpec Text(string name, string label, string def = "", string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Text, Default = def, Hint = hint };

    public static FieldSpec Multi(string name, string label, string def = "", int rows = 5, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Multiline, Default = def, Rows = rows, Hint = hint };

    public static FieldSpec Hex(string name, string label, string def = "", bool textDefault = false, int rows = 4, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Hex, Default = def, TextDefault = textDefault, Rows = rows, Hint = hint };

    public static FieldSpec Int(string name, string label, int def = 0, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Int, Default = def.ToString(), Hint = hint };

    public static FieldSpec Combo(string name, string label, string[] options, string def = "", string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Combo, Options = options, Default = def, Hint = hint };

    /// <summary>数值型下拉框：界面显示字符串，传给引擎的是整数。</summary>
    public static FieldSpec ComboInt(string name, string label, string[] options, int def, string hint = "")
        => new()
        {
            Name = name, Label = label, Kind = FieldKind.Combo, Options = options,
            Default = def.ToString(), Hint = hint, Numeric = true,
        };

    public static FieldSpec Bool(string name, string label, bool def = false, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Bool, Default = def ? "true" : "false", Hint = hint };

    public static FieldSpec File(string name, string label, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.File, Hint = hint };

    public static FieldSpec SaveFile(string name, string label, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.SaveFile, Hint = hint };

    public static FieldSpec List(string name, string label, string def = "", string hint = "多个值用逗号或换行分隔")
        => new() { Name = name, Label = label, Kind = FieldKind.StringList, Default = def, Hint = hint };
}

/// <summary>一个可执行的引擎方法 = 一个工具标签页。</summary>
public sealed class ToolSpec
{
    public required string Method { get; init; }
    public required string Title { get; init; }
    public required string Group { get; init; }
    public string Description { get; init; } = "";
    public string Note { get; init; } = "";
    public FieldSpec[] Fields { get; init; } = Array.Empty<FieldSpec>();
    public ArgMode Mode { get; init; } = ArgMode.Object;
    public bool LongRunning { get; init; }
    public int TimeoutSeconds { get; init; } = 60;

    /// <summary>用于全局搜索匹配。</summary>
    public string SearchText => $"{Title} {Method} {Description}";
}

/// <summary>导航分组元数据。</summary>
public sealed class GroupSpec
{
    // 由构造函数统一赋值，不用 required（否则 new(...) 调用点必须写对象初始化器）。
    public string Tag { get; init; }
    public string Title { get; init; }
    public string Description { get; init; }
    public string Glyph { get; init; }

    public GroupSpec(string tag, string title, string description, string glyph)
    {
        Tag = tag;
        Title = title;
        Description = description;
        Glyph = glyph;
    }
}
