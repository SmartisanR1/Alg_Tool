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
    public string[] DisplayOptions { get; private set; } = Array.Empty<string>();
    public string Hint { get; init; } = "";
    public int Rows { get; init; } = 4;
    /// <summary>Hex 字段默认是否以「文本」模式输入（自动 UTF-8 转 Hex）。</summary>
    public bool TextDefault { get; init; }
    /// <summary>Hex-only input: omit the text-mode switch for cryptographic payloads.</summary>
    public bool HexOnly { get; init; }
    public bool Save { get; init; }
    /// <summary>下拉框的值是否为整数（引擎字段为 int 时必须置 true）。</summary>
    public bool Numeric { get; init; }
    /// <summary>短字段并排放置，适用于模式、密钥长度和 IV 等参数。</summary>
    public bool Compact { get; init; }

    // ── 排版与显隐（由 In / ShowWhen 链式设置）────────────────────────
    /// <summary>表单分组名，为空则该字段不分组。</summary>
    public string Section { get; set; } = "";
    /// <summary>显隐依赖的字段名，为空表示始终显示。</summary>
    public string ShowWhenField { get; set; } = "";
    /// <summary>依赖字段取这些值之一时才显示。</summary>
    public string[] ShowWhenValues { get; set; } = Array.Empty<string>();

    /// <summary>归入表单分组，例如 <c>.In("连接")</c>。</summary>
    public FieldSpec In(string section)
    {
        Section = section;
        return this;
    }

    public FieldSpec AsCompact() => new()
    {
        Name = Name, Label = Label, Kind = Kind, Default = Default, Options = Options,
        Hint = Hint, Rows = Rows, TextDefault = TextDefault, HexOnly = HexOnly,
        Save = Save, Numeric = Numeric, Compact = true, Section = Section, DisplayOptions = DisplayOptions,
        ShowWhenField = ShowWhenField, ShowWhenValues = ShowWhenValues,
    };

    /// <summary>为协议值指定易读的界面名称；提交给引擎的仍是 Options 中的原值。</summary>
    public FieldSpec WithLabels(params string[] labels)
    {
        DisplayOptions = labels;
        return this;
    }

    /// <summary>
    /// 条件显示：只有 <paramref name="field"/> 取到指定值之一时才出现。
    /// 典型用法：明文发送时不显示证书参数，TLCP 才显示加密证书。
    /// </summary>
    public FieldSpec ShowWhen(string field, params string[] values)
    {
        ShowWhenField = field;
        ShowWhenValues = values;
        return this;
    }

    public static FieldSpec Text(string name, string label, string def = "", string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Text, Default = def, Hint = hint };

    public static FieldSpec Multi(string name, string label, string def = "", int rows = 5, string hint = "")
        => new() { Name = name, Label = label, Kind = FieldKind.Multiline, Default = def, Rows = rows, Hint = hint };

    public static FieldSpec Hex(string name, string label, string def = "", bool textDefault = false, int rows = 4, string hint = "", bool hexOnly = false)
        => new() { Name = name, Label = label, Kind = FieldKind.Hex, Default = def, TextDefault = textDefault, Rows = rows, Hint = hint, HexOnly = hexOnly };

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

    /// <summary>
    /// 结果只展示这些字段（按给定顺序）。用于密钥生成结果：引擎会一次性返回
    /// PEM / DER / 裸密钥多套表示，界面只呈现可直接使用的那一套，避免用户
    /// 面对多个「公钥 / 私钥」不知道该复制哪个。
    /// </summary>
    public string[]? ResultFields { get; set; }

    /// <summary>配对操作的引擎方法名；用于同一表单上的加密/解密按钮。</summary>
    public string? PairedMethod { get; set; }

    /// <summary>用于全局搜索匹配。</summary>
    public string SearchText => $"{Title} {Method} {Description}";

    /// <summary>限制结果展示字段，例如 <c>.Result("rawPriv", "rawPub")</c>。</summary>
    public ToolSpec Result(params string[] fields)
    {
        ResultFields = fields;
        return this;
    }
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
