using System.Text;
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace CryptoKit.Controls;

/// <summary>
/// 通用结果展示：直接读取引擎返回的 JsonElement，按字段逐项渲染，
/// 不需要为 30 多个结果结构体各写一份模型。
/// 每条结果是一个内嵌表面：字段名 + 字节数 + 复制，下面是可滚动的等宽文本。
/// </summary>
public sealed class ResultPanel : StackPanel
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    private static readonly Dictionary<string, string> Labels = new()
    {
        ["data"] = "数据",
        ["extra"] = "附加信息",
        ["privateKey"] = "私钥",
        ["publicKey"] = "公钥",
        ["privHex"] = "私钥（Hex，复制到解密 / 签名）",
        ["pubHex"] = "公钥（Hex，复制到加密 / 验签）",
        ["rawPriv"] = "私钥 · 裸 Hex（32 字节，用于解密 / 签名）",
        ["rawPub"] = "公钥 · 裸 Hex（64 字节，用于加密 / 验签）",
        ["masterPrivateKey"] = "主私钥",
        ["masterPublicKey"] = "主公钥",
        ["ciphertext"] = "密文",
        ["sharedSecret"] = "共享密钥",
        ["signature"] = "签名",
        ["key"] = "密钥 / 私钥",
        ["block"] = "PIN Block",
        ["random"] = "随机数",
        ["pvv"] = "PVV",
        ["cvv"] = "CVV",
        ["udk"] = "UDK",
        ["left"] = "左半结果",
        ["right"] = "右半结果",
        ["out"] = "输出",
        ["cert"] = "证书",
        ["csr"] = "CSR",
        ["root"] = "根证书",
        ["signCert"] = "签名证书",
        ["signKey"] = "签名私钥",
        ["encryptCert"] = "加密证书",
        ["enwrappedKey"] = "信封私钥",
        ["header"] = "JWT Header",
        ["payload"] = "JWT Payload",
        ["valid"] = "验证结果",
        ["protocol"] = "协议",
        ["cipherSuite"] = "密码套件",
        ["cipherSuiteId"] = "套件 ID",
        ["serverName"] = "服务器名称",
        ["tlsVersion"] = "TLS 版本",
        ["handshakeTimeMs"] = "握手耗时（ms）",
        ["peerCertificates"] = "对端证书",
        ["alpnProtocol"] = "ALPN 协议",
        ["sessionReused"] = "会话复用",
        ["curveUsed"] = "密钥交换曲线",
        ["response"] = "响应文本",
        ["responseHex"] = "响应 Hex",
        ["requestBytes"] = "请求字节数",
        ["responseBytes"] = "响应字节数",
        ["headerHex"] = "响应头 Hex",
        ["durationMs"] = "耗时（ms）",
        ["paramSet"] = "参数集",
        ["hrp"] = "HRP",
        ["certInfo"] = "证书信息",
        ["keyType"] = "密钥类型",
        ["pkcs1Pem"] = "PKCS#1 PEM",
        ["pkcs8Pem"] = "PKCS#8 PEM",
        ["publicPem"] = "公钥 PEM",
        ["derHex"] = "DER Hex",
        ["derBase64"] = "DER Base64",
        ["concurrency"] = "并发连接数",
        ["count"] = "每连接次数",
        ["totalRequests"] = "总请求数",
        ["successCount"] = "成功数",
        ["failCount"] = "失败数",
        ["totalTimeMs"] = "总耗时（ms）",
        ["avgLatencyMs"] = "平均延迟（ms）",
        ["minLatencyMs"] = "最小延迟（ms）",
        ["maxLatencyMs"] = "最大延迟（ms）",
        ["throughput"] = "吞吐（TPS）",
        ["bytesSent"] = "发送字节",
        ["bytesReceived"] = "接收字节",
        ["mbps"] = "带宽（Mbps）",
        ["version"] = "版本",
        ["go"] = "Go 运行时",
        ["os"] = "操作系统",
        ["arch"] = "架构",
        ["methods"] = "可调用方法数",
        ["sessionId"] = "会话 ID",
        ["port"] = "端口",
        ["serverStatus"] = "服务端状态",
        ["clientStatus"] = "客户端状态",
        ["serverTimeline"] = "服务端时间线",
        ["clientTimeline"] = "客户端时间线",
        ["serverMessages"] = "服务端消息",
        ["clientMessages"] = "客户端消息",
        ["keyPem"] = "私钥 PEM",
        ["certPem"] = "证书 PEM",
        ["caPem"] = "CA 证书 PEM",
    };

    public ResultPanel()
    {
        Spacing = 8;
        ShowEmpty("执行后在这里查看结果");
    }

    public void Clear() => Children.Clear();

    /// <summary>空状态：一句位置说明，避免结果区是一片空白。</summary>
    public void ShowEmpty(string message)
    {
        Clear();
        var box = new TextBlock
        {
            Text = message,
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 22, 0, 22),
            TextWrapping = TextWrapping.Wrap,
            TextAlignment = TextAlignment.Center,
        };
        Ui.Styled(box, "CkHint");
        Children.Add(box);
    }

    public void ShowError(string message)
    {
        Clear();
        Children.Add(new InfoBar
        {
            Severity = InfoBarSeverity.Error,
            IsOpen = true,
            IsClosable = false,
            Title = "执行失败",
            Message = message,
        });
    }

    /// <summary>
    /// 展示结果。<paramref name="onlyFields"/> 非空时只呈现列出的字段（按给定顺序），
    /// 用于密钥生成结果：引擎会同时返回 PEM/DER/裸密钥，界面只给出可直接使用的那一套。
    /// </summary>
    public void Show(JsonElement element, string[]? onlyFields = null)
    {
        Clear();

        if (element.ValueKind != JsonValueKind.Object)
        {
            var text = element.ValueKind == JsonValueKind.String
                ? element.GetString() ?? ""
                : element.GetRawText();
            AddRow("结果", text);
            return;
        }

        var success = true;
        var error = "";
        foreach (var p in element.EnumerateObject())
        {
            if (p.Name == "success") success = p.Value.ValueKind != JsonValueKind.False;
            else if (p.Name == "error") error = p.Value.GetString() ?? "";
        }

        if (!success)
        {
            Children.Add(new InfoBar
            {
                Severity = InfoBarSeverity.Error,
                IsOpen = true,
                IsClosable = false,
                Title = "执行失败",
                Message = string.IsNullOrWhiteSpace(error) ? "引擎返回失败，但未提供错误信息。" : ErrorText.Friendly(error),
            });
        }
        else if (!string.IsNullOrWhiteSpace(error))
        {
            Children.Add(new InfoBar
            {
                Severity = InfoBarSeverity.Warning,
                IsOpen = true,
                IsClosable = false,
                Title = "提示",
                Message = ErrorText.Friendly(error),
            });
        }

        var shown = 0;
        if (onlyFields is { Length: > 0 })
        {
            foreach (var name in onlyFields)
            {
                if (name is "success" or "error") continue;
                if (!element.TryGetProperty(name, out var prop)) continue;
                var value = FormatValue(prop);
                if (value.Length == 0) continue;
                AddRow(Label(name), value);
                shown++;
            }
        }
        else
        {
            foreach (var p in element.EnumerateObject())
            {
                if (p.Name is "success" or "error") continue;
                var value = FormatValue(p.Value);
                if (value.Length == 0) continue;
                AddRow(Label(p.Name), value);
                shown++;
            }
        }

        if (shown == 0)
        {
            var empty = new TextBlock
            {
                Text = "执行完成，没有需要展示的输出。",
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 22, 0, 22),
            };
            Ui.Styled(empty, "CkHint");
            Children.Add(empty);
        }
    }

    private static string FormatValue(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString() ?? "",
        JsonValueKind.Number => value.GetRawText(),
        JsonValueKind.True => "是",
        JsonValueKind.False => "否",
        JsonValueKind.Null => "",
        _ => JsonSerializer.Serialize(value, Indented),
    };

    private static string Label(string name)
        => Labels.TryGetValue(name, out var label) ? label : name;

    private void AddRow(string label, string value)
    {
        var body = new StackPanel { Spacing = 6 };

        var head = new Grid { ColumnSpacing = 12 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center,
        });

        var bytes = Encoding.UTF8.GetByteCount(value);
        var right = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        var sizeText = new TextBlock
        {
            Text = Ui.FormatBytes(bytes),
            VerticalAlignment = VerticalAlignment.Center,
        };
        Ui.Styled(sizeText, "CkHint");
        right.Children.Add(sizeText);
        right.Children.Add(Ui.CopyButton(() => value));
        Grid.SetColumn(right, 1);
        head.Children.Add(right);
        body.Children.Add(head);

        // 截断上限必须同时用于判断和切片，否则长度 2001~3999 会越界抛异常，
        // 表现为「PQC 生成密钥直接失败」（密钥长度恰好落在这个区间）。
        const int limit = 2000;
        var preview = value.Length > limit
            ? value[..limit] + $"\n…（已截断，完整内容请点「复制」，共 {value.Length} 字符）"
            : value;

        var lines = Math.Min(9, Math.Max(1, preview.Count(c => c == '\n') + 1));
        var viewport = new ScrollViewer
        {
            Height = Math.Min(320, 44 + lines * 19),
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = new TextBlock { Text = preview },
        };
        Ui.Styled((TextBlock)viewport.Content, "CkMono");
        body.Children.Add(viewport);

        Children.Add(Ui.Inset(body));
    }
}
