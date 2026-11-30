using System.Text;

namespace CryptoKit.Controls;

/// <summary>Hex 与文本互转的小工具，统一处理空白/分隔符。</summary>
public static class HexUtil
{
    /// <summary>去掉空白与常见分隔符（0x 前缀、冒号、连字符）。</summary>
    public static string Normalize(string input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (char.IsWhiteSpace(ch) || ch is ':' or '-' or '_') continue;
            sb.Append(ch);
        }
        var s = sb.ToString();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            s = s[2..];
        return s;
    }

    public static bool TryParse(string input, out byte[] bytes)
    {
        var s = Normalize(input);
        if (s.Length == 0)
        {
            bytes = Array.Empty<byte>();
            return true;
        }
        if (s.Length % 2 != 0)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
        try
        {
            bytes = Convert.FromHexString(s);
            return true;
        }
        catch
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }

    public static string FromText(string text) => Convert.ToHexString(Encoding.UTF8.GetBytes(text));

    public static bool TryToText(string hex, out string text)
    {
        if (!TryParse(hex, out var bytes))
        {
            text = "";
            return false;
        }
        text = Encoding.UTF8.GetString(bytes);
        return true;
    }

    /// <summary>把任意字节串格式化为带空格的 Hex（用于指纹等展示）。</summary>
    public static string Spaced(byte[] bytes) => Convert.ToHexString(bytes);
}
