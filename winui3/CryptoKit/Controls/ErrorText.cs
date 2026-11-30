namespace CryptoKit.Controls;

/// <summary>
/// 把 Go 标准库 / 第三方库返回的英文错误片段替换成中文，避免
/// 「AES 解密失败: crypto/cipher: message authentication failed」这类中英混杂，
/// 让用户直接知道是输入、密钥还是格式出了问题。
/// </summary>
public static class ErrorText
{
    private static readonly (string English, string Chinese)[] Replacements =
    {
        ("encoding/hex: invalid byte", "Hex 格式错误：含有非 Hex 字符（只接受 0-9 / A-F）"),
        ("encoding/hex: odd length hex string", "Hex 长度错误：字符数必须是偶数"),
        ("crypto/cipher: message authentication failed", "认证失败：密钥、IV/Nonce 或密文不匹配"),
        ("cipher: message authentication failed", "认证失败：密钥、IV/Nonce 或密文不匹配"),
        ("crypto/aes: invalid key size", "AES 密钥长度错误：应为 16 / 24 / 32 字节"),
        ("invalid padding", "填充校验失败：密钥或密文不正确"),
        ("asn1: syntax error", "密钥格式错误：不是有效的 ASN.1/DER 数据"),
        ("asn1: structure error", "密钥格式错误：ASN.1 结构不合法"),
        ("illegal base64 data", "Base64 格式错误"),
        ("invalid character", "JSON 格式错误"),
        ("crypto/rsa: decryption error", "RSA 解密失败：密钥或填充方式不匹配"),
        ("verification error", "签名验证失败：签名与数据不匹配"),
        ("runtime error: index out of range", "输入数据不完整或格式错误"),
        ("engine内部错误", "引擎内部错误"),
    };

    public static string Friendly(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return message ?? "";
        var text = message!;
        foreach (var (english, chinese) in Replacements)
            text = text.Replace(english, chinese, StringComparison.OrdinalIgnoreCase);

        // 把残留的英文冒号说明收敛为中文顿号，读起来更顺。
        text = text.Replace(": Hex 格式错误", "：Hex 格式错误", StringComparison.Ordinal)
                   .Replace(": Hex 长度错误", "：Hex 长度错误", StringComparison.Ordinal);
        return text;
    }
}
