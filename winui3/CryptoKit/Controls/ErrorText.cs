using System.Text.RegularExpressions;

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
        ("message authentication failed", "认证失败：密钥或密文不匹配"),
        ("crypto/aes: invalid key size", "AES 密钥长度错误：应为 16 / 24 / 32 字节"),
        ("crypto/des: invalid key size", "DES 密钥长度错误：需要 8 字节，3DES 为 16 / 24 字节"),
        ("crypto/rsa: decryption error", "RSA 解密失败：密钥或填充方式不匹配"),
        ("crypto/rsa: ", "RSA 运算失败：请检查密钥格式与填充方式"),
        ("crypto/aes: ", "AES 运算失败：请检查密钥与模式"),
        ("asn1: syntax error", "密钥格式错误：不是有效的 ASN.1/DER 数据"),
        ("asn1: structure error", "密钥格式错误：ASN.1 结构不合法"),
        ("asn1: ", "密钥格式错误：不是有效的 DER/ASN.1 数据"),
        ("x509: ", "证书格式错误："),
        ("illegal base64 data", "Base64 格式错误"),
        ("invalid character", "JSON 格式错误"),
        ("json: ", "JSON 格式错误："),
        ("strconv.", "数值格式错误："),
        ("verification error", "签名验证失败：签名与数据不匹配"),
        ("runtime error: index out of range", "输入数据不完整或长度不足"),
        ("runtime error: ", "输入数据不合法："),
        ("invalid argument", "参数不合法，请检查输入"),
        ("engine内部错误", "引擎内部错误"),
    };

    public static string Friendly(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return message ?? "";
        var text = message!;
        foreach (var (english, chinese) in Replacements)
            text = text.Replace(english, chinese, StringComparison.OrdinalIgnoreCase);

        // 去掉 Go 错误里的 U+XXXX 'x' 字符片段，避免残留英文说明。
        text = Regex.Replace(text, @"\s*U\+[0-9A-Fa-f]{4}\s*'[^']*'", "");
        // 收敛中文前缀后的英文冒号。
        text = text.Replace(": Hex 格式错误", "：Hex 格式错误", StringComparison.Ordinal)
                   .Replace(": Hex 长度错误", "：Hex 长度错误", StringComparison.Ordinal);
        return text;
    }
}
