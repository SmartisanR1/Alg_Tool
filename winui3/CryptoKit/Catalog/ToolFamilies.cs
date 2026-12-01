namespace CryptoKit.Catalog;

/// <summary>把同一算法的密钥、加解密、签名和验签工具放进同一工作区。</summary>
public sealed class ToolFamily
{
    public required string Key { get; init; }
    public required string Title { get; init; }
    public required string Group { get; init; }
    public required ToolSpec[] Tools { get; init; }
    public string Description => string.Join(" · ", Tools.Select(t => t.Title));
}

public static class ToolFamilies
{
    // 明确列出可共用一个操作选择器的算法流程；未列出的工具保持独立，避免把
    // 参数和语义不同的工具硬拼在一起。
    private static readonly (string Key, string Title, string[] Methods)[] Definitions =
    {
        ("aes", "AES", new[] { "AESEncrypt", "AESDecrypt" }),
        ("des", "DES / 3DES", new[] { "DESEncrypt", "DESDecrypt" }),
        ("chacha20", "ChaCha20", new[] { "ChaCha20Encrypt", "ChaCha20Decrypt" }),
        ("rc4", "RC4", new[] { "RC4Encrypt", "RC4Decrypt" }),
        ("siv", "AES-SIV", new[] { "SIVEncrypt", "SIVDecrypt" }),
        ("fpe", "格式保留加密", new[] { "FPEEncrypt", "FPEDecrypt" }),
        ("rsa", "RSA", new[] { "RSAGenerateKey", "RSAEncrypt", "RSADecrypt", "RSASign", "RSAVerify" }),
        ("ecc", "ECC / ECDSA", new[] { "ECCGenerateKey", "ECCSign", "ECCVerify", "ECDHCompute" }),
        ("x25519", "X25519", new[] { "X25519KeyGen", "X25519Exchange" }),
        ("ed25519", "Ed25519", new[] { "Ed25519KeyGen", "Ed25519Sign", "Ed25519Verify" }),
        ("ed448", "Ed448", new[] { "Ed448KeyGen", "Ed448Sign", "Ed448Verify" }),
        ("sm2", "SM2", new[] { "SM2GenerateRawKey", "SM2Encrypt", "SM2Decrypt", "SM2Sign", "SM2Verify", "SM2KeyAgreement", "SM3HashWithID" }),
        ("sm4", "SM4", new[] { "SM4Encrypt", "SM4Decrypt" }),
        ("sm9", "SM9", new[] { "SM9GenerateMasterKey", "SM9GenerateEncMasterKey", "SM9GenerateEncKey", "SM9GenerateSignKey", "SM9Encrypt", "SM9Decrypt", "SM9Sign", "SM9Verify", "SM9WrapKey", "SM9UnwrapKey" }),
        ("zuc", "ZUC", new[] { "ZUCEncrypt", "ZUCDecrypt" }),
        ("mlkem", "ML-KEM", new[] { "MLKEMKeyGen", "MLKEMEncapsulate", "MLKEMDecapsulate" }),
        ("mldsa", "ML-DSA", new[] { "MLDSAKeyGen", "MLDSASign", "MLDSAVerify" }),
        ("slhdsa", "SLH-DSA", new[] { "SLHDSAKeyGen", "SLHDSASign", "SLHDSAVerify" }),
        ("falcon", "Falcon", new[] { "FalconKeyGen", "FalconSign", "FalconVerify" }),
        ("hqc", "HQC", new[] { "HQCKeyGen", "HQCEncapsulate", "HQCDecapsulate" }),
        ("aigis", "AIGIS-sig", new[] { "AigisKeyGen", "AigisSign", "AigisVerify" }),
        ("xwing", "X-Wing", new[] { "XWingKeyGen", "XWingEncapsulate", "XWingDecapsulate" }),
        ("base64", "Base64", new[] { "Base64Encode", "Base64Decode" }),
        ("base32", "Base32", new[] { "Base32Encode", "Base32Decode" }),
        ("base58", "Base58", new[] { "Base58Encode", "Base58Decode" }),
        ("url", "URL 编码", new[] { "URLEncode", "URLDecode" }),
        ("unicode", "Unicode 转义", new[] { "UnicodeEncode", "UnicodeDecode" }),
        ("padding", "数据填充", new[] { "PaddingApply", "PaddingRemove" }),
        ("filecrypto", "文件加解密", new[] { "EncryptFile", "DecryptFile" }),
        ("tdesfinance", "金融 TDES", new[] { "TDESEncrypt", "TDESDecrypt" }),
        ("sm4finance", "金融 SM4", new[] { "SM4EncryptFinance", "SM4DecryptFinance" }),
        ("pinblocktdes", "TDES PIN Block", new[] { "EncryptPINBlock", "DecryptPINBlock" }),
        ("pinblocksm2", "SM2 PIN Block", new[] { "SM2EncryptPIN", "SM2DecryptPIN" }),
        ("pinblocksm4", "SM4 PIN Block", new[] { "SM4EncryptPIN", "SM4DecryptPIN" }),
    };

    private static readonly Dictionary<string, (string Key, string Title)> ByMethod = Definitions
        .SelectMany(d => d.Methods.Select(m => (m, d.Key, d.Title)))
        .ToDictionary(x => x.m, x => (x.Key, x.Title), StringComparer.OrdinalIgnoreCase);

    public static IEnumerable<ToolFamily> ByGroup(string group)
    {
        var specs = ToolCatalog.ByGroup(group).ToArray();
        var emitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var spec in specs)
        {
            var family = ByMethod.TryGetValue(spec.Method, out var known)
                ? known : (spec.Method, spec.Title);
            if (!emitted.Add(family.Item1)) continue;

            var methods = Definitions.FirstOrDefault(d => d.Key == family.Item1).Methods;
            var members = methods is null
                ? new[] { spec }
                : methods.Select(ToolCatalog.Find).Where(t => t is not null).Cast<ToolSpec>().ToArray();
            yield return new ToolFamily { Key = $"{group}-{family.Item1}", Title = family.Item2, Group = group, Tools = members };
        }
    }

    public static ToolFamily? Find(string key)
        => ToolCatalog.Groups.SelectMany(g => ByGroup(g.Tag)).FirstOrDefault(f => f.Key.Equals(key, StringComparison.OrdinalIgnoreCase));

    public static ToolFamily? ForMethod(string method)
    {
        var spec = ToolCatalog.Find(method);
        if (spec is null) return null;
        var known = ByGroup(spec.Group).FirstOrDefault(f => f.Tools.Any(t => t.Method.Equals(method, StringComparison.OrdinalIgnoreCase)));
        return known;
    }
}
