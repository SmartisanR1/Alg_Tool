namespace CryptoKit.Catalog;

/// <summary>
/// 算法工作流的语义映射：某个方法的结果下一步能用在哪些方法上。
/// 目的：避免“发送到”列出同组全部工具这种无意义跳转
/// （例如 ML-KEM 密钥对只应进入 ML-KEM 封装/解封装）。
/// </summary>
public static class ToolFlows
{
    private static readonly Dictionary<string, string[]> Next = new(StringComparer.OrdinalIgnoreCase)
    {
        // 后量子 KEM
        ["MLKEMKeyGen"] = new[] { "MLKEMEncapsulate", "MLKEMDecapsulate" },
        ["HQCKeyGen"] = new[] { "HQCEncapsulate", "HQCDecapsulate" },
        ["XWingKeyGen"] = new[] { "XWingEncapsulate", "XWingDecapsulate" },
        // 后量子签名
        ["MLDSAKeyGen"] = new[] { "MLDSASign", "MLDSAVerify" },
        ["SLHDSAKeyGen"] = new[] { "SLHDSASign", "SLHDSAVerify" },
        ["FalconKeyGen"] = new[] { "FalconSign", "FalconVerify" },
        ["AigisKeyGen"] = new[] { "AigisSign", "AigisVerify" },
        // 国际公钥
        ["RSAGenerateKey"] = new[] { "RSAEncrypt", "RSADecrypt", "RSASign", "RSAVerify" },
        ["ECCGenerateKey"] = new[] { "ECCSign", "ECCVerify", "ECDHCompute" },
        ["X25519KeyGen"] = new[] { "X25519Exchange" },
        ["Ed25519KeyGen"] = new[] { "Ed25519Sign", "Ed25519Verify" },
        ["Ed448KeyGen"] = new[] { "Ed448Sign", "Ed448Verify" },
        // 国密
        ["SM2GenerateKey"] = new[] { "SM2Encrypt", "SM2Decrypt", "SM2Sign", "SM2Verify", "SM2KeyAgreement" },
        ["SM2GenerateRawKey"] = new[] { "SM2Encrypt", "SM2Decrypt", "SM2Sign", "SM2Verify" },
        ["SM9GenerateMasterKey"] = new[] { "SM9GenerateSignKey" },
        ["SM9GenerateEncMasterKey"] = new[] { "SM9GenerateEncKey", "SM9WrapKey", "SM9Encrypt" },
        ["SM9GenerateEncKey"] = new[] { "SM9Decrypt", "SM9UnwrapKey" },
        ["SM9GenerateSignKey"] = new[] { "SM9Sign" },
    };

    /// <summary>当前方法的语义后继工具；没有明确后继时返回空集合（不显示“下一步”）。</summary>
    public static IReadOnlyList<ToolSpec> For(string method)
    {
        if (!Next.TryGetValue(method, out var methods)) return Array.Empty<ToolSpec>();
        return methods.Select(ToolCatalog.Find).Where(t => t is not null).Select(t => t!).ToArray();
    }
}
