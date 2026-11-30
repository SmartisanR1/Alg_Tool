# WinUI3 功能矩阵

> 由 `python3 winui3/tools/check_coverage.py --matrix winui3/FEATURE_MATRIX.md` 自动生成，请勿手工编辑。
> 覆盖率校验：`python3 winui3/tools/check_coverage.py`。

- Go 引擎可调用方法：**153**
- 已登记工具入口：**149**
- 无需 UI 的内部方法：**4**

| 引擎方法 | 界面分组 | 工具入口 | 主要参数 | 状态 |
|---|---|---|---|---|
| `AESDecrypt` | 对称密码 | AES 解密 | `mode`, `keySize`, `key`, `iv`, `nonce`, `aad`, `tagSize`, `padding`, `data` | 已覆盖 |
| `AESEncrypt` | 对称密码 | AES 加密 | `mode`, `keySize`, `key`, `iv`, `nonce`, `aad`, `tagSize`, `padding`, `data` | 已覆盖 |
| `AigisKeyGen` | 后量子 | AIGIS-sig 生成密钥 | `paramSet` | 已覆盖 |
| `AigisSign` | 后量子 | AIGIS-sig 签名 | `paramSet`, `privateKey`, `data` | 已覆盖 |
| `AigisVerify` | 后量子 | AIGIS-sig 验签 | `paramSet`, `publicKey`, `data`, `signature` | 已覆盖 |
| `Base32Decode` | 编码与格式 | Base32 解码 | `data`, `variant`, `isHex`, `noPadding` | 已覆盖 |
| `Base32Encode` | 编码与格式 | Base32 编码 | `data`, `variant`, `isHex`, `noPadding` | 已覆盖 |
| `Base58Decode` | 编码与格式 | Base58 解码 | `data`, `isHex` | 已覆盖 |
| `Base58Encode` | 编码与格式 | Base58 编码 | `data`, `isHex` | 已覆盖 |
| `Base64Decode` | 编码与格式 | Base64 解码 | `data`, `format`, `isHex` | 已覆盖 |
| `Base64Encode` | 编码与格式 | Base64 编码 | `data`, `format`, `isHex` | 已覆盖 |
| `BaseConvert` | 编码与格式 | 进制转换 | `value`, `from`, `to` | 已覆盖 |
| `Bech32Decode` | 编码与格式 | Bech32 解码 | `input` | 已覆盖 |
| `Bech32Encode` | 编码与格式 | Bech32 编码 | `hrp`, `data`, `isHex` | 已覆盖 |
| `BigIntOperation` | 编码与格式 | 大数运算 | `a`, `b`, `n`, `op`, `baseFrom`, `baseTo` | 已覆盖 |
| `ChaCha20Decrypt` | 对称密码 | ChaCha20 解密 | `type`, `key`, `nonce`, `aad`, `tag`, `data` | 已覆盖 |
| `ChaCha20Encrypt` | 对称密码 | ChaCha20 加密 | `type`, `key`, `nonce`, `aad`, `data` | 已覆盖 |
| `ComputeARQC` | 金融密码 | 计算 ARQC | `key`, `data`, `padding` | 已覆盖 |
| `ComputeCVV` | 金融密码 | 计算 CVV / iCVV | `cvk`, `pan`, `exp`, `service`, `length`, `decTable` | 已覆盖 |
| `ComputeMAC` | 哈希 · MAC · KDF | MAC 计算 | `algorithm`, `key`, `iv`, `data` | 已覆盖 |
| `ComputePVV` | 金融密码 | 计算 PVV | `pvk`, `pvki`, `pin`, `pan11`, `decTable` | 已覆盖 |
| `ConvertKey` | 公钥算法 | 密钥格式转换 | `data`, `format` | 已覆盖 |
| `DESDecrypt` | 对称密码 | DES / 3DES 解密 | `type`, `mode`, `key`, `iv`, `padding`, `data` | 已覆盖 |
| `DESEncrypt` | 对称密码 | DES / 3DES 加密 | `type`, `mode`, `key`, `iv`, `padding`, `data` | 已覆盖 |
| `DecryptFile` | 文件工具 | 文件解密 | `inputPath`, `outputPath`, `algorithm`, `key` | 已覆盖 |
| `DecryptPINBlock` | 金融密码 | PIN Block 解密（TDES） | `key`, `block` | 已覆盖 |
| `DeriveEMVUDK` | 金融密码 | 派生 EMV UDK | `mdk`, `pan`, `psn` | 已覆盖 |
| `DeriveKey` | 哈希 · MAC · KDF | 密钥派生（KDF） | `algorithm`, `password`, `salt`, `info`, `iterations`, `keyLen`, `cost`, `n`, `r`, `p`, `time`, `memory`, `threads` | 已覆盖 |
| `DeriveSM4UDK` | 金融密码 | 派生 SM4 UDK | `mdk`, `pan`, `psn` | 已覆盖 |
| `DoubleOneWay` | 金融密码 | 双倍长单倍 DES | `key`, `data` | 已覆盖 |
| `ECCGenerateKey` | 公钥算法 | ECC 生成密钥 | `curve` | 已覆盖 |
| `ECCSign` | 公钥算法 | ECDSA 签名 | `privateKey`, `curve`, `hash`, `data` | 已覆盖 |
| `ECCVerify` | 公钥算法 | ECDSA 验签 | `publicKey`, `curve`, `hash`, `data`, `signature` | 已覆盖 |
| `ECDHCompute` | 公钥算法 | ECDH 共享密钥 | `privateKey`, `peerPublicKey`, `curve` | 已覆盖 |
| `Ed25519KeyGen` | 公钥算法 | Ed25519 生成密钥 | 无参数 | 已覆盖 |
| `Ed25519Sign` | 公钥算法 | Ed25519 签名 | `privateKey`, `data` | 已覆盖 |
| `Ed25519Verify` | 公钥算法 | Ed25519 验签 | `publicKey`, `data`, `signature` | 已覆盖 |
| `Ed448KeyGen` | 公钥算法 | Ed448 生成密钥 | 无参数 | 已覆盖 |
| `Ed448Sign` | 公钥算法 | Ed448 签名 | `privateKey`, `context`, `data` | 已覆盖 |
| `Ed448Verify` | 公钥算法 | Ed448 验签 | `publicKey`, `context`, `data`, `signature` | 已覆盖 |
| `EncryptFile` | 文件工具 | 文件加密 | `inputPath`, `outputPath`, `algorithm`, `key` | 已覆盖 |
| `EncryptPINBlock` | 金融密码 | PIN Block 加密（TDES） | `key`, `block` | 已覆盖 |
| `FPEDecrypt` | 对称密码 | 格式保留加密（解密） | `cipher`, `mode`, `key`, `tweak`, `alphabet`, `data` | 已覆盖 |
| `FPEEncrypt` | 对称密码 | 格式保留加密（加密） | `cipher`, `mode`, `key`, `tweak`, `alphabet`, `data` | 已覆盖 |
| `FalconKeyGen` | 后量子 | Falcon 生成密钥 | `paramSet` | 已覆盖 |
| `FalconSign` | 后量子 | Falcon 签名 | `paramSet`, `privateKey`, `data` | 已覆盖 |
| `FalconVerify` | 后量子 | Falcon 验签 | `paramSet`, `publicKey`, `data`, `signature` | 已覆盖 |
| `FormatJSON` | 编码与格式 | JSON 格式化 | `str` | 已覆盖 |
| `GenerateCSR` | — | — | — | 内部辅助：被 GenerateCSRWithKey 取代（同时返回私钥/公钥） |
| `GenerateCSRWithKey` | 证书与密钥 | 生成 CSR + 密钥 | `cn`, `o`, `ou`, `c`, `st`, `l`, `algo`, `type` | 已覆盖 |
| `GenerateCertificate` | 证书与密钥 | 用内置测试 CA 签发证书 | `csr`, `days`, `type`, `algo`, `san`, `isCA`, `pathLen`, `keyUsage`, `extKeyUsage`, `crlPoints`, `ocspUrls`, `policies` | 已覆盖 |
| `GenerateDualCertificates` | 证书与密钥 | 生成 SM2 双证书 | `cn`, `o`, `ou`, `c`, `st`, `l`, `days`, `algo`, `isCA`, `pathLen`, `san`, `keyUsage`, `extKeyUsage`, `crlPoints`, `ocspUrls`, `policies` | 已覆盖 |
| `GenerateInternalSignedCert` | 证书与密钥 | 内部 CA 签发（含密钥） | `cn`, `o`, `ou`, `c`, `st`, `l`, `days`, `algo`, `isCA`, `pathLen`, `san`, `keyUsage`, `extKeyUsage`, `crlPoints`, `ocspUrls`, `policies` | 已覆盖 |
| `GeneratePINBlock` | 金融密码 | 生成 PIN Block | `format`, `pin`, `pan`, `random` | 已覆盖 |
| `GenerateRandom` | 编码与格式 | 生成随机数 | `length`, `format` | 已覆盖 |
| `GenerateSelfSignedCert` | 证书与密钥 | 生成自签名证书 | `cn`, `o`, `ou`, `c`, `st`, `l`, `days`, `algo`, `isCA`, `pathLen`, `san`, `keyUsage`, `extKeyUsage`, `crlPoints`, `ocspUrls`, `policies` | 已覆盖 |
| `GetInternalRootCert` | 证书与密钥 | 获取内置根证书 | `algo` | 已覆盖 |
| `HMAC` | 哈希 · MAC · KDF | HMAC | `algorithm`, `key`, `data` | 已覆盖 |
| `HQCDecapsulate` | 后量子 | HQC 解封装 | `paramSet`, `privateKey`, `ciphertext` | 已覆盖 |
| `HQCEncapsulate` | 后量子 | HQC 封装 | `paramSet`, `publicKey` | 已覆盖 |
| `HQCKeyGen` | 后量子 | HQC 生成密钥 | `paramSet` | 已覆盖 |
| `Hash` | 哈希 · MAC · KDF | 消息摘要 | `algorithm`, `outputSize`, `data` | 已覆盖 |
| `HashFile` | 文件工具 | 文件哈希 | `filePath`, `algorithm` | 已覆盖 |
| `HexToString` | 编码与格式 | Hex → 文本 | `hex` | 已覆盖 |
| `ListTLCPCipherSuites` | 协议联调 | TLCP 密码套件列表 | 无参数 | 已覆盖 |
| `ListTLSCipherSuites` | 协议联调 | TLS 密码套件列表 | 无参数 | 已覆盖 |
| `MLDSAKeyGen` | 后量子 | ML-DSA 生成密钥 | `paramSet` | 已覆盖 |
| `MLDSASign` | 后量子 | ML-DSA 签名 | `paramSet`, `privateKey`, `data` | 已覆盖 |
| `MLDSAVerify` | 后量子 | ML-DSA 验签 | `paramSet`, `publicKey`, `data`, `signature` | 已覆盖 |
| `MLKEMDecapsulate` | 后量子 | ML-KEM 解封装 | `paramSet`, `privateKey`, `ciphertext` | 已覆盖 |
| `MLKEMEncapsulate` | 后量子 | ML-KEM 封装 | `paramSet`, `publicKey` | 已覆盖 |
| `MLKEMKeyGen` | 后量子 | ML-KEM 生成密钥 | `paramSet` | 已覆盖 |
| `MakeGMEnvelope` | 国密算法 | 制作国密信封 | `senderPriv`, `receiverPub`, `data` | 已覆盖 |
| `OpenGMEnvelope` | 国密算法 | 打开国密信封 | `receiverPriv`, `senderPub`, `envelopeData` | 已覆盖 |
| `PacketPerfTest` | 协议联调 | 报文性能测试 | `host`, `port`, `network`, `transport`, `serverName`, `timeoutSec`, `concurrency`, `count`, `headerLength`, `payloadFormat`, `payload`, `insecureSkipVerify`, `caCertPem`, `clientCertPem`, `clientKeyPem`, `clientEncCertPem`, `clientEncKeyPem` | 已覆盖 |
| `PaddingApply` | 编码与格式 | 添加填充 | `data`, `mode`, `blockSize` | 已覆盖 |
| `PaddingRemove` | 编码与格式 | 移除填充 | `data`, `mode`, `blockSize` | 已覆盖 |
| `ParseASN1` | 编码与格式 | 解析 ASN.1 | `data`, `format` | 已覆盖 |
| `ParseASN1File` | 编码与格式 | 解析 ASN.1 文件 | `path` | 已覆盖 |
| `ParseCertificate` | 证书与密钥 | 解析证书 | `pemStr` | 已覆盖 |
| `ParseJWT` | 编码与格式 | 解析 JWT | `token`, `key`, `keyFormat`, `alg`, `verify` | 已覆盖 |
| `ParsePINBlock` | 金融密码 | 解析 PIN Block | `format`, `block`, `pan` | 已覆盖 |
| `ParsePKCS12` | 证书与密钥 | 解析 PKCS#12 | `data`, `format`, `password` | 已覆盖 |
| `ParsePKCS12File` | 证书与密钥 | 解析 PKCS#12 文件 | `path`, `password` | 已覆盖 |
| `RC4Decrypt` | 对称密码 | RC4 解密 | `key`, `data` | 已覆盖 |
| `RC4Encrypt` | 对称密码 | RC4 加密 | `key`, `data` | 已覆盖 |
| `RSADecrypt` | 公钥算法 | RSA 解密 | `key`, `padding`, `hash`, `data` | 已覆盖 |
| `RSAEncrypt` | 公钥算法 | RSA 加密 | `key`, `padding`, `hash`, `data` | 已覆盖 |
| `RSAGenerateKey` | 公钥算法 | RSA 生成密钥 | `bits` | 已覆盖 |
| `RSASign` | 公钥算法 | RSA 签名 | `privateKey`, `hash`, `padding`, `data` | 已覆盖 |
| `RSAVerify` | 公钥算法 | RSA 验签 | `publicKey`, `hash`, `padding`, `data`, `signature` | 已覆盖 |
| `ReadFile` | — | — | — | 内部辅助：引擎内部文件读取辅助，文件选择由 WinUI3 原生完成 |
| `RetailMAC` | 金融密码 | Retail MAC | `key`, `padding`, `data` | 已覆盖 |
| `SIVDecrypt` | 对称密码 | AES-SIV 解密 | `mode`, `key`, `nonce`, `aad`, `data` | 已覆盖 |
| `SIVEncrypt` | 对称密码 | AES-SIV 加密 | `mode`, `key`, `nonce`, `aad`, `data` | 已覆盖 |
| `SLHDSAKeyGen` | 后量子 | SLH-DSA 生成密钥 | `paramSet` | 已覆盖 |
| `SLHDSASign` | 后量子 | SLH-DSA 签名 | `paramSet`, `privateKey`, `data` | 已覆盖 |
| `SLHDSAVerify` | 后量子 | SLH-DSA 验签 | `paramSet`, `publicKey`, `data`, `signature` | 已覆盖 |
| `SM2Decrypt` | 国密算法 | SM2 解密 | `key`, `mode`, `data` | 已覆盖 |
| `SM2DecryptPIN` | 金融密码 | SM2 解密 PIN Block | `key`, `block` | 已覆盖 |
| `SM2Encrypt` | 国密算法 | SM2 加密 | `key`, `mode`, `data` | 已覆盖 |
| `SM2EncryptPIN` | 金融密码 | SM2 加密 PIN Block | `key`, `block` | 已覆盖 |
| `SM2GenerateKey` | — | — | — | 内部辅助：被 SM2GenerateRawKey 取代（裸私钥/裸公钥可直接贯穿加解密与签名，PEM 版已不暴露） |
| `SM2GenerateRawKey` | 国密算法 | SM2 生成密钥 | 无参数 | 已覆盖 |
| `SM2KeyAgreement` | 国密算法 | SM2 密钥协商 | `privateKey`, `peerPublicKey`, `myId`, `peerId`, `keyLen`, `initiator` | 已覆盖 |
| `SM2Sign` | 国密算法 | SM2 签名 | `privateKey`, `id`, `data` | 已覆盖 |
| `SM2Verify` | 国密算法 | SM2 验签 | `publicKey`, `id`, `data`, `signature` | 已覆盖 |
| `SM3HMAC` | 国密算法 | SM3-HMAC | `key`, `data` | 已覆盖 |
| `SM3Hash` | 国密算法 | SM3 摘要 | `data` | 已覆盖 |
| `SM3HashWithID` | 国密算法 | SM3 带 ID 摘要 | `id`, `publicKey`, `data` | 已覆盖 |
| `SM4CMAC` | 金融密码 | SM4 CMAC | `key`, `padding`, `data` | 已覆盖 |
| `SM4Decrypt` | 国密算法 | SM4 解密 | `mode`, `key`, `iv`, `nonce`, `aad`, `padding`, `data` | 已覆盖 |
| `SM4DecryptFinance` | 金融密码 | 金融 SM4 解密 | `mode`, `key`, `iv`, `padding`, `data` | 已覆盖 |
| `SM4DecryptPIN` | 金融密码 | SM4 解密 PIN Block | `key`, `block` | 已覆盖 |
| `SM4Encrypt` | 国密算法 | SM4 加密 | `mode`, `key`, `iv`, `nonce`, `aad`, `padding`, `data` | 已覆盖 |
| `SM4EncryptFinance` | 金融密码 | 金融 SM4 加密 | `mode`, `key`, `iv`, `padding`, `data` | 已覆盖 |
| `SM4EncryptPIN` | 金融密码 | SM4 加密 PIN Block | `key`, `block` | 已覆盖 |
| `SM4MAC` | 金融密码 | SM4 MAC | `key`, `padding`, `data` | 已覆盖 |
| `SM9Decrypt` | 国密算法 | SM9 解密 | `userPrivateKey`, `uid`, `data` | 已覆盖 |
| `SM9Encrypt` | 国密算法 | SM9 加密 | `masterPublicKey`, `uid`, `data` | 已覆盖 |
| `SM9GenerateEncKey` | 国密算法 | SM9 生成加密用户密钥 | `masterPriv`, `uid` | 已覆盖 |
| `SM9GenerateEncMasterKey` | 国密算法 | SM9 生成加密主密钥 | 无参数 | 已覆盖 |
| `SM9GenerateMasterKey` | 国密算法 | SM9 生成签名主密钥 | 无参数 | 已覆盖 |
| `SM9GenerateSignKey` | 国密算法 | SM9 生成签名用户密钥 | `masterPriv`, `uid` | 已覆盖 |
| `SM9Sign` | 国密算法 | SM9 签名 | `userPrivateKey`, `data` | 已覆盖 |
| `SM9UnwrapKey` | 国密算法 | SM9 密钥解封装 | `userPrivateKey`, `uid`, `cipher`, `keyLen` | 已覆盖 |
| `SM9Verify` | 国密算法 | SM9 验签 | `masterPublicKey`, `uid`, `data`, `signature` | 已覆盖 |
| `SM9WrapKey` | 国密算法 | SM9 密钥封装 | `masterPublicKey`, `uid`, `keyLen` | 已覆盖 |
| `SendPacket` | 协议联调 | 报文收发 | `host`, `port`, `network`, `transport`, `headerLength`, `timeoutSec`, `payloadFormat`, `payload`, `filePath`, `responseFormat`, `serverName`, `insecureSkipVerify`, `caCertPem`, `clientCertPem`, `clientKeyPem`, `clientEncCertPem`, `clientEncKeyPem` | 已覆盖 |
| `StringToHex` | 编码与格式 | 文本 → Hex | `str` | 已覆盖 |
| `TDESDecrypt` | 金融密码 | 金融 TDES 解密 | `mode`, `key`, `iv`, `padding`, `data` | 已覆盖 |
| `TDESEncrypt` | 金融密码 | 金融 TDES 加密 | `mode`, `key`, `iv`, `padding`, `data` | 已覆盖 |
| `TLSConnect` | 协议联调 | TLS / TLCP 连接测试 | `host`, `port`, `protocol`, `serverName`, `timeoutMs`, `insecureSkipVerify`, `enablePQC`, `caCertPEM`, `clientCertPEM`, `clientKeyPEM`, `clientEncCertPEM`, `clientEncKeyPEM` | 已覆盖 |
| `TLSDemoClientConnect` | 协议联调 | 本地演示：客户端连接 | `sessionId` | 已覆盖 |
| `TLSDemoClose` | 协议联调 | 本地演示：关闭会话 | `sessionId` | 已覆盖 |
| `TLSDemoGetState` | 协议联调 | 本地演示：刷新状态 | `sessionId` | 已覆盖 |
| `TLSDemoSend` | 协议联调 | 本地演示：发送消息 | `sessionId`, `side`, `message` | 已覆盖 |
| `TLSDemoServerStart` | 协议联调 | 本地演示：启动服务端 | `protocol`, `enablePQC` | 已覆盖 |
| `TimestampConvert` | 编码与格式 | 时间戳转换 | `value`, `from`, `to`, `timezone` | 已覆盖 |
| `URLDecode` | 编码与格式 | URL 解码 | `str` | 已覆盖 |
| `URLEncode` | 编码与格式 | URL 编码 | `str` | 已覆盖 |
| `UnicodeDecode` | 编码与格式 | Unicode 还原 | `str` | 已覆盖 |
| `UnicodeEncode` | 编码与格式 | Unicode 转义 | `str` | 已覆盖 |
| `VerifyCertChain` | 证书与密钥 | 校验证书链 | `leaf`, `intermediates`, `roots` | 已覆盖 |
| `Version` | — | — | — | 内部辅助：设置页通过 CallRawAsync 直接调用（非工具面板） |
| `X25519Exchange` | 公钥算法 | X25519 共享密钥 | `privateKey`, `peerPublicKey` | 已覆盖 |
| `X25519KeyGen` | 公钥算法 | X25519 生成密钥 | 无参数 | 已覆盖 |
| `XORCompute` | 编码与格式 | XOR 异或 | `a`, `b` | 已覆盖 |
| `XWingDecapsulate` | 后量子 | X-Wing 解封装 | `privateKey`, `ciphertext` | 已覆盖 |
| `XWingEncapsulate` | 后量子 | X-Wing 封装 | `publicKey` | 已覆盖 |
| `XWingKeyGen` | 后量子 | X-Wing 生成密钥 | 无参数 | 已覆盖 |
| `ZUCDecrypt` | 国密算法 | ZUC 解密 | `type`, `key`, `iv`, `data` | 已覆盖 |
| `ZUCEncrypt` | 国密算法 | ZUC 加密 | `type`, `key`, `iv`, `data` | 已覆盖 |
