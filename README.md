[English](README_en.md) | 中文

# Unicodex SDK — Cangjie（仓颉）

Unicodex `.ucx` 小说容器的**只读阅读器** SDK，使用华为 2024 年推出的[仓颉（Cangjie）编程语言](https://cangjie-lang.cn/)实现。

能力范围（与 [SDK-API.md](../SDK-API.md) 契约一致）：
**parse**（解析）+ **integrity**（BLAKE3 完整性校验）+ **verify**（Ed25519 双层验签）+ **decrypt**（UCXE 直接密钥 & 口令解密）。
不实现写入 / 签名 / 加密。

> 字节级格式以 [UCX-FORMAT.md](../UCX-FORMAT.md) 为准。

---

## 版本号说明 / Versioning

本 SDK 采用统一的版本号方案（见 [ADR-012](../../docs/memory/decisions.md)）：

版本号格式为 **`X.Y.Z`**：

- **`X.Y`（前两位）= 所支持的 UCX 标准版本**（major.minor）。**前两位相同 ⇒ 对接同一 UCX 标准、对外 API 相同**，可放心升级补丁。
- **`Z`（末位）= SDK 自身补丁号**（修 bug、不改对外 API）。

**当前版本 `0.4.1` 对应 UCX 标准 `0.4.x`**（包清单 `cjpm.toml` 的 `version` 字段）。

**`0.4.1` 对 `0.4.0` 的补丁内容**（补丁级，**不改对外 API**）：
- 补全**分块（chunked）UCXE 解密**（UCX-FORMAT §7.7）：明文 > 64 MiB、header flags bit0=1 的 AEAD（AES-256-GCM / ChaCha20-Poly1305）容器现可解密，逐块验 tag 后拼接。
- 补全**证书有效期窗口校验**（§6.1 步骤4 / §6.3）：把证书 `notBefore`/`notAfter` 与当前 UTC 时间比较，过期或未生效的签名者判为 invalid；L1、L2 均纳入。

**旧标准线不废弃**：当 UCX 标准升级到下一 minor（如 `0.5`）时，会新增 `0.5.x` SDK 线，而旧 `0.4.x` 线**持续发布补丁**（`0.4.1`、`0.4.2`…），类似 Python 对多个版本系列并行维护。任何对外 API 变更都必须伴随 UCX 标准的 minor 升级。

> 仓颉以 `cjpm.toml` 的 `version` 字段表达版本；本 SDK 已设为 `0.4.1`。

---

## 给仓颉开发者的接入说明

### 依赖与前置条件

本 SDK 依赖：

| 依赖 | 用途 | 来源 |
|------|------|------|
| 仓颉编译器 `cjc` + 包管理 `cjpm` | 编译/测试 | 随仓颉工具链发布（Cangjie 1.0.0 LTS+） |
| `stdx.encoding.json` | JSON 解析 | 官方扩展库 stdx（二进制包） |
| `stdx.encoding.base64` | Base64 标准编解码 | 同上 |
| `stdx.compress.zlib` | ZIP 内 DEFLATE 条目解压 | 同上 |
| `stdx.crypto.digest` | 原生 SHA-256 | 同上（需 OpenSSL 3 动态库） |
| OpenSSL 3（`libcrypto`） | `stdx.crypto.digest` 运行时依赖 | 系统安装 |

> `stdx.crypto.digest`（SHA-256）依赖 OpenSSL 3 的 `libcrypto`。Windows 上需将 `libcrypto-3-x64.dll` 所在目录加入 `PATH`，`libcrypto.lib`/`libcrypto.dll.a` 目录加入 `LIBRARY_PATH`（见仓颉官方 `stdx.crypto.digest` 文档）。

**其它所有密码学原语均为本仓库纯仓颉实现**（见下方 Limitations 解释为何如此）：BLAKE3、Ed25519、AES-256-GCM/CBC、ChaCha20-Poly1305、Argon2id、PBKDF2-HMAC-SHA256、HMAC-SHA256、最小 DER/X.509 解析。它们不引入额外第三方依赖。

### 安装 / 构建

1. 安装 Cangjie 工具链（含 `cjc`、`cjpm`）与 `stdx` 二进制包。
2. 编辑本目录 `cjpm.toml`，把 `[target.<平台>.bin-dependencies].path-option` 指向你本机 `stdx` 的安装路径。
3. 构建：

```bash
cjpm build
```

4. 运行一致性测试（T1–T10）：

```bash
cjpm test
```

> 测试以工作目录在 `sdk/cangjie`（包根，含 `testdata/`）运行为前提。

### 用法示例

```cangjie
import unicodex.*

main() {
    // 1) 打开归档（路径或内存字节）。
    let archive = open("novel.ucx")        // 或 openBytes(bytes)

    // 2) 元数据与目录。
    println(archive.codex.title.main)       // "Sample Novel"
    for (ch in archive.chapters()) {
        println("${ch.title} -> ${ch.path}")
    }

    // 3) 读章节正文（明文）。
    let text = archive.readChapterText("chapter-001.md")
    println(text)

    // 4) 完整性校验（BLAKE3 vs MANIFEST）。
    let integ = archive.verifyIntegrity()
    println("integrity valid = ${integ.valid}")

    // 5) 双层 Ed25519 验签。
    let sig = archive.verifySignatures()
    println("signature status = ${sig.status.toString()}")  // VERIFIED / UNSIGNED / ...

    // 6) 解密 UCXE（直接密钥 / 口令）。
    //    key 为 32 字节；passphrase 先做 NFC 归一化（见 Limitations）。
    let key: Array<Byte> = fromBase64Std("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
    let plain1 = decryptWithKey(ucxeBytes, key)
    let plain2 = decryptWithPassphrase(ucxeBytes, "sdktest-passphrase")
}
```

模块级函数：`open` / `openBytes` / `isUcxe` / `decryptWithKey` / `decryptWithPassphrase` / `capabilities`。
`UcxArchive` 方法：`chapters` / `listFiles` / `readChapter` / `readChapterText` / `isChapterEncrypted` / `verifyIntegrity` / `verifySignatures` / `readChapterDecryptedWithKey` / `readChapterDecryptedWithPassphrase`。

---

## 能力矩阵（Capabilities）

`capabilities()` 返回：

| 能力 | 本 SDK | 说明 |
|------|--------|------|
| `parse` | ✅ | ZIP（手写）+ JSON（stdx）+ Base64（stdx） |
| `integrity` | ✅ | 纯仓颉 BLAKE3 |
| `verifySignatures` | ✅ | 纯仓颉 Ed25519 + 最小 DER/X.509 解析；双层 |
| `decryptDirectKey` | ✅ | AES-256-GCM、ChaCha20-Poly1305（直接密钥；CBC 在直接密钥模式被拒，符合规范） |
| `decryptPassphrase` | ✅ | Argon2id / PBKDF2-HMAC-SHA256 → AES-GCM/CBC、ChaCha20 |
| `algorithms` | `AES-256-GCM`, `AES-256-CBC`, `ChaCha20-Poly1305` | |
| `kdfs` | `argon2id`, `pbkdf2` | |

目标等级：**L3（解密）**。

---

## Limitations（已知限制 / 诚实声明）

本 SDK 严格遵循「不确定即查、缺库如实降级」原则。以下为实测调研后的客观情况：

### 1. 仓颉标准库 / stdx 的密码学缺口（导致大量纯仓颉自实现）

经查阅官方 [cangjie_stdx 文档](https://github.com/cangjielanguage/cangjie_stdx)（`doc/libs_stdx_en/crypto/*`）：

- `stdx.crypto.digest`：仅 MD5/SHA1/SHA224/**SHA256**/SHA384/SHA512/SM3 + HMAC（**HMAC 当前仅支持 HMAC-SHA512**）。**无 BLAKE3**。
- `stdx.crypto.crypto`：仅 **SM4** 对称加密 + SecureRandom。**无 AES、无 ChaCha20**（虽提供 `OperationMode.GCM/CBC` 与 `PaddingMode.PKCS7` 枚举，但唯一密码类是 SM4）。
- `stdx.crypto.keys`：仅 RSA / SM2 / ECDSA。**无 Ed25519**。
- `stdx.crypto.x509`：`X509Certificate` 存在，但 `PublicKeyAlgorithm` 枚举只含 RSA/DSA/ECDSA，**无法取出 Ed25519 原始公钥**。
- 无 Argon2、无 PBKDF2、无 BLAKE2b。

因此本 SDK **以纯仓颉自实现**补足：BLAKE3、Ed25519（含其 SHA-512 用原生）、AES-256（GCM/CBC）、ChaCha20-Poly1305、Argon2id（含 BLAKE2b）、PBKDF2-HMAC-SHA256、HMAC-SHA256（基于原生 SHA-256）、以及一个**仅取 Ed25519 SPKI 公钥与有效期**的最小 DER/X.509 解析器。这些实现以**可审查的正确性**为目标，未做侧信道硬化（阅读器场景，且 AEAD/HMAC 标签先验后解）。

### 2. NFC 归一化为 ASCII/identity 近似

仓颉未公开 Unicode NFC 归一化 API（仅编译器内部用于标识符比较）。`nfcNormalize` 对纯 ASCII 字符串返回原值（NFC 对其为恒等映射），**不重组含组合字符的口令**。一致性测试 T9 的口令 `sdktest-passphrase` 为纯 ASCII，不受影响；但带组合字符的口令将无法与参考实现匹配。

### 3. 分块（chunked）UCXE 解密 — 已实现（0.4.1）

明文 > 64 MiB 的分块 UCXE（header flags bit0=1）解密**已实现**（UCX-FORMAT §7.7）。
仅 AEAD（AES-256-GCM / ChaCha20-Poly1305）可分块，CBC 永不分块。头部 IV 字段存 12 字节 base nonce，tag 字段为全零占位（不使用）；密文字段是序列化 chunk 流 `[chunk_count:u32 LE]` + 重复 `[ct_size:u32 LE][ciphertext][tag:16]`。逐块 nonce = `base[0..8] ‖ u32_be(index)`（拼接，非 XOR），每块用文件级 AAD（§7.6）做 AEAD 解密、验 tag，按序拼接；任一块失败折叠为不透明 `DecryptionException`。非分块路径不受影响。

### 4. 证书有效期窗口校验 — 已实现（0.4.1）

`isCertTimeValid` **已实现**（§6.1 步骤4 / §6.3）：用仓颉 `std.time` 把证书 `notBefore`/`notAfter`（ASN.1 UTCTime `YYMMDDHHMMSSZ` / GeneralizedTime `YYYYMMDDHHMMSSZ`，UTCTime 两位年按 RFC 5280：00–49⇒20YY、50–99⇒19YY）解析为 UTC 时区的 `DateTime`，与 `DateTime.nowUTC()` 比较，要求 `notBefore ≤ now ≤ notAfter`，否则该签名者判 invalid（过期 / 未生效）。L1 与 L2 的签名者校验均纳入（与参考实现 `ucx-verify` 一致）。证书的 Ed25519 签名、MANIFEST 摘要链、L2 受保护内容摘要仍**严格校验**。

### 5. 构建状态：未在本机编译验证

开发本 SDK 的 Windows 环境**未安装仓颉工具链**（`cjc`/`cjpm` 不可用），代码未经编译器实测。所有 stdlib/stdx API（`File.readFrom`、`String.fromUtf8`/`toArray`/`toRuneArray`/`trimAscii`、`ByteBuffer`+`BufferedInputStream`、`DecompressInputStream(wrap: DeflateFormat)`、`SHA256`、`JsonValue.fromStr`、`toBase64String`/`fromBase64String`、`Option.getOrThrow`、`std.time` 的 `DateTime.nowUTC`/`DateTime.of`/`TimeZone.UTC`）均依据官方 1.0.0 文档核对，但纯仓颉密码学实现与端到端流程**需在装有工具链的机器上 `cjpm test` 验证**。请将任何编译/测试失败视为待修缺陷。

> 0.4.1 新增的两处逻辑（分块解密、证书时效）已用「真实 Rust CLI + Python 端口逐位核验」方式验证：分块路径以 `ucx encrypt/decrypt` 生成 65 MiB AES-256-GCM/ChaCha20 分块 `.ucxe` 作为 ground truth，将仓颉解密逻辑 1:1 端口到 Python 解密、得到与原文逐字节一致并能拒绝篡改块；证书时效用真实夹具 `sample-signed.ucx`（有效，VERIFIED）正例与合成的过期/未生效证书反例核验。仓颉源码本身仍需在装有工具链的机器上 `cjpm test` 复核。

---

## 文件结构

```
sdk/cangjie/
├── cjpm.toml                 # 包清单（模块名 unicodex；stdx bin-dependencies）
├── README.md
├── LICENSE                   # MIT OR Apache-2.0
├── src/
│   ├── constants.cj          # §6 量化常量
│   ├── errors.cj             # §5 错误模型
│   ├── bytes.cj              # 字节/整数 LE/BE 工具
│   ├── base64util.cj         # stdx base64 封装
│   ├── sha256.cj             # 原生 SHA-256 + 自建 HMAC-SHA256
│   ├── blake3.cj             # 纯仓颉 BLAKE3
│   ├── zip.cj                # 手写 ZIP 读取（+ zlib DEFLATE）
│   ├── jsonutil.cj           # JSON 类型化访问
│   ├── model.cj              # §3 数据模型
│   ├── parse.cj              # codex/struct/MANIFEST 解析
│   ├── aes.cj                # 纯仓颉 AES-256 块密码
│   ├── gcm.cj                # AES-256-GCM 解密
│   ├── cbc.cj                # AES-256-CBC 解密 + PKCS#7
│   ├── chacha20.cj           # ChaCha20-Poly1305 解密
│   ├── kdf.cj                # PBKDF2-HMAC-SHA256
│   ├── argon2.cj             # Argon2id（含 BLAKE2b）
│   ├── nfc.cj                # NFC 归一化（ASCII/identity 近似）
│   ├── bignum.cj             # Ed25519 用极简大整数（mod p / mod L）
│   ├── ed25519.cj            # 纯仓颉 Ed25519 验签 + 曲线/域运算
│   ├── der.cj                # 最小 DER/X.509 + PEM 解码
│   ├── ucxe.cj               # UCXE 容器解析 + 解密驱动
│   ├── verify.cj             # 双层签名验证
│   ├── archive.cj            # 顶层 UcxArchive API
│   └── conformance_test.cj   # §8 一致性测试 T1–T10
└── testdata/                 # 自包含夹具（复制自 sdk/testdata/）
```
