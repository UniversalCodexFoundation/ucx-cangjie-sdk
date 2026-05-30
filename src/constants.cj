// constants.cj —— Unicodex 量化常量（统一暴露，数值取自 UCX-FORMAT.md Appendix A）。
//
// 本文件实现 SDK-API.md §6「量化常量」。仓颉常量命名采用 SCREAMING_SNAKE（与契约一致）。
// 所有数值均与参考 Rust 实现源码核验过，请勿擅自改动。
package unicodex

// MIMETYPE —— ZIP 第一个条目（mimetype）的固定内容，28 字节，无尾随换行。
public let MIMETYPE: String = "application/vnd.unicodex+zip"

// ZIP_MAGIC —— ZIP 本地文件头签名 "PK\x03\x04"，必须出现在文件偏移 0。
public let ZIP_MAGIC: Array<Byte> = [0x50, 0x4B, 0x03, 0x04]

// UCXE_MAGIC —— 加密容器魔数 "UCXE"。归档内某条目前 4 字节等于它即视为已加密。
public let UCXE_MAGIC: Array<Byte> = [0x55, 0x43, 0x58, 0x45]

// UCXE_FORMAT_VERSION —— UCXE 容器格式版本，解析时拒绝其它值。
public let UCXE_FORMAT_VERSION: Byte = 0x01

// SUPPORTED_UCX_MAJOR —— 解析时拒绝 UCX-Version 的 MAJOR > 1。
public let SUPPORTED_UCX_MAJOR: Int64 = 1

// --- 对称算法 ID（UCXE 头部第 6 字节，offset 5） ---
public let ALGO_AES_256_GCM: Byte = 0x01       // nonce 12, tag 16
public let ALGO_AES_256_CBC: Byte = 0x02       // iv 16,   mac 32 (HMAC-SHA256, Encrypt-then-MAC)
public let ALGO_CHACHA20_POLY1305: Byte = 0x03 // nonce 12, tag 16

// --- KDF ID（UCXE 头部第 7 字节，offset 6） ---
public let KDF_NONE: Byte = 0x00               // 直接密钥（无参数块）
public let KDF_ARGON2ID: Byte = 0x01           // 参数块 12B: mem_kib:u32 ‖ time:u32 ‖ par:u32 (LE)
public let KDF_PBKDF2_HMAC_SHA256: Byte = 0x02 // 参数块 4B:  iterations:u32 (LE)

// --- 长度常量 ---
public let AEAD_NONCE_LEN: Int64 = 12
public let CBC_IV_LEN: Int64 = 16
public let GCM_TAG_LEN: Int64 = 16
public let CHACHA_TAG_LEN: Int64 = 16
public let CBC_MAC_LEN: Int64 = 32
public let SALT_LEN: Int64 = 16 // 解密路径要求恰好 16 字节

// --- KDF 默认与边界 ---
public let ARGON2_VERSION: Int64 = 0x13 // v19
public let ARGON2_DEFAULT_MEM_KIB: Int64 = 65536 // 64 MiB；边界 19456..4194304
public let ARGON2_DEFAULT_TIME: Int64 = 3        // 边界 2..100
public let ARGON2_DEFAULT_PARALLELISM: Int64 = 4 // ≥1
public let PBKDF2_DEFAULT_ITERS: Int64 = 600000  // 边界 100000..10000000

// --- 分块（大文件）---
public let CHUNK_THRESHOLD: Int64 = 67108864 // 明文 > 64 MiB 才分块（严格 >）
public let CHUNK_SIZE: Int64 = 1048576       // 1 MiB
// 子 nonce = base_nonce[0..8] ‖ u32_be(chunk_index)

// --- 签名 ---
public let SIG_ALGO_ED25519_BLAKE3: Int64 = 0x0001
public let ED25519_SIG_LEN: Int64 = 64
public let ED25519_PUBKEY_LEN: Int64 = 32
public let ED25519_SPKI_OID: String = "1.3.101.112"
// L2 签名块魔数 "UCX Sig Block 1\0"（16 字节，注意尾随 NUL）。
public let L2_BLOCK_MAGIC: Array<Byte> = [
    0x55, 0x43, 0x58, 0x20, 0x53, 0x69, 0x67, 0x20,
    0x42, 0x6C, 0x6F, 0x63, 0x6B, 0x20, 0x31, 0x00
]
public let L2_PAIR_ID: UInt32 = 0x55435801
public let L2_CHUNK_PREFIX: Byte = 0xA5
public let L2_TOP_PREFIX: Byte = 0x5A
