// ucxe.cj —— UCXE 加密容器解析 + 解密驱动（实现 UCX-FORMAT §7）。
//
// 头部字段序（整数 LE）：
//   magic(4) ‖ version(1) ‖ algo(1) ‖ kdf(1) ‖ flags(1)
//   ‖ KDF参数(0/4/12) ‖ saltLen(u16) ‖ salt ‖ ivLen(u16) ‖ iv ‖ ctLen(u64) ‖ ct ‖ tag
//
// AAD（AEAD 模式）= header(8) ‖ kdf_params ‖ salt，使用**磁盘原始 flags 字节**。
// AES-CBC 的 HMAC 覆盖 header(8) ‖ iv ‖ ciphertext（aad 仅 8 字节头）。
//
// 解密失败一律折叠为不透明 DecryptionException。
package unicodex

// UcxeHeader —— 解析后的 UCXE 容器字段。
class UcxeHeader {
    let rawHeader8: Array<Byte>   // 前 8 字节（含磁盘原始 flags）
    let algo: Byte
    let kdf: Byte
    let flags: Byte
    let kdfParams: Array<Byte>    // 0/4/12 字节
    let salt: Array<Byte>
    let iv: Array<Byte>
    let ciphertext: Array<Byte>
    let tag: Array<Byte>

    init(rawHeader8: Array<Byte>, algo: Byte, kdf: Byte, flags: Byte, kdfParams: Array<Byte>,
        salt: Array<Byte>, iv: Array<Byte>, ciphertext: Array<Byte>, tag: Array<Byte>) {
        this.rawHeader8 = rawHeader8
        this.algo = algo
        this.kdf = kdf
        this.flags = flags
        this.kdfParams = kdfParams
        this.salt = salt
        this.iv = iv
        this.ciphertext = ciphertext
        this.tag = tag
    }
}

// isUcxe —— 前 4 字节是否等于 UCXE magic。
public func isUcxe(data: Array<Byte>): Bool {
    if (data.size < 4) {
        return false
    }
    return (data[0] == UCXE_MAGIC[0] && data[1] == UCXE_MAGIC[1] &&
        data[2] == UCXE_MAGIC[2] && data[3] == UCXE_MAGIC[3])
}

// tagLenForAlgo —— 各算法的 tag 长度。
func tagLenForAlgo(algo: Byte): Int64 {
    if (algo == ALGO_AES_256_GCM) {
        return GCM_TAG_LEN
    } else if (algo == ALGO_AES_256_CBC) {
        return CBC_MAC_LEN
    } else if (algo == ALGO_CHACHA20_POLY1305) {
        return CHACHA_TAG_LEN
    }
    throw DecryptionException()
}

// kdfParamLen —— 各 KDF 的参数块长度。
func kdfParamLen(kdf: Byte): Int64 {
    if (kdf == KDF_NONE) {
        return 0
    } else if (kdf == KDF_ARGON2ID) {
        return 12
    } else if (kdf == KDF_PBKDF2_HMAC_SHA256) {
        return 4
    }
    throw DecryptionException()
}

// parseUcxe —— 解析 UCXE 字节为 UcxeHeader。任何不合规折叠为 DecryptionException。
func parseUcxe(data: Array<Byte>): UcxeHeader {
    try {
        if (!isUcxe(data) || data.size < 8) {
            throw DecryptionException()
        }
        if (data[4] != UCXE_FORMAT_VERSION) {
            throw DecryptionException()
        }
        let algo = data[5]
        let kdf = data[6]
        let flags = data[7]
        let rawHeader8 = sliceBytes(data, 0, 8)

        var off = 8
        let paramLen = kdfParamLen(kdf)
        let kdfParams = sliceBytes(data, off, off + paramLen)
        off += paramLen

        let saltLen = readU16LE(data, off)
        off += 2
        if (saltLen > 1024) {
            throw DecryptionException()
        }
        let salt = sliceBytes(data, off, off + saltLen)
        off += saltLen

        let ivLen = readU16LE(data, off)
        off += 2
        if (ivLen > 256) {
            throw DecryptionException()
        }
        let iv = sliceBytes(data, off, off + ivLen)
        off += ivLen

        let ctLen = readU64LE(data, off)
        off += 8
        if (ctLen < 0 || off + ctLen > data.size) {
            throw DecryptionException()
        }
        let ciphertext = sliceBytes(data, off, off + ctLen)
        off += ctLen

        let tagLen = tagLenForAlgo(algo)
        if (off + tagLen > data.size) {
            throw DecryptionException()
        }
        let tag = sliceBytes(data, off, off + tagLen)

        return UcxeHeader(rawHeader8, algo, kdf, flags, kdfParams, salt, iv, ciphertext, tag)
    } catch (e: DecryptionException) {
        throw e
    } catch (e: Exception) {
        // 越界/解析错误一律折叠。
        throw DecryptionException()
    }
}

// buildAeadAad —— AEAD 模式 AAD = header(8) ‖ kdf_params ‖ salt（用磁盘原始 flags）。
func buildAeadAad(h: UcxeHeader): Array<Byte> {
    return concat3(h.rawHeader8, h.kdfParams, h.salt)
}

// deriveChunkNonce —— 分块模式逐块 nonce（拼接，非 XOR，见 UCX-FORMAT §7.7）。
//   nonce = base_nonce[0..8] ‖ u32_be(chunkIndex)，共 12 字节。
//   高 8 字节取自文件级 base nonce 前缀；低 4 字节为大端 chunk 索引。
//   拼接保证不同索引 nonce 不碰撞（与参考实现 chunked.rs:103-112 一致）。
func deriveChunkNonce(baseNonce: Array<Byte>, chunkIndex: Int64): Array<Byte> {
    let nonce = Array<Byte>(12, repeat: 0)
    var i = 0
    while (i < 8) {
        nonce[i] = baseNonce[i]
        i++
    }
    // 低 4 字节 = u32_be(chunkIndex)。
    let idxBe = u32BE(chunkIndex)
    nonce[8] = idxBe[0]
    nonce[9] = idxBe[1]
    nonce[10] = idxBe[2]
    nonce[11] = idxBe[3]
    return nonce
}

// decryptChunkedUcxe —— 分块 UCXE 解密（仅 AEAD：AES-256-GCM / ChaCha20-Poly1305）。
//
// 序列化 chunk 流（即头部密文字段 #12，见 UCX-FORMAT §7.7）：
//   [chunk_count : u32 LE]
//   重复 chunk_count 次：
//     [chunk_ct_size : u32 LE]
//     [ciphertext     : chunk_ct_size 字节]（不含 tag）
//     [tag            : 16 字节]（逐块 AEAD 标签）
//
// 每块 nonce 见 deriveChunkNonce；每块用 **chunk AAD** = file_aad || u32_le(chunk_count)
// （§7.6：header(8)‖kdf_params‖salt‖chunk_count_le，用磁盘原始 flags 字节）做 AEAD 解密、
// 验 tag，按序写入预分配缓冲区。
// 任一块失败 / 流不合规 → 折叠为不透明 DecryptionException（与参考实现 chunked.rs 一致）。
func decryptChunkedUcxe(h: UcxeHeader, key: Array<Byte>): Array<Byte> {
    // 仅 AEAD 算法可分块；AES-CBC 永不分块（CBC 无逐块认证）。
    if (h.algo != ALGO_AES_256_GCM && h.algo != ALGO_CHACHA20_POLY1305) {
        throw DecryptionException()
    }
    if (key.size != 32) {
        throw DecryptionException()
    }
    // 头部 IV 字段(#10) 存 12 字节 base nonce；头部 tag 字段(#13) 为全零占位（不使用）。
    if (h.iv.size != 12) {
        throw DecryptionException()
    }
    let baseNonce = h.iv
    // 文件级 AAD：所有块共用同一份（§7.6）。
    let aad = buildAeadAad(h)
    let stream = h.ciphertext

    try {
        // 至少 4 字节读 chunk_count。
        if (stream.size < 4) {
            throw DecryptionException()
        }
        let chunkCount = readU32LE(stream, 0)
        // 硬上限：chunk_count 不得超过剩余字节可能表达的数量（每块至少 4B 大小前缀 + 16B tag = 20B）。
        // 防御伪造巨大 chunk_count（如 flags 篡改后）导致超大分配（对齐 chunked.rs:464-470）。
        let maxPossible = (stream.size - 4) / (4 + 16)
        // [audit-v2] 额外绝对硬上限 16777216（2^24），防止即使数据流很大时也不会分配过多块元数据。
        let CHUNK_COUNT_HARD_CAP: Int64 = 16777216
        if (chunkCount < 0 || chunkCount > maxPossible || chunkCount > CHUNK_COUNT_HARD_CAP) {
            throw DecryptionException()
        }

        // [P0 fix] 将 chunk_count 追加到文件级 AAD，防止截断攻击。
        // chunk_aad = file_aad || u32_le(chunk_count)
        // 参考 Rust ucx-crypto/src/chunked.rs:135-140 的 build_chunk_aad。
        let chunkAad = concatBytes(aad, u32LE(chunkCount))

        // 预扫描所有块的大小，计算总明文长度以预分配缓冲区（避免 O(n^2) 拼接）。
        // 每块明文大小 = ctSize（AEAD 密文与明文等长），预分配后逐块写入。
        var scanOff = 4
        var totalPlainLen: Int64 = 0
        var scanIdx = 0
        while (scanIdx < chunkCount) {
            if (scanOff + 4 > stream.size) {
                throw DecryptionException()
            }
            let scanCtSize = readU32LE(stream, scanOff)
            scanOff += 4
            if (scanCtSize < 0 || scanOff + scanCtSize + 16 > stream.size) {
                throw DecryptionException()
            }
            totalPlainLen += scanCtSize
            scanOff += scanCtSize + 16
            scanIdx++
        }

        // 逐块解密并写入预分配缓冲区。
        let plaintext = Array<Byte>(totalPlainLen, repeat: 0)
        var off = 4
        var writePos: Int64 = 0
        var index = 0
        while (index < chunkCount) {
            // 读密文长度（u32 LE）。
            if (off + 4 > stream.size) {
                throw DecryptionException()
            }
            let ctSize = readU32LE(stream, off)
            off += 4
            if (ctSize < 0 || off + ctSize > stream.size) {
                throw DecryptionException()
            }
            let chunkCt = sliceBytes(stream, off, off + ctSize)
            off += ctSize
            // 读 16 字节 tag。
            if (off + 16 > stream.size) {
                throw DecryptionException()
            }
            let chunkTag = sliceBytes(stream, off, off + 16)
            off += 16

            // 逐块 nonce + chunk AAD 解密。任一块 tag 失败 -> DecryptionException。
            let nonce = deriveChunkNonce(baseNonce, index)
            var chunkPlain: Array<Byte>
            if (h.algo == ALGO_AES_256_GCM) {
                chunkPlain = aesGcmDecrypt(key, nonce, chunkCt, chunkTag, chunkAad)
            } else {
                chunkPlain = chacha20Poly1305Decrypt(key, nonce, chunkCt, chunkTag, chunkAad)
            }
            // 写入预分配缓冲区（避免 O(n^2) 的 concatBytes 拼接）。
            var ci = 0
            while (ci < chunkPlain.size) {
                plaintext[writePos] = chunkPlain[ci]
                writePos++
                ci++
            }
            index++
        }
        return plaintext
    } catch (e: DecryptionException) {
        throw e
    } catch (e: Exception) {
        // 越界/解析错误一律折叠为不透明 DecryptionException。
        throw DecryptionException()
    }
}

// decryptUcxeWithRawKey —— 已拿到对称密钥后的解密核心。
//   key: AEAD 为 32 字节；CBC 为 64 字节（前 32 enc，后 32 mac）。
func decryptUcxeWithRawKey(h: UcxeHeader, key: Array<Byte>): Array<Byte> {
    // 分块模式（flags bit0=1）——仅 AEAD，按 UCX-FORMAT §7.7 解密（见 decryptChunkedUcxe）。
    if ((h.flags & 0x01u8) != 0) {
        return decryptChunkedUcxe(h, key)
    }
    if (h.algo == ALGO_AES_256_GCM) {
        if (key.size != 32) {
            throw DecryptionException()
        }
        let aad = buildAeadAad(h)
        return aesGcmDecrypt(key, h.iv, h.ciphertext, h.tag, aad)
    } else if (h.algo == ALGO_CHACHA20_POLY1305) {
        if (key.size != 32) {
            throw DecryptionException()
        }
        let aad = buildAeadAad(h)
        return chacha20Poly1305Decrypt(key, h.iv, h.ciphertext, h.tag, aad)
    } else if (h.algo == ALGO_AES_256_CBC) {
        if (key.size != 64) {
            throw DecryptionException()
        }
        // Encrypt-then-MAC：先验 HMAC-SHA256 over header(8) ‖ iv ‖ ciphertext。
        let encKey = sliceBytes(key, 0, 32)
        let macKey = sliceBytes(key, 32, 64)
        var macInput = concatBytes(h.rawHeader8, h.iv)
        macInput = concatBytes(macInput, h.ciphertext)
        let computed = hmacSha256(macKey, macInput)
        if (!constantTimeEqual(computed, h.tag)) {
            throw DecryptionException()
        }
        return aesCbcDecrypt(encKey, h.iv, h.ciphertext)
    }
    throw DecryptionException()
}

// decryptWithKey —— KDF=None 直接密钥模式（key 为 32 字节）。AES-CBC 在此模式被拒。
// 注意：调用者提供的 key 不做清零（调用者自行管理生命周期）。
public func decryptWithKey(ucxe: Array<Byte>, key: Array<Byte>): Array<Byte> {
    let h = parseUcxe(ucxe)
    if (h.kdf != KDF_NONE) {
        // 直接密钥要求 KDF=None。
        throw DecryptionException()
    }
    if (key.size != 32) {
        throw DecryptionException()
    }
    if (h.algo == ALGO_AES_256_CBC) {
        // 直接密钥模式不支持 CBC（需 64 字节 enc+mac）。
        throw DecryptionException()
    }
    return decryptUcxeWithRawKey(h, key)
}

// decryptWithPassphrase —— 口令模式：NFC 归一化 -> KDF -> AEAD/CBC。
public func decryptWithPassphrase(ucxe: Array<Byte>, passphrase: String): Array<Byte> {
    let h = parseUcxe(ucxe)
    if (h.kdf == KDF_NONE) {
        throw DecryptionException()
    }
    // [P1 fix] 拒绝空密码短语——空字符串不是有效口令，在 KDF 之前尽早拒绝。
    if (passphrase.isEmpty()) {
        throw DecryptionException()
    }
    if (h.salt.size != SALT_LEN) {
        // 解密路径要求 salt 恰好 16 字节。
        throw DecryptionException()
    }
    // NFC 归一化（见 nfc.cj：当前为 ASCII/identity 近似，含组合字符的口令是已知限制）。
    let normalized = nfcNormalize(passphrase)
    let pwdBytes = normalized.toArray()

    // 输出长度：AEAD 32；CBC 64。
    var dkLen = 32
    if (h.algo == ALGO_AES_256_CBC) {
        dkLen = 64
    }

    let key = deriveKey(h, pwdBytes, dkLen)
    // [P1 fix] 使用 try-finally 确保密钥材料和口令字节在解密后被尽力清零。
    // 在 GC 语言中无法保证确定性清零，但 best-effort 清零仍是推荐做法。
    try {
        let result = decryptUcxeWithRawKey(h, key)
        return result
    } finally {
        zeroBytes(key)
        zeroBytes(pwdBytes)
    }
}

// deriveKey —— 按 UCXE 头中的 KDF 与参数派生密钥。
func deriveKey(h: UcxeHeader, password: Array<Byte>, dkLen: Int64): Array<Byte> {
    if (h.kdf == KDF_ARGON2ID) {
        if (h.kdfParams.size != 12) {
            throw DecryptionException()
        }
        let memKib = readU32LE(h.kdfParams, 0)
        let timeCost = readU32LE(h.kdfParams, 4)
        let parallelism = readU32LE(h.kdfParams, 8)
        // 参数边界校验。
        // [audit-v2] parallelism 上限 255：Argon2 参考 C 实现将 parallelism 存为 uint8，
        // 超过 255 会导致与参考实现不兼容或溢出。
        if (memKib < 19456 || memKib > 4194304 || timeCost < 2 || timeCost > 100 || parallelism < 1 || parallelism > 255) {
            throw DecryptionException()
        }
        return argon2idHash(password, h.salt, memKib, timeCost, parallelism, dkLen)
    } else if (h.kdf == KDF_PBKDF2_HMAC_SHA256) {
        if (h.kdfParams.size != 4) {
            throw DecryptionException()
        }
        let iters = readU32LE(h.kdfParams, 0)
        if (iters < 100000 || iters > 10000000) {
            throw DecryptionException()
        }
        return pbkdf2Sha256(password, h.salt, iters, dkLen)
    }
    throw DecryptionException()
}
