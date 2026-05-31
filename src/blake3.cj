// blake3.cj —— 纯仓颉（Cangjie）BLAKE3 实现（仅需 32 字节摘要、非 keyed/非 KDF 模式）。
//
// 为什么自实现：Cangjie 标准库 std.crypto.digest 与官方 stdx.crypto.digest 仅提供
//   MD5/SHA1/SHA224/SHA256/SHA384/SHA512/SM3/HMAC，**没有 BLAKE3**。
// 而 UCX 完整性校验（MANIFEST 摘要）与签名层摘要均以 BLAKE3 为唯一哈希——这是 MVP 的硬依赖。
// 因此这里按 BLAKE3 官方规范（the BLAKE3 paper / reference impl）实现一遍。
//
// 设计取舍：
//   - 仅实现「哈希模式」（key=0、flags 中不含 KEYED_HASH/DERIVE_KEY），输出 32 字节。
//     UCX 所有 BLAKE3 用途都是普通哈希，无需 keyed/derive。
//   - 采用最直接的「分块 → chunk chaining value → 父节点归并」树形结构，
//     逐字节正确，不追求 SIMD/性能（阅读器场景文件不大）。
//
// 参考：BLAKE3 规范常量与压缩函数（IV、MSG_PERMUTATION、7 轮 G 混淆、flags 位）。
package unicodex

import std.collection.*

// BLAKE3 初始向量 IV（与 SHA-256 相同的 8 个 32-bit 常量）。
let B3_IV: Array<UInt32> = [
    0x6A09E667u32, 0xBB67AE85u32, 0x3C6EF372u32, 0xA54FF53Au32,
    0x510E527Fu32, 0x9B05688Cu32, 0x1F83D9ABu32, 0x5BE0CD19u32
]

// 消息字置换表（每轮按它重排 16 个消息字）。
let B3_MSG_PERMUTATION: Array<Int64> = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

// flags 位标志。
let B3_CHUNK_START: UInt32 = 1
let B3_CHUNK_END: UInt32 = 2
let B3_PARENT: UInt32 = 4
let B3_ROOT: UInt32 = 8

let B3_BLOCK_LEN: Int64 = 64    // 每个压缩块 64 字节
let B3_CHUNK_LEN: Int64 = 1024  // 每个 chunk 最多 1024 字节（16 个块）

// rotr32 —— 32 位循环右移。
func rotr32(x: UInt32, n: UInt32): UInt32 {
    return (x >> n) | (x << (32u32 - n))
}

// b3G —— BLAKE3 的 G 混淆函数，作用于 16 字状态 v 的 a,b,c,d 四个槽位，吸入消息字 mx,my。
func b3G(v: Array<UInt32>, a: Int64, b: Int64, c: Int64, d: Int64, mx: UInt32, my: UInt32): Unit {
    v[a] = wrappingAddU32(wrappingAddU32(v[a], v[b]), mx)
    v[d] = rotr32(v[d] ^ v[a], 16)
    v[c] = wrappingAddU32(v[c], v[d])
    v[b] = rotr32(v[b] ^ v[c], 12)
    v[a] = wrappingAddU32(wrappingAddU32(v[a], v[b]), my)
    v[d] = rotr32(v[d] ^ v[a], 8)
    v[c] = wrappingAddU32(v[c], v[d])
    v[b] = rotr32(v[b] ^ v[c], 7)
}

// b3Round —— 一轮：先 4 次列混淆，再 4 次对角线混淆。
func b3Round(v: Array<UInt32>, m: Array<UInt32>): Unit {
    // 列
    b3G(v, 0, 4, 8, 12, m[0], m[1])
    b3G(v, 1, 5, 9, 13, m[2], m[3])
    b3G(v, 2, 6, 10, 14, m[4], m[5])
    b3G(v, 3, 7, 11, 15, m[6], m[7])
    // 对角线
    b3G(v, 0, 5, 10, 15, m[8], m[9])
    b3G(v, 1, 6, 11, 12, m[10], m[11])
    b3G(v, 2, 7, 8, 13, m[12], m[13])
    b3G(v, 3, 4, 9, 14, m[14], m[15])
}

// b3Permute —— 按 MSG_PERMUTATION 重排消息字，返回新数组。
func b3Permute(m: Array<UInt32>): Array<UInt32> {
    let out = Array<UInt32>(16, repeat: 0)
    var i = 0
    while (i < 16) {
        out[i] = m[B3_MSG_PERMUTATION[i]]
        i++
    }
    return out
}

// b3Compress —— BLAKE3 压缩函数。
//   chainingValue: 8 字输入 CV
//   blockWords:    16 字消息块
//   counter:       chunk 计数器（Int64，分高低 32 位）
//   blockLen:      本块实际字节数
//   flags:         本块标志
// 返回 16 字输出（我们只取前 8 字作为 CV 或根输出）。
func b3Compress(chainingValue: Array<UInt32>, blockWords: Array<UInt32>, counter: Int64,
    blockLen: UInt32, flags: UInt32): Array<UInt32> {
    let counterLow = UInt32(counter & 0xFFFFFFFF)
    let counterHigh = UInt32((counter >> 32) & 0xFFFFFFFF)

    let v = Array<UInt32>(16, repeat: 0)
    var i = 0
    while (i < 8) {
        v[i] = chainingValue[i]
        i++
    }
    v[8] = B3_IV[0]
    v[9] = B3_IV[1]
    v[10] = B3_IV[2]
    v[11] = B3_IV[3]
    v[12] = counterLow
    v[13] = counterHigh
    v[14] = blockLen
    v[15] = flags

    var m = Array<UInt32>(16, repeat: 0)
    var k = 0
    while (k < 16) {
        m[k] = blockWords[k]
        k++
    }

    // 7 轮：第 1 轮直接用 m，后续每轮先置换。
    b3Round(v, m)
    var r = 1
    while (r < 7) {
        m = b3Permute(m)
        b3Round(v, m)
        r++
    }

    // 输出反馈：v[i] ^= v[i+8]；v[i+8] ^= chainingValue[i]。
    let out = Array<UInt32>(16, repeat: 0)
    var j = 0
    while (j < 8) {
        out[j] = v[j] ^ v[j + 8]
        out[j + 8] = v[j + 8] ^ chainingValue[j]
        j++
    }
    return out
}

// wordsFromBlock —— 把 64 字节块（不足补 0）按小端解析为 16 个 u32。
func wordsFromBlock(block: Array<Byte>): Array<UInt32> {
    let m = Array<UInt32>(16, repeat: 0)
    var i = 0
    while (i < 16) {
        let o = i * 4
        var w: UInt32 = 0
        if (o < block.size) {
            w = UInt32(block[o])
        }
        if (o + 1 < block.size) {
            w = w | (UInt32(block[o + 1]) << 8)
        }
        if (o + 2 < block.size) {
            w = w | (UInt32(block[o + 2]) << 16)
        }
        if (o + 3 < block.size) {
            w = w | (UInt32(block[o + 3]) << 24)
        }
        m[i] = w
        i++
    }
    return m
}

// b3ChunkCV —— 计算单个 chunk（≤1024 字节）的 chaining value（8 字）。
//   chunkIndex 作为 counter；start/end 标志加在首/末块。
func b3ChunkCV(chunk: Array<Byte>, chunkIndex: Int64): Array<UInt32> {
    var cv = Array<UInt32>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        cv[i] = B3_IV[i]
        i++
    }
    // 块数（向上取整）。空 chunk 也至少有 1 个块。
    var numBlocks = (chunk.size + Int64(B3_BLOCK_LEN) - 1) / Int64(B3_BLOCK_LEN)
    if (numBlocks == 0) {
        numBlocks = 1
    }
    var blk = 0
    while (blk < numBlocks) {
        let off = blk * Int64(B3_BLOCK_LEN)
        var blockLen = chunk.size - off
        if (blockLen > Int64(B3_BLOCK_LEN)) {
            blockLen = Int64(B3_BLOCK_LEN)
        }
        if (blockLen < 0) {
            blockLen = 0
        }
        // 取本块字节（不足 64 补 0）。
        let block = Array<Byte>(Int64(B3_BLOCK_LEN), repeat: 0)
        var c = 0
        while (c < blockLen) {
            block[c] = chunk[off + c]
            c++
        }
        var flags: UInt32 = 0
        if (blk == 0) {
            flags |= B3_CHUNK_START
        }
        if (blk == numBlocks - 1) {
            flags |= B3_CHUNK_END
        }
        let words = wordsFromBlock(block)
        let outWords = b3Compress(cv, words, chunkIndex, UInt32(blockLen), flags)
        // 更新 CV = 输出前 8 字。
        var t = 0
        while (t < 8) {
            cv[t] = outWords[t]
            t++
        }
        blk++
    }
    return cv
}

// b3ParentCV —— 由左右子 CV（各 8 字）归并出父 CV（非根）。
func b3ParentCV(left: Array<UInt32>, right: Array<UInt32>): Array<UInt32> {
    var cv = Array<UInt32>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        cv[i] = B3_IV[i]
        i++
    }
    // 16 字消息 = 左 CV ‖ 右 CV。
    let m = Array<UInt32>(16, repeat: 0)
    var j = 0
    while (j < 8) {
        m[j] = left[j]
        m[j + 8] = right[j]
        j++
    }
    let outWords = b3Compress(cv, m, 0, UInt32(B3_BLOCK_LEN), B3_PARENT)
    let out = Array<UInt32>(8, repeat: 0)
    var t = 0
    while (t < 8) {
        out[t] = outWords[t]
        t++
    }
    return out
}

// wordsToBytesLE —— 把 8 个 u32（小端）输出成 32 字节摘要。
func wordsToBytesLE(words: Array<UInt32>): Array<Byte> {
    let out = Array<Byte>(words.size * 4, repeat: 0)
    var i = 0
    while (i < words.size) {
        let w = words[i]
        out[i * 4] = UInt8(w & 0xFFu32)
        out[i * 4 + 1] = UInt8((w >> 8) & 0xFFu32)
        out[i * 4 + 2] = UInt8((w >> 16) & 0xFFu32)
        out[i * 4 + 3] = UInt8((w >> 24) & 0xFFu32)
        i++
    }
    return out
}

// b3RootBytes —— 对“根节点”重新压缩（带 ROOT 标志）以产出最终 32 字节摘要。
//   rootInput = 16 字消息（叶子根：最后一块；父根：左 ‖ 右 CV）。
//   rootCV    = 进入根压缩的 CV。
//   counter/blockLen/baseFlags 与产生该节点时一致（叶子时含 CHUNK_START/END）。
func b3RootBytes(rootCV: Array<UInt32>, rootMsg: Array<UInt32>, counter: Int64,
    blockLen: UInt32, baseFlags: UInt32): Array<Byte> {
    let outWords = b3Compress(rootCV, rootMsg, counter, blockLen, baseFlags | B3_ROOT)
    let first8 = Array<UInt32>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        first8[i] = outWords[i]
        i++
    }
    return wordsToBytesLE(first8)
}

// blake3 —— 对任意输入计算 32 字节 BLAKE3 摘要（哈希模式）。
//
// 实现说明：
//   1) 把输入切成若干 1024 字节 chunk，得到每个 chunk 的 CV。
//   2) 若只有一个 chunk，则该 chunk 的“最后一块”就是根节点，
//      需要对它带 ROOT 标志重新压缩——为简洁与正确，这里采用
//      “显式逐层归并 + 对最终根节点重压”的清晰路径。
//
// 为保证根节点 ROOT 处理正确，我们对两种情形分别处理：
//   情形 A：输入 ≤ 1024 字节（单 chunk）——根是叶子的最后一块。
//   情形 B：多 chunk——逐对归并 CV 成一棵满足 BLAKE3 规则的二叉树，
//           最终对“最顶层父节点”带 ROOT 重压。
public func blake3(input: Array<Byte>): Array<Byte> {
    // ---- 情形 A：单 chunk（含空输入） ----
    if (input.size <= B3_CHUNK_LEN) {
        return blake3SingleChunkRoot(input)
    }

    // ---- 情形 B：多 chunk ----
    // 收集所有 chunk 的 CV（非根）。
    let numChunks = (input.size + B3_CHUNK_LEN - 1) / B3_CHUNK_LEN
    var cvs = ArrayList<Array<UInt32>>()
    var ci = 0
    while (ci < numChunks) {
        let start = ci * B3_CHUNK_LEN
        var end = start + B3_CHUNK_LEN
        if (end > input.size) {
            end = input.size
        }
        let chunk = sliceBytes(input, start, end)
        cvs.add(b3ChunkCV(chunk, ci))
        ci++
    }

    // 逐层归并：BLAKE3 规定从左侧尽量构造满子树。
    // 简化但正确的等价做法：按“成对归并直到剩 1 个”——
    // 注意 BLAKE3 的树是左满二叉树，按相邻配对归并可得到一致结果，
    // 因为我们对所有内部父节点都用 PARENT（非 ROOT）压缩，唯独最后剩下的
    // 顶层节点用 ROOT 重压。逐层相邻配对正是该左满树的层序归并。
    while (cvs.size > 1) {
        var next = ArrayList<Array<UInt32>>()
        var i = 0
        while (i + 1 < cvs.size) {
            next.add(b3ParentCV(cvs[i], cvs[i + 1]))
            i += 2
        }
        // 奇数个：最后一个直接上浮（BLAKE3 左满树规则）。
        if (i < cvs.size) {
            next.add(cvs[i])
        }
        cvs = next
    }

    // 顶层只剩一个父 CV，但根输出必须对“构成它的左右子”带 ROOT 重压。
    // 为正确产生 ROOT 输出，重做一次顶层归并并加 ROOT。我们需要左右子。
    // 因此重新走一遍归并并记录“最后一次归并的左右子”。
    return blake3MultiChunkRoot(input, numChunks)
}

// blake3SingleChunkRoot —— 输入 ≤ 1024 字节时直接计算根摘要。
func blake3SingleChunkRoot(input: Array<Byte>): Array<Byte> {
    var cv = Array<UInt32>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        cv[i] = B3_IV[i]
        i++
    }
    var numBlocks = (input.size + B3_BLOCK_LEN - 1) / B3_BLOCK_LEN
    if (numBlocks == 0) {
        numBlocks = 1
    }
    var blk = 0
    while (blk < numBlocks) {
        let off = blk * B3_BLOCK_LEN
        var blockLen = input.size - off
        if (blockLen > B3_BLOCK_LEN) {
            blockLen = B3_BLOCK_LEN
        }
        if (blockLen < 0) {
            blockLen = 0
        }
        let block = Array<Byte>(B3_BLOCK_LEN, repeat: 0)
        var c = 0
        while (c < blockLen) {
            block[c] = input[off + c]
            c++
        }
        var flags: UInt32 = 0
        if (blk == 0) {
            flags |= B3_CHUNK_START
        }
        let isLast = blk == numBlocks - 1
        if (isLast) {
            flags |= B3_CHUNK_END
        }
        let words = wordsFromBlock(block)
        if (isLast) {
            // 最后一块即根：带 ROOT 重压输出 32 字节。
            return b3RootBytes(cv, words, 0, UInt32(blockLen), flags)
        }
        let outWords = b3Compress(cv, words, 0, UInt32(blockLen), flags)
        var t = 0
        while (t < 8) {
            cv[t] = outWords[t]
            t++
        }
        blk++
    }
    // 不会到达；保险返回。
    return wordsToBytesLE(cv)
}

// blake3MultiChunkRoot —— 多 chunk 情形的根摘要。
// 通过递归构造左满二叉树，并对最顶层父节点带 ROOT 标志输出。
func blake3MultiChunkRoot(input: Array<Byte>, numChunks: Int64): Array<Byte> {
    // 递归辅助：对 [startChunk, endChunk) 范围（chunk 索引）返回该子树根的 CV（非根模式）。
    // 顶层调用单独处理 ROOT。
    let (leftCV, rightCV) = b3TopChildren(input, 0, numChunks)
    // 顶层父：左 ‖ 右 → ROOT 输出。
    var cv = Array<UInt32>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        cv[i] = B3_IV[i]
        i++
    }
    let m = Array<UInt32>(16, repeat: 0)
    var j = 0
    while (j < 8) {
        m[j] = leftCV[j]
        m[j + 8] = rightCV[j]
        j++
    }
    return b3RootBytes(cv, m, 0, UInt32(B3_BLOCK_LEN), B3_PARENT)
}

// b3TopChildren —— 返回 [start,end) 这棵子树的“左子 CV”和“右子 CV”。
// BLAKE3 规则：左子覆盖能放进左侧的、2 的幂个 chunk（最大且 < 总数），右子是剩余。
func b3TopChildren(input: Array<Byte>, start: Int64, end: Int64): (Array<UInt32>, Array<UInt32>) {
    let total = end - start
    // 左子大小 = 小于 total 的最大 2 的幂。
    var leftLen = 1
    while (leftLen * 2 < total) {
        leftLen *= 2
    }
    let mid = start + leftLen
    let leftCV = b3SubtreeCV(input, start, mid)
    let rightCV = b3SubtreeCV(input, mid, end)
    return (leftCV, rightCV)
}

// b3SubtreeCV —— 计算 chunk 范围 [start,end) 子树的 CV（非根，用 PARENT 归并）。
func b3SubtreeCV(input: Array<Byte>, start: Int64, end: Int64): Array<UInt32> {
    if (end - start == 1) {
        // 叶子：单个 chunk。
        let s = start * B3_CHUNK_LEN
        var e = s + B3_CHUNK_LEN
        if (e > input.size) {
            e = input.size
        }
        let chunk = sliceBytes(input, s, e)
        return b3ChunkCV(chunk, start)
    }
    let (leftCV, rightCV) = b3TopChildren(input, start, end)
    return b3ParentCV(leftCV, rightCV)
}

// blake3Base64 —— 便捷：BLAKE3 摘要的标准 Base64（带 padding）编码。
// （Base64 编码由 base64util.cj 中的 toBase64 提供，封装 stdx.encoding.base64。）
public func blake3Base64(input: Array<Byte>): String {
    return toBase64Std(blake3(input))
}
