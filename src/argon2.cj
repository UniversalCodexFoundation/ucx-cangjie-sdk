// argon2.cj —— 纯仓颉 Argon2id（RFC 9106），含其内部所需的 BLAKE2b。
//
// 为什么自实现：Cangjie 标准库与 stdx 都没有 Argon2 或 BLAKE2b。
// UCXE 口令模式的默认 KDF 是 Argon2id（m=65536 KiB, t=3, p=4, v=0x13），夹具
// plain-pass.ucxe 即用它（T9）。本文件实现 Argon2id 单线程版本（p 参数照规范展开
// 但内存填充按车道/段顺序处理；对 p=4 亦正确，只是不并行）。
//
// 依赖：BLAKE2b（可变长度输出 + Argon2 的 H' 扩展），以及 Argon2 压缩函数 G。
package unicodex

import std.collection.*

// ===== BLAKE2b =====

// BLAKE2b IV。
let BLAKE2B_IV: Array<UInt64> = [
    0x6a09e667f3bcc908u64, 0xbb67ae8584caa73bu64, 0x3c6ef372fe94f82bu64, 0xa54ff53a5f1d36f1u64,
    0x510e527fade682d1u64, 0x9b05688c2b3e6c1fu64, 0x1f83d9abfb41bd6bu64, 0x5be0cd19137e2179u64
]

// BLAKE2b sigma 置换表（12 轮 × 16）。
let BLAKE2B_SIGMA: Array<Array<Int64>> = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
]

func rotr64(x: UInt64, n: UInt64): UInt64 {
    return (x >> n) | (x << (64u64 - n))
}

// Blake2bState —— 增量 BLAKE2b 状态（仅需我们用到的「无 key、任意 outlen」模式）。
class Blake2bState {
    var h: Array<UInt64>
    var t0: UInt64
    var t1: UInt64
    var buf: Array<Byte>
    var bufLen: Int64
    let outlen: Int64

    init(outlen: Int64) {
        this.outlen = outlen
        this.h = Array<UInt64>(8, repeat: 0)
        var i = 0
        while (i < 8) {
            this.h[i] = BLAKE2B_IV[i]
            i++
        }
        // 参数块：digest_length ‖ key_length(0) ‖ fanout(1) ‖ depth(1)。
        this.h[0] = this.h[0] ^ (0x01010000u64 ^ UInt64(outlen))
        this.t0 = 0
        this.t1 = 0
        this.buf = Array<Byte>(128, repeat: 0)
        this.bufLen = 0
    }

    func compress(block: Array<Byte>, last: Bool): Unit {
        let m = Array<UInt64>(16, repeat: 0)
        var i = 0
        while (i < 16) {
            m[i] = u64FromLE(block, i * 8)
            i++
        }
        let v = Array<UInt64>(16, repeat: 0)
        var j = 0
        while (j < 8) {
            v[j] = h[j]
            v[j + 8] = BLAKE2B_IV[j]
            j++
        }
        v[12] = v[12] ^ t0
        v[13] = v[13] ^ t1
        if (last) {
            v[14] = v[14] ^ 0xFFFFFFFFFFFFFFFFu64
        }
        var r = 0
        while (r < 12) {
            let s = BLAKE2B_SIGMA[r]
            b2bG(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            b2bG(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            b2bG(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            b2bG(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            b2bG(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            b2bG(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            b2bG(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            b2bG(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
            r++
        }
        var k = 0
        while (k < 8) {
            h[k] = h[k] ^ v[k] ^ v[k + 8]
            k++
        }
    }

    func update(data: Array<Byte>): Unit {
        var off = 0
        while (off < data.size) {
            if (bufLen == 128) {
                // 缓冲满，先压缩（非末块）。
                incCounter(128)
                compress(buf, false)
                bufLen = 0
            }
            let take = min(128 - bufLen, data.size - off)
            var i = 0
            while (i < take) {
                buf[bufLen + i] = data[off + i]
                i++
            }
            bufLen += take
            off += take
        }
    }

    func incCounter(n: Int64): Unit {
        let old = t0
        t0 = t0 + UInt64(n)
        if (t0 < old) {
            t1 = t1 + 1
        }
    }

    func finish(): Array<Byte> {
        incCounter(bufLen)
        // 末块补零。
        var i = bufLen
        while (i < 128) {
            buf[i] = 0
            i++
        }
        compress(buf, true)
        let out = Array<Byte>(outlen, repeat: 0)
        var j = 0
        while (j < outlen) {
            let word = h[j / 8]
            out[j] = UInt8((word >> UInt64(8 * (j % 8))) & 0xFFu64)
            j++
        }
        return out
    }
}

func b2bG(v: Array<UInt64>, a: Int64, b: Int64, c: Int64, d: Int64, x: UInt64, y: UInt64): Unit {
    v[a] = wrappingAddU64(wrappingAddU64(v[a], v[b]), x)
    v[d] = rotr64(v[d] ^ v[a], 32)
    v[c] = wrappingAddU64(v[c], v[d])
    v[b] = rotr64(v[b] ^ v[c], 24)
    v[a] = wrappingAddU64(wrappingAddU64(v[a], v[b]), y)
    v[d] = rotr64(v[d] ^ v[a], 16)
    v[c] = wrappingAddU64(v[c], v[d])
    v[b] = rotr64(v[b] ^ v[c], 63)
}

func u64FromLE(data: Array<Byte>, off: Int64): UInt64 {
    var v: UInt64 = 0
    var i = 0
    while (i < 8) {
        v = v | (UInt64(data[off + i]) << UInt64(8 * i))
        i++
    }
    return v
}

func u64ToLE(v: UInt64): Array<Byte> {
    let out = Array<Byte>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        out[i] = UInt8((v >> UInt64(8 * i)) & 0xFFu64)
        i++
    }
    return out
}

func min(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
}

// blake2b —— 一次性 BLAKE2b（无 key），输出 outlen 字节（1..64）。
func blake2b(input: Array<Byte>, outlen: Int64): Array<Byte> {
    let st = Blake2bState(outlen)
    st.update(input)
    return st.finish()
}

// argon2H —— Argon2 的「H'」可变长度哈希（RFC 9106 §3.3）。
// 输出 outlen 字节，输入前缀 LE32(outlen)。
func argon2H(input: Array<Byte>, outlen: Int64): Array<Byte> {
    let prefixed = concatBytes(u32LE(outlen), input)
    if (outlen <= 64) {
        return blake2b(prefixed, outlen)
    }
    // outlen > 64：分块 V1=B2b(prefixed,64)，Vi=B2b(Vi-1,64)，取每块前 32 字节，
    // 末块取 (outlen - 32*(r-1)) 字节。
    let r = (outlen + 31) / 32 - 2 // 完整 32 字节块数（按 RFC 公式）
    let out = Array<Byte>(outlen, repeat: 0)
    var v = blake2b(prefixed, 64)
    var pos = 0
    var i = 0
    while (i < 32) {
        out[pos] = v[i]
        pos++
        i++
    }
    var j = 1
    while (j < r) {
        v = blake2b(v, 64)
        var k = 0
        while (k < 32) {
            out[pos] = v[k]
            pos++
            k++
        }
        j++
    }
    // 末块。
    let lastLen = outlen - 32 * r
    v = blake2b(v, lastLen)
    var m = 0
    while (m < lastLen) {
        out[pos] = v[m]
        pos++
        m++
    }
    return out
}

// ===== Argon2id 主体 =====

let ARGON2_BLOCK_SIZE: Int64 = 1024 // 1024 字节 = 128 个 u64
let ARGON2_TYPE_ID: Int64 = 2       // Argon2id = 2
let ARGON2_VERSION_NUM: Int64 = 0x13

// argon2idHash —— 计算 Argon2id 派生密钥。
//   password/salt: 字节；memKib: 内存(KiB)；timeCost: 迭代；parallelism: 车道数；dkLen: 输出长度。
public func argon2idHash(password: Array<Byte>, salt: Array<Byte>, memKib: Int64,
    timeCost: Int64, parallelism: Int64, dkLen: Int64): Array<Byte> {
    // 1) 计算 H0（预哈希摘要，64 字节）。
    // H0 = BLAKE2b( LE32(p) ‖ LE32(dkLen) ‖ LE32(m) ‖ LE32(t) ‖ LE32(version) ‖ LE32(type)
    //               ‖ LE32(|pwd|) ‖ pwd ‖ LE32(|salt|) ‖ salt ‖ LE32(0) ‖ LE32(0) )
    var pre = ArrayList<Array<Byte>>()
    pre.add(u32LE(parallelism))
    pre.add(u32LE(dkLen))
    pre.add(u32LE(memKib))
    pre.add(u32LE(timeCost))
    pre.add(u32LE(ARGON2_VERSION_NUM))
    pre.add(u32LE(ARGON2_TYPE_ID))
    pre.add(u32LE(password.size))
    pre.add(password)
    pre.add(u32LE(salt.size))
    pre.add(salt)
    pre.add(u32LE(0)) // secret 长度 0
    pre.add(u32LE(0)) // associated data 长度 0
    let h0 = blake2b(concatList(pre), 64)

    // 2) 内存布局：m' = 4*p*floor(m/(4p)) 块；lanes=p，每 lane 有 laneLength 块。
    let blocks = 4 * parallelism * (memKib / (4 * parallelism))
    let laneLength = blocks / parallelism
    let segmentLength = laneLength / 4

    // 内存：blocks 个 1024 字节块。用 Array<Array<Byte>> 表示。
    let mem = Array<Array<Byte>>(blocks, repeat: Array<Byte>(ARGON2_BLOCK_SIZE, repeat: 0))

    // 3) 初始化每个 lane 的前两个块。
    var lane = 0
    while (lane < parallelism) {
        // block[lane][0] = H'( H0 ‖ LE32(0) ‖ LE32(lane) )。
        let in0 = concat3(h0, u32LE(0), u32LE(lane))
        mem[lane * laneLength + 0] = argon2H(in0, ARGON2_BLOCK_SIZE)
        let in1 = concat3(h0, u32LE(1), u32LE(lane))
        mem[lane * laneLength + 1] = argon2H(in1, ARGON2_BLOCK_SIZE)
        lane++
    }

    // 4) 填充内存：t 次 pass，每 pass 4 段，每段所有 lane。
    var pass = 0
    while (pass < timeCost) {
        var slice = 0
        while (slice < 4) {
            var l = 0
            while (l < parallelism) {
                fillSegment(mem, pass, l, slice, parallelism, laneLength, segmentLength, blocks, timeCost)
                l++
            }
            slice++
        }
        pass++
    }

    // 5) 终结：C = block[0][last] XOR block[1][last] XOR ... XOR block[p-1][last]。
    let finalBlock = Array<Byte>(ARGON2_BLOCK_SIZE, repeat: 0)
    var ln = 0
    while (ln < parallelism) {
        let last = mem[ln * laneLength + (laneLength - 1)]
        var i = 0
        while (i < ARGON2_BLOCK_SIZE) {
            finalBlock[i] = finalBlock[i] ^ last[i]
            i++
        }
        ln++
    }
    // 6) 输出 = H'(C, dkLen)。
    return argon2H(finalBlock, dkLen)
}

// fillSegment —— 填充一个 (pass, lane, slice) 段内的块。
func fillSegment(mem: Array<Array<Byte>>, pass: Int64, lane: Int64, slice: Int64,
    parallelism: Int64, laneLength: Int64, segmentLength: Int64, blocks: Int64, timeCost: Int64): Unit {
    // Argon2id：pass 0 的前两个 slice 用数据无关寻址（类似 Argon2i），其余用数据相关（Argon2d）。
    let dataIndependent = (pass == 0) && (slice < 2)

    var startIndex = 0
    if (pass == 0 && slice == 0) {
        startIndex = 2 // 前两块已初始化
    }

    // 数据无关寻址需要一个伪随机流（基于 BLAKE2b 计数器块）。
    var pseudoRands = Array<UInt64>(0, repeat: 0)
    if (dataIndependent) {
        pseudoRands = genAddresses(pass, lane, slice, blocks, parallelism, laneLength, segmentLength, timeCost)
    }

    var i = startIndex
    while (i < segmentLength) {
        let curOffset = lane * laneLength + slice * segmentLength + i
        // 前一块索引（同 lane，环绕）。
        var prevOffset = curOffset - 1
        if (i == 0 && slice == 0) {
            prevOffset = lane * laneLength + laneLength - 1
        }

        // 取伪随机 64 位值 J1‖J2。
        var rand: UInt64 = 0
        if (dataIndependent) {
            rand = pseudoRands[i]
        } else {
            rand = u64FromLE(mem[prevOffset], 0)
        }
        let j1 = rand & 0xFFFFFFFFu64
        let j2 = (rand >> 32) & 0xFFFFFFFFu64

        // 选择参考 lane。
        var refLane = Int64(j2 % UInt64(parallelism))
        if (pass == 0 && slice == 0) {
            refLane = lane
        }

        // 参考区大小与索引。
        let refIndex = computeRefIndex(j1, pass, slice, lane, refLane, i, segmentLength, laneLength)
        let refBlock = mem[refLane * laneLength + refIndex]

        // 新块 = G(prev, ref)（pass>0 时与旧块 XOR）。
        let newBlock = argon2G(mem[prevOffset], refBlock)
        if (pass == 0) {
            mem[curOffset] = newBlock
        } else {
            let old = mem[curOffset]
            let merged = Array<Byte>(ARGON2_BLOCK_SIZE, repeat: 0)
            var k = 0
            while (k < ARGON2_BLOCK_SIZE) {
                merged[k] = old[k] ^ newBlock[k]
                k++
            }
            mem[curOffset] = merged
        }
        i++
    }
}

// computeRefIndex —— 由 J1 与位置算出参考块在其 lane 内的索引（RFC 9106 §3.4.1.2）。
func computeRefIndex(j1: UInt64, pass: Int64, slice: Int64, lane: Int64, refLane: Int64,
    index: Int64, segmentLength: Int64, laneLength: Int64): Int64 {
    var referenceAreaSize: Int64 = 0
    if (pass == 0) {
        if (slice == 0) {
            referenceAreaSize = index - 1
        } else if (refLane == lane) {
            referenceAreaSize = slice * segmentLength + index - 1
        } else {
            referenceAreaSize = slice * segmentLength
            if (index == 0) {
                referenceAreaSize -= 1
            }
        }
    } else {
        if (refLane == lane) {
            referenceAreaSize = laneLength - segmentLength + index - 1
        } else {
            referenceAreaSize = laneLength - segmentLength
            if (index == 0) {
                referenceAreaSize -= 1
            }
        }
    }
    if (referenceAreaSize < 1) {
        referenceAreaSize = 1
    }
    // 相对位置映射。
    var relativePosition = j1
    relativePosition = (relativePosition * relativePosition) >> 32
    relativePosition = UInt64(referenceAreaSize) - 1 - ((UInt64(referenceAreaSize) * relativePosition) >> 32)

    // 起始位置。
    var startPosition: Int64 = 0
    if (pass != 0) {
        if (slice == 3) {
            startPosition = 0
        } else {
            startPosition = (slice + 1) * segmentLength
        }
    }
    let absolute = (startPosition + Int64(relativePosition)) % laneLength
    return absolute
}

// argon2G —— Argon2 压缩函数 G(X, Y)：R = X XOR Y；对 R 的行/列做 P 置换；返回 Z = R XOR (置换结果)。
func argon2G(x: Array<Byte>, y: Array<Byte>): Array<Byte> {
    // R = X ^ Y（128 个 u64）。
    let r = Array<UInt64>(128, repeat: 0)
    var i = 0
    while (i < 128) {
        r[i] = u64FromLE(x, i * 8) ^ u64FromLE(y, i * 8)
        i++
    }
    // Q = R 的副本，行列置换。
    let q = Array<UInt64>(128, repeat: 0)
    var c = 0
    while (c < 128) {
        q[c] = r[c]
        c++
    }
    // RFC 9106 §3.6/§3.5：把 1024 字节块视为 8×8 的「16 字节寄存器」矩阵 R_0..R_63，
    // 每个寄存器 = 2 个 u64。先对每一「行」做 P，再对每一「列」做 P。
    //
    // 行 i：寄存器 R_{8i}..R_{8i+7} = 连续 16 个 u64，起点 16*i、跨距 1。
    var row = 0
    while (row < 8) {
        let idx = Array<Int64>(16, repeat: 0)
        var t = 0
        while (t < 16) {
            idx[t] = row * 16 + t
            t++
        }
        applyP(q, idx)
        row++
    }
    // 列 i：寄存器 R_i, R_{i+8}, ..., R_{i+56}；第 j 个寄存器 = u64 (2*i+16*j) 与 (2*i+16*j+1)。
    // P 的 16 个参数按 S_0..S_7 寄存器顺序 = [2i,2i+1, 2i+16,2i+17, ... , 2i+112,2i+113]。
    var col = 0
    while (col < 8) {
        let idx = Array<Int64>(16, repeat: 0)
        var j = 0
        while (j < 8) {
            idx[2 * j] = 2 * col + 16 * j
            idx[2 * j + 1] = 2 * col + 16 * j + 1
            j++
        }
        applyP(q, idx)
        col++
    }
    // Z = R ^ Q，转回字节。
    let out = Array<Byte>(ARGON2_BLOCK_SIZE, repeat: 0)
    var k = 0
    while (k < 128) {
        let z = r[k] ^ q[k]
        let le = u64ToLE(z)
        var b = 0
        while (b < 8) {
            out[k * 8 + b] = le[b]
            b++
        }
        k++
    }
    return out
}

// applyP —— 对给定的 16 个 u64 索引 s（按 S_0..S_7 寄存器顺序）做 Argon2 的 P 置换
// （基于 BLAKE2b 的 GB）。索引由调用方按行/列布局显式给出（见 argon2G）。
func applyP(v: Array<UInt64>, s: Array<Int64>): Unit {
    gbRound(v, s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15])
}

// gbRound —— Argon2 的一轮 P：8 次 GB（4 列 + 4 对角）。
func gbRound(v: Array<UInt64>, i0: Int64, i1: Int64, i2: Int64, i3: Int64, i4: Int64, i5: Int64,
    i6: Int64, i7: Int64, i8: Int64, i9: Int64, i10: Int64, i11: Int64, i12: Int64, i13: Int64,
    i14: Int64, i15: Int64): Unit {
    gb(v, i0, i4, i8, i12)
    gb(v, i1, i5, i9, i13)
    gb(v, i2, i6, i10, i14)
    gb(v, i3, i7, i11, i15)
    gb(v, i0, i5, i10, i15)
    gb(v, i1, i6, i11, i12)
    gb(v, i2, i7, i8, i13)
    gb(v, i3, i4, i9, i14)
}

// gb —— Argon2 的 GB 函数（BLAKE2b G 的变体，含 64 位低 32 位乘法项）。
func gb(v: Array<UInt64>, a: Int64, b: Int64, c: Int64, d: Int64): Unit {
    var mulAB = lo32(v[a]) * lo32(v[b])
    v[a] = wrappingAddU64(wrappingAddU64(v[a], v[b]), wrappingAddU64(mulAB, mulAB))
    v[d] = rotr64(v[d] ^ v[a], 32)
    var mulCD = lo32(v[c]) * lo32(v[d])
    v[c] = wrappingAddU64(wrappingAddU64(v[c], v[d]), wrappingAddU64(mulCD, mulCD))
    v[b] = rotr64(v[b] ^ v[c], 24)
    mulAB = lo32(v[a]) * lo32(v[b])
    v[a] = wrappingAddU64(wrappingAddU64(v[a], v[b]), wrappingAddU64(mulAB, mulAB))
    v[d] = rotr64(v[d] ^ v[a], 16)
    mulCD = lo32(v[c]) * lo32(v[d])
    v[c] = wrappingAddU64(wrappingAddU64(v[c], v[d]), wrappingAddU64(mulCD, mulCD))
    v[b] = rotr64(v[b] ^ v[c], 63)
}

func lo32(x: UInt64): UInt64 {
    return x & 0xFFFFFFFFu64
}

// genAddresses —— Argon2id 数据无关寻址：生成一段的伪随机 J 值流。
// RFC 9106 §3.4.1.1：地址块 = G(zero, G(zero, inputBlock))；inputBlock 为
//   LE64(pass) ‖ LE64(lane) ‖ LE64(slice) ‖ LE64(blocks m') ‖ LE64(t 总迭代数)
//   ‖ LE64(type=2) ‖ LE64(counter，从 1 起) ‖ zeros。
// 其中 LE64(t) 必须为**总迭代数 timeCost**（早前误置为 0 会导致派生密钥与参考实现不一致）。
func genAddresses(pass: Int64, lane: Int64, slice: Int64, blocks: Int64, parallelism: Int64,
    laneLength: Int64, segmentLength: Int64, timeCost: Int64): Array<UInt64> {
    let result = Array<UInt64>(segmentLength, repeat: 0)
    let zero = Array<Byte>(ARGON2_BLOCK_SIZE, repeat: 0)
    var counter: Int64 = 0
    var i = 0
    while (i < segmentLength) {
        if (i % 128 == 0) {
            counter++
            // 输入块：LE64(pass) ‖ LE64(lane) ‖ LE64(slice) ‖ LE64(blocks) ‖ LE64(t) ‖ LE64(type) ‖ LE64(counter) ‖ 0...
            let inputBlock = Array<Byte>(ARGON2_BLOCK_SIZE, repeat: 0)
            putU64LE(inputBlock, 0, UInt64(pass))
            putU64LE(inputBlock, 8, UInt64(lane))
            putU64LE(inputBlock, 16, UInt64(slice))
            putU64LE(inputBlock, 24, UInt64(blocks))
            // RFC 9106：第 5 个字段是总迭代数 t（timeCost）。
            putU64LE(inputBlock, 32, UInt64(timeCost))
            putU64LE(inputBlock, 40, UInt64(ARGON2_TYPE_ID))
            putU64LE(inputBlock, 48, UInt64(counter))
            // address = G(zero, G(zero, input))。
            let tmp = argon2G(zero, inputBlock)
            let addressBlock = argon2G(zero, tmp)
            // 把这 128 个 u64 填入 result。
            var k = 0
            while (k < 128 && i + k < segmentLength) {
                result[i + k] = u64FromLE(addressBlock, k * 8)
                k++
            }
        }
        i++
    }
    return result
}

func putU64LE(dst: Array<Byte>, off: Int64, v: UInt64): Unit {
    var i = 0
    while (i < 8) {
        dst[off + i] = UInt8((v >> UInt64(8 * i)) & 0xFFu64)
        i++
    }
}

// concatList —— 把一组字节数组顺序拼接成一个。
func concatList(parts: ArrayList<Array<Byte>>): Array<Byte> {
    var total = 0
    var i = 0
    while (i < parts.size) {
        total += parts[i].size
        i++
    }
    let out = Array<Byte>(total, repeat: 0)
    var pos = 0
    var j = 0
    while (j < parts.size) {
        let p = parts[j]
        var k = 0
        while (k < p.size) {
            out[pos] = p[k]
            pos++
            k++
        }
        j++
    }
    return out
}
