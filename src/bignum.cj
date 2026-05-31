// bignum.cj —— 极简大整数（仅 Ed25519 内部用）：mod p=2^255-19 的乘法、mod L 的约简。
//
// 仓颉没有内建大整数，且无 128 位整型，因此域乘法（ed25519.cj 的 fmulSafe）走
// 「32 字节 × 32 字节 → 64 字节，再 mod p」的 schoolbook 路径，确保 64 位不溢出
// （每个肢体取 8 位 = Byte，乘积 < 2^16，按列累加用 Int64 足够）。
//
// 这条路径不追求性能，只追求**可审查的正确性**。
package unicodex

// bigMul —— a(32字节小端) × b(32字节小端) → 64 字节小端乘积。
func bigMul(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let out = Array<Int64>(64, repeat: 0)
    var i = 0
    while (i < 32) {
        var carry: Int64 = 0
        var j = 0
        while (j < 32) {
            let cur = out[i + j] + Int64(a[i]) * Int64(b[j]) + carry
            out[i + j] = cur & 0xFF
            carry = cur >> 8
            j++
        }
        out[i + 32] += carry
        i++
    }
    let res = Array<Byte>(64, repeat: 0)
    var k = 0
    while (k < 64) {
        res[k] = UInt8(out[k] & 0xFF)
        k++
    }
    return res
}

// P_BYTES —— p = 2^255 - 19，小端 32 字节。
let P_BYTES: Array<Byte> = [
    0xedu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0x7fu8
]

// bigMulModP —— (a × b) mod p。先 64 字节乘积，再用 2^255 ≡ 19 折叠到 32 字节 mod p。
public func bigMulModP(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let prod = bigMul(a, b) // 64 字节
    // 折叠：把高 256 位部分（prod[32..64]）乘 38 加回低部分（因为 2^256 ≡ 38 mod p）。
    // 即 result = low256 + 38 * high256，再多次约简。
    var acc = Array<Int64>(33, repeat: 0)
    var i = 0
    while (i < 32) {
        acc[i] = Int64(prod[i])
        i++
    }
    // 38 * high。
    var carry: Int64 = 0
    i = 0
    while (i < 32) {
        let cur = acc[i] + 38 * Int64(prod[32 + i]) + carry
        acc[i] = cur & 0xFF
        carry = cur >> 8
        i++
    }
    acc[32] += carry
    // 此时 acc 为 33 字节（≤ 约 2^263），再折叠 acc[32] 的进位与第 255 位。
    // 把超出 255 位的部分（acc 第 32 字节 + bit255）再乘 19 加回。
    return reduceOnceModP(acc)
}

// reduceOnceModP —— 将一个略大于 p 的 33 字节整数约简到 [0,p) 的 32 字节。
func reduceOnceModP(acc: Array<Int64>): Array<Byte> {
    // 规范进位到 8 位肢体。
    var carry: Int64 = 0
    var i = 0
    while (i < 33) {
        acc[i] += carry
        carry = acc[i] >> 8
        acc[i] = acc[i] & 0xFF
        i++
    }
    // 处理 bit255 及以上：top = (acc[31] >> 7) 合并 acc[32]*2 的高位。
    // overflowBits = 整数 >> 255。
    var overflow = (acc[31] >> 7) + acc[32] * 2
    // 清掉 bit255 及以上。
    acc[31] = acc[31] & 0x7F
    acc[32] = 0
    // result += 19 * overflow。
    carry = 19 * overflow
    i = 0
    while (i < 32) {
        acc[i] += carry & 0xFF
        carry = (carry >> 8) + (acc[i] >> 8)
        acc[i] = acc[i] & 0xFF
        i++
    }
    // 可能再产生一次 bit255 溢出。
    overflow = (acc[31] >> 7)
    acc[31] = acc[31] & 0x7F
    carry = 19 * overflow
    i = 0
    while (i < 32 && carry != 0) {
        acc[i] += carry & 0xFF
        carry = (carry >> 8) + (acc[i] >> 8)
        acc[i] = acc[i] & 0xFF
        i++
    }
    // 条件减 p（若 ≥ p）。
    let res = Array<Byte>(32, repeat: 0)
    var k = 0
    while (k < 32) {
        res[k] = UInt8(acc[k] & 0xFF)
        k++
    }
    if (bigGE(res, P_BYTES)) {
        return bigSub(res, P_BYTES)
    }
    return res
}

// bigGE —— a ≥ b（32 字节小端）。
func bigGE(a: Array<Byte>, b: Array<Byte>): Bool {
    var i = 31
    while (i >= 0) {
        if (a[i] > b[i]) {
            return true
        }
        if (a[i] < b[i]) {
            return false
        }
        i--
    }
    return true
}

// bigSub —— a - b（假设 a ≥ b，32 字节小端）。
func bigSub(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(32, repeat: 0)
    var borrow: Int64 = 0
    var i = 0
    while (i < 32) {
        var cur = Int64(a[i]) - Int64(b[i]) - borrow
        if (cur < 0) {
            cur += 256
            borrow = 1
        } else {
            borrow = 0
        }
        out[i] = UInt8(cur)
        i++
    }
    return out
}

// L_BYTES —— 群阶 L = 2^252 + 27742317777372353535851937790883648493，小端 32 字节。
let L_BYTES: Array<Byte> = [
    0xedu8, 0xd3u8, 0xf5u8, 0x5cu8, 0x1au8, 0x63u8, 0x12u8, 0x58u8,
    0xd6u8, 0x9cu8, 0xf7u8, 0xa2u8, 0xdeu8, 0xf9u8, 0xdeu8, 0x14u8,
    0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8,
    0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8, 0x10u8
]

// bigModL —— 把任意长度（≤64 字节）小端整数对 L 取模，返回 32 字节小端。
// 采用逐位长除法（schoolbook），慢但正确、可审查。
public func bigModL(input: Array<Byte>): Array<Byte> {
    // 用「逐位从高到低」构造余数 r，r = (r << 1) | bit，若 r ≥ L 则 r -= L。
    // r 用 33 字节缓冲（足够容纳 < L 的余数与一次左移）。
    let r = Array<Byte>(40, repeat: 0)
    let totalBits = input.size * 8
    var bitPos = totalBits - 1
    while (bitPos >= 0) {
        // r <<= 1。
        shiftLeft1(r)
        // 取 input 的第 bitPos 位（小端）。
        let bit = (Int64(input[bitPos / 8]) >> (bitPos % 8)) & 1
        if (bit == 1) {
            r[0] = r[0] | 1u8
        }
        // 若 r ≥ L，r -= L。
        if (geL(r)) {
            subL(r)
        }
        bitPos--
    }
    let out = Array<Byte>(32, repeat: 0)
    var i = 0
    while (i < 32) {
        out[i] = r[i]
        i++
    }
    return out
}

// shiftLeft1 —— 40 字节缓冲整体左移 1 位。
func shiftLeft1(r: Array<Byte>): Unit {
    var carry: UInt8 = 0
    var i = 0
    while (i < r.size) {
        let newCarry = (r[i] >> 7) & 1u8
        r[i] = ((r[i] << 1) & 0xFFu8) | carry
        carry = newCarry
        i++
    }
}

// geL —— 40 字节缓冲表示的整数是否 ≥ L（只比较低 32 字节，高位须为 0；
//        长除法保证 r < 2L，故高位最多到第 32 字节的低位）。
func geL(r: Array<Byte>): Bool {
    // 若第 32 字节及以上有非零，肯定 ≥ L。
    var i = r.size - 1
    while (i >= 32) {
        if (r[i] != 0u8) {
            return true
        }
        i--
    }
    // 比较低 32 字节。
    i = 31
    while (i >= 0) {
        if (r[i] > L_BYTES[i]) {
            return true
        }
        if (r[i] < L_BYTES[i]) {
            return false
        }
        i--
    }
    return true
}

// subL —— r -= L（40 字节缓冲）。
func subL(r: Array<Byte>): Unit {
    var borrow: Int64 = 0
    var i = 0
    while (i < r.size) {
        var lb: Int64 = 0
        if (i < 32) {
            lb = Int64(L_BYTES[i])
        }
        var cur = Int64(r[i]) - lb - borrow
        if (cur < 0) {
            cur += 256
            borrow = 1
        } else {
            borrow = 0
        }
        r[i] = UInt8(cur)
        i++
    }
}
