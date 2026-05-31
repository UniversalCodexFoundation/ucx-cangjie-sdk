// ed25519.cj —— 纯仓颉 Ed25519 **验签**（RFC 8032），含 SHA-512 与曲线运算。
//
// 为什么自实现：Cangjie 的 stdx.crypto.keys 只有 RSA/SM2/ECDSA，**没有 Ed25519**；
// stdx.crypto.x509 的 PublicKeyAlgorithm 枚举也不含 Ed25519。UCX 两层签名都用 Ed25519
// （OID 1.3.101.112），故必须自实现验签。
//
// 设计：
//   - 域 GF(2^255-19) 用 5 个 51 位肢体（ref10 风格）实现 fadd/fsub/fmul/fsquare/finvert。
//   - 曲线点用扩展坐标 (X,Y,Z,T)，实现点加与标量乘。
//   - SHA-512 复用 stdx.crypto.digest.SHA512（原生）。
//   - verify(pubkey32, message, sig64)：标准 Ed25519 验证 [S]B = R + [k]A。
//
// 仅实现 verify（不实现签名/密钥生成）。
package unicodex

import stdx.crypto.digest.*

// sha512 —— 复用原生 SHA-512。
func sha512(input: Array<Byte>): Array<Byte> {
    let h = SHA512()
    if (input.size > 0) {
        h.write(input)
    }
    return h.finish()
}

// ===== GF(2^255 - 19) 域算术（5 × 51 位肢体，存于 Int64，允许临时进位） =====
// 元素用 Array<Int64>(5)。

let F_MASK: Int64 = 0x7FFFFFFFFFFFF // 2^51 - 1

func fzero(): Array<Int64> {
    return Array<Int64>(5, repeat: 0)
}

func fone(): Array<Int64> {
    let r = Array<Int64>(5, repeat: 0)
    r[0] = 1
    return r
}

func fcopy(a: Array<Int64>): Array<Int64> {
    let r = Array<Int64>(5, repeat: 0)
    var i = 0
    while (i < 5) {
        r[i] = a[i]
        i++
    }
    return r
}

// fLoadLE —— 从字节数组 off 位置开始读 n 个字节组成小端整数。
func fLoadLE(bytes: Array<Byte>, off: Int64, n: Int64): Int64 {
    var v: Int64 = 0
    var i = 0
    while (i < n) {
        v = v | (Int64(bytes[off + i]) << (8 * i))
        i++
    }
    return v
}

// fromBytes —— 32 字节小端 → 域元素（5 肢体）。
func fFromBytes(bytes: Array<Byte>): Array<Int64> {
    // 读 256 位小端整数到 4 个 u64，再拆成 5 个 51 位肢体。
    let r = Array<Int64>(5, repeat: 0)
    r[0] = fLoadLE(bytes, 0, 8) & F_MASK
    r[1] = (fLoadLE(bytes, 6, 8) >> 3) & F_MASK
    r[2] = (fLoadLE(bytes, 12, 8) >> 6) & F_MASK
    r[3] = (fLoadLE(bytes, 19, 8) >> 1) & F_MASK
    r[4] = (fLoadLE(bytes, 24, 8) >> 12) & F_MASK
    return r
}

// toBytes —— 域元素 → 32 字节小端（先做完全约简）。
func fToBytes(h: Array<Int64>): Array<Byte> {
    let t = freduce(h)
    // 约简到 [0, p) 后输出。
    // 先把 5 肢体拼成 255 位整数，再处理可能的 ≥p。
    var carry: Int64 = 0
    let r = fcopy(t)
    // 规范化进位。
    var i = 0
    while (i < 4) {
        carry = r[i] >> 51
        r[i] = r[i] & F_MASK
        r[i + 1] += carry
        i++
    }
    carry = r[4] >> 51
    r[4] = r[4] & F_MASK
    r[0] += 19 * carry

    // 条件减 p：先尝试加 19 看是否溢出，得到是否 ≥ p。
    let q0 = r[0] + 19
    var c = q0 >> 51
    var j = 1
    var qcarry = c
    let qr = fcopy(r)
    qr[0] = q0 & F_MASK
    while (j < 5) {
        let qj = qr[j] + qcarry
        qcarry = qj >> 51
        qr[j] = qj & F_MASK
        j++
    }
    // qcarry 的 bit (2^255 位置) 表示是否 ≥ p。
    let geP = (qcarry) // 0 或 1
    // 若 ≥p，使用 qr（已减 p 等价于加 19 后丢弃 2^255 位）；否则用 r。
    let finalLimbs = fcopy(r)
    if (geP == 1) {
        var k = 0
        while (k < 5) {
            finalLimbs[k] = qr[k]
            k++
        }
    }
    // 拼回 32 字节。
    let outBits = Array<Byte>(32, repeat: 0)
    // 把 5 个 51 位肢体串成位流。
    var acc: Int64 = 0
    var accBits = 0
    var bytePos = 0
    var limb = 0
    while (limb < 5) {
        acc = acc | (finalLimbs[limb] << accBits)
        accBits += 51
        while (accBits >= 8 && bytePos < 32) {
            outBits[bytePos] = UInt8(acc & 0xFF)
            acc = acc >> 8
            accBits -= 8
            bytePos++
        }
        limb++
    }
    while (bytePos < 32) {
        outBits[bytePos] = UInt8(acc & 0xFF)
        acc = acc >> 8
        bytePos++
    }
    return outBits
}

// freduce —— 轻量进位规范化（把肢体压回 51 位附近）。
func freduce(a: Array<Int64>): Array<Int64> {
    let r = fcopy(a)
    var carry: Int64 = 0
    var i = 0
    while (i < 5) {
        r[i] += carry
        carry = r[i] >> 51
        r[i] = r[i] & F_MASK
        i++
    }
    r[0] += 19 * carry
    return r
}

func fadd(a: Array<Int64>, b: Array<Int64>): Array<Int64> {
    let r = Array<Int64>(5, repeat: 0)
    var i = 0
    while (i < 5) {
        r[i] = a[i] + b[i]
        i++
    }
    return freduce(r)
}

func fsub(a: Array<Int64>, b: Array<Int64>): Array<Int64> {
    // 加 2p 避免负数：2p 的肢体表示。
    let r = Array<Int64>(5, repeat: 0)
    // 2*p = 2*(2^255-19)。肢体形式：各肢体 (2^52-2) 等。用常见常量。
    let twoP0: Int64 = 0xFFFFFFFFFFFDA // 2*(2^51-19)
    let twoPn: Int64 = 0xFFFFFFFFFFFFE // 2*(2^51-1)
    r[0] = a[0] + twoP0 - b[0]
    var i = 1
    while (i < 5) {
        r[i] = a[i] + twoPn - b[i]
        i++
    }
    return freduce(r)
}

// fmul —— 域乘法（schoolbook + 2^255≡19 折叠）。
func fmul(a: Array<Int64>, b: Array<Int64>): Array<Int64> {
    // 用 128 位累加：仓颉无 UInt128，这里用 Int64 可能溢出——为安全用分步法，
    // 把每个肢体乘积分成高低，借助乘 19 折叠。
    // 为正确性优先，采用「逐肢体乘并即时折叠」的 64 位安全写法：
    //   c[k] = sum_{i+j=k} a[i]*b[j] + 19 * sum_{i+j=k+5} a[i]*b[j]
    // 由于 a,b 肢体 < 2^52，乘积 < 2^104，5 项累加 < 2^107，超过 Int64。
    // 因此必须用更宽的中间表示。仓颉支持 Int64 但不支持 128 位整型，
    // 故这里改用「2^26 半肢体」拆分以保证不溢出（见 fmulSafe）。
    return fmulSafe(a, b)
}

// fmulSafe —— 把每个 51 位肢体拆成高低 26/25 位，做 64 位安全乘加。
// 这是一个较慢但不溢出的实现。
func fmulSafe(a: Array<Int64>, b: Array<Int64>): Array<Int64> {
    // 将 a,b 转为 10 个约 25.6 位的「base 2^25.5」肢体？为简单与可审查，
    // 采用大整数 schoolbook：把 a、b 还原为 32 字节再用 256 位大整数乘法 mod p。
    let abytes = fToBytesRaw(a)
    let bbytes = fToBytesRaw(b)
    let prod = bigMulModP(abytes, bbytes)
    return fFromBytes(prod)
}

// fToBytesRaw —— 不做最终条件减 p 的字节序列化（用于内部大整数路径）。
func fToBytesRaw(h: Array<Int64>): Array<Byte> {
    let r = freduce(h)
    let outBits = Array<Byte>(32, repeat: 0)
    var acc: Int64 = 0
    var accBits = 0
    var bytePos = 0
    var limb = 0
    while (limb < 5) {
        acc = acc | ((r[limb] & F_MASK) << accBits)
        accBits += 51
        while (accBits >= 8 && bytePos < 32) {
            outBits[bytePos] = UInt8(acc & 0xFF)
            acc = acc >> 8
            accBits -= 8
            bytePos++
        }
        limb++
    }
    while (bytePos < 32) {
        outBits[bytePos] = UInt8(acc & 0xFF)
        acc = acc >> 8
        bytePos++
    }
    return outBits
}

func fsquare(a: Array<Int64>): Array<Int64> {
    return fmul(a, a)
}

// p-2 = 2^255 - 21，小端 32 字节（0x7f...ffeb）。
let PM2_EXP: Array<Byte> = [
    0xebu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0x7fu8
]

// finvert —— 域求逆 a^(p-2) mod p（p-2 = 2^255 - 21）。
// 为简单与可审查，直接用通用平方-乘幂（指数以 32 字节小端给出）。
func finvert(a: Array<Int64>): Array<Int64> {
    return fpow(a, PM2_EXP)
}

// ===== 曲线点（扩展坐标 X,Y,Z,T） =====

class Point {
    var X: Array<Int64>
    var Y: Array<Int64>
    var Z: Array<Int64>
    var T: Array<Int64>
    init(X: Array<Int64>, Y: Array<Int64>, Z: Array<Int64>, T: Array<Int64>) {
        this.X = X; this.Y = Y; this.Z = Z; this.T = T
    }
}

// d = -121665/121666（Edwards 曲线常量），以字节常量给出后转域元素。
let ED_D_BYTES: Array<Byte> = [
    0xa3u8, 0x78u8, 0x59u8, 0x13u8, 0xcau8, 0x4du8, 0xebu8, 0x75u8,
    0xabu8, 0xd8u8, 0x41u8, 0x41u8, 0x4du8, 0x0au8, 0x70u8, 0x00u8,
    0x98u8, 0xe8u8, 0x79u8, 0x77u8, 0x79u8, 0x40u8, 0xc7u8, 0x8cu8,
    0x73u8, 0xfeu8, 0x6fu8, 0x2bu8, 0xeeu8, 0x6cu8, 0x03u8, 0x52u8
]

func edD(): Array<Int64> {
    return fFromBytes(ED_D_BYTES)
}

// 2*d。
func edD2(): Array<Int64> {
    return fadd(edD(), edD())
}

// identity —— 单位元 (0,1,1,0)。
func identityPoint(): Point {
    return Point(fzero(), fone(), fone(), fzero())
}

// pointAdd —— 扩展坐标点加（RFC 8032 §5.1.4，含 2d 项）。
func pointAdd(p: Point, q: Point): Point {
    let A = fmul(fsub(p.Y, p.X), fsub(q.Y, q.X))
    let B = fmul(fadd(p.Y, p.X), fadd(q.Y, q.X))
    let C = fmul(fmul(p.T, q.T), edD2())
    let D = fmul(fadd(p.Z, p.Z), q.Z)
    let E = fsub(B, A)
    let F = fsub(D, C)
    let G = fadd(D, C)
    let H = fadd(B, A)
    return Point(fmul(E, F), fmul(G, H), fmul(F, G), fmul(E, H))
}

func pointDouble(p: Point): Point {
    return pointAdd(p, p)
}

// scalarMul —— 标量乘 [s]P，s 为 32 字节小端标量。常数时间非必需（验签公开数据）。
func scalarMul(s: Array<Byte>, p: Point): Point {
    var r = identityPoint()
    var i = 255
    while (i >= 0) {
        r = pointDouble(r)
        let bit = (Int64(s[i / 8]) >> (i % 8)) & 1
        if (bit == 1) {
            r = pointAdd(r, p)
        }
        i--
    }
    return r
}

// 基点 B（Ed25519 标准基点），以压缩字节给出后解码。
let ED_B_COMPRESSED: Array<Byte> = [
    0x58u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8,
    0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8,
    0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8,
    0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8, 0x66u8
]

// decompress —— 由 32 字节压缩表示解出点 (X,Y,Z,T)。失败返回 None。
func decompress(comp: Array<Byte>): ?Point {
    let y = fFromBytes(comp)
    let signBit = (Int64(comp[31]) >> 7) & 1
    // x^2 = (y^2 - 1) / (d*y^2 + 1)。
    let y2 = fsquare(y)
    let u = fsub(y2, fone())
    let v = fadd(fmul(edD(), y2), fone())
    // x = u * v^3 * (u * v^7)^((p-5)/8)，再校正符号。
    let v3 = fmul(fsquare(v), v)
    let v7 = fmul(fsquare(v3), v)
    var x = fmul(u, v3)
    let pow = powP58(fmul(u, v7))
    x = fmul(x, pow)
    // 校验 v*x^2 == u 或 == -u。
    let vx2 = fmul(v, fsquare(x))
    if (!fEqual(vx2, u)) {
        if (fEqual(vx2, fneg(u))) {
            // x = x * sqrt(-1)。
            x = fmul(x, sqrtM1())
        } else {
            return None
        }
    }
    // 校正符号。
    let xBytes = fToBytes(x)
    if ((Int64(xBytes[0]) & 1) != signBit) {
        x = fneg(x)
    }
    return Point(x, y, fone(), fmul(x, y))
}

func fneg(a: Array<Int64>): Array<Int64> {
    return fsub(fzero(), a)
}

func fEqual(a: Array<Int64>, b: Array<Int64>): Bool {
    return bytesEqual(fToBytes(a), fToBytes(b))
}

// sqrtM1 —— sqrt(-1) mod p 常量。
let SQRT_M1_BYTES: Array<Byte> = [
    0xb0u8, 0xa0u8, 0x0eu8, 0x4au8, 0x27u8, 0x1bu8, 0xeeu8, 0xc4u8,
    0x78u8, 0xe4u8, 0x2fu8, 0xadu8, 0x06u8, 0x18u8, 0x43u8, 0x2fu8,
    0xa7u8, 0xd7u8, 0xfbu8, 0x3du8, 0x99u8, 0x00u8, 0x4du8, 0x2bu8,
    0x0bu8, 0xdfu8, 0xc1u8, 0x4fu8, 0x80u8, 0x24u8, 0x83u8, 0x2bu8
]

func sqrtM1(): Array<Int64> {
    return fFromBytes(SQRT_M1_BYTES)
}

// (p-5)/8 = 2^252 - 3，小端 32 字节。
let P58_EXP: Array<Byte> = [
    0xfdu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8,
    0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0x0fu8
]

// powP58 —— a^((p-5)/8) mod p。
func powP58(a: Array<Int64>): Array<Int64> {
    return fpow(a, P58_EXP)
}

// fpow —— 通用域幂（平方-乘），exp 为 32 字节小端指数。
func fpow(base: Array<Int64>, exp: Array<Byte>): Array<Int64> {
    var result = fone()
    var i = 255
    while (i >= 0) {
        result = fsquare(result)
        let bit = (Int64(exp[i / 8]) >> (i % 8)) & 1
        if (bit == 1) {
            result = fmul(result, base)
        }
        i--
    }
    return result
}

// ===== 标量 mod L（群阶）约简 =====
// L = 2^252 + 27742317777372353535851937790883648493。

// scReduce —— 把 64 字节小端约简到 mod L（32 字节）。使用大整数取模。
func scReduce64(input: Array<Byte>): Array<Byte> {
    return bigModL(input)
}

// scalarGeL —— 判断 32 字节小端标量 s 是否 >= L（Ed25519 群阶）。
// [audit-v2] 用于拒绝 S >= L 的签名（防止 malleability）。
func scalarGeL(s: Array<Byte>): Bool {
    // 从高字节到低字节逐字节比较（小端存储，索引 31 是最高有效字节）。
    var i = 31
    while (i >= 0) {
        if (s[i] > L_BYTES[i]) {
            return true
        }
        if (s[i] < L_BYTES[i]) {
            return false
        }
        i--
    }
    // 完全相等 => s == L => s >= L。
    return true
}

// ===== Ed25519 verify =====

// ed25519Verify —— 验证 (pubkey 32 字节, message, signature 64 字节)。
public func ed25519Verify(publicKey: Array<Byte>, message: Array<Byte>, signature: Array<Byte>): Bool {
    if (publicKey.size != 32 || signature.size != 64) {
        return false
    }
    // 解出 A（公钥点）。
    let aOpt = decompress(publicKey)
    var A = identityPoint()
    match (aOpt) {
        case Some(p) => A = p
        case None => return false
    }
    let R = sliceBytes(signature, 0, 32)
    let S = sliceBytes(signature, 32, 64)
    // [audit-v2] S 必须严格小于 L（群阶），否则签名具有可锻性（malleability）。
    // L = 2^252 + 27742317777372353535851937790883648493，小端比较。
    if (scalarGeL(S)) {
        return false
    }

    // k = SHA-512(R ‖ A ‖ M) mod L。
    var kInput = concatBytes(R, publicKey)
    kInput = concatBytes(kInput, message)
    let kHash = sha512(kInput)
    let k = scReduce64(kHash)

    // 检查 [S]B = R + [k]A，即 [S]B - [k]A == R。
    // 解 B 基点。
    let bOpt = decompress(ED_B_COMPRESSED)
    var B = identityPoint()
    match (bOpt) {
        case Some(p) => B = p
        case None => return false
    }
    let sB = scalarMul(S, B)
    let kA = scalarMul(k, A)
    // 计算 R' = sB - kA = sB + (-kA)。取 -kA：取反 X、T。
    let negKA = Point(fneg(kA.X), kA.Y, kA.Z, fneg(kA.T))
    let check = pointAdd(sB, negKA)
    // 压缩 check 与 R 比对。
    let checkComp = compressPoint(check)
    return bytesEqual(checkComp, R)
}

// compressPoint —— 把点 (X,Y,Z,T) 压缩为 32 字节。
func compressPoint(p: Point): Array<Byte> {
    let zinv = finvert(p.Z)
    let x = fmul(p.X, zinv)
    let y = fmul(p.Y, zinv)
    let out = fToBytes(y)
    let xBytes = fToBytes(x)
    // 设置符号位 = x 的最低位。
    out[31] = out[31] | UInt8((Int64(xBytes[0]) & 1) << 7)
    return out
}
