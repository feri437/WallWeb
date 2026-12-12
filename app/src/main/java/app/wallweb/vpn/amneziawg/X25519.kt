package app.wallweb.vpn.amneziawg

import java.math.BigInteger
import java.security.SecureRandom

/**
 * Minimal X25519 (RFC 7748) for WireGuard key generation.
 * minSdk 29 has no XDH KeyPairGenerator (API 33+) and the app
 * carries no crypto library, so the Montgomery ladder runs
 * on BigInteger mod 2^255-19. Used once per install to derive
 * the public key for WARP registration; the private key never
 * leaves the device. Verified against RFC 7748 test vectors
 * in tools/sim_test.py (mirror) — keep the two in sync.
 */
object X25519 {

    private val p: BigInteger =
        BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val a24: BigInteger = BigInteger.valueOf(121665)

    /** Fresh WireGuard private key: 32 random bytes (clamping
     *  is applied by the stack / [publicKey], as in RFC 7748). */
    fun generatePrivateKey(): ByteArray =
        ByteArray(32).also { SecureRandom().nextBytes(it) }

    /** Public key for [privateKey] (base point u=9). */
    fun publicKey(privateKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "private key must be 32 bytes" }
        val k = privateKey.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
        return scalarMult(k, ByteArray(32).also { it[0] = 9 })
    }

    /** RFC 7748 X25519(scalar, u). Inputs are little-endian. */
    fun scalarMult(scalar: ByteArray, u: ByteArray): ByteArray {
        require(scalar.size == 32 && u.size == 32)
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
        val x1 = decode(u)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = (k[t / 8].toInt() shr (t % 8)) and 1
            swap = swap xor kt
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt
            val a = (x2 + z2).mod(p)
            val aa = a.multiply(a).mod(p)
            val b = (x2 - z2).mod(p)
            val bb = b.multiply(b).mod(p)
            val e = (aa - bb).mod(p)
            val c = (x3 + z3).mod(p)
            val d = (x3 - z3).mod(p)
            val da = d.multiply(a).mod(p)
            val cb = c.multiply(b).mod(p)
            x3 = (da + cb).multiply(da + cb).mod(p)
            z3 = x1.multiply(
                (da - cb).multiply(da - cb).mod(p),
            ).mod(p)
            x2 = aa.multiply(bb).mod(p)
            z2 = e.multiply(
                aa.add(a24.multiply(e)).mod(p),
            ).mod(p)
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        val result = x2.multiply(z2.modPow(p.subtract(BigInteger.TWO), p)).mod(p)
        return encode(result)
    }

    private fun decode(bytes: ByteArray): BigInteger {
        val copy = bytes.copyOf()
        copy[31] = (copy[31].toInt() and 127).toByte()
        var value = BigInteger.ZERO
        for (i in 31 downTo 0) {
            value = value.shiftLeft(8)
                .add(BigInteger.valueOf(copy[i].toLong() and 0xff))
        }
        return value.mod(p)
    }

    private fun encode(value: BigInteger): ByteArray {
        val out = ByteArray(32)
        var v = value
        for (i in 0 until 32) {
            out[i] = v.and(BigInteger.valueOf(0xff)).toByte()
            v = v.shiftRight(8)
        }
        return out
    }
}
