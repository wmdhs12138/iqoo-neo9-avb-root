package com.local.avbflash;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * AVB 用的 RSA-2048 密钥：生成、加载、AVB 公钥编码（avb_pkmd.bin）、PKCS#1 v1.5 签名/验签。
 * 纯 Java 实现，不依赖 Android API，可在 PC 上直接测试。
 */
public final class AvbKey {

    public static final int BITS = 2048;
    public static final int PKMD_SIZE = 520;   // 4 + 4 + 256 + 256

    private static final byte[] SHA256_DIGEST_INFO_PREFIX = {
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60,
            (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };

    public final BigInteger modulus;
    public final BigInteger privateExponent;
    public final BigInteger publicExponent;
    public final byte[] pkcs8;

    private byte[] cachedPkmd;

    private AvbKey(BigInteger n, BigInteger d, BigInteger e, byte[] pkcs8) {
        this.modulus = n;
        this.privateExponent = d;
        this.publicExponent = e;
        this.pkcs8 = pkcs8;
    }

    public int bits() {
        return modulus.bitLength();
    }

    public static AvbKey generate() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(BITS, new SecureRandom());
        KeyPair kp = g.generateKeyPair();
        RSAPrivateCrtKey p = (RSAPrivateCrtKey) kp.getPrivate();
        return new AvbKey(p.getModulus(), p.getPrivateExponent(), p.getPublicExponent(),
                kp.getPrivate().getEncoded());
    }

    public static AvbKey fromPkcs8(byte[] der) throws Exception {
        KeyFactory f = KeyFactory.getInstance("RSA");
        RSAPrivateCrtKey p = (RSAPrivateCrtKey) f.generatePrivate(new PKCS8EncodedKeySpec(der));
        return new AvbKey(p.getModulus(), p.getPrivateExponent(), p.getPublicExponent(), der);
    }

    /** AVB 编码公钥，即 avb_pkmd.bin 的 520 字节 */
    public byte[] pkmd() {
        if (cachedPkmd != null) return cachedPkmd;
        int numBytes = bits() / 8;
        BigInteger two32 = BigInteger.ONE.shiftLeft(32);
        BigInteger n0 = modulus.mod(two32);
        BigInteger n0inv = two32.subtract(n0.modInverse(two32));
        BigInteger rr = BigInteger.ONE.shiftLeft(bits() * 2).mod(modulus);

        byte[] out = new byte[8 + numBytes * 2];
        writeU32(out, 0, bits());
        writeU32(out, 4, n0inv.intValue());
        copyFixed(modulus, out, 8, numBytes);
        copyFixed(rr, out, 8 + numBytes, numBytes);
        cachedPkmd = out;
        return out;
    }

    /** 对 32 字节哈希做 PKCS#1 v1.5 / SHA-256 签名，返回 256 字节 */
    public byte[] sign(byte[] hash32) {
        int k = bits() / 8;
        byte[] em = buildEm(hash32, k);
        BigInteger s = new BigInteger(1, em).modPow(privateExponent, modulus);
        byte[] out = new byte[k];
        copyFixed(s, out, 0, k);
        return out;
    }

    /** 用 AVB 公钥（520 字节）验证签名 */
    public static boolean verify(byte[] pkmd, byte[] hash32, byte[] sig) {
        try {
            if (pkmd.length < 8) return false;
            int bits = readU32(pkmd, 0);
            int numBytes = bits / 8;
            if (numBytes <= 0 || pkmd.length < 8 + numBytes) return false;
            BigInteger n = new BigInteger(1, slice(pkmd, 8, numBytes));
            BigInteger e = BigInteger.valueOf(65537);
            BigInteger s = new BigInteger(1, sig);
            byte[] got = new byte[numBytes];
            copyFixed(s.modPow(e, n), got, 0, numBytes);
            return safeEquals(got, buildEm(hash32, numBytes));
        } catch (Exception ex) {
            return false;
        }
    }

    static byte[] buildEm(byte[] hash32, int k) {
        byte[] di = new byte[19 + 32];
        System.arraycopy(SHA256_DIGEST_INFO_PREFIX, 0, di, 0, 19);
        System.arraycopy(hash32, 0, di, 19, 32);

        byte[] em = new byte[k];
        em[0] = 0x00;
        em[1] = 0x01;
        int ps = k - 3 - di.length;
        for (int i = 2; i < 2 + ps; i++) em[i] = (byte) 0xff;
        em[2 + ps] = 0x00;
        System.arraycopy(di, 0, em, 3 + ps, di.length);
        return em;
    }

    // ------------------------------------------------------------- helpers

    static void writeU32(byte[] b, int o, int v) {
        b[o] = (byte) (v >>> 24);
        b[o + 1] = (byte) (v >>> 16);
        b[o + 2] = (byte) (v >>> 8);
        b[o + 3] = (byte) v;
    }

    static int readU32(byte[] b, int o) {
        return ((b[o] & 0xff) << 24) | ((b[o + 1] & 0xff) << 16)
                | ((b[o + 2] & 0xff) << 8) | (b[o + 3] & 0xff);
    }

    static byte[] slice(byte[] b, int off, int len) {
        byte[] r = new byte[len];
        System.arraycopy(b, off, r, 0, len);
        return r;
    }

    static void copyFixed(BigInteger v, byte[] dst, int off, int len) {
        byte[] raw = v.toByteArray();
        int copy = Math.min(raw.length, len);
        System.arraycopy(raw, raw.length - copy, dst, off + len - copy, copy);
    }

    static boolean safeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        int r = 0;
        for (int i = 0; i < a.length; i++) r |= a[i] ^ b[i];
        return r == 0;
    }
}
