package com.local.avbflash;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * 标准无密码 RSA-2048 PKCS#8 私钥生成与格式校验工具。
 * AVB 公钥编码（avb_pkmd.bin）、镜像签名与验签均交由官方原版 avbroot 执行。
 */
public final class AvbKey {

    public static final int BITS = 2048;

    private AvbKey() {
    }

    /** 生成标准 RSA-2048 PKCS#8 DER 私钥字节（与 avbroot 原生兼容） */
    public static byte[] generatePkcs8() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(BITS, new SecureRandom());
        KeyPair kp = g.generateKeyPair();
        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) kp.getPrivate();
        if (priv.getModulus().bitLength() != BITS) {
            throw new IllegalStateException("生成的 RSA 密钥位长异常: " + priv.getModulus().bitLength());
        }
        return priv.getEncoded();
    }

    /** 校验 PKCS#8 DER 是否为合法的 RSA-2048 私钥 */
    public static void validateRsa2048Pkcs8(byte[] der) throws Exception {
        KeyFactory f = KeyFactory.getInstance("RSA");
        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) f.generatePrivate(new PKCS8EncodedKeySpec(der));
        if (priv.getModulus().bitLength() != BITS) {
            throw new IllegalArgumentException("仅支持 RSA-2048 私钥，当前位长: "
                    + priv.getModulus().bitLength());
        }
    }
}
