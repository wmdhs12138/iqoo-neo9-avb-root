package com.local.avbflash;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * QCOM UEFI ABL devinfo 分区读写与校验工具（适配 PD2338 SM8550）。
 *
 * 结构体关键偏移（均按 ARM64 小端序）：
 *  - 0x00..0x0C: magic ("ANDROID-BOOT!")
 *  - 0x0D:       is_unlocked (0=locked)
 *  - 0x0E:       is_unlock_critical (0=locked)
 *  - 0x94..0x97: user_public_key_length (u32 LE, 最大 2048；RSA-2048 AVB 公钥为 520 = 08 02 00 00)
 *  - 0x98..0x897: user_public_key[2048]
 */
public final class DevInfo {

    public static final int PKMD_SIZE = 520;
    public static final int OFF_UNLOCKED = 0x0D;
    public static final int OFF_UNLOCK_CRITICAL = 0x0E;
    public static final int OFF_PK_LEN = 0x94;
    public static final int OFF_PK = 0x98;
    public static final int MAX_PK_LEN = 2048;
    public static final int MIN_SIZE = 4096;
    public static final int MAX_SIZE = 65536;

    public static final byte[] MAGIC = "ANDROID-BOOT!".getBytes(StandardCharsets.US_ASCII);

    private DevInfo() {
    }

    /** 小端序 u32（ARM64 UEFI ABL devinfo 结构体字段） */
    public static int readU32LE(byte[] b, int o) {
        return (b[o] & 0xff)
                | ((b[o + 1] & 0xff) << 8)
                | ((b[o + 2] & 0xff) << 16)
                | ((b[o + 3] & 0xff) << 24);
    }

    /** 小端序 u32（ARM64 UEFI ABL devinfo 结构体字段） */
    public static void writeU32LE(byte[] b, int o, int v) {
        b[o] = (byte) v;
        b[o + 1] = (byte) (v >>> 8);
        b[o + 2] = (byte) (v >>> 16);
        b[o + 3] = (byte) (v >>> 24);
    }

    /** 基于原厂 devinfo 备份构造「锁定 + 自定义 user key」版本 */
    public static byte[] patch(byte[] origDevinfo, byte[] pkmd) {
        if (origDevinfo == null || origDevinfo.length < MIN_SIZE
                || origDevinfo.length > MAX_SIZE || (origDevinfo.length % 4096) != 0) {
            throw new IllegalArgumentException("devinfo 大小异常: "
                    + (origDevinfo == null ? -1 : origDevinfo.length));
        }
        if (pkmd == null || pkmd.length != PKMD_SIZE) {
            throw new IllegalArgumentException("AVB 公钥长度异常: "
                    + (pkmd == null ? -1 : pkmd.length));
        }
        byte[] out = origDevinfo.clone();
        out[OFF_UNLOCKED] = 0;
        out[OFF_UNLOCK_CRITICAL] = 0;
        Arrays.fill(out, OFF_PK, OFF_PK + MAX_PK_LEN, (byte) 0);
        writeU32LE(out, OFF_PK_LEN, pkmd.length);
        System.arraycopy(pkmd, 0, out, OFF_PK, pkmd.length);
        return out;
    }

    /** 校验 devinfo 镜像：锁定标志为 0、0x94 小端序长度为 520 且公钥匹配预期 */
    public static String verify(byte[] dev, byte[] expectedPkmd) {
        if (dev == null || dev.length < OFF_PK + PKMD_SIZE) {
            return "devinfo 大小异常";
        }
        if (dev[OFF_UNLOCKED] != 0 || dev[OFF_UNLOCK_CRITICAL] != 0) {
            return "devinfo is_unlocked 标志非 0";
        }
        int pkLen = readU32LE(dev, OFF_PK_LEN);
        if (pkLen != PKMD_SIZE) {
            return "devinfo 公钥长度字段异常(LE): " + pkLen;
        }
        byte[] embedded = Arrays.copyOfRange(dev, OFF_PK, OFF_PK + PKMD_SIZE);
        if (expectedPkmd != null && !Arrays.equals(embedded, expectedPkmd)) {
            return "devinfo 中嵌入的公钥与私钥不匹配";
        }
        return null;
    }

    /** 校验并提取 devinfo 中嵌入的 520 字节 AVB 根公钥 */
    public static byte[] extractPublicKey(byte[] dev) {
        String err = verify(dev, null);
        if (err != null) {
            throw new IllegalArgumentException(err);
        }
        return Arrays.copyOfRange(dev, OFF_PK, OFF_PK + PKMD_SIZE);
    }
}
