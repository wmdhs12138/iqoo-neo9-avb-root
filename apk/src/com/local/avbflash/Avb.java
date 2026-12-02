package com.local.avbflash;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * AVB vbmeta 重签实现（纯 Java，无 Android 依赖）。
 *
 * 支持两种镜像形态：
 *   - 独立 vbmeta 分区（vbmeta / vbmeta_system）：整个镜像就是一个 vbmeta blob 加零填充
 *   - 带 AVB footer 的分区（boot / init_boot / vendor_boot / dtbo / recovery）
 *
 * 做法是在原镜像上原地改写：替换公钥、重算 hash 描述符、重算头部哈希并重新签名。
 * auth/aux 大小与描述符内部布局（含厂商保留字节）完全保留，因此对各种变体都适用。
 */
public final class Avb {

    public static final int PAGE = 4096;
    public static final int FOOTER_SIZE = 64;
    public static final int PKMD_SIZE = 520;
    public static final int HASH_SIZE = 32;
    public static final int SIG_SIZE = 256;
    public static final int ALG_SHA256_RSA2048 = 1;

    public static final long TAG_PROPERTY = 0;
    public static final long TAG_HASHTREE = 1;
    public static final long TAG_HASH = 2;
    public static final long TAG_KERNEL_CMDLINE = 3;
    public static final long TAG_CHAIN = 4;

    public static class AvbException extends Exception {
        public AvbException(String m) {
            super(m);
        }
    }

    private Avb() {
    }

    // ------------------------------------------------------------ 基础读写

    public static long readU64(byte[] b, int o) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[o + i] & 0xffL);
        return v;
    }

    public static void writeU64(byte[] b, int o, long v) {
        for (int i = 7; i >= 0; i--) {
            b[o + i] = (byte) (v & 0xff);
            v >>>= 8;
        }
    }

    public static int readU32(byte[] b, int o) {
        return ((b[o] & 0xff) << 24) | ((b[o + 1] & 0xff) << 16)
                | ((b[o + 2] & 0xff) << 8) | (b[o + 3] & 0xff);
    }

    public static void writeU32(byte[] b, int o, int v) {
        b[o] = (byte) (v >>> 24);
        b[o + 1] = (byte) (v >>> 16);
        b[o + 2] = (byte) (v >>> 8);
        b[o + 3] = (byte) v;
    }

    public static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < parts.length; i++) md.update(parts[i]);
        return md.digest();
    }

    public static int findBytes(byte[] hay, byte[] needle, int from, int to) {
        int last = to - needle.length;
        outer:
        for (int i = Math.max(from, 0); i <= last; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    public static byte[] padTo(byte[] in, int align) {
        if (in.length % align == 0) return in;
        int n = ((in.length / align) + 1) * align;
        return Arrays.copyOf(in, n);
    }

    public static byte[] slice(byte[] b, int off, int len) {
        return Arrays.copyOfRange(b, off, off + len);
    }

    // ------------------------------------------------------------ 镜像布局

    /** 返回 {vbmetaOffset, vbmetaSize, contentSize}，没有 footer 时返回 null */
    public static long[] footer(byte[] img) {
        int f = img.length - FOOTER_SIZE;
        if (f < 0) return null;
        if (img[f] != 'A' || img[f + 1] != 'V' || img[f + 2] != 'B' || img[f + 3] != 'f') return null;
        return new long[]{readU64(img, f + 20), readU64(img, f + 28), readU64(img, f + 12)};
    }

    public static final class Layout {
        public boolean hasFooter;
        public int vbmetaOffset;
        public int vbmetaSize;
        public int contentSize;
    }

    public static Layout layout(byte[] img) throws AvbException {
        if (img.length < 256) throw new AvbException("镜像太小");
        Layout l = new Layout();
        long[] f = footer(img);
        if (f != null) {
            long voff = f[0], vsize = f[1], orig = f[2];
            if (voff <= 0 || vsize <= 0 || voff + vsize > img.length) {
                throw new AvbException("AVB footer 范围异常");
            }
            l.hasFooter = true;
            l.contentSize = (int) orig;
            l.vbmetaOffset = (int) voff;
            l.vbmetaSize = (int) vsize;
        } else {
            if (!(img[0] == 'A' && img[1] == 'V' && img[2] == 'B' && img[3] == '0')) {
                throw new AvbException("既没有 AVB footer 也不是 vbmeta 镜像");
            }
            long blob = 256 + readU64(img, 12) + readU64(img, 20);
            if (blob > img.length) throw new AvbException("vbmeta 大小超出镜像");
            l.hasFooter = false;
            l.contentSize = 0;
            l.vbmetaOffset = 0;
            l.vbmetaSize = (int) blob;
        }
        return l;
    }

    public static final class Desc {
        public long tag;
        public int off;
        public int bodyOff;
        public int bodyLen;
    }

    public static List<Desc> descriptors(byte[] v) {
        List<Desc> list = new ArrayList<Desc>();
        int descStart = 256 + (int) readU64(v, 12);
        long auxEndL = descStart + readU64(v, 20);
        int auxEnd = (int) Math.min(auxEndL, v.length);
        int o = descStart;
        while (o + 16 <= auxEnd) {
            long tag = readU64(v, o);
            long n = readU64(v, o + 8);
            if (tag < 0 || tag > TAG_CHAIN || n <= 0 || o + 16 + n > v.length) break;
            Desc d = new Desc();
            d.tag = tag;
            d.off = o;
            d.bodyOff = o + 16;
            d.bodyLen = (int) n;
            list.add(d);
            o += 16 + n;
            if ((o & 7) != 0) o += 8 - (o & 7);
        }
        return list;
    }

    /** aux 里最后一处公钥（0x00000800 开头、520 字节）的位置 */
    public static int lastPkOffset(byte[] v) {
        int descStart = 256 + (int) readU64(v, 12);
        int auxEnd = descStart + (int) readU64(v, 20);
        if (auxEnd > v.length) auxEnd = v.length;
        byte[] magic = {0x00, 0x00, 0x08, 0x00};
        int pkOff = -1;
        int p = descStart;
        while (true) {
            int hit = findBytes(v, magic, p, auxEnd);
            if (hit < 0) break;
            if (hit + PKMD_SIZE <= auxEnd) pkOff = hit;
            p = hit + 1;
        }
        return pkOff;
    }

    public static final class HashFields {
        public int saltOff;
        public int saltLen;
        public int digestOff;
        public int digestLen;
        public long imageSize;
    }

    public static HashFields hashFields(byte[] v, Desc d, byte[] partitionName) {
        int body = d.bodyOff;
        int len = d.bodyLen;
        if (len < 56) return null;
        int nameLen = readU32(v, body + 40);
        int saltLen = readU32(v, body + 44);
        int digLen = readU32(v, body + 48);
        if (nameLen != partitionName.length) return null;
        if (saltLen <= 0 || saltLen > 1024 || digLen <= 0 || digLen > 1024) return null;

        for (int i = body + 56; i + nameLen + saltLen + digLen <= body + len; i++) {
            boolean same = true;
            for (int j = 0; j < nameLen; j++) {
                if (v[i + j] != partitionName[j]) {
                    same = false;
                    break;
                }
            }
            if (!same) continue;
            HashFields h = new HashFields();
            h.saltOff = i + nameLen;
            h.saltLen = saltLen;
            h.digestOff = h.saltOff + saltLen;
            h.digestLen = digLen;
            h.imageSize = readU64(v, body);
            return h;
        }
        return null;
    }

    // ------------------------------------------------------------ 校验 + 签名

    /** 校验 vbmeta blob 自身的签名，返回 {hashOff, sigOff} */
    static int[] verifyBlob(byte[] v) throws Exception {
        int descStart = 256 + (int) readU64(v, 12);
        int auxSize = (int) readU64(v, 20);
        if (descStart + auxSize > v.length) throw new AvbException("aux block 超出 vbmeta");
        if (readU32(v, 28) != ALG_SHA256_RSA2048) {
            throw new AvbException("不支持的签名算法: " + readU32(v, 28));
        }
        int pkOff = lastPkOffset(v);
        if (pkOff < 0) throw new AvbException("vbmeta 里找不到公钥");
        byte[] oldPk = slice(v, pkOff, PKMD_SIZE);

        byte[] hash = sha256(slice(v, 0, 256), slice(v, descStart, auxSize));
        int hashOff = findBytes(v, hash, 256, descStart);
        if (hashOff < 0) throw new AvbException("vbmeta 里找不到头部哈希（结构异常）");
        int sigOff = hashOff + HASH_SIZE;
        if (sigOff + SIG_SIZE > v.length) throw new AvbException("签名越界");
        if (!AvbKey.verify(oldPk, hash, slice(v, sigOff, SIG_SIZE))) {
            throw new AvbException("原签名校验失败：镜像可能已被修改，或解析不正确");
        }
        return new int[]{hashOff, sigOff};
    }

    /** 换公钥并重新签名（原地） */
    static void finishBlob(byte[] v, AvbKey key, int hashOff, int sigOff) throws Exception {
        int descStart = 256 + (int) readU64(v, 12);
        int auxSize = (int) readU64(v, 20);
        int pkOff = lastPkOffset(v);
        byte[] oldPk = slice(v, pkOff, PKMD_SIZE);
        replaceAll(v, oldPk, key.pkmd());

        byte[] hash = sha256(slice(v, 0, 256), slice(v, descStart, auxSize));
        System.arraycopy(hash, 0, v, hashOff, HASH_SIZE);
        byte[] sig = key.sign(hash);
        System.arraycopy(sig, 0, v, sigOff, SIG_SIZE);
    }

    static void replaceAll(byte[] buf, byte[] from, byte[] to) throws AvbException {
        if (from.length != to.length) throw new AvbException("公钥长度不一致");
        int n = 0;
        int p = 0;
        while (true) {
            int hit = findBytes(buf, from, p, buf.length);
            if (hit < 0) break;
            System.arraycopy(to, 0, buf, hit, to.length);
            p = hit + to.length;
            n++;
        }
        if (n == 0) throw new AvbException("没有替换到公钥");
    }

    /** 只重签一个 vbmeta blob（内容不变） */
    public static byte[] resignBlob(byte[] blob, AvbKey key) throws Exception {
        byte[] v = blob.clone();
        int[] off = verifyBlob(v);
        finishBlob(v, key, off[0], off[1]);
        return v;
    }

    /**
     * 重签一个完整分区镜像。newContent 非空时替换内容（仅带 footer 的镜像）。
     */
    public static byte[] resign(byte[] img, AvbKey key, byte[] newContent, String partitionName)
            throws Exception {
        Layout l = layout(img);
        byte[] v = slice(img, l.vbmetaOffset, l.vbmetaSize);
        int[] off = verifyBlob(v);
        int descStart = 256 + (int) readU64(v, 12);
        int auxSize = (int) readU64(v, 20);

        byte[] content;
        if (newContent != null) {
            if (!l.hasFooter) throw new AvbException("纯 vbmeta 镜像不能替换内容");
            if (partitionName == null) throw new AvbException("缺少分区名");
            content = padTo(newContent, PAGE);
            byte[] name = partitionName.getBytes("UTF-8");
            boolean done = false;
            for (Desc d : descriptors(v)) {
                if (d.tag != TAG_HASH) continue;
                HashFields h = hashFields(v, d, name);
                if (h == null) continue;
                byte[] salt = slice(v, h.saltOff, h.saltLen);
                byte[] calc = sha256(salt, slice(img, 0, (int) h.imageSize));
                if (!Arrays.equals(calc, slice(v, h.digestOff, h.digestLen))) {
                    throw new AvbException("旧 hash 描述符与内容不符（定位失败）");
                }
                writeU64(v, d.bodyOff, content.length);
                byte[] dig = sha256(salt, content);
                System.arraycopy(dig, 0, v, h.digestOff, h.digestLen);
                done = true;
            }
            if (!done) throw new AvbException("找不到 " + partitionName + " 的 hash 描述符");
        } else {
            content = l.hasFooter ? slice(img, 0, l.contentSize) : null;
        }

        finishBlob(v, key, off[0], off[1]);

        if (!l.hasFooter) {
            byte[] out = img.clone();
            System.arraycopy(v, 0, out, 0, v.length);
            return out;
        }

        // 内容不变时保留原始 vbmeta 偏移（dtbo 这类镜像的偏移做了 4K 对齐）
        int voff = (newContent == null) ? l.vbmetaOffset : content.length;
        if (voff < content.length) throw new AvbException("vbmeta 偏移小于内容长度");
        if (voff + v.length + FOOTER_SIZE > img.length) {
            throw new AvbException("空间不足：内容 " + content.length + " + vbmeta "
                    + v.length + " > 分区 " + img.length);
        }
        byte[] out = new byte[img.length];
        System.arraycopy(content, 0, out, 0, content.length);
        System.arraycopy(v, 0, out, voff, v.length);
        int f = out.length - FOOTER_SIZE;
        out[f] = 'A';
        out[f + 1] = 'V';
        out[f + 2] = 'B';
        out[f + 3] = 'f';
        writeU32(out, f + 4, 1);
        writeU32(out, f + 8, 0);
        writeU64(out, f + 12, content.length);
        writeU64(out, f + 20, voff);
        writeU64(out, f + 28, v.length);
        return out;
    }

    /** 校验一个完整的 vbmeta blob 是否由指定公钥签名 */
    public static void verifyBlobSignature(byte[] blob, byte[] pkmd) throws Exception {
        int descStart = 256 + (int) readU64(blob, 12);
        int auxSize = (int) readU64(blob, 20);
        byte[] hash = sha256(slice(blob, 0, 256), slice(blob, descStart, auxSize));
        int hashOff = findBytes(blob, hash, 256, descStart);
        if (hashOff < 0) throw new AvbException("verify: 头部哈希不匹配");
        if (!AvbKey.verify(pkmd, hash, slice(blob, hashOff + HASH_SIZE, SIG_SIZE))) {
            throw new AvbException("verify: 签名校验失败");
        }
        int pkOff = lastPkOffset(blob);
        if (pkOff < 0 || !Arrays.equals(slice(blob, pkOff, PKMD_SIZE), pkmd)) {
            throw new AvbException("verify: vbmeta 公钥与预期不一致");
        }
    }

    /** 校验完整镜像（签名 + 内容 hash） */
    public static void verify(byte[] img, byte[] pkmd, String partitionName) throws Exception {
        Layout l = layout(img);
        byte[] v = slice(img, l.vbmetaOffset, l.vbmetaSize);
        verifyBlobSignature(v, pkmd);
        if (partitionName != null && l.hasFooter) {
            byte[] name = partitionName.getBytes("UTF-8");
            for (Desc d : descriptors(v)) {
                if (d.tag != TAG_HASH) continue;
                HashFields h = hashFields(v, d, name);
                if (h == null) continue;
                byte[] salt = slice(v, h.saltOff, h.saltLen);
                byte[] calc = sha256(salt, slice(img, 0, (int) h.imageSize));
                if (!Arrays.equals(calc, slice(v, h.digestOff, h.digestLen))) {
                    throw new AvbException("verify: 内容 hash 不符");
                }
            }
        }
    }

    public static byte[] publicKey(byte[] img) throws Exception {
        Layout l = layout(img);
        byte[] v = slice(img, l.vbmetaOffset, l.vbmetaSize);
        int pkOff = lastPkOffset(v);
        if (pkOff < 0) throw new AvbException("找不到公钥");
        return slice(v, pkOff, PKMD_SIZE);
    }
}
