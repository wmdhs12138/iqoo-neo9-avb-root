package com.local.avbflash;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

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

    /** 小端序 u32（用于 QCOM UEFI ABL devinfo 等 ARM64 结构体字段，非 AVB 大端头） */
    public static int readU32LE(byte[] b, int o) {
        return (b[o] & 0xff)
                | ((b[o + 1] & 0xff) << 8)
                | ((b[o + 2] & 0xff) << 16)
                | ((b[o + 3] & 0xff) << 24);
    }

    /** 小端序 u32（用于 QCOM UEFI ABL devinfo 等 ARM64 结构体字段，非 AVB 大端头） */
    public static void writeU32LE(byte[] b, int o, int v) {
        b[o] = (byte) v;
        b[o + 1] = (byte) (v >>> 8);
        b[o + 2] = (byte) (v >>> 16);
        b[o + 3] = (byte) (v >>> 24);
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
        int auxStart = 256 + (int) readU64(v, 12);
        long auxEndL = auxStart + readU64(v, 20);
        int auxEnd = (int) Math.min(auxEndL, v.length);
        long descRel = readU64(v, 96);
        long descSize = readU64(v, 104);
        int o = auxStart;
        int limit = auxEnd;
        if (descSize > 0 && descRel >= 0 && auxStart + descRel + descSize <= auxEnd) {
            o = auxStart + (int) descRel;
            limit = o + (int) descSize;
        }
        while (o + 16 <= limit) {
            long tag = readU64(v, o);
            long n = readU64(v, o + 8);
            if (tag < 0 || tag > TAG_CHAIN || n <= 0 || o + 16 + n > limit) break;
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

    public static final class ChainFields {
        public int rollbackIndexLocation;
        public String partitionName;
        public int pkOff;
        public int pkLen;
        public int flags;
    }

    /** 解析 AVB2 AvbChainPartitionDescriptor（含标准 60 字节 reserved 区） */
    public static ChainFields chainFields(byte[] v, Desc d) throws AvbException {
        if (d.tag != TAG_CHAIN) return null;
        int body = d.bodyOff;
        int len = d.bodyLen;
        if (len < 76) {
            throw new AvbException("chain 描述符过短: " + len);
        }
        int rbil = readU32(v, body);
        int nameLen = readU32(v, body + 4);
        int pkLen = readU32(v, body + 8);
        int flags = readU32(v, body + 12);
        if (nameLen <= 0 || nameLen > 128 || pkLen <= 0 || pkLen > 4096) {
            throw new AvbException("chain 描述符字段非法: nameLen=" + nameLen + " pkLen=" + pkLen);
        }
        int nameOff = body + 76; // 16 字节固定字段 + 60 字节 reserved
        int pkOff = nameOff + nameLen;
        if (pkOff + pkLen > body + len) {
            throw new AvbException("chain 描述符越界: nameLen=" + nameLen + " pkLen=" + pkLen + " bodyLen=" + len);
        }
        ChainFields cf = new ChainFields();
        cf.rollbackIndexLocation = rbil;
        cf.partitionName = new String(v, nameOff, nameLen, StandardCharsets.UTF_8);
        cf.pkOff = pkOff;
        cf.pkLen = pkLen;
        cf.flags = flags;
        return cf;
    }

    public static List<ChainFields> chainDescriptors(byte[] v) throws AvbException {
        List<ChainFields> out = new ArrayList<ChainFields>();
        for (Desc d : descriptors(v)) {
            if (d.tag == TAG_CHAIN) {
                out.add(chainFields(v, d));
            }
        }
        return out;
    }

    /** 定位 vbmeta 自身的签名公钥偏移：优先读取 header 的 public_key_offset/size，缺省回退 lastPkOffset */
    public static int signingPublicKeyOffset(byte[] v) throws AvbException {
        int auxStart = 256 + (int) readU64(v, 12);
        int auxSize = (int) readU64(v, 20);
        int auxEnd = Math.min(auxStart + auxSize, v.length);
        long pkRel = readU64(v, 64);
        long pkSize = readU64(v, 72);
        if (pkSize > 0) {
            if (pkSize != PKMD_SIZE) {
                throw new AvbException("不支持的 vbmeta 签名公钥长度: " + pkSize + " B");
            }
            long pkOffL = auxStart + pkRel;
            if (pkRel < 0 || pkOffL + PKMD_SIZE > auxEnd) {
                throw new AvbException("vbmeta 公钥偏移越界");
            }
            return (int) pkOffL;
        }
        int pkOff = lastPkOffset(v);
        if (pkOff < 0) throw new AvbException("vbmeta 里找不到公钥");
        return pkOff;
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
        int pkOff = signingPublicKeyOffset(v);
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

    /**
     * 换公钥并重新签名（原地）：
     *  1) 替换 vbmeta 自身的签名公钥（signingPublicKeyOffset）
     *  2) 显式解析 TAG_CHAIN 描述符并更新目标子分区的登记公钥（父子原本异钥同样正确更新；
     *     若目标子分区原公钥长度不是 520 字节则明确报错拒绝，不留旧公钥）。
     */
    static void finishBlob(byte[] v, AvbKey key, int hashOff, int sigOff,
                           Set<String> chainTargets) throws Exception {
        int descStart = 256 + (int) readU64(v, 12);
        int auxSize = (int) readU64(v, 20);
        byte[] newPk = key.pkmd();
        if (newPk.length != PKMD_SIZE) throw new AvbException("新公钥长度异常: " + newPk.length);

        int pkOff = signingPublicKeyOffset(v);
        System.arraycopy(newPk, 0, v, pkOff, PKMD_SIZE);

        for (ChainFields c : chainDescriptors(v)) {
            if (chainTargets == null || chainTargets.contains(c.partitionName)) {
                if (c.pkLen != PKMD_SIZE) {
                    throw new AvbException("不支持的链式子分区公钥长度: " + c.partitionName
                            + " (" + c.pkLen + " B != " + PKMD_SIZE + " B)");
                }
                System.arraycopy(newPk, 0, v, c.pkOff, PKMD_SIZE);
            }
        }

        byte[] hash = sha256(slice(v, 0, 256), slice(v, descStart, auxSize));
        System.arraycopy(hash, 0, v, hashOff, HASH_SIZE);
        byte[] sig = key.sign(hash);
        System.arraycopy(sig, 0, v, sigOff, SIG_SIZE);
    }

    /** 只重签一个 vbmeta blob（内容不变） */
    public static byte[] resignBlob(byte[] blob, AvbKey key) throws Exception {
        return resignBlob(blob, key, null);
    }

    public static byte[] resignBlob(byte[] blob, AvbKey key, Set<String> chainTargets) throws Exception {
        byte[] v = blob.clone();
        int[] off = verifyBlob(v);
        finishBlob(v, key, off[0], off[1], chainTargets);
        return v;
    }

    /**
     * 重签一个完整分区镜像。newContent 非空时替换内容（仅带 footer 的镜像）。
     */
    public static byte[] resign(byte[] img, AvbKey key, byte[] newContent, String partitionName)
            throws Exception {
        return resign(img, key, newContent, partitionName, null);
    }

    public static byte[] resign(byte[] img, AvbKey key, byte[] newContent, String partitionName,
                                Set<String> chainTargets)
            throws Exception {
        Layout l = layout(img);
        byte[] v = slice(img, l.vbmetaOffset, l.vbmetaSize);
        int[] off = verifyBlob(v);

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

        finishBlob(v, key, off[0], off[1], chainTargets);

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
        int pkOff = signingPublicKeyOffset(blob);
        if (!Arrays.equals(slice(blob, pkOff, PKMD_SIZE), pkmd)) {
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

    /**
     * 独立整链递归校验（类似 avbtool verify_image --follow_chain_partitions）：
     * 从根分区（通常为 vbmeta）与根公钥（从 devinfo 提取）出发，逐级验证：
     *  1) 当前分区 vbmeta 签名及自身公钥 == 父级期望公钥；
     *  2) 若带 footer，流式校验其内容 hash 描述符与镜像字节一致；
     *  3) 对每个 TAG_CHAIN 描述符，取出父级登记的子公钥，递归验证对应子镜像（确认父级登记公钥 == 子镜像实际公钥且签名有效）。
     *
     * 返回本轮递归覆盖到的所有已验证分区名集合。
     */
    public static Set<String> verifyChainRecursive(Map<String, File> partitionFiles,
                                                   byte[] rootPkmd,
                                                   String rootPartition) throws Exception {
        Set<String> visited = new HashSet<String>();
        verifyChainNode(partitionFiles, rootPartition, rootPkmd, visited);
        return visited;
    }

    private static void verifyChainNode(Map<String, File> partitionFiles,
                                        String part,
                                        byte[] expectedPkmd,
                                        Set<String> visited) throws Exception {
        if (!visited.add(part)) {
            throw new AvbException("检测到循环链引用: " + part);
        }
        File f = partitionFiles.get(part);
        if (f == null || !f.isFile()) {
            throw new AvbException("整链校验缺少镜像文件: " + part);
        }
        long fileLen = f.length();
        if (fileLen < 256) {
            throw new AvbException("整链校验镜像过小: " + part);
        }

        byte[] blob;
        boolean hasFooter = false;
        long voff = 0;
        RandomAccessFile raf = new RandomAccessFile(f, "r");
        try {
            if (fileLen >= FOOTER_SIZE) {
                byte[] tail = new byte[FOOTER_SIZE];
                raf.seek(fileLen - FOOTER_SIZE);
                raf.readFully(tail);
                long[] ft = footer(tail);
                if (ft != null) {
                    hasFooter = true;
                    voff = ft[0];
                    long vsize = ft[1];
                    long contentSize = ft[2];
                    if (voff <= 0 || vsize <= 0 || voff + vsize > fileLen - FOOTER_SIZE
                            || contentSize <= 0 || contentSize > voff) {
                        throw new AvbException("整链校验 footer 范围非法: " + part);
                    }
                    blob = new byte[(int) vsize];
                    raf.seek(voff);
                    raf.readFully(blob);
                } else {
                    byte[] hdr = new byte[256];
                    raf.seek(0);
                    raf.readFully(hdr);
                    if (!(hdr[0] == 'A' && hdr[1] == 'V' && hdr[2] == 'B' && hdr[3] == '0')) {
                        throw new AvbException("整链校验镜像既无 footer 也不是 AVB0: " + part);
                    }
                    long blobLen = 256 + readU64(hdr, 12) + readU64(hdr, 20);
                    if (blobLen <= 256 || blobLen > fileLen) {
                        throw new AvbException("整链校验 vbmeta 大小异常: " + part);
                    }
                    blob = new byte[(int) blobLen];
                    raf.seek(0);
                    raf.readFully(blob);
                }
            } else {
                throw new AvbException("整链校验镜像过小: " + part);
            }

            // 1) 用父级期望公钥验证当前分区签名与自身公钥
            try {
                verifyBlobSignature(blob, expectedPkmd);
            } catch (AvbException e) {
                throw new AvbException("整链校验失败[" + part + "]: " + e.getMessage());
            }

            // 2) 带 footer 的分区流式校验 hash 描述符内容摘要
            if (hasFooter) {
                byte[] nameBytes = part.getBytes(StandardCharsets.UTF_8);
                for (Desc d : descriptors(blob)) {
                    if (d.tag != TAG_HASH) continue;
                    HashFields h = hashFields(blob, d, nameBytes);
                    if (h == null) continue;
                    if (h.imageSize <= 0 || h.imageSize > voff) {
                        throw new AvbException("整链校验[" + part + "]: hash imageSize 非法");
                    }
                    byte[] salt = slice(blob, h.saltOff, h.saltLen);
                    byte[] expectedDig = slice(blob, h.digestOff, h.digestLen);
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    md.update(salt);
                    raf.seek(0);
                    long rem = h.imageSize;
                    byte[] buf = new byte[65536];
                    while (rem > 0) {
                        int n = raf.read(buf, 0, (int) Math.min(buf.length, rem));
                        if (n <= 0) throw new AvbException("整链校验[" + part + "]: 镜像截断");
                        md.update(buf, 0, n);
                        rem -= n;
                    }
                    if (!Arrays.equals(md.digest(), expectedDig)) {
                        throw new AvbException("整链校验[" + part + "]: 内容 SHA-256 与 hash 描述符不符");
                    }
                }
            }
        } finally {
            raf.close();
        }

        // 3) 递归验证父级每个 TAG_CHAIN 描述符登记的子分区与子公钥
        for (ChainFields c : chainDescriptors(blob)) {
            if (!partitionFiles.containsKey(c.partitionName)) {
                continue;
            }
            if (c.pkLen != PKMD_SIZE) {
                throw new AvbException("整链校验[" + part + "->" + c.partitionName
                        + "]: 不支持的子公钥长度 " + c.pkLen);
            }
            byte[] registeredChildPk = slice(blob, c.pkOff, c.pkLen);
            verifyChainNode(partitionFiles, c.partitionName, registeredChildPk, visited);
        }
    }

    public static byte[] publicKey(byte[] img) throws Exception {
        Layout l = layout(img);
        byte[] v = slice(img, l.vbmetaOffset, l.vbmetaSize);
        int pkOff = signingPublicKeyOffset(v);
        return slice(v, pkOff, PKMD_SIZE);
    }
}
