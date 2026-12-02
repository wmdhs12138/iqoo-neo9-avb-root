package com.local.avbflash;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.Base64;

/** 所有需要 root 的操作都在这里，App 本身不需要任何存储权限。 */
public final class Shell {

    public static final class R {
        public int code;
        public String out = "";
        public String err = "";

        public boolean ok() {
            return code == 0;
        }

        public String text() {
            String s = (out + err).trim();
            return s;
        }
    }

    private Shell() {
    }

    public static R run(String cmd) {
        R r = new R();
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            r.out = readAll(p.getInputStream());
            r.err = readAll(p.getErrorStream());
            r.code = p.waitFor();
        } catch (Exception e) {
            r.code = -1;
            r.err = "exec 失败: " + e;
        }
        return r;
    }

    static String readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        return new String(bos.toByteArray(), "UTF-8");
    }

    /** 通过 base64 从块设备/文件读一段，避免二进制经管道被改写 */
    public static byte[] readBase64(String ddSource, long byteOffset, int blocks) {
        String cmd = "dd if=" + ddSource + " bs=4096 skip=" + (byteOffset / 4096)
                + " count=" + blocks + " 2>/dev/null | base64";
        R r = run(cmd);
        if (!r.ok() || r.out.trim().isEmpty()) return null;
        String s = r.out.replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(s);
        } catch (Exception e) {
            return null;
        }
    }

    /** 把本地文件写到块设备指定偏移（4096 对齐） */
    public static boolean writeDevice(File src, String dev, long seekBytes) {
        R r = run("dd if='" + src.getAbsolutePath() + "' of=" + dev + " bs=4096 seek="
                + (seekBytes / 4096) + " conv=notrunc 2>&1");
        return r.ok();
    }

    /** 把块设备整个写到 sdcard 文件 */
    public static boolean dumpToFile(String dev, String dst) {
        R r = run("dd if=" + dev + " of='" + dst + "' bs=1M 2>&1");
        return r.ok();
    }

    public static boolean copyOut(File src, String dst) {
        int idx = dst.lastIndexOf('/');
        String dir = idx > 0 ? dst.substring(0, idx) : "/sdcard";
        run("mkdir -p '" + dir + "'");
        R r = run("cp -f '" + src.getAbsolutePath() + "' '" + dst + "' 2>&1");
        return r.ok();
    }

    public static boolean copyIn(String src, File dst) {
        R r = run("cp -f '" + src + "' '" + dst.getAbsolutePath() + "' && chmod 644 '" + dst.getAbsolutePath() + "' 2>&1");
        return r.ok();
    }

    public static String md5File(String path) {
        R r = run("md5sum '" + path + "' 2>/dev/null");
        String[] p = r.out.trim().split("\\s+");
        return p.length > 0 ? p[0].toLowerCase() : "";
    }

    public static String md5Device(String dev, long bytes) {
        long blocks = bytes / 4096;
        R r = run("dd if=" + dev + " bs=4096 count=" + blocks + " 2>/dev/null | md5sum");
        String[] p = r.out.trim().split("\\s+");
        return p.length > 0 ? p[0].toLowerCase() : "";
    }

    public static long fileSize(String path) {
        R r = run("stat -c %s '" + path + "' 2>/dev/null");
        try {
            return Long.parseLong(r.out.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    public static long fileTime(String path) {
        R r = run("stat -c %Y '" + path + "' 2>/dev/null");
        try {
            return Long.parseLong(r.out.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    public static long deviceSize(String dev) {
        R r = run("blockdev --getsize64 " + dev);
        try {
            return Long.parseLong(r.out.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    /** 剩余空间（KB） */
    public static long freeSpaceKb(String path) {
        R r = run("df -k '" + path + "' 2>/dev/null");
        String[] lines = r.out.trim().split("\n");
        if (lines.length < 2) return -1;
        String[] cols = lines[lines.length - 1].trim().split("\\s+");
        if (cols.length < 4) return -1;
        try {
            return Long.parseLong(cols[3]);
        } catch (Exception e) {
            return -1;
        }
    }

    public static String prop(String name) {
        return run("getprop " + name).out.trim();
    }
}
