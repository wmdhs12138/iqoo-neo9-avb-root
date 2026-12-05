package com.local.avbflash;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * 基于 su 的特权操作实现。
 *
 * 安全设计：
 *  - 所有 su -c 执行的命令字符串均为编译期常量，绝不拼接外部变量。
 *  - 所有参数在 Java 侧严格校验（禁止换行/回车/NUL/路径穿越，块设备与属性名走白名单），
 *    并通过 stdin（IFS= read -r）按行传递、双引号引用、配合 -- 终止选项解析。
 *  - 并发读取 stdout 与 stderr，避免管道缓冲满导致死锁。
 */
public final class Shell implements DeviceOps {

    private static final String CMD_ID = "id";
    private static final String CMD_GETPROP = "IFS= read -r p && exec getprop \"$p\"";
    private static final String CMD_UNAME_R = "uname -r";
    private static final String CMD_BLOCKDEV_SIZE = "IFS= read -r d && exec blockdev --getsize64 \"$d\"";
    private static final String CMD_READ_BLOCKS =
            "set -o pipefail; IFS= read -r s && IFS= read -r sk && IFS= read -r c && "
                    + "dd if=\"$s\" bs=4096 skip=\"$sk\" count=\"$c\" 2>/dev/null | base64";
    private static final String CMD_DUMP_DEV =
            "IFS= read -r d && IFS= read -r f && exec dd if=\"$d\" of=\"$f\" bs=1M 2>&1";
    private static final String CMD_DUMP_PREFIX =
            "IFS= read -r d && IFS= read -r f && IFS= read -r c && IFS= read -r sz && "
                    + "dd if=\"$d\" of=\"$f\" bs=4096 count=\"$c\" 2>&1 && truncate -s \"$sz\" -- \"$f\"";
    private static final String CMD_WRITE_OFFSET =
            "IFS= read -r s && IFS= read -r d && IFS= read -r sk && "
                    + "exec dd if=\"$s\" of=\"$d\" bs=4096 seek=\"$sk\" conv=notrunc 2>&1";
    static final String CMD_FLASH_DEV =
            "IFS= read -r s && IFS= read -r d || exit 2; "
                    + "rw_rc=0; dd_rc=0; sync_rc=0; ro_rc=0; "
                    + "blockdev --setrw \"$d\" 2>&1; rw_rc=$?; "
                    + "if [ \"$rw_rc\" -eq 0 ]; then "
                    + "dd if=\"$s\" of=\"$d\" bs=1M conv=notrunc 2>&1; dd_rc=$?; "
                    + "sync 2>&1; sync_rc=$?; "
                    + "blockdev --setro \"$d\" 2>&1; ro_rc=$?; "
                    + "fi; "
                    + "printf '\\n__AVB_RC__ rw=%d dd=%d sync=%d ro=%d\\n' \"$rw_rc\" \"$dd_rc\" \"$sync_rc\" \"$ro_rc\"; "
                    + "if [ \"$rw_rc\" -ne 0 ] || [ \"$dd_rc\" -ne 0 ] || [ \"$sync_rc\" -ne 0 ] || [ \"$ro_rc\" -ne 0 ]; then exit 1; fi; "
                    + "exit 0";
    private static final String CMD_SHA256_DEV =
            "set -o pipefail; IFS= read -r d && IFS= read -r c && "
                    + "dd if=\"$d\" bs=4096 count=\"$c\" 2>/dev/null | sha256sum";
    private static final String CMD_SHA256_FILE =
            "IFS= read -r p && exec sha256sum -- \"$p\" 2>/dev/null";
    private static final String CMD_MD5_FILE =
            "IFS= read -r p && exec md5sum -- \"$p\" 2>/dev/null";
    private static final String CMD_STAT_SIZE =
            "IFS= read -r p && exec stat -c %s -- \"$p\" 2>/dev/null";
    private static final String CMD_STAT_TIME =
            "IFS= read -r p && exec stat -c %Y -- \"$p\" 2>/dev/null";
    private static final String CMD_DF_KB =
            "IFS= read -r p && exec df -k -- \"$p\" 2>/dev/null";
    private static final String CMD_TEST_DIR =
            "IFS= read -r p && test -d \"$p\" && echo yes";
    private static final String CMD_MKDIR_P =
            "IFS= read -r p && exec mkdir -p -- \"$p\" 2>&1";
    private static final String CMD_READ_FILE =
            "IFS= read -r p && test -f \"$p\" && exec cat -- \"$p\" 2>/dev/null";
    private static final String CMD_LS_DOWNLOAD =
            "ls -1t /sdcard/Download 2>/dev/null";
    private static final String CMD_RM_FILE =
            "IFS= read -r p && exec rm -f -- \"$p\" 2>&1";
    private static final String CMD_COPY_FILE =
            "IFS= read -r s && IFS= read -r d && exec cp -f -- \"$s\" \"$d\" 2>&1";
    private static final String CMD_COPY_INTO_EXISTING =
            "IFS= read -r s && IFS= read -r d && cat -- \"$s\" > \"$d\"";
    private static final String CMD_COPY_OUT =
            "IFS= read -r dir && IFS= read -r s && IFS= read -r d && "
                    + "mkdir -p -- \"$dir\" 2>&1 && exec cp -f -- \"$s\" \"$d\" 2>&1";
    private static final String CMD_AVBROOT_VERIFY_DEVICE =
            "IFS= read -r bin && IFS= read -r pk && NO_COLOR=1 exec \"$bin\" avb verify-device -p \"$pk\" 2>&1";
    private static final String CMD_REBOOT = "exec reboot";

    public static final class R {
        public int code;
        public String out = "";
        public String err = "";

        public boolean ok() {
            return code == 0;
        }

        public String text() {
            return (out + err).trim();
        }
    }

    private final String[] shellPrefix;

    public Shell() {
        this(new String[]{"su", "-c"});
    }

    /** 仅用于测试（例如指定 /system/bin/sh -c 验证参数传递安全性） */
    Shell(String[] shellPrefix) {
        this.shellPrefix = shellPrefix.clone();
    }

    R execFixed(String fixedCmd, String... stdinArgs) {
        for (int i = 0; i < stdinArgs.length; i++) {
            String a = stdinArgs[i];
            if (a == null || a.indexOf('\n') >= 0 || a.indexOf('\r') >= 0 || a.indexOf('\0') >= 0) {
                R bad = new R();
                bad.code = -1;
                bad.err = "非法参数（含换行或空字符）";
                return bad;
            }
        }
        String[] argv = new String[shellPrefix.length + 1];
        System.arraycopy(shellPrefix, 0, argv, 0, shellPrefix.length);
        argv[shellPrefix.length] = fixedCmd;
        return runProcess(argv, stdinArgs);
    }

    static R runProcess(String[] argv, String... stdinArgs) {
        R r = new R();
        try {
            Process p = Runtime.getRuntime().exec(argv);
            final ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            final InputStream errIn = p.getErrorStream();
            Thread errThread = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        drain(errIn, errBuf);
                    } catch (Exception ignored) {
                    }
                }
            });
            errThread.start();

            OutputStream stdin = p.getOutputStream();
            try {
                for (int i = 0; i < stdinArgs.length; i++) {
                    stdin.write(stdinArgs[i].getBytes(StandardCharsets.UTF_8));
                    stdin.write('\n');
                }
                stdin.flush();
            } finally {
                try {
                    stdin.close();
                } catch (Exception ignored) {
                }
            }

            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            drain(p.getInputStream(), outBuf);
            errThread.join(5000);
            r.code = p.waitFor();
            r.out = new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
            r.err = new String(errBuf.toByteArray(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            r.code = -1;
            r.err = "exec 失败: " + e;
        }
        return r;
    }

    private static void drain(InputStream in, ByteArrayOutputStream out) throws Exception {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
    }

    // ------------------------------------------------------------ DeviceOps

    @Override
    public boolean isRoot() {
        R r = execFixed(CMD_ID);
        return r.ok() && r.out.contains("uid=0");
    }

    @Override
    public String getProp(String name) {
        DeviceOps.requireValidPropName(name);
        return execFixed(CMD_GETPROP, name).out.trim();
    }

    @Override
    public String kernelRelease() {
        return execFixed(CMD_UNAME_R).out.trim();
    }

    @Override
    public long deviceSize(String dev) {
        DeviceOps.requireValidBlockDevice(dev);
        R r = execFixed(CMD_BLOCKDEV_SIZE, dev);
        if (!r.ok()) return -1;
        try {
            return Long.parseLong(r.out.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    @Override
    public byte[] readBlocks(String sourcePath, long blockSkip, int blockCount) {
        DeviceOps.requireSafeAbsolutePath(sourcePath);
        if (blockSkip < 0 || blockCount <= 0) {
            throw new IllegalArgumentException("无效读取块参数");
        }
        R r = execFixed(CMD_READ_BLOCKS, sourcePath,
                Long.toString(blockSkip), Integer.toString(blockCount));
        if (!r.ok() || r.out.trim().isEmpty()) return null;
        String s = r.out.replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(s);
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public OpResult dumpDeviceToFile(String dev, String dstPath) {
        DeviceOps.requireValidBlockDevice(dev);
        DeviceOps.requireSafeAbsolutePath(dstPath);
        R r = execFixed(CMD_DUMP_DEV, dev, dstPath);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult dumpDevicePrefixToFile(String dev, String dstPath, long blockCount, long exactSize) {
        DeviceOps.requireValidBlockDevice(dev);
        DeviceOps.requireSafeAbsolutePath(dstPath);
        if (blockCount <= 0 || exactSize <= 0) {
            return OpResult.failure("无效导出大小");
        }
        R r = execFixed(CMD_DUMP_PREFIX, dev, dstPath,
                Long.toString(blockCount), Long.toString(exactSize));
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult writeBlockAtOffset(File srcFile, String dstPath, long blockSeek) {
        String src = DeviceOps.requireSafeAbsolutePath(srcFile.getAbsolutePath());
        DeviceOps.requireSafeAbsolutePath(dstPath);
        if (blockSeek < 0) return OpResult.failure("无效写入偏移");
        R r = execFixed(CMD_WRITE_OFFSET, src, dstPath, Long.toString(blockSeek));
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public FlashStepResult flashFileToDevice(File srcPrivateFile, String dev) {
        String src = DeviceOps.requireSafeAbsolutePath(srcPrivateFile.getAbsolutePath());
        DeviceOps.requireValidBlockDevice(dev);
        R r = execFixed(CMD_FLASH_DEV, src, dev);
        return parseFlashStepResult(r);
    }

    static FlashStepResult parseFlashStepResult(R r) {
        if (r == null) {
            return new FlashStepResult(false, false, false, false, "null result");
        }
        String combined = r.text();
        String marker = "__AVB_RC__ ";
        int idx = r.out.lastIndexOf(marker);
        if (idx < 0) {
            return new FlashStepResult(false, false, false, false,
                    "缺少阶段退出码标记(code=" + r.code + "): " + combined);
        }
        String line = r.out.substring(idx + marker.length()).trim();
        int nl = line.indexOf('\n');
        if (nl >= 0) line = line.substring(0, nl).trim();

        int rw = -1, dd = -1, sync = -1, ro = -1;
        String[] toks = line.split("\\s+");
        for (int i = 0; i < toks.length; i++) {
            int eq = toks[i].indexOf('=');
            if (eq <= 0) continue;
            String k = toks[i].substring(0, eq);
            int val;
            try {
                val = Integer.parseInt(toks[i].substring(eq + 1));
            } catch (Exception e) {
                continue;
            }
            if ("rw".equals(k)) rw = val;
            else if ("dd".equals(k)) dd = val;
            else if ("sync".equals(k)) sync = val;
            else if ("ro".equals(k)) ro = val;
        }
        if (rw < 0 || dd < 0 || sync < 0 || ro < 0) {
            return new FlashStepResult(false, false, false, false,
                    "无法解析阶段退出码: " + line);
        }
        String cleanMsg = r.out.substring(0, idx).trim();
        if (!r.err.trim().isEmpty()) {
            cleanMsg = cleanMsg.isEmpty() ? r.err.trim() : (cleanMsg + "\n" + r.err.trim());
        }
        boolean setRwOk = (rw == 0);
        boolean ddOk = setRwOk && (dd == 0);
        boolean syncOk = setRwOk && (sync == 0);
        boolean setRoOk = setRwOk && (ro == 0);
        // 若底层进程整体返回非零而标记全为 0，仍视作失败，不放过异常退出
        if (!r.ok() && setRwOk && ddOk && syncOk && setRoOk) {
            return new FlashStepResult(false, false, false, false,
                    "命令异常退出(code=" + r.code + "): " + cleanMsg);
        }
        return new FlashStepResult(setRwOk, ddOk, syncOk, setRoOk, cleanMsg);
    }

    @Override
    public String sha256Device(String dev, long bytes) {
        DeviceOps.requireValidBlockDevice(dev);
        if (bytes <= 0 || (bytes % 4096L) != 0) {
            return "";
        }
        long blocks = bytes / 4096L;
        R r = execFixed(CMD_SHA256_DEV, dev, Long.toString(blocks));
        if (!r.ok()) return "";
        return parseHexHash(r.out, 64);
    }

    @Override
    public String sha256File(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_SHA256_FILE, path);
        if (!r.ok()) return "";
        return parseHexHash(r.out, 64);
    }

    @Override
    public String md5File(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_MD5_FILE, path);
        if (!r.ok()) return "";
        return parseHexHash(r.out, 32);
    }

    @Override
    public long fileSize(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_STAT_SIZE, path);
        if (!r.ok()) return -1;
        try {
            return Long.parseLong(r.out.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    @Override
    public long fileTime(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_STAT_TIME, path);
        if (!r.ok()) return -1;
        try {
            return Long.parseLong(r.out.trim());
        } catch (Exception e) {
            return -1;
        }
    }

    @Override
    public long freeSpaceKb(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_DF_KB, path);
        if (!r.ok()) return -1;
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

    @Override
    public boolean isDir(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_TEST_DIR, path);
        return r.ok() && r.out.trim().equals("yes");
    }

    @Override
    public boolean mkdirs(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        return execFixed(CMD_MKDIR_P, path).ok();
    }

    @Override
    public String readSharedText(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_READ_FILE, path);
        return r.ok() ? r.out : null;
    }

    @Override
    public List<String> listDownloadFiles() {
        R r = execFixed(CMD_LS_DOWNLOAD);
        List<String> list = new ArrayList<String>();
        if (!r.ok()) return list;
        String[] lines = r.out.split("\n");
        for (int i = 0; i < lines.length; i++) {
            String n = lines[i].trim();
            if (!n.isEmpty()) list.add(n);
        }
        return list;
    }

    @Override
    public OpResult copySharedFile(String srcPath, String dstPath) {
        DeviceOps.requireSafeAbsolutePath(srcPath);
        DeviceOps.requireSafeAbsolutePath(dstPath);
        R r = execFixed(CMD_COPY_FILE, srcPath, dstPath);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult deleteSharedFile(String path) {
        DeviceOps.requireSafeAbsolutePath(path);
        R r = execFixed(CMD_RM_FILE, path);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult copySharedToPrivate(String srcPath, File dstPrivateFile) {
        DeviceOps.requireSafeAbsolutePath(srcPath);
        String dst = DeviceOps.requireSafeAbsolutePath(dstPrivateFile.getAbsolutePath());
        try {
            File parent = dstPrivateFile.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            // 由应用进程先创建目标文件，保证 inode 归属应用 UID，随后 root 重定向写入不改变属主
            new FileOutputStream(dstPrivateFile).close();
        } catch (Exception e) {
            return OpResult.failure("创建私有目标文件失败: " + e);
        }
        R r = execFixed(CMD_COPY_INTO_EXISTING, srcPath, dst);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult copyPrivateToShared(File srcPrivateFile, String dstPath) {
        String src = DeviceOps.requireSafeAbsolutePath(srcPrivateFile.getAbsolutePath());
        DeviceOps.requireSafeAbsolutePath(dstPath);
        int idx = dstPath.lastIndexOf('/');
        String dir = idx > 0 ? dstPath.substring(0, idx) : "/sdcard";
        R r = execFixed(CMD_COPY_OUT, dir, src, dstPath);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult runAvbrootVerifyDevice(String avbrootBinaryPath, File pkmdFile) {
        DeviceOps.requireSafeAbsolutePath(avbrootBinaryPath);
        String pk = DeviceOps.requireSafeAbsolutePath(pkmdFile.getAbsolutePath());
        R r = execFixed(CMD_AVBROOT_VERIFY_DEVICE, avbrootBinaryPath, pk);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    @Override
    public OpResult reboot() {
        R r = execFixed(CMD_REBOOT);
        return r.ok() ? OpResult.success() : OpResult.failure(r.text());
    }

    static String parseHexHash(String output, int expectedLen) {
        if (output == null) return "";
        String[] parts = output.trim().split("\\s+");
        if (parts.length == 0) return "";
        String h = parts[0].toLowerCase();
        if (h.length() != expectedLen) return "";
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok) return "";
        }
        return h;
    }
}
