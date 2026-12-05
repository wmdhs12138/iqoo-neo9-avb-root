package com.local.avbflash;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 所有特权 / 块设备 / 共享存储访问的抽象接口（纯 Java，无 Android 依赖）。
 *
 * 设计约束：
 *  1) 不暴露任意 shell 命令拼接入口；每个方法对应固定语义的受控操作。
 *  2) 所有路径、块设备节点、属性名在进入底层实现前都必须通过白名单/字符校验。
 */
public interface DeviceOps {

    Set<String> ALLOWED_BASE_PARTS = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "devinfo", "vbmeta", "vbmeta_system", "boot",
            "init_boot", "vendor_boot", "dtbo", "recovery"
    )));

    final class OpResult {
        public final boolean ok;
        public final String message;

        public OpResult(boolean ok, String message) {
            this.ok = ok;
            this.message = message == null ? "" : message;
        }

        public static OpResult success() {
            return new OpResult(true, "");
        }

        public static OpResult failure(String msg) {
            return new OpResult(false, msg);
        }
    }

    /** 刷写单个分区的分阶段结果（分别回报 setrw、dd 写入、sync、setro 恢复只读） */
    final class FlashStepResult {
        public final boolean setRwOk;
        public final boolean ddOk;
        public final boolean syncOk;
        public final boolean setRoOk;
        public final String message;

        public FlashStepResult(boolean setRwOk, boolean ddOk, boolean syncOk, boolean setRoOk, String message) {
            this.setRwOk = setRwOk;
            this.ddOk = ddOk;
            this.syncOk = syncOk;
            this.setRoOk = setRoOk;
            this.message = message == null ? "" : message;
        }

        public boolean allOk() {
            return setRwOk && ddOk && syncOk && setRoOk;
        }

        public String stageSummary() {
            return "setrw=" + (setRwOk ? "OK" : "FAIL")
                    + " write=" + (ddOk ? "OK" : "FAIL")
                    + " sync=" + (syncOk ? "OK" : "FAIL")
                    + " setro=" + (setRoOk ? "OK" : "FAIL");
        }

        public static FlashStepResult success() {
            return new FlashStepResult(true, true, true, true, "");
        }

        public static FlashStepResult writeFailure(String msg) {
            return new FlashStepResult(true, false, true, true, msg);
        }
    }

    boolean isRoot();

    String getProp(String name);

    String kernelRelease();

    long deviceSize(String dev);

    /** 从块设备或文件路径读取 4096 对齐的若干块 */
    byte[] readBlocks(String sourcePath, long blockSkip, int blockCount);

    /** 将整个块设备导出到目标文件（共享或私有路径） */
    OpResult dumpDeviceToFile(String dev, String dstPath);

    /** 从块设备前 blockCount 个 4K 块导出并截断到 exactSize 字节 */
    OpResult dumpDevicePrefixToFile(String dev, String dstPath, long blockCount, long exactSize);

    /** 将 srcFile 的内容写到 dstFile 的 4096 对齐偏移处（conv=notrunc） */
    OpResult writeBlockAtOffset(File srcFile, String dstPath, long blockSeek);

    /** 将已校验的私有镜像刷入块设备（setrw -> dd -> sync -> setro，分别上报每阶段退出状态） */
    FlashStepResult flashFileToDevice(File srcPrivateFile, String dev);

    /** 回读块设备前 bytes 字节（4096 对齐）的 SHA-256（小写 64 hex） */
    String sha256Device(String dev, long bytes);

    /** 计算路径的 SHA-256（小写 64 hex） */
    String sha256File(String path);

    /** 计算路径的 MD5（小写 32 hex，用于可读 manifest） */
    String md5File(String path);

    long fileSize(String path);

    long fileTime(String path);

    long freeSpaceKb(String path);

    boolean isDir(String path);

    boolean mkdirs(String path);

    /** 从共享存储读取 UTF-8 文本（不存在或失败返回 null） */
    String readSharedText(String path);

    /** 列出 /sdcard/Download 下按修改时间倒序排列的普通文件名（仅 basename） */
    List<String> listDownloadFiles();

    /** 在共享存储之间复制文件 */
    OpResult copySharedFile(String srcPath, String dstPath);

    /** 删除共享存储中的单个文件（不存在亦视为成功） */
    OpResult deleteSharedFile(String path);

    /** 从共享存储复制到应用私有文件（并保证应用进程可读） */
    OpResult copySharedToPrivate(String srcPath, File dstPrivateFile);

    /** 从应用私有文件复制到共享存储路径 */
    OpResult copyPrivateToShared(File srcPrivateFile, String dstPath);

    /** 在 root 下运行官方 avbroot avb verify-device -p <pkmdFile> 实机校验真实块分区 */
    OpResult runAvbrootVerifyDevice(String avbrootBinaryPath, File pkmdFile);

    /** 重启设备 */
    OpResult reboot();

    // ------------------------------------------------------------ 严格参数校验

    static boolean isValidSlot(String slot) {
        return "_a".equals(slot) || "_b".equals(slot);
    }

    static String requireValidSlot(String slot) {
        if (!isValidSlot(slot)) {
            throw new IllegalStateException("无效槽位: " + slot);
        }
        return slot;
    }

    /** 仅允许 /dev/block/by-name/<白名单分区>[_a|_b] */
    static String requireValidBlockDevice(String dev) {
        if (dev == null) throw new IllegalArgumentException("块设备路径为空");
        String prefix = "/dev/block/by-name/";
        if (!dev.startsWith(prefix)) {
            throw new IllegalArgumentException("非法块设备路径: " + dev);
        }
        String name = dev.substring(prefix.length());
        if (name.isEmpty()) {
            throw new IllegalArgumentException("空块设备名");
        }
        if ("devinfo".equals(name)) {
            return dev;
        }
        if (name.endsWith("_a") || name.endsWith("_b")) {
            String base = name.substring(0, name.length() - 2);
            if (!"devinfo".equals(base) && ALLOWED_BASE_PARTS.contains(base)) {
                return dev;
            }
        }
        throw new IllegalArgumentException("不在允许白名单内的块设备: " + dev);
    }

    static String requireValidPropName(String prop) {
        if (prop == null || prop.isEmpty() || prop.length() > 128) {
            throw new IllegalArgumentException("非法系统属性名: " + prop);
        }
        for (int i = 0; i < prop.length(); i++) {
            char c = prop.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            if (!ok) {
                throw new IllegalArgumentException("非法系统属性字符: " + prop);
            }
        }
        return prop;
    }

    /**
     * 校验绝对路径：禁止换行、回车、NUL、空段、路径穿越 `..` 及控制字符。
     */
    static String requireSafeAbsolutePath(String path) {
        if (path == null || path.isEmpty() || path.charAt(0) != '/') {
            throw new IllegalArgumentException("非法路径: " + path);
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                throw new IllegalArgumentException("路径含控制字符");
            }
        }
        String[] segs = path.split("/");
        for (int i = 0; i < segs.length; i++) {
            if ("..".equals(segs[i])) {
                throw new IllegalArgumentException("路径不允许包含 ..: " + path);
            }
        }
        return path;
    }

    /**
     * 校验 /sdcard/Download 自动挑选的补丁文件名（仅允许安全 basename，禁止路径分隔符与 shell 元字符）。
     */
    static boolean isSafeDownloadFilename(String name) {
        if (name == null || name.isEmpty() || name.length() > 255) return false;
        if (".".equals(name) || "..".equals(name)) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }
}
