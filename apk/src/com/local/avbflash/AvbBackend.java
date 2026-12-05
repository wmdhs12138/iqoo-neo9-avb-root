package com.local.avbflash;

import java.io.File;
import java.util.List;
import java.util.Set;

/**
 * AVB 签名与校验后端接口（由官方原版 avbroot 二进制实现）。
 */
public interface AvbBackend {

    final class AvbBackendException extends Exception {
        public AvbBackendException(String message) {
            super(message);
        }

        public AvbBackendException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** 返回底层 avbroot 版本号字符串（如 "avbroot 3.41.0"），同时验证二进制可执行 */
    String version() throws AvbBackendException;

    /** 返回 avbroot 可执行文件的绝对路径（用于 su 下执行 avb verify-device） */
    String binaryPath();

    /** 从无密码 PKCS#8 PEM 私钥编码出 520 字节 AVB 公钥（avb_pkmd.bin） */
    byte[] encodePublicKey(File privateKeyPem) throws AvbBackendException;

    /** 解包带 AVB footer 的镜像（如 init_boot），输出 TOML 元数据与裸镜像 */
    void unpackAppended(File inputImg, File outputToml, File outputRaw) throws AvbBackendException;

    /** 用已有 TOML 与新裸镜像重新打包并强制用指定私钥签名（保留原分区固定大小） */
    void packAppended(File inputToml, File inputRaw, File outputImg, File privateKeyPem)
            throws AvbBackendException;

    /**
     * 重签内容不变的 AVB 分区（boot / vendor_boot / dtbo / recovery / vbmeta_system）。
     * 对独立 vbmeta 分区，若 avbroot 输出小于分区大小 exactSize，则尾部零填充至 exactSize。
     */
    void repackPartition(File inputImg, File outputImg, File privateKeyPem, long exactSize)
            throws AvbBackendException;

    /**
     * 重签顶层 vbmeta：解包 TOML、显式更新 chainTargets 对应的 ChainPartition 子公钥、
     * 用新私钥重新打包并零填充至 exactSize。
     * 返回该 vbmeta 中实际发现的全部 ChainPartition 分区名列表（供日志与完整度核对）。
     */
    List<String> resignRootVbmeta(File inputVbmeta, File outputVbmeta, File privateKeyPem,
                                  byte[] newPkmd, Set<String> chainTargets, long exactSize)
            throws AvbBackendException;

    /**
     * 调用 `avbroot avb verify -i <imgFile> -p <pkmdFile>` 校验单个镜像或整条链
     * （当 imgFile 为顶层 vbmeta.img 时，avbroot 自动递归校验同目录下的全部链式子分区与内容哈希）。
     */
    void verifyImage(File imgFile, File pkmdFile) throws AvbBackendException;

    final class CleanInitBootResult {
        public final String status; // ALREADY_CLEAN | STRIPPED_KSU | STRIPPED_MAGISK
        public final String detail;

        public CleanInitBootResult(String status, String detail) {
            this.status = status;
            this.detail = detail;
        }
    }

    /**
     * 解包 init_boot 裸镜像的 ramdisk，自动检测并剥离 KernelSU/Next/SukiSU 或 Magisk 补丁，
     * 还原出干净的原厂 init_boot 裸镜像。若已干净则原样拷贝；若遇多重修补或缺少原厂 init 备份则抛异常。
     */
    CleanInitBootResult stripSuFromInitBootRaw(File rawInitBootImg, File outCleanRawImg)
            throws AvbBackendException;
}
