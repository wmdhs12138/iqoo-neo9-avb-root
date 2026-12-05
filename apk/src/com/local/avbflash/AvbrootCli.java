package com.local.avbflash;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 基于官方原版 chenxiaolong/avbroot 二进制的 AVB 后端实现。
 *
 * 运行时调用 APK 内置的 `nativeLibraryDir/libavbroot.so`（CI 离线测试调用同版本 Linux x86_64 avbroot），
 * 彻底消除手写 AVB 解析/签名实现带来的偏移或字节序误差。
 */
public final class AvbrootCli implements AvbBackend {

    private final File binary;
    private final File workTmpDir;

    public AvbrootCli(File binary, File workTmpDir) {
        if (binary == null) {
            throw new IllegalArgumentException("avbroot 二进制路径为空");
        }
        this.binary = binary;
        this.workTmpDir = workTmpDir;
    }

    @Override
    public String binaryPath() {
        return binary.getAbsolutePath();
    }

    @Override
    public String version() throws AvbBackendException {
        ensureExecutable();
        ExecResult r = run("--version");
        if (r.code != 0) {
            throw new AvbBackendException("avbroot --version 失败: " + r.combined());
        }
        return r.out.trim();
    }

    @Override
    public byte[] encodePublicKey(File privateKeyPem) throws AvbBackendException {
        ensureExecutable();
        File tmpPkmd = createTempFile("avb_pkmd_", ".bin");
        try {
            ExecResult r = run("key", "encode-avb",
                    "-k", privateKeyPem.getAbsolutePath(),
                    "-o", tmpPkmd.getAbsolutePath());
            if (r.code != 0) {
                throw new AvbBackendException("avbroot key encode-avb 失败: " + r.combined());
            }
            byte[] pkmd = Files.readAllBytes(tmpPkmd.toPath());
            if (pkmd.length != DevInfo.PKMD_SIZE) {
                throw new AvbBackendException("不支持的 AVB 公钥长度（仅支持 RSA-2048 520B）: "
                        + pkmd.length + " B");
            }
            return pkmd;
        } catch (AvbBackendException e) {
            throw e;
        } catch (Exception e) {
            throw new AvbBackendException("读取编码后的 AVB 公钥失败: " + e, e);
        } finally {
            safeDelete(tmpPkmd);
        }
    }

    @Override
    public void unpackAppended(File inputImg, File outputToml, File outputRaw)
            throws AvbBackendException {
        ensureExecutable();
        ExecResult r = run("avb", "unpack",
                "-i", inputImg.getAbsolutePath(),
                "--output-info", outputToml.getAbsolutePath(),
                "--output-raw", outputRaw.getAbsolutePath(),
                "-q");
        if (r.code != 0) {
            throw new AvbBackendException("avbroot avb unpack 失败: " + r.combined());
        }
        if (!outputToml.isFile() || !outputRaw.isFile() || outputRaw.length() <= 0) {
            throw new AvbBackendException("avbroot avb unpack 未生成有效 TOML 或裸镜像");
        }
    }

    @Override
    public void packAppended(File inputToml, File inputRaw, File outputImg, File privateKeyPem)
            throws AvbBackendException {
        ensureExecutable();
        ExecResult r = run("avb", "pack",
                "--input-info", inputToml.getAbsolutePath(),
                "--input-raw", inputRaw.getAbsolutePath(),
                "-o", outputImg.getAbsolutePath(),
                "-k", privateKeyPem.getAbsolutePath(),
                "--force", "-q");
        if (r.code != 0) {
            throw new AvbBackendException("avbroot avb pack 失败: " + r.combined());
        }
        if (!outputImg.isFile() || outputImg.length() <= 0) {
            throw new AvbBackendException("avbroot avb pack 输出镜像为空");
        }
    }

    @Override
    public void repackPartition(File inputImg, File outputImg, File privateKeyPem, long exactSize)
            throws AvbBackendException {
        ensureExecutable();
        ExecResult r = run("avb", "repack",
                "-i", inputImg.getAbsolutePath(),
                "-o", outputImg.getAbsolutePath(),
                "-k", privateKeyPem.getAbsolutePath(),
                "--force", "-q");
        if (r.code != 0) {
            throw new AvbBackendException("avbroot avb repack 失败: " + r.combined());
        }
        padFileToExactSize(outputImg, exactSize);
    }

    @Override
    public List<String> resignRootVbmeta(File inputVbmeta, File outputVbmeta, File privateKeyPem,
                                         byte[] newPkmd, Set<String> chainTargets, long exactSize)
            throws AvbBackendException {
        ensureExecutable();
        if (newPkmd == null || newPkmd.length != DevInfo.PKMD_SIZE) {
            throw new AvbBackendException("新公钥长度异常: "
                    + (newPkmd == null ? -1 : newPkmd.length));
        }
        File tmpToml = createTempFile("avb_vbmeta_", ".toml");
        try {
            ExecResult unpackRes = run("avb", "unpack",
                    "-i", inputVbmeta.getAbsolutePath(),
                    "--output-info", tmpToml.getAbsolutePath(),
                    "--no-output-raw", "-q");
            if (unpackRes.code != 0) {
                throw new AvbBackendException("解包主 vbmeta 失败: " + unpackRes.combined());
            }
            String origToml = new String(Files.readAllBytes(tmpToml.toPath()), StandardCharsets.UTF_8);
            String newPkHex = toHex(newPkmd);

            List<String> discoveredChains = new ArrayList<String>();
            String updatedToml = rewriteChainPartitionKeys(
                    origToml, newPkHex, chainTargets, discoveredChains);

            Files.write(tmpToml.toPath(), updatedToml.getBytes(StandardCharsets.UTF_8));

            ExecResult packRes = run("avb", "pack",
                    "--input-info", tmpToml.getAbsolutePath(),
                    "-o", outputVbmeta.getAbsolutePath(),
                    "-k", privateKeyPem.getAbsolutePath(),
                    "--force", "-q");
            if (packRes.code != 0) {
                throw new AvbBackendException("重新打包主 vbmeta 失败: " + packRes.combined());
            }
            padFileToExactSize(outputVbmeta, exactSize);
            return discoveredChains;
        } catch (AvbBackendException e) {
            throw e;
        } catch (Exception e) {
            throw new AvbBackendException("重签主 vbmeta 异常: " + e, e);
        } finally {
            safeDelete(tmpToml);
        }
    }

    @Override
    public void verifyImage(File imgFile, File pkmdFile) throws AvbBackendException {
        ensureExecutable();
        ExecResult r = run("avb", "verify",
                "-i", imgFile.getAbsolutePath(),
                "-p", pkmdFile.getAbsolutePath());
        if (r.code != 0) {
            throw new AvbBackendException("avbroot avb verify 未通过(" + imgFile.getName() + "): "
                    + r.combined());
        }
    }

    @Override
    public CleanInitBootResult stripSuFromInitBootRaw(File rawInitBootImg, File outCleanRawImg)
            throws AvbBackendException {
        ensureExecutable();
        File workDir = null;
        try {
            if (workTmpDir != null && !workTmpDir.exists()) {
                workTmpDir.mkdirs();
            }
            workDir = Files.createTempDirectory(workTmpDir != null ? workTmpDir.toPath() : null, "avb_strip_").toFile();
            File bootToml = new File(workDir, "boot.toml");
            String ramdiskPrefix = new File(workDir, "ramdisk.img.").getAbsolutePath();

            ExecResult bUnpack = runInDir(workDir, "boot", "unpack",
                    "-i", rawInitBootImg.getAbsolutePath(),
                    "--output-header", bootToml.getAbsolutePath(),
                    "--output-ramdisk-prefix", ramdiskPrefix,
                    "-q");
            if (bUnpack.code != 0) {
                throw new AvbBackendException("解包 init_boot 失败（请使用原厂未修改的 init_boot.img）: " + bUnpack.combined());
            }
            File ramdisk0 = new File(workDir, "ramdisk.img.0");
            if (!ramdisk0.isFile()) {
                throw new AvbBackendException("init_boot 中未找到 ramdisk.img.0，请使用原厂未修改的 init_boot.img");
            }

            File cpioToml = new File(workDir, "cpio.toml");
            File cpioTree = new File(workDir, "cpio_tree");
            ExecResult cUnpack = runInDir(workDir, "cpio", "unpack",
                    "-i", ramdisk0.getAbsolutePath(),
                    "--output-info", cpioToml.getAbsolutePath(),
                    "--output-tree", cpioTree.getAbsolutePath(),
                    "-q");
            if (cUnpack.code != 0) {
                throw new AvbBackendException("解包 ramdisk cpio 失败（请使用原厂未修改的 init_boot.img）: " + cUnpack.combined());
            }

            String tomlText = new String(Files.readAllBytes(cpioToml.toPath()), StandardCharsets.UTF_8);
            CpioStripPlan plan = analyzeAndRewriteCpioToml(tomlText);
            if ("ALREADY_CLEAN".equals(plan.status)) {
                Files.copy(rawInitBootImg.toPath(), outCleanRawImg.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                return new CleanInitBootResult("ALREADY_CLEAN", plan.detail);
            }

            // 还原原厂 init 文件到 cpio_tree/init
            File backupInit = new File(cpioTree, plan.backupInitRelPath);
            File targetInit = new File(cpioTree, "init");
            if (!backupInit.isFile()) {
                throw new AvbBackendException("缺少原厂 init 备份文件(" + plan.backupInitRelPath
                        + ")，请使用原厂未修改的 init_boot.img");
            }
            Files.copy(backupInit.toPath(), targetInit.toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);

            Files.write(cpioToml.toPath(), plan.rewrittenToml.getBytes(StandardCharsets.UTF_8));
            File newRamdisk0 = new File(workDir, "ramdisk_clean.img.0");
            ExecResult cPack = runInDir(workDir, "cpio", "pack",
                    "--input-info", cpioToml.getAbsolutePath(),
                    "--input-tree", cpioTree.getAbsolutePath(),
                    "-o", newRamdisk0.getAbsolutePath(),
                    "-q");
            if (cPack.code != 0) {
                throw new AvbBackendException("重打包干净 ramdisk 失败: " + cPack.combined());
            }
            Files.move(newRamdisk0.toPath(), ramdisk0.toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);

            ExecResult bPack = runInDir(workDir, "boot", "pack",
                    "--input-header", bootToml.getAbsolutePath(),
                    "--input-ramdisk-prefix", ramdiskPrefix,
                    "-o", outCleanRawImg.getAbsolutePath(),
                    "-q");
            if (bPack.code != 0) {
                throw new AvbBackendException("重打包干净 init_boot 失败: " + bPack.combined());
            }
            return new CleanInitBootResult(plan.status, plan.detail);
        } catch (AvbBackendException e) {
            throw e;
        } catch (Exception e) {
            throw new AvbBackendException("自动剥离 SU 补丁失败（请使用原厂未修改的 init_boot.img）: " + e.getMessage(), e);
        } finally {
            deleteRecursive(workDir);
        }
    }

    private static final class CpioStripPlan {
        final String status;
        final String detail;
        final String backupInitRelPath;
        final String rewrittenToml;

        CpioStripPlan(String status, String detail, String backupInitRelPath, String rewrittenToml) {
            this.status = status;
            this.detail = detail;
            this.backupInitRelPath = backupInitRelPath;
            this.rewrittenToml = rewrittenToml;
        }
    }

    static CpioStripPlan analyzeAndRewriteCpioToml(String toml) throws AvbBackendException {
        String[] rawLines = toml.split("\n", -1);
        List<List<String>> sections = new ArrayList<List<String>>();
        List<String> current = new ArrayList<String>();
        sections.add(current);
        for (int i = 0; i < rawLines.length; i++) {
            String line = rawLines[i];
            if (line.trim().startsWith("[")) {
                current = new ArrayList<String>();
                sections.add(current);
            }
            current.add(line);
        }

        boolean hasInitReal = false;
        boolean hasKsuMarkers = false;
        boolean hasMagiskBackupInit = false;
        boolean hasMagiskMarkers = false;

        for (int s = 0; s < sections.size(); s++) {
            List<String> sec = sections.get(s);
            if (sec.isEmpty() || !"[[entries]]".equals(sec.get(0).trim())) continue;
            String path = extractEntryPath(sec);
            if (path == null) continue;
            if ("init.real".equals(path)) hasInitReal = true;
            if ("kernelsu.ko".equals(path) || "ksu_config".equals(path) || "ksuinit".equals(path)) {
                hasKsuMarkers = true;
            }
            if (".backup/init".equals(path)) hasMagiskBackupInit = true;
            if (".backup".equals(path) || path.startsWith(".backup/")
                    || "overlay.d".equals(path) || path.startsWith("overlay.d/")
                    || "magisk32.xz".equals(path) || "magisk64.xz".equals(path) || "stub.xz".equals(path)) {
                hasMagiskMarkers = true;
            }
        }

        if ((hasInitReal && hasMagiskBackupInit)
                || (hasKsuMarkers && !hasInitReal)
                || (hasMagiskMarkers && !hasMagiskBackupInit)) {
            throw new AvbBackendException("检测到多重叠加修补或缺少原厂 init 备份，无法安全自动剥离；请使用原厂未修改的 init_boot.img");
        }

        if (!hasInitReal && !hasKsuMarkers && !hasMagiskBackupInit && !hasMagiskMarkers) {
            return new CpioStripPlan("ALREADY_CLEAN",
                    "当前 init_boot 未检测到 SU 补丁痕迹，本身即为干净镜像", null, toml);
        }

        boolean isKsu = hasInitReal;
        StringBuilder out = new StringBuilder(toml.length());
        boolean firstLine = true;
        for (int s = 0; s < sections.size(); s++) {
            List<String> sec = sections.get(s);
            if (sec.isEmpty()) continue;
            if ("[[entries]]".equals(sec.get(0).trim())) {
                String path = extractEntryPath(sec);
                if (path != null) {
                    if (isKsu) {
                        if ("init".equals(path) || "kernelsu.ko".equals(path)
                                || "ksu_config".equals(path) || "ksuinit".equals(path)) {
                            continue;
                        }
                        if ("init.real".equals(path)) {
                            rewriteEntryPath(sec, "init");
                        }
                    } else {
                        if ("init".equals(path) || ".backup".equals(path)
                                || (path.startsWith(".backup/") && !".backup/init".equals(path))
                                || "overlay.d".equals(path) || path.startsWith("overlay.d/")
                                || "magisk32.xz".equals(path) || "magisk64.xz".equals(path)
                                || "stub.xz".equals(path) || "init.xz".equals(path)) {
                            continue;
                        }
                        if (".backup/init".equals(path)) {
                            rewriteEntryPath(sec, "init");
                        }
                    }
                }
            }
            for (int i = 0; i < sec.size(); i++) {
                if (!firstLine) out.append('\n');
                out.append(sec.get(i));
                firstLine = false;
            }
        }

        if (isKsu) {
            return new CpioStripPlan("STRIPPED_KSU",
                    "已自动剥离 KernelSU / KernelSU-Next 补丁（恢复 init.real → init，移除 kernelsu.ko / ksu_config）",
                    "init.real", out.toString());
        }
        return new CpioStripPlan("STRIPPED_MAGISK",
                "已自动剥离 Magisk 补丁（恢复 .backup/init → init，移除 .backup / overlay.d）",
                ".backup/init", out.toString());
    }

    private static String extractEntryPath(List<String> sec) {
        for (int i = 1; i < sec.size(); i++) {
            String v = parseTomlStringValue(sec.get(i).trim(), "path");
            if (v != null) return v;
        }
        return null;
    }

    private static void rewriteEntryPath(List<String> sec, String newPath) {
        for (int i = 1; i < sec.size(); i++) {
            if (parseTomlStringValue(sec.get(i).trim(), "path") != null) {
                sec.set(i, "path = \"" + newPath + "\"");
                return;
            }
        }
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (int i = 0; i < children.length; i++) deleteRecursive(children[i]);
            }
        }
        f.delete();
    }

    // ------------------------------------------------------------ TOML ChainPartition 改写

    /**
     * 精确改写 avbroot 输出的 vbmeta.toml 中 [[header.descriptors]] 段：
     * 仅对 type = "ChainPartition" 且 partition_name 命中 chainTargets 的描述符，
     * 校验其原 public_key 长度为 520B（1040 hex）后替换为 newPkHex。
     * 同时把发现的全部 ChainPartition 分区名写入 discoveredChainsOut。
     */
    static String rewriteChainPartitionKeys(String toml, String newPkHex,
                                            Set<String> chainTargets,
                                            List<String> discoveredChainsOut)
            throws AvbBackendException {
        String[] rawLines = toml.split("\n", -1);
        List<List<String>> sections = new ArrayList<List<String>>();
        List<String> current = new ArrayList<String>();
        sections.add(current);
        for (int i = 0; i < rawLines.length; i++) {
            String line = rawLines[i];
            String trimmed = line.trim();
            if (trimmed.startsWith("[")) {
                current = new ArrayList<String>();
                sections.add(current);
            }
            current.add(line);
        }

        StringBuilder out = new StringBuilder(toml.length() + 256);
        boolean firstLine = true;
        for (int s = 0; s < sections.size(); s++) {
            List<String> sec = sections.get(s);
            if (sec.isEmpty()) continue;

            String headerLine = sec.get(0).trim();
            if ("[[header.descriptors]]".equals(headerLine)) {
                String type = null;
                String partName = null;
                int pkLineIdx = -1;
                String oldPkHex = null;
                for (int i = 1; i < sec.size(); i++) {
                    String t = sec.get(i).trim();
                    if (t.startsWith("type")) {
                        String v = parseTomlStringValue(t, "type");
                        if (v != null) type = v;
                    } else if (t.startsWith("partition_name")) {
                        String v = parseTomlStringValue(t, "partition_name");
                        if (v != null) partName = v;
                    } else if (t.startsWith("public_key")) {
                        String v = parseTomlStringValue(t, "public_key");
                        if (v != null) {
                            pkLineIdx = i;
                            oldPkHex = v;
                        }
                    }
                }
                if ("ChainPartition".equals(type)) {
                    if (partName == null || partName.isEmpty()) {
                        throw new AvbBackendException("vbmeta.toml 中存在缺少 partition_name 的 ChainPartition 描述符");
                    }
                    discoveredChainsOut.add(partName);
                    if (chainTargets == null || chainTargets.contains(partName)) {
                        if (pkLineIdx < 0 || oldPkHex == null) {
                            throw new AvbBackendException("ChainPartition[" + partName + "] 缺少 public_key 字段");
                        }
                        if (oldPkHex.length() != DevInfo.PKMD_SIZE * 2) {
                            throw new AvbBackendException("不支持的链式子分区公钥长度: " + partName
                                    + " (" + (oldPkHex.length() / 2) + " B != " + DevInfo.PKMD_SIZE + " B)");
                        }
                        sec.set(pkLineIdx, "public_key = \"" + newPkHex + "\"");
                    }
                }
            }

            for (int i = 0; i < sec.size(); i++) {
                if (!firstLine) out.append('\n');
                out.append(sec.get(i));
                firstLine = false;
            }
        }
        return out.toString();
    }

    private static String parseTomlStringValue(String trimmedLine, String key) {
        if (!trimmedLine.startsWith(key)) return null;
        int eq = trimmedLine.indexOf('=');
        if (eq < 0) return null;
        if (!trimmedLine.substring(0, eq).trim().equals(key)) return null;
        String rhs = trimmedLine.substring(eq + 1).trim();
        if (rhs.length() >= 2 && rhs.charAt(0) == '"' && rhs.charAt(rhs.length() - 1) == '"') {
            return rhs.substring(1, rhs.length() - 1);
        }
        return null;
    }

    // ------------------------------------------------------------ 辅助工具

    private void ensureExecutable() throws AvbBackendException {
        if (!binary.isFile()) {
            throw new AvbBackendException("找不到内置 avbroot 二进制: " + binary.getAbsolutePath());
        }
        if (!binary.canExecute()) {
            binary.setExecutable(true, false);
        }
        if (!binary.canExecute()) {
            throw new AvbBackendException("内置 avbroot 二进制不可执行: " + binary.getAbsolutePath());
        }
    }

    private static void padFileToExactSize(File f, long exactSize) throws AvbBackendException {
        if (exactSize <= 0) return;
        long len = f.length();
        if (len == exactSize) return;
        if (len > exactSize) {
            throw new AvbBackendException("重签输出大小超出分区大小: " + f.getName()
                    + " (" + len + " > " + exactSize + ")");
        }
        try {
            RandomAccessFile raf = new RandomAccessFile(f, "rw");
            try {
                raf.setLength(exactSize);
                raf.getFD().sync();
            } finally {
                raf.close();
            }
        } catch (Exception e) {
            throw new AvbBackendException("填充镜像至分区大小失败(" + f.getName() + "): " + e, e);
        }
    }

    private File createTempFile(String prefix, String suffix) throws AvbBackendException {
        try {
            if (workTmpDir != null && !workTmpDir.exists()) {
                workTmpDir.mkdirs();
            }
            return File.createTempFile(prefix, suffix, workTmpDir);
        } catch (Exception e) {
            throw new AvbBackendException("创建临时文件失败: " + e, e);
        }
    }

    private static void safeDelete(File f) {
        if (f != null && f.exists()) {
            f.delete();
        }
    }

    private static String toHex(byte[] b) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            int v = b[i] & 0xff;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0f];
        }
        return new String(out);
    }

    private static final class ExecResult {
        final int code;
        final String out;
        final String err;

        ExecResult(int code, String out, String err) {
            this.code = code;
            this.out = out;
            this.err = err;
        }

        String combined() {
            String s = (out + "\n" + err).trim();
            return s.isEmpty() ? ("exit=" + code) : s;
        }
    }

    private ExecResult run(String... args) throws AvbBackendException {
        return runInDir(null, args);
    }

    private ExecResult runInDir(File workDir, String... args) throws AvbBackendException {
        List<String> argv = new ArrayList<String>(args.length + 1);
        argv.add(binary.getAbsolutePath());
        for (int i = 0; i < args.length; i++) {
            argv.add(args[i]);
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(argv);
            if (workDir != null) pb.directory(workDir);
            pb.environment().put("NO_COLOR", "1");
            Process p = pb.start();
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

            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            drain(p.getInputStream(), outBuf);
            errThread.join(5000);
            int code = p.waitFor();
            return new ExecResult(
                    code,
                    new String(outBuf.toByteArray(), StandardCharsets.UTF_8),
                    new String(errBuf.toByteArray(), StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new AvbBackendException("执行 avbroot 失败("
                    + String.format(Locale.US, "%s", argv.get(0)) + "): " + e, e);
        }
    }

    private static void drain(InputStream in, ByteArrayOutputStream out) throws Exception {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
    }
}
