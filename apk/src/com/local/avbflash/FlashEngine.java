package com.local.avbflash;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AVB 一键 Root 核心业务引擎（纯 Java，无 Android UI 依赖，可完整离线单测）。
 *
 * 关键安全保证：
 *  1) 无默认槽位：每次签名/备份/刷写均实时读取设备机型、构建版本与槽位，并与私有状态比对。
 *  2) 私有状态隔离：步骤标记、签名清单、私有镜像副本、刷写进度日志均存于应用私有目录。
 *  3) 信任基准一致：③ 生成私有清单（含 8 分区 SHA-256、槽位、公钥指纹）并暂存私有副本；
 *     ⑤ 刷前校验全部私有副本，直接从私有副本刷写，并将回读 SHA-256 与同一份私有清单比对。
 *  4) 写入顺序与中断保护：先写 7 个槽位分区，最后写两槽共用的 devinfo；首次实际写入后持久化
 *     每分区进度，遇到停止/失败明确报告状态并在恢复确认整套一致前禁用重启。
 *  5) 密钥严格校验：仅允许在 ③ 显式生成密钥；④/⑤ 私钥缺失或与清单/镜像公钥不符时立即中止。
 *  6) 清单/说明写校验：直接写目标路径、检查返回值并读回核验内容。
 */
public final class FlashEngine {

    public static final String DEFAULT_SHARED_BASE = "/sdcard/AVBRoot";
    public static final String DEFAULT_DOWNLOAD_DIR = "/sdcard/Download";

    public interface UiCallbacks {
        void log(String line);

        boolean confirmCountdown(String title, String message, String okLabel) throws Exception;

        void showInfo(String title, String message);

        boolean confirmReboot(String title, String message) throws Exception;
    }

    public static final class UiState {
        public final boolean[] done = new boolean[5];
        public final boolean[] enabled = new boolean[6];
        public boolean flashIncomplete = false;
        public String flashSummary = "";
        public boolean operationRunning = false;
        public String activeOperation = "";
        public WorkflowState.DeviceIdentity liveIdentity;
        public String envWarning = "";
    }

    private static final class ActiveRun {
        final FlashEngine owner;
        final String operationName;
        volatile FileChannel lockChannel;
        volatile FileLock fileLock;

        ActiveRun(FlashEngine owner, String operationName) {
            this.owner = owner;
            this.operationName = operationName;
        }
    }

    /** 跨 Activity / 跨 FlashEngine 实例的操作互斥表（按私有目录规范路径唯一） */
    private static final ConcurrentHashMap<String, ActiveRun> ACTIVE_RUNS =
            new ConcurrentHashMap<String, ActiveRun>();

    private final DeviceOps ops;
    private final WorkflowState.PrivateStore store;
    private final String privateRootKey;
    private final File cacheDir;
    private final UiCallbacks ui;

    private final String sharedBase;
    private final String keysDir;
    private final String workDir;
    private final String signedDir;
    private final String rawFile;
    private final String patchFile;
    private final String backupSignedPrefix;
    private final String downloadDir;

    private volatile boolean abort = false;
    private volatile boolean inActiveFlashWrite = false;

    public FlashEngine(DeviceOps ops, File privateRoot, File cacheDir, UiCallbacks ui) {
        this(ops, privateRoot, cacheDir, DEFAULT_SHARED_BASE, DEFAULT_DOWNLOAD_DIR, ui);
    }

    public FlashEngine(DeviceOps ops, File privateRoot, File cacheDir,
                       String sharedBase, String downloadDir, UiCallbacks ui) {
        this.ops = ops;
        this.store = new WorkflowState.PrivateStore(privateRoot);
        this.privateRootKey = canonicalKey(privateRoot);
        this.cacheDir = cacheDir;
        this.ui = ui;
        this.sharedBase = sharedBase;
        this.keysDir = sharedBase + "/keys";
        this.workDir = sharedBase + "/work";
        this.signedDir = sharedBase + "/signed";
        this.rawFile = this.workDir + "/init_boot_raw.img";
        this.patchFile = this.workDir + "/init_boot_patched.img";
        this.backupSignedPrefix = sharedBase + "/signed_backup_";
        this.downloadDir = downloadDir;
    }

    public String sharedBase() {
        return sharedBase;
    }

    public String keysDir() {
        return keysDir;
    }

    public String signedDir() {
        return signedDir;
    }

    public String rawFile() {
        return rawFile;
    }

    public String patchFile() {
        return patchFile;
    }

    public WorkflowState.PrivateStore privateStore() {
        return store;
    }

    public void clearAbort() {
        this.abort = false;
    }

    public void requestStop() {
        this.abort = true;
        ActiveRun active = ACTIVE_RUNS.get(privateRootKey);
        if (active != null && active.owner != this) {
            active.owner.abort = true;
        }
        boolean writing = inActiveFlashWrite || (active != null && active.owner.inActiveFlashWrite);
        if (writing) {
            ui.log("⚠ 已请求停止：当前分区写完后会立即中止。中断后请勿重启，必须重跑 ⑤ 恢复整套一致！");
        } else {
            ui.log("已请求停止（当前步骤安全点中断）");
        }
    }

    public boolean isInActiveFlashWrite() {
        ActiveRun active = ACTIVE_RUNS.get(privateRootKey);
        return inActiveFlashWrite || (active != null && active.owner.inActiveFlashWrite);
    }

    public boolean isOperationRunning() {
        return ACTIVE_RUNS.containsKey(privateRootKey);
    }

    public String activeOperationName() {
        ActiveRun active = ACTIVE_RUNS.get(privateRootKey);
        return active == null ? "" : active.operationName;
    }

    private ActiveRun tryAcquireOperation(String opName) {
        ActiveRun candidate = new ActiveRun(this, opName);
        ActiveRun existing = ACTIVE_RUNS.putIfAbsent(privateRootKey, candidate);
        if (existing != null) {
            ui.log("✗ 已有正在进行的任务（" + existing.operationName
                    + "），拒绝并发启动「" + opName + "」");
            return null;
        }
        try {
            store.ensureDirs();
            File lockFile = store.operationLockFile();
            RandomAccessFile raf = new RandomAccessFile(lockFile, "rw");
            FileChannel ch = raf.getChannel();
            FileLock fl;
            try {
                fl = ch.tryLock();
            } catch (OverlappingFileLockException e) {
                fl = null;
            }
            if (fl == null) {
                try {
                    ch.close();
                } catch (Exception ignored) {
                }
                ACTIVE_RUNS.remove(privateRootKey, candidate);
                ui.log("✗ 已有其他实例持有操作锁，拒绝并发启动「" + opName + "」");
                return null;
            }
            candidate.lockChannel = ch;
            candidate.fileLock = fl;
            return candidate;
        } catch (Exception e) {
            ACTIVE_RUNS.remove(privateRootKey, candidate);
            ui.log("✗ 获取操作互斥锁失败: " + e);
            return null;
        }
    }

    private void releaseOperation(ActiveRun run) {
        if (run == null) return;
        try {
            if (run.fileLock != null) {
                try {
                    run.fileLock.release();
                } catch (Exception ignored) {
                }
            }
            if (run.lockChannel != null) {
                try {
                    run.lockChannel.close();
                } catch (Exception ignored) {
                }
            }
        } finally {
            ACTIVE_RUNS.remove(privateRootKey, run);
        }
    }

    private boolean rejectIfFlashIncomplete(String stepLabel) {
        WorkflowState.FlashJournal j = store.readFlashJournal();
        if (j != null && j.isIncomplete()) {
            ui.log("✗ 存在未完成的刷写事务，已禁止执行「" + stepLabel + "」，以保护恢复清单与私有镜像！");
            ui.log(j.summaryText());
            ui.log("  请直接执行「⑤ 刷入」完成续刷并确认 8 个分区全部一致。");
            return true;
        }
        return false;
    }

    private static String canonicalKey(File dir) {
        try {
            return dir.getCanonicalPath();
        } catch (Exception e) {
            return dir.getAbsolutePath();
        }
    }

    // ------------------------------------------------------------ 分区寻址（无默认槽位）

    public static String resolveDeviceNode(String base, String slot) {
        DeviceOps.requireValidSlot(slot);
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            if (WorkflowState.PART[i].equals(base)) {
                String path = "/dev/block/by-name/"
                        + (WorkflowState.PART_SLOT[i] ? base + slot : base);
                return DeviceOps.requireValidBlockDevice(path);
            }
        }
        throw new IllegalArgumentException("未知分区: " + base);
    }

    // ------------------------------------------------------------ 状态计算（仅读私有状态）

    public UiState computeUiState() {
        UiState st = new UiState();
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        st.liveIdentity = live;
        String envErr = live.validateSupported();
        if (envErr != null) {
            st.envWarning = envErr;
        }

        Map<String, String> s1 = store.readMarker("s1_ok");
        WorkflowState.DeviceIdentity s1Id = WorkflowState.DeviceIdentity.readFrom(s1);
        if (s1 != null && s1Id != null && envErr == null && live.diffAgainst(s1Id) == null) {
            String expectedSha = s1.get("raw_sha256");
            if (expectedSha != null && !expectedSha.isEmpty()
                    && expectedSha.equals(ops.sha256File(rawFile))) {
                st.done[0] = true;
            }
        } else if (s1 != null && s1Id != null && envErr == null) {
            st.envWarning = "环境已变化：" + live.diffAgainst(s1Id);
        }

        Map<String, String> s2 = store.readMarker("s2_ok");
        if (st.done[0] && s2 != null) {
            String expectedPatchSha = s2.get("patch_sha256");
            String expectedRawSha = s2.get("raw_sha256");
            File privPatch = store.privatePatchedInitBootFile();
            if (expectedPatchSha != null && expectedRawSha != null
                    && expectedRawSha.equals(s1.get("raw_sha256"))
                    && expectedPatchSha.equals(WorkflowState.sha256Local(privPatch))) {
                st.done[1] = true;
            }
        }

        WorkflowState.SignedManifest manifest = store.readSignedManifest();
        Map<String, String> s3 = store.readMarker("s3_ok");
        if (st.done[1] && s3 != null && manifest != null
                && live.diffAgainst(manifest.identity) == null
                && manifest.keyFpSha256.equals(s3.get("fp_sha256"))) {
            boolean allStaged = true;
            for (int i = 0; i < WorkflowState.PART.length; i++) {
                String p = WorkflowState.PART[i];
                WorkflowState.PartEntry e = manifest.parts.get(p);
                File f = store.stagedImageFile(p);
                if (e == null || !f.isFile() || f.length() != e.size) {
                    allStaged = false;
                    break;
                }
            }
            st.done[2] = allStaged;
        }

        Map<String, String> s4 = store.readMarker("s4_ok");
        if (st.done[2] && s4 != null && manifest != null) {
            String dir = s4.get("dir");
            String fp = s4.get("key_fp_sha256");
            String slot = s4.get("slot");
            if (dir != null && !dir.isEmpty()
                    && manifest.keyFpSha256.equals(fp)
                    && manifest.identity.slot.equals(slot)
                    && isAllowedBackupDir(dir)
                    && ops.isDir(dir)) {
                st.done[3] = true;
            }
        }

        WorkflowState.FlashJournal journal = store.readFlashJournal();
        if (journal != null && journal.isIncomplete()) {
            st.flashIncomplete = true;
            st.flashSummary = journal.summaryText();
        }

        Map<String, String> s5 = store.readMarker("s5_ok");
        if (!st.flashIncomplete && st.done[3] && s5 != null && manifest != null
                && journal != null && journal.isCompleteAndVerified()
                && journal.matchesManifest(manifest)
                && manifest.identity.slot.equals(s5.get("slot"))
                && manifest.keyFpSha256.equals(s5.get("key_fp_sha256"))) {
            st.done[4] = true;
        }

        ActiveRun active = ACTIVE_RUNS.get(privateRootKey);
        if (active != null) {
            st.operationRunning = true;
            st.activeOperation = active.operationName;
        }

        if (st.operationRunning) {
            for (int i = 0; i < 6; i++) st.enabled[i] = false;
        } else if (st.flashIncomplete) {
            // 存在未完成刷写时，严格拦截 ①~④ 与 ⑥，保留原清单与私有镜像，仅允许 ⑤ 恢复续刷
            st.enabled[0] = false;
            st.enabled[1] = false;
            st.enabled[2] = false;
            st.enabled[3] = false;
            st.enabled[4] = (manifest != null);
            st.enabled[5] = false;
        } else {
            st.enabled[0] = true;
            st.enabled[1] = st.done[0];
            st.enabled[2] = st.done[1];
            st.enabled[3] = st.done[2];
            st.enabled[4] = st.done[3];
            st.enabled[5] = st.done[4];
        }
        return st;
    }

    public boolean canReboot() {
        UiState st = computeUiState();
        return st.done[4] && !st.flashIncomplete && !st.operationRunning;
    }

    // ------------------------------------------------------------ ① 备份原厂镜像

    public boolean runStepBackup() throws Exception {
        ActiveRun run = tryAcquireOperation("① 备份原厂镜像");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("① 备份原厂镜像")) return false;
            return runStepBackupLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepBackupLocked() throws Exception {
        clearAbort();
        if (!ui.confirmCountdown("① 备份原厂镜像 · 这一步会做什么", buildBackupText(), "开始备份")) {
            ui.log("已取消，未做任何改动");
            return false;
        }

        WorkflowState.DeviceIdentity live = checkEnvironment();
        if (live == null) return false;

        store.ensureDirs();
        store.clearMarkersFrom(1);

        ui.log("========== ① 备份原厂镜像 ==========");
        String dir = sharedBase + "/backup_"
                + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        if (!ops.mkdirs(dir)) {
            ui.log("✗ 无法创建备份目录: " + dir);
            return false;
        }
        ui.log("备份目录: " + dir);

        StringBuilder manifest = new StringBuilder();
        manifest.append("# 原厂镜像备份\n");
        manifest.append("# 时间: ").append(now()).append('\n');
        manifest.append("# 设备: ").append(live.summary()).append('\n');
        manifest.append("# 指纹: ").append(live.fingerprint).append('\n');
        manifest.append("# <partition> <file> <size> <md5> <sha256>\n");

        for (int i = 0; i < WorkflowState.PART.length; i++) {
            if (abort) {
                ui.log("✗ 已停止");
                return false;
            }
            String p = WorkflowState.PART[i];
            String dev = resolveDeviceNode(p, live.slot);
            String dst = dir + "/" + p + ".img";
            long size = ops.deviceSize(dev);
            String tag = i == 0 ? "devinfo" : "链式分区";
            ui.log("  备份 " + p + " [" + tag + "] (" + (size / 1048576) + " MB) ← " + dev);
            DeviceOps.OpResult dr = ops.dumpDeviceToFile(dev, dst);
            if (!dr.ok) {
                ui.log("✗ 备份失败: " + p + " " + dr.message);
                return false;
            }
            long gotSize = ops.fileSize(dst);
            if (gotSize != size) {
                ui.log("✗ 备份大小不符: " + p + " (" + gotSize + " != " + size + ")");
                return false;
            }
            String md5 = ops.md5File(dst);
            String sha = ops.sha256File(dst);
            if (md5.isEmpty() || sha.isEmpty()) {
                ui.log("✗ 备份校验失败: " + p);
                return false;
            }
            manifest.append(p).append(' ').append(p).append(".img ")
                    .append(size).append(' ').append(md5).append(' ').append(sha).append('\n');
            ui.log("  ✓ " + p + "  sha256=" + sha.substring(0, 16) + "…");
        }

        String manifestPath = dir + "/manifest.txt";
        if (!writeSharedTextVerified(manifestPath, manifest.toString())) {
            ui.log("✗ 写入或回读校验原厂 manifest.txt 失败: " + manifestPath);
            return false;
        }
        ui.log("✓ 备份完成：" + dir + "（含已校验 manifest.txt）");
        ui.log("⚠ 这个目录要复制到手机之外（清 data 会删掉它）");

        if (!exportInitBootRaw(live)) return false;

        String rawSha = ops.sha256File(rawFile);
        long rawSize = ops.fileSize(rawFile);
        if (rawSha.isEmpty() || rawSize <= 0) {
            ui.log("✗ init_boot_raw 校验失败");
            return false;
        }

        Map<String, String> m = new LinkedHashMap<String, String>();
        live.writeTo(m);
        m.put("raw_sha256", rawSha);
        m.put("raw_size", Long.toString(rawSize));
        m.put("backup_dir", dir);
        m.put("time", now());
        store.writeMarker("s1_ok", m);

        ui.log("");
        ui.log("✓ ① 完成 —— 可以点「② 检查修补后的 init_boot」");
        return true;
    }

    private WorkflowState.DeviceIdentity checkEnvironment() {
        ui.log("========== 检查环境 ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root。请先取得临时 root（KernelSU 等）");
            return null;
        }
        ui.log("root: uid=0");

        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        ui.log("设备: " + live.summary());
        ui.log("构建指纹: " + live.fingerprint);
        ui.log("当前 verified boot: " + ops.getProp("ro.boot.verifiedbootstate")
                + " / " + ops.getProp("ro.boot.vbmeta.device_state"));

        String err = live.validateSupported();
        if (err != null) {
            ui.log("✗ 环境校验未通过: " + err);
            return null;
        }

        String kval = ops.kernelRelease();
        if (kval.startsWith("5.15")) {
            ui.log("内核: " + kval + "   → 修补时 KMI 选 android13-5.15");
        } else {
            ui.log("内核: " + kval + "   ⚠ 不是 5.15.x，请核对 KMI 选择");
        }

        boolean ok = true;
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            String p = WorkflowState.PART[i];
            String dev = resolveDeviceNode(p, live.slot);
            long size = ops.deviceSize(dev);
            if (size <= 0) {
                ui.log("✗ 分区不存在: " + dev);
                ok = false;
                continue;
            }
            ui.log(String.format(Locale.US, "  %-14s %,12d B  (%s)", p, size, dev));
        }
        if (!ok) return null;

        if (!ops.mkdirs(sharedBase) || !ops.mkdirs(keysDir)
                || !ops.mkdirs(workDir) || !ops.mkdirs(signedDir)) {
            ui.log("✗ 无法创建工作目录: " + sharedBase);
            return null;
        }
        ui.log("✓ 检查完成");
        return live;
    }

    private boolean exportInitBootRaw(WorkflowState.DeviceIdentity live) {
        ui.log("========== 导出 init_boot_raw ==========");
        String dev = resolveDeviceNode("init_boot", live.slot);
        long size = ops.deviceSize(dev);
        if (size < 4096) {
            ui.log("✗ init_boot 分区大小异常: " + size);
            return false;
        }
        byte[] last = ops.readBlocks(dev, (size - 4096) / 4096, 1);
        if (last == null || last.length < 4096) {
            ui.log("✗ 读取 footer 失败");
            return false;
        }
        long[] f = Avb.footer(last);
        if (f == null) {
            ui.log("✗ init_boot 上没有 AVB footer");
            return false;
        }
        long contentSize = f[2];
        if (contentSize <= 0 || contentSize >= size) {
            ui.log("✗ init_boot 内容大小异常: " + contentSize);
            return false;
        }
        long blocks = (contentSize + 4095L) / 4096L;
        DeviceOps.OpResult r = ops.dumpDevicePrefixToFile(dev, rawFile, blocks, contentSize);
        if (!r.ok) {
            ui.log("✗ 导出失败: " + r.message);
            return false;
        }
        long got = ops.fileSize(rawFile);
        if (got != contentSize) {
            ui.log("✗ 导出大小不符: " + got + " != " + contentSize);
            return false;
        }
        ui.log("✓ 已导出 " + rawFile + "  (" + contentSize + " B)");
        ui.log("");
        ui.log("【下一步 · 需要你手动做一次】");
        ui.log("1. 打开 KernelSU / KernelSU-Next 管理器");
        ui.log("2. 点「安装」→「选择文件」→ 选 " + rawFile);
        ui.log("3. 如果让你选 KMI / 内核版本，必须选：android13-5.15");
        ui.log("4. 生成补丁后，把它放到：" + patchFile);
        ui.log("5. 回来点「② 检查修补后的 init_boot」");
        return true;
    }

    // ------------------------------------------------------------ ② 检查补丁

    public boolean runStepCheckPatch() throws Exception {
        ActiveRun run = tryAcquireOperation("② 检查修补后的 init_boot");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("② 检查修补后的 init_boot")) return false;
            return runStepCheckPatchLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepCheckPatchLocked() throws Exception {
        clearAbort();
        WorkflowState.DeviceIdentity live = verifyLiveMatchesStep1();
        if (live == null) return false;
        Map<String, String> s1 = store.readMarker("s1_ok");

        store.clearMarkersFrom(2);
        if (!findAndStagePatch(s1)) return false;

        File privPatch = store.privatePatchedInitBootFile();
        Map<String, String> m = new LinkedHashMap<String, String>();
        live.writeTo(m);
        m.put("patch_sha256", WorkflowState.sha256Local(privPatch));
        m.put("patch_size", Long.toString(privPatch.length()));
        m.put("raw_sha256", s1.get("raw_sha256"));
        m.put("time", now());
        store.writeMarker("s2_ok", m);

        ui.log("");
        ui.log("✓ ② 完成 —— 可以点「③ 生成签名文件」");
        return true;
    }

    private boolean findAndStagePatch(Map<String, String> s1) throws Exception {
        ui.log("========== ② 检查修补后的 init_boot ==========");
        ui.log("指定位置: " + patchFile);

        long rawLen = ops.fileSize(rawFile);
        if (rawLen <= 0) {
            ui.log("✗ 找不到 " + rawFile + "，请先执行「① 备份原厂镜像」");
            return false;
        }
        String rawSha = ops.sha256File(rawFile);
        if (rawSha.isEmpty() || !rawSha.equals(s1.get("raw_sha256"))) {
            ui.log("✗ init_boot_raw.img 与 ① 备份记录的 SHA-256 不一致，请重跑 ①");
            return false;
        }

        long len = ops.fileSize(patchFile);
        if (len <= 0) {
            long rawTime = ops.fileTime(rawFile);
            List<String> names = ops.listDownloadFiles();
            String pick = null;
            for (int i = 0; i < names.size(); i++) {
                String n = names.get(i);
                if (!DeviceOps.isSafeDownloadFilename(n)) {
                    ui.log("  跳过不安全文件名: " + n);
                    continue;
                }
                String low = n.toLowerCase(Locale.US);
                if (!low.endsWith(".img") || !low.contains("patched")) continue;
                String candidate = downloadDir + "/" + n;
                long t = ops.fileTime(candidate);
                if (t > 0 && t < rawTime) {
                    ui.log("  跳过（比 raw 旧，可能是上次的）: " + n);
                    continue;
                }
                pick = n;
                break;
            }
            if (pick == null) {
                ui.log("✗ 指定位置和「下载」目录里都没有可用的补丁文件");
                ui.log("  请将修补后的 img 放到：" + patchFile);
                return false;
            }
            String from = downloadDir + "/" + pick;
            ui.log("在「下载」找到: " + pick);
            DeviceOps.OpResult cr = ops.copySharedFile(from, patchFile);
            if (!cr.ok) {
                ui.log("✗ 复制到指定位置失败: " + cr.message);
                return false;
            }
            long copied = ops.fileSize(patchFile);
            if (copied <= 0) {
                ui.log("✗ 复制后文件为空");
                return false;
            }
            ui.log("✓ 已复制到指定位置: " + patchFile + "  (" + copied + " B)");
            len = copied;
        } else {
            ui.log("✓ 使用指定位置的文件: " + patchFile + "  (" + len + " B)");
        }

        // 先复制到应用私有工作目录，再全部基于私有副本校验与签名（防止共享目录 TOCTOU）
        store.ensureDirs();
        File privPatch = store.privatePatchedInitBootFile();
        DeviceOps.OpResult copyRes = ops.copySharedToPrivate(patchFile, privPatch);
        if (!copyRes.ok || !privPatch.isFile()) {
            ui.log("✗ 复制补丁到私有目录失败: " + copyRes.message);
            return false;
        }
        len = privPatch.length();

        ui.log("— 校验 —");
        if (len < 1048576L) {
            ui.log("✗ 文件太小（" + len + " B），不像是 init_boot 补丁");
            return false;
        }
        ui.log("✓ 大小合理: " + len + " B（原始 raw " + rawLen + " B）");
        if (len <= rawLen) {
            ui.log("✗ 补丁不比原始 raw 大，说明很可能没打上补丁");
            return false;
        }
        ui.log("✓ 体积已增加 " + (len - rawLen) + " B（符合注入内核模块的特征）");

        String patchSha = WorkflowState.sha256Local(privPatch);
        if (patchSha.isEmpty() || patchSha.equals(rawSha)) {
            ui.log("✗ 补丁与原始 raw 完全相同，说明没有打补丁");
            return false;
        }
        ui.log("✓ 内容与原始 raw 不同");

        byte[] head = readFilePrefix(privPatch, 8);
        if (head == null || head.length < 8) {
            ui.log("✗ 读取补丁头失败");
            return false;
        }
        String magic = new String(head, 0, 8, StandardCharsets.US_ASCII);
        if (!"ANDROID!".equals(magic)) {
            ui.log("✗ 不是 Android boot 镜像（magic=" + magic + "）");
            return false;
        }
        ui.log("✓ Boot 镜像头正常（ANDROID!）");
        return true;
    }

    // ------------------------------------------------------------ ③ 生成签名文件

    public boolean runStepSign() throws Exception {
        ActiveRun run = tryAcquireOperation("③ 生成签名文件");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("③ 生成签名文件")) return false;
            return runStepSignLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepSignLocked() throws Exception {
        clearAbort();
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }
        WorkflowState.DeviceIdentity live = verifyLiveMatchesStep1();
        if (live == null) return false;
        Map<String, String> s1 = store.readMarker("s1_ok");

        if (!findAndStagePatch(s1)) return false;

        AvbKey key = loadOrGenerateKeyForSign();
        if (key == null) return false;

        byte[] pkmd = key.pkmd();
        String keyFpSha256 = WorkflowState.sha256Hex(pkmd);
        String keyFpShort = keyFpSha256.substring(0, 12);

        store.ensureDirs();
        store.clearMarkersFrom(3);

        ui.log("========== ③ 生成签名文件 (slot=" + live.slot + ") ==========");
        if (!ops.mkdirs(signedDir)) {
            ui.log("✗ 无法创建签名输出目录: " + signedDir);
            return false;
        }

        // 统计总大小并校验剩余空间（私有副本 + 共享副本）
        long totalBytes = 0;
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            long sz = ops.deviceSize(resolveDeviceNode(WorkflowState.PART[i], live.slot));
            if (sz <= 0) {
                ui.log("✗ 无法读取分区大小: " + WorkflowState.PART[i]);
                return false;
            }
            totalBytes += sz;
        }
        long freeKb = ops.freeSpaceKb(sharedBase);
        if (freeKb > 0) {
            long freeMb = freeKb / 1024L;
            long needMb = (totalBytes * 2L) / 1048576L + 64L;
            ui.log("剩余空间约 " + freeMb + " MB，签名暂存约需 " + needMb + " MB");
            if (freeMb < needMb) {
                ui.log("✗ 空间不足，请清理后重试");
                return false;
            }
        }

        // 1) vbmeta & vbmeta_system（整块读入重签）
        String[] smallVb = {"vbmeta", "vbmeta_system"};
        for (int i = 0; i < smallVb.length; i++) {
            if (abort) {
                ui.log("✗ 已停止");
                return false;
            }
            String n = smallVb[i];
            String dev = resolveDeviceNode(n, live.slot);
            long size = ops.deviceSize(dev);
            if (size <= 0 || (size % 4096L) != 0) {
                ui.log("✗ 分区大小异常: " + n + " (" + size + ")");
                return false;
            }
            byte[] img = ops.readBlocks(dev, 0, (int) (size / 4096L));
            if (img == null || img.length < size) {
                ui.log("✗ 读取失败: " + n);
                return false;
            }
            img = Arrays.copyOf(img, (int) size);
            byte[] out = Avb.resign(img, key, null, n);
            Avb.verify(out, pkmd, n);
            WorkflowState.writeBytesAtomic(store.stagedImageFile(n), out);
            ui.log("✓ " + n + " 已重签（" + out.length + " B）");
        }

        // 2) boot / vendor_boot / dtbo / recovery（导出到私有副本，原地改写 vbmeta 块）
        String[] big = {"boot", "vendor_boot", "dtbo", "recovery"};
        for (int i = 0; i < big.length; i++) {
            if (abort) {
                ui.log("✗ 已停止");
                return false;
            }
            String n = big[i];
            String dev = resolveDeviceNode(n, live.slot);
            long size = ops.deviceSize(dev);
            File staged = store.stagedImageFile(n);
            ui.log("  处理 " + n + " (" + (size / 1048576) + " MB) ← " + dev);
            // 由应用进程先创建文件，确保 root dd 写入后仍归属应用 UID 可读写
            new FileOutputStream(staged).close();
            DeviceOps.OpResult dr = ops.dumpDeviceToFile(dev, staged.getAbsolutePath());
            if (!dr.ok || staged.length() != size) {
                ui.log("✗ 复制失败: " + n + " " + dr.message);
                return false;
            }
            byte[] last = readSlice(staged, size - 4096L, 4096);
            long[] f = Avb.footer(last);
            if (f == null) {
                ui.log("✗ " + n + " 没有 footer");
                return false;
            }
            long voff = f[0], vsize = f[1];
            if (voff <= 0 || vsize <= 0 || voff + vsize > size - Avb.FOOTER_SIZE) {
                ui.log("✗ " + n + " footer 偏移异常");
                return false;
            }
            byte[] blob = readSlice(staged, voff, (int) vsize);
            byte[] newBlob = Avb.resignBlob(blob, key);
            Avb.verifyBlobSignature(newBlob, pkmd);
            writeSlice(staged, voff, newBlob);
            ui.log("✓ " + n + " 已重签（vbmeta@0x" + Long.toHexString(voff) + "）");
        }

        // 3) init_boot（使用私有目录中的修补镜像重签）
        {
            if (abort) {
                ui.log("✗ 已停止");
                return false;
            }
            String dev = resolveDeviceNode("init_boot", live.slot);
            long size = ops.deviceSize(dev);
            byte[] last = ops.readBlocks(dev, (size - 4096L) / 4096L, 1);
            if (last == null || last.length < 4096) {
                ui.log("✗ 读取 init_boot footer 失败");
                return false;
            }
            long[] f = Avb.footer(last);
            if (f == null) {
                ui.log("✗ init_boot 没有 footer");
                return false;
            }
            long voff = f[0], vsize = f[1], contentSize = f[2];
            if (voff <= 0 || (voff % 4096L) != 0 || vsize <= 0 || contentSize <= 0
                    || voff + vsize > size - Avb.FOOTER_SIZE) {
                ui.log("✗ init_boot footer 参数异常");
                return false;
            }
            int vBlocks = (int) ((vsize + 4095L) / 4096L);
            byte[] blk = ops.readBlocks(dev, voff / 4096L, vBlocks);
            if (blk == null || blk.length < vsize) {
                ui.log("✗ 读取 init_boot vbmeta 失败");
                return false;
            }
            byte[] blob = Arrays.copyOf(blk, (int) vsize);
            byte[] oldContent = ops.readBlocks(dev, 0, (int) ((contentSize + 4095L) / 4096L));
            if (oldContent == null || oldContent.length < contentSize) {
                ui.log("✗ 读取 init_boot 内容失败");
                return false;
            }
            oldContent = Arrays.copyOf(oldContent, (int) contentSize);

            byte[] stock = new byte[(int) size];
            System.arraycopy(oldContent, 0, stock, 0, oldContent.length);
            System.arraycopy(blob, 0, stock, (int) voff, blob.length);
            int fo = stock.length - 64;
            stock[fo] = 'A';
            stock[fo + 1] = 'V';
            stock[fo + 2] = 'B';
            stock[fo + 3] = 'f';
            Avb.writeU32(stock, fo + 4, 1);
            Avb.writeU32(stock, fo + 8, 0);
            Avb.writeU64(stock, fo + 12, contentSize);
            Avb.writeU64(stock, fo + 20, voff);
            Avb.writeU64(stock, fo + 28, vsize);

            byte[] patched = WorkflowState.readBytes(store.privatePatchedInitBootFile());
            if (patched == null || patched.length == 0) {
                ui.log("✗ 读不到私有补丁文件，请重新执行 ②");
                return false;
            }
            ui.log("  补丁 raw " + patched.length + " B → 重签…");
            byte[] out = Avb.resign(stock, key, patched, "init_boot");
            Avb.verify(out, pkmd, "init_boot");
            WorkflowState.writeBytesAtomic(store.stagedImageFile("init_boot"), out);
            ui.log("✓ init_boot 已重签（新内容 " + patched.length + " B）");
        }

        // 4) devinfo
        {
            if (abort) {
                ui.log("✗ 已停止");
                return false;
            }
            String devNode = resolveDeviceNode("devinfo", live.slot);
            long devinfoSize = ops.deviceSize(devNode);
            if (devinfoSize < 4096 || devinfoSize > 65536 || (devinfoSize % 4096L) != 0) {
                ui.log("✗ devinfo 分区大小异常: " + devinfoSize);
                return false;
            }
            byte[] dev = ops.readBlocks(devNode, 0, (int) (devinfoSize / 4096L));
            if (dev == null || dev.length < devinfoSize) {
                ui.log("✗ 读不到 devinfo");
                return false;
            }
            dev = Arrays.copyOf(dev, (int) devinfoSize);
            dev[0x0D] = 0;
            dev[0x0E] = 0;
            Avb.writeU32(dev, 0x94, pkmd.length);
            System.arraycopy(pkmd, 0, dev, 0x98, pkmd.length);
            WorkflowState.writeBytesAtomic(store.stagedImageFile("devinfo"), dev);
            ui.log("✓ devinfo 已写入公钥（is_unlocked=0）");
        }

        // 5) 对全部 8 个私有副本做终验、计算 SHA-256/MD5、生成私有清单并同步输出到共享 signed/
        Map<String, WorkflowState.PartEntry> entries =
                new LinkedHashMap<String, WorkflowState.PartEntry>();
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            String p = WorkflowState.PART[i];
            File staged = store.stagedImageFile(p);
            long expectedSize = ops.deviceSize(resolveDeviceNode(p, live.slot));
            if (!staged.isFile() || staged.length() != expectedSize) {
                ui.log("✗ 私有镜像大小不符: " + p);
                return false;
            }
            String keyErr = verifyStagedImageMatchesKey(p, staged, pkmd);
            if (keyErr != null) {
                ui.log("✗ 私有镜像密钥自检失败(" + p + "): " + keyErr);
                return false;
            }
            String sha = WorkflowState.sha256Local(staged);
            String md5 = WorkflowState.md5Local(staged);
            if (sha.isEmpty() || md5.isEmpty()) {
                ui.log("✗ 计算私有镜像摘要失败: " + p);
                return false;
            }
            entries.put(p, new WorkflowState.PartEntry(p, staged.length(), sha, md5));

            // 同步导出到 /sdcard/AVBRoot/signed/<p>.img 便于用户手动备份查看
            String sharedDst = signedDir + "/" + p + ".img";
            DeviceOps.OpResult cp = ops.copyPrivateToShared(staged, sharedDst);
            if (!cp.ok || ops.fileSize(sharedDst) != staged.length()) {
                ui.log("✗ 导出到共享 signed/ 失败: " + p + " " + cp.message);
                return false;
            }
            ui.log("  " + p + "  sha256=" + sha.substring(0, 16) + "…");
        }

        String ts = now();
        WorkflowState.SignedManifest manifest = new WorkflowState.SignedManifest(
                live, keyFpSha256, keyFpShort, ts, entries);
        store.writeSignedManifest(manifest);

        String sharedManifestPath = signedDir + "/manifest.txt";
        if (!writeSharedTextVerified(sharedManifestPath, manifest.formatHumanManifest())) {
            ui.log("✗ 写入或回读校验 signed/manifest.txt 失败");
            return false;
        }

        Map<String, String> m = new LinkedHashMap<String, String>();
        live.writeTo(m);
        m.put("fp_sha256", keyFpSha256);
        m.put("fp_short", keyFpShort);
        m.put("time", ts);
        store.writeMarker("s3_ok", m);

        remindBackupKeys(keyFpShort);
        ui.log("✓ 签名完成（私有校验清单已保存，共享输出：" + signedDir + "）");
        ui.log("✓ ③ 完成 —— 可以点「④ 全签名备份镜像」");
        return true;
    }

    /** 仅允许在 ③ 调用：存在有效 PEM 则复用，不存在则显式生成新密钥；PEM 损坏则中止 */
    private AvbKey loadOrGenerateKeyForSign() throws Exception {
        ui.log("========== 密钥（③ 签名阶段）==========");
        if (!ops.mkdirs(keysDir)) {
            ui.log("✗ 无法创建密钥目录: " + keysDir);
            return null;
        }
        String pemPath = keysDir + "/avb_private.pem";
        String pem = ops.readSharedText(pemPath);
        AvbKey key;
        if (pem != null && !pem.trim().isEmpty()) {
            if (!pem.contains("PRIVATE KEY")) {
                ui.log("✗ 已有私钥文件格式无效: " + pemPath + "，已中止（不会覆盖）");
                return null;
            }
            try {
                key = AvbKey.fromPkcs8(pemDecode(pem));
            } catch (Exception e) {
                ui.log("✗ 解析已有私钥失败: " + e + "，已中止（不会覆盖）");
                return null;
            }
            ui.log("✓ 读取到已有密钥: " + pemPath);
        } else {
            ui.log("未检测到已有私钥，显式生成 RSA-2048 密钥（几秒）…");
            key = AvbKey.generate();
            String pemText = toPem(key.pkcs8);
            if (!writeSharedTextVerified(pemPath, pemText)) {
                ui.log("✗ 保存新私钥失败: " + pemPath);
                return null;
            }
            ui.log("✓ 新密钥已保存并回读校验通过: " + pemPath);
        }

        byte[] pkmd = key.pkmd();
        String fpSha = WorkflowState.sha256Hex(pkmd);
        String fpShort = fpSha.substring(0, 12);
        if (!writeSharedBytesVerified(keysDir + "/avb_pkmd.bin", pkmd)) {
            ui.log("✗ 保存 avb_pkmd.bin 失败");
            return null;
        }
        if (!writeSharedTextVerified(keysDir + "/key_info.txt", buildKeyInfoText(fpShort, fpSha))) {
            ui.log("✗ 保存 key_info.txt 失败");
            return null;
        }
        ui.log("密钥指纹: " + fpShort + " (" + fpSha.substring(0, 24) + "…)");
        return key;
    }

    /**
     * 供 ④ 和 ⑤ 调用的严格密钥加载：绝不自动生成新密钥！
     * 必须存在有效 PEM，推导出的公钥必须与私有 SignedManifest（及 s3_ok）一致。
     */
    private AvbKey loadAndVerifyExistingKey(WorkflowState.SignedManifest manifest) throws Exception {
        ui.log("========== 核对已有私钥 ==========");
        String pemPath = keysDir + "/avb_private.pem";
        String pem = ops.readSharedText(pemPath);
        if (pem == null || !pem.contains("PRIVATE KEY")) {
            ui.log("✗ 缺少私钥文件: " + pemPath);
            ui.log("  为防止生成不配套的新密钥，④/⑤ 不允许自动生成密钥。");
            ui.log("  请放回原私钥，或重新执行「③ 生成签名文件」。");
            return null;
        }
        AvbKey key;
        try {
            key = AvbKey.fromPkcs8(pemDecode(pem));
        } catch (Exception e) {
            ui.log("✗ 私钥解析失败: " + e);
            return null;
        }
        byte[] pkmd = key.pkmd();
        String actualFp = WorkflowState.sha256Hex(pkmd);
        if (!actualFp.equals(manifest.keyFpSha256)) {
            ui.log("✗ 私钥与签名清单不配套！");
            ui.log("  当前私钥推导公钥 SHA-256: " + actualFp);
            ui.log("  签名清单记录公钥 SHA-256: " + manifest.keyFpSha256);
            return null;
        }
        Map<String, String> s3 = store.readMarker("s3_ok");
        if (s3 != null && s3.get("fp_sha256") != null
                && !actualFp.equals(s3.get("fp_sha256"))) {
            ui.log("✗ 私钥与步骤 ③ 记录的公钥指纹不一致！");
            return null;
        }
        ui.log("✓ 私钥推导公钥与签名清单一致（指纹 " + manifest.keyFpShort + "）");
        return key;
    }

    // ------------------------------------------------------------ ④ 全签名备份镜像

    public static final String BACKUP_README =
            "这是一份 AVB 全签名备份（PD2338 一键 Root）\n"
                    + "\n"
                    + "内容：\n"
                    + "  keys/                    私钥 + AVB 公钥 + 指纹信息\n"
                    + "  *.img                    8 个已签名镜像\n"
                    + "  manifest.txt             各镜像 MD5 / SHA-256 与槽位信息\n"
                    + "  init_boot_patched.img    KernelSU 修补后的 init_boot（如果有）\n"
                    + "\n"
                    + "用途：\n"
                    + "  1) 以后用同一把 key 重新刷入，不需要重新签名\n"
                    + "  2) 对系统做任何改动后，可以刷回这套镜像恢复 yellow 状态\n"
                    + "  3) 私钥在这里，换机/重装也能继续用同一信任根\n"
                    + "\n"
                    + "⚠ 必须把这个整个目录复制到手机之外：\n"
                    + "   电脑 / 移动硬盘 / U 盘 / 网盘 / 另一台手机\n"
                    + "   刷入后重启要清 data，手机内的内容会被全部删除。\n";

    public boolean runStepBackupSigned() throws Exception {
        ActiveRun run = tryAcquireOperation("④ 全签名备份镜像");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("④ 全签名备份镜像")) return false;
            return runStepBackupSignedLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepBackupSignedLocked() throws Exception {
        clearAbort();
        ui.log("========== ④ 全签名备份镜像 ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }
        WorkflowState.DeviceIdentity live = verifyLiveMatchesStep1();
        if (live == null) return false;

        WorkflowState.SignedManifest manifest = store.readSignedManifest();
        if (manifest == null) {
            ui.log("✗ 缺少私有签名清单，请先执行「③ 生成签名文件」");
            return false;
        }
        String diff = live.diffAgainst(manifest.identity);
        if (diff != null) {
            ui.log("✗ 当前设备与签名清单不一致: " + diff);
            return false;
        }

        // 严禁在 ④ 生成新密钥：加载已有私钥并校验公钥与清单及 8 个镜像一致
        AvbKey key = loadAndVerifyExistingKey(manifest);
        if (key == null) return false;
        byte[] pkmd = key.pkmd();

        if (!verifyAllStagedImages(manifest, pkmd, false)) {
            return false;
        }

        long total = 0;
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            total += manifest.parts.get(WorkflowState.PART[i]).size;
        }
        File privPatch = store.privatePatchedInitBootFile();
        long patchedLen = privPatch.isFile() ? privPatch.length() : 0;
        total += patchedLen;

        long freeKb = ops.freeSpaceKb(sharedBase);
        if (freeKb > 0) {
            long freeMb = freeKb / 1024L;
            long needMb = total / 1048576L + 64L;
            ui.log("剩余空间约 " + freeMb + " MB，需要约 " + needMb + " MB");
            if (freeMb < needMb) {
                ui.log("✗ 空间不足，请清理后重试");
                return false;
            }
        }

        store.clearMarkersFrom(4);

        String ts = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        String dir = backupSignedPrefix + ts;
        String backupKeysDir = dir + "/keys";
        if (!ops.mkdirs(dir) || !ops.mkdirs(backupKeysDir)) {
            ui.log("✗ 无法创建签名备份目录: " + dir);
            return false;
        }
        ui.log("目标目录: " + dir);

        // 从已校验的私有副本复制全部 8 个签名镜像（不信任共享 signed/）
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            if (abort) {
                ui.log("✗ 已停止");
                return false;
            }
            String p = WorkflowState.PART[i];
            File src = store.stagedImageFile(p);
            String dst = dir + "/" + p + ".img";
            ui.log("  备份 " + p + ".img …");
            DeviceOps.OpResult cp = ops.copyPrivateToShared(src, dst);
            if (!cp.ok) {
                ui.log("✗ 复制镜像失败: " + p + " " + cp.message);
                return false;
            }
        }

        // 复制经过公钥校验的私钥、派生的公钥及信息文件
        String pemText = ops.readSharedText(keysDir + "/avb_private.pem");
        if (pemText == null || !writeSharedTextVerified(backupKeysDir + "/avb_private.pem", pemText)) {
            ui.log("✗ 备份私钥写入或校验失败");
            return false;
        }
        if (!writeSharedBytesVerified(backupKeysDir + "/avb_pkmd.bin", pkmd)) {
            ui.log("✗ 备份 avb_pkmd.bin 写入或校验失败");
            return false;
        }
        String keyInfo = buildKeyInfoText(manifest.keyFpShort, manifest.keyFpSha256);
        if (!writeSharedTextVerified(backupKeysDir + "/key_info.txt", keyInfo)) {
            ui.log("✗ 备份 key_info.txt 写入或校验失败");
            return false;
        }

        if (patchedLen > 0) {
            ui.log("  备份 init_boot_patched.img …");
            DeviceOps.OpResult cp = ops.copyPrivateToShared(privPatch, dir + "/init_boot_patched.img");
            if (!cp.ok) {
                ui.log("✗ 备份 init_boot_patched.img 失败: " + cp.message);
                return false;
            }
        }

        String humanManifest = manifest.formatHumanManifest();
        if (!writeSharedTextVerified(dir + "/manifest.txt", humanManifest)) {
            ui.log("✗ 备份 manifest.txt 写入或回读校验失败");
            return false;
        }
        if (!writeSharedTextVerified(dir + "/README.txt", BACKUP_README)) {
            ui.log("✗ 备份 README.txt 写入或回读校验失败");
            return false;
        }

        // 全量回读校验
        ui.log("— 校验 —");
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            String p = WorkflowState.PART[i];
            String expectedSha = manifest.parts.get(p).sha256;
            String actualSha = ops.sha256File(dir + "/" + p + ".img");
            if (!expectedSha.equals(actualSha)) {
                ui.log("✗ " + p + " 备份回读 SHA-256 不一致");
                return false;
            }
        }
        String backedPem = ops.readSharedText(backupKeysDir + "/avb_private.pem");
        if (backedPem == null) {
            ui.log("✗ 备份私钥无法回读");
            return false;
        }
        AvbKey backedKey = AvbKey.fromPkcs8(pemDecode(backedPem));
        if (!manifest.keyFpSha256.equals(WorkflowState.sha256Hex(backedKey.pkmd()))) {
            ui.log("✗ 备份私钥回读推导公钥与清单不一致");
            return false;
        }
        String backedPkmdSha = ops.sha256File(backupKeysDir + "/avb_pkmd.bin");
        if (!manifest.keyFpSha256.equals(backedPkmdSha)) {
            ui.log("✗ 备份 avb_pkmd.bin 回读不一致");
            return false;
        }
        String backedManifest = ops.readSharedText(dir + "/manifest.txt");
        if (!humanManifest.equals(backedManifest)) {
            ui.log("✗ 备份 manifest.txt 回读内容不一致");
            return false;
        }
        String backedReadme = ops.readSharedText(dir + "/README.txt");
        if (!BACKUP_README.equals(backedReadme)) {
            ui.log("✗ 备份 README.txt 回读内容不一致");
            return false;
        }
        if (patchedLen > 0) {
            String pSha = WorkflowState.sha256Local(privPatch);
            if (!pSha.equals(ops.sha256File(dir + "/init_boot_patched.img"))) {
                ui.log("✗ 备份 init_boot_patched.img 回读不一致");
                return false;
            }
        }

        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("dir", dir);
        m.put("key_fp_sha256", manifest.keyFpSha256);
        m.put("slot", manifest.identity.slot);
        m.put("time", now());
        store.writeMarker("s4_ok", m);

        ui.log("✓ 8 个签名镜像 + 私钥 + 公钥 + manifest.txt + README.txt 全部回读校验一致");
        ui.log("✓ 备份完成：" + dir);

        ui.showInfo("④ 全签名备份已生成 · 请复制到手机之外",
                "备份目录：\n"
                        + "   " + dir + "\n\n"
                        + "里面包含：\n"
                        + "   keys/                  私钥（指纹 " + manifest.keyFpShort + "）\n"
                        + "   *.img                  8 个已签名镜像\n"
                        + "   manifest.txt           各镜像 MD5 / SHA-256\n"
                        + "   init_boot_patched.img  修补后的 init_boot\n"
                        + "   README.txt             说明\n\n"
                        + "⚠ 现在就把这个目录复制到手机之外。\n"
                        + "确认复制完成后，再进行「⑤ 刷入」。");
        return true;
    }

    // ------------------------------------------------------------ ⑤ 刷入

    public boolean runStepFlash() throws Exception {
        ActiveRun run = tryAcquireOperation("⑤ 刷入");
        if (run == null) return false;
        try {
            return runStepFlashLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepFlashLocked() throws Exception {
        clearAbort();
        inActiveFlashWrite = false;
        ui.log("========== ⑤ 刷入（安全预检查）==========");

        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }

        // 1) 实时读取设备机型、构建版本、槽位并核对（杜绝默认 _b 写错槽）
        WorkflowState.DeviceIdentity live = verifyLiveMatchesStep1();
        if (live == null) return false;

        WorkflowState.SignedManifest manifest = store.readSignedManifest();
        if (manifest == null) {
            ui.log("✗ 缺少私有签名清单，请先执行「③ 生成签名文件」");
            return false;
        }
        String diff = live.diffAgainst(manifest.identity);
        if (diff != null) {
            ui.log("✗ 实时设备状态与签名清单不一致，已中止刷写: " + diff);
            return false;
        }
        ui.log("✓ 设备/版本/槽位核对通过: " + live.summary());

        // 2) 严禁自动生成密钥：校验已有私钥推导公钥与清单一致
        AvbKey key = loadAndVerifyExistingKey(manifest);
        if (key == null) return false;
        byte[] pkmd = key.pkmd();

        // 3) 首次写入前全量校验私有暂存的 8 个镜像（大小、SHA-256、AVB 签名/公钥、目标分区大小）
        if (!verifyAllStagedImages(manifest, pkmd, true)) {
            return false;
        }
        ui.log("✓ 8 个私有镜像 SHA-256、公钥签名与目标槽位(" + live.slot + ")分区大小全部一致");

        if (abort) {
            ui.log("✗ 已取消，未写入任何分区");
            return false;
        }

        WorkflowState.FlashJournal existingJournal = store.readFlashJournal();
        boolean resumingSame = existingJournal != null
                && existingJournal.isIncomplete()
                && existingJournal.matchesManifest(manifest);
        if (resumingSame) {
            ui.log("⚠ 检测到上次中断的刷写事务，将进入恢复续刷流程：");
            ui.log(existingJournal.summaryText());
        } else if (existingJournal != null && existingJournal.isIncomplete()) {
            ui.log("⚠ 检测到旧版本未完成的刷写记录，将全量写入当前整套镜像以恢复一致：");
            ui.log(existingJournal.summaryText());
        }

        // 4) 10 秒倒计时危险性确认（确认前取消属于普通取消）
        String confirmMsg = buildFlashText(live, manifest, resumingSame ? existingJournal : null);
        if (!ui.confirmCountdown("⑤ 刷入 · 危险性确认（槽位 " + live.slot + "）",
                confirmMsg, "我已备份，开始刷入")) {
            ui.log("✗ 已取消，未写入任何分区");
            return false;
        }
        if (abort) {
            ui.log("✗ 已取消，未写入任何分区");
            return false;
        }

        ui.log("✓ 用户已确认，开始写入（顺序：7 个槽位分区 → 最后 devinfo）");
        store.clearMarkersFrom(5);

        WorkflowState.FlashJournal journal = resumingSame
                ? existingJournal
                : WorkflowState.FlashJournal.createNew(manifest);
        journal.status = WorkflowState.TxStatus.IN_PROGRESS;
        journal.lastError = "";

        try {
            for (int i = 0; i < WorkflowState.FLASH_ORDER.length; i++) {
                String part = WorkflowState.FLASH_ORDER[i];
                if (abort) {
                    if (!journal.hasAnyWriteStarted()) {
                        store.deleteFlashJournal();
                        ui.log("✗ 已取消，未写入任何分区");
                        return false;
                    }
                    journal.status = WorkflowState.TxStatus.INTERRUPTED;
                    journal.lastError = "用户在写入阶段请求停止（尚未写入 " + part + "）";
                    store.writeFlashJournal(journal);
                    ui.log("✗ 刷写已中断！");
                    ui.log(journal.summaryText());
                    ui.log("⚠ 切勿重启！重启按钮已禁用，请重新执行「⑤ 刷入」补齐剩余分区并确认整套一致。");
                    return false;
                }

                String dev = resolveDeviceNode(part, live.slot);
                File stagedFile = store.stagedImageFile(part);
                WorkflowState.PartEntry entry = manifest.parts.get(part);

                // 恢复流程：若该分区此前已标记 VERIFIED，先回读核验是否仍与清单一致
                if (journal.partStatus.get(part) == WorkflowState.PartStatus.VERIFIED) {
                    String currentDevSha = ops.sha256Device(dev, entry.size);
                    if (entry.sha256.equals(currentDevSha)) {
                        journal.verifiedSha256.put(part, currentDevSha);
                        store.writeFlashJournal(journal);
                        ui.log("  ✓ " + part + " (" + dev + ") 已有校验记录且回读一致，跳过重写");
                        continue;
                    }
                    ui.log("  ⚠ " + part + " 回读与清单不符，将重新写入");
                }

                // 临写前再次复核私有副本摘要（防运行时被篡改/损坏）
                String stagedSha = WorkflowState.sha256Local(stagedFile);
                if (!entry.sha256.equals(stagedSha) || stagedFile.length() != entry.size) {
                    if (journal.hasAnyWriteStarted()) {
                        journal.partStatus.put(part, WorkflowState.PartStatus.FAILED);
                        journal.status = WorkflowState.TxStatus.FAILED;
                        journal.lastError = "私有副本校验异常: " + part;
                        store.writeFlashJournal(journal);
                        ui.log(journal.summaryText());
                        ui.log("⚠ 切勿重启！重启功能已禁用。");
                    }
                    ui.log("✗ 写入前复核私有镜像失败: " + part);
                    return false;
                }

                // 标记进入实际写入阶段并先落盘进度日志
                inActiveFlashWrite = true;
                journal.partStatus.put(part, WorkflowState.PartStatus.WRITING);
                store.writeFlashJournal(journal);

                ui.log("→ 写入 " + part + " (" + (entry.size / 1048576) + " MB) → " + dev);
                DeviceOps.OpResult wr = ops.flashFileToDevice(stagedFile, dev);
                if (!wr.ok) {
                    journal.partStatus.put(part, WorkflowState.PartStatus.FAILED);
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "写入失败(" + part + "): " + wr.message;
                    store.writeFlashJournal(journal);
                    ui.log("✗ 写入失败: " + part + " " + wr.message);
                    ui.log(journal.summaryText());
                    ui.log("⚠ 切勿重启！重启按钮已禁用，请排查原因后重跑 ⑤ 或从原厂备份恢复。");
                    return false;
                }

                journal.partStatus.put(part, WorkflowState.PartStatus.WRITTEN);
                store.writeFlashJournal(journal);

                // 回读分区并与不可变的私有 SignedManifest SHA-256 比对
                String devSha = ops.sha256Device(dev, entry.size);
                if (!entry.sha256.equals(devSha)) {
                    journal.partStatus.put(part, WorkflowState.PartStatus.FAILED);
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "回读不一致(" + part + ")";
                    store.writeFlashJournal(journal);
                    ui.log("✗ 回读不一致: " + part);
                    ui.log("   清单 SHA-256: " + entry.sha256);
                    ui.log("   分区 SHA-256: " + devSha);
                    ui.log(journal.summaryText());
                    ui.log("⚠ 切勿重启！重启按钮已禁用，请重刷 ⑤ 或从原厂备份恢复。");
                    return false;
                }

                journal.partStatus.put(part, WorkflowState.PartStatus.VERIFIED);
                journal.verifiedSha256.put(part, devSha);
                store.writeFlashJournal(journal);
                ui.log("  ✓ 回读一致 " + part + " (" + dev + ")");
            }

            // 终检：必须全部 8 个分区都为 VERIFIED 且回读哈希等于清单哈希
            for (int i = 0; i < WorkflowState.FLASH_ORDER.length; i++) {
                String p = WorkflowState.FLASH_ORDER[i];
                WorkflowState.PartEntry e = manifest.parts.get(p);
                if (journal.partStatus.get(p) != WorkflowState.PartStatus.VERIFIED
                        || !e.sha256.equals(journal.verifiedSha256.get(p))) {
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "终检未通过: " + p;
                    store.writeFlashJournal(journal);
                    ui.log("✗ 终检失败：" + p + " 未通过完整验证，已禁用重启");
                    return false;
                }
            }

            journal.status = WorkflowState.TxStatus.VERIFIED_ALL;
            journal.lastError = "";
            store.writeFlashJournal(journal);

            Map<String, String> s5 = new LinkedHashMap<String, String>();
            live.writeTo(s5);
            s5.put("key_fp_sha256", manifest.keyFpSha256);
            s5.put("manifest_time", manifest.time);
            s5.put("time", now());
            store.writeMarker("s5_ok", s5);

            ui.log("✓ 全部 8 个分区写入并回读校验通过（slot=" + live.slot + "）");
            ui.log("");
            ui.log("【下一步】点「⑥ 重启」");
            ui.log("⚠ 重启后会要求清 data（首次换 key），手机内的 keys/ 会被删除。");
            ui.log("⚠ 确认私钥已在手机之外有副本后再重启。");
            return true;
        } catch (IOException e) {
            ui.log("✗ 刷写进度日志原子提交失败，已停止后续分区写入（已保留上一次完整日志）: " + e);
            return false;
        } finally {
            inActiveFlashWrite = false;
        }
    }

    // ------------------------------------------------------------ ⑥ 重启

    public boolean runStepReboot() throws Exception {
        ActiveRun run = tryAcquireOperation("⑥ 重启");
        if (run == null) return false;
        try {
            return runStepRebootLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepRebootLocked() throws Exception {
        UiState st = computeUiState();
        if (!st.done[4] || st.flashIncomplete) {
            WorkflowState.FlashJournal j = store.readFlashJournal();
            ui.log("✗ 当前禁止重启：8 个分区尚未全部刷写并验证一致！");
            if (j != null && j.isIncomplete()) {
                ui.log(j.summaryText());
            }
            ui.log("  请重新执行「⑤ 刷入」完成整套写入与校验后再重启。");
            return false;
        }
        String msg = "确认 8 个分区均已验证一致。\n\n"
                + "首次刷入新 key 后重启，会进入 recovery 并要求清空 data。\n"
                + "清 data 会删除手机内的 " + keysDir + " 和 " + signedDir + "。";
        if (!ui.confirmReboot("确认重启？", msg)) {
            return false;
        }
        ui.log("重启中…");
        DeviceOps.OpResult r = ops.reboot();
        if (!r.ok) {
            ui.log("✗ 重启命令失败: " + r.message);
            return false;
        }
        return true;
    }

    // ------------------------------------------------------------ 镜像/设备校验辅助

    private WorkflowState.DeviceIdentity verifyLiveMatchesStep1() {
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String envErr = live.validateSupported();
        if (envErr != null) {
            ui.log("✗ 设备/系统校验失败: " + envErr);
            return null;
        }
        Map<String, String> s1 = store.readMarker("s1_ok");
        WorkflowState.DeviceIdentity s1Id = WorkflowState.DeviceIdentity.readFrom(s1);
        if (s1 == null || s1Id == null) {
            ui.log("✗ 缺少步骤 ① 的私有状态记录，请先执行「① 备份原厂镜像」");
            return null;
        }
        String diff = live.diffAgainst(s1Id);
        if (diff != null) {
            ui.log("✗ 当前设备状态与 ① 备份时不一致，已中止: " + diff);
            ui.log("  请重新从「① 备份原厂镜像」开始。");
            return null;
        }
        return live;
    }

    private boolean verifyAllStagedImages(WorkflowState.SignedManifest manifest,
                                          byte[] pkmd, boolean checkLiveBlockDevices) {
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            String p = WorkflowState.PART[i];
            WorkflowState.PartEntry entry = manifest.parts.get(p);
            if (entry == null) {
                ui.log("✗ 签名清单缺少分区项: " + p);
                return false;
            }
            File staged = store.stagedImageFile(p);
            if (!staged.isFile() || staged.length() != entry.size) {
                ui.log("✗ 私有镜像缺失或大小异常: " + p + "（请重新执行 ③）");
                return false;
            }
            String actualSha = WorkflowState.sha256Local(staged);
            if (!entry.sha256.equals(actualSha)) {
                ui.log("✗ 私有镜像 SHA-256 与签名清单不符: " + p);
                ui.log("   清单: " + entry.sha256);
                ui.log("   实际: " + actualSha);
                return false;
            }
            String keyErr = verifyStagedImageMatchesKey(p, staged, pkmd);
            if (keyErr != null) {
                ui.log("✗ 私有镜像公钥/签名核对失败(" + p + "): " + keyErr);
                return false;
            }
            if (checkLiveBlockDevices) {
                String dev = resolveDeviceNode(p, manifest.identity.slot);
                long dsize = ops.deviceSize(dev);
                if (dsize != entry.size) {
                    ui.log("✗ 分区大小不匹配: " + dev + " 镜像=" + entry.size + " 分区=" + dsize);
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * 校验已暂存镜像内嵌的公钥和 AVB 签名（以及内容 hash 描述符）与预期 pkmd 一致。
     * 对大镜像使用 RandomAccessFile 流式读取，避免整块载入内存。
     */
    static String verifyStagedImageMatchesKey(String part, File stagedFile, byte[] pkmd) {
        try {
            if ("devinfo".equals(part)) {
                byte[] dev = WorkflowState.readBytes(stagedFile);
                if (dev == null || dev.length < 0x98 + Avb.PKMD_SIZE) {
                    return "devinfo 大小异常";
                }
                if (dev[0x0D] != 0 || dev[0x0E] != 0) {
                    return "devinfo is_unlocked 标志非 0";
                }
                int len = Avb.readU32(dev, 0x94);
                if (len != Avb.PKMD_SIZE) {
                    return "devinfo 公钥长度字段异常: " + len;
                }
                byte[] embedded = Arrays.copyOfRange(dev, 0x98, 0x98 + Avb.PKMD_SIZE);
                if (!Arrays.equals(embedded, pkmd)) {
                    return "devinfo 中嵌入的公钥与私钥不匹配";
                }
                return null;
            }
            if ("vbmeta".equals(part) || "vbmeta_system".equals(part)) {
                byte[] img = WorkflowState.readBytes(stagedFile);
                if (img == null) return "读取 " + part + " 失败";
                Avb.verify(img, pkmd, part);
                return null;
            }
            // 带 footer 的大镜像：只读 footer + vbmeta blob，并流式验证内容 hash 描述符
            long fileLen = stagedFile.length();
            if (fileLen < Avb.FOOTER_SIZE + 256) return "镜像过小";
            RandomAccessFile raf = new RandomAccessFile(stagedFile, "r");
            try {
                byte[] tail = new byte[Avb.FOOTER_SIZE];
                raf.seek(fileLen - Avb.FOOTER_SIZE);
                raf.readFully(tail);
                long[] f = Avb.footer(tail);
                if (f == null) return "缺少 AVB footer";
                long voff = f[0], vsize = f[1], contentSize = f[2];
                if (voff <= 0 || vsize <= 0 || voff + vsize > fileLen - Avb.FOOTER_SIZE
                        || contentSize <= 0 || contentSize > voff) {
                    return "AVB footer 范围非法";
                }
                byte[] blob = new byte[(int) vsize];
                raf.seek(voff);
                raf.readFully(blob);
                Avb.verifyBlobSignature(blob, pkmd);

                // 流式校验 hash 描述符内容摘要（低内存占用）
                byte[] partNameBytes = part.getBytes(StandardCharsets.UTF_8);
                for (Avb.Desc d : Avb.descriptors(blob)) {
                    if (d.tag != Avb.TAG_HASH) continue;
                    Avb.HashFields h = Avb.hashFields(blob, d, partNameBytes);
                    if (h == null) continue;
                    if (h.imageSize <= 0 || h.imageSize > voff) {
                        return "hash 描述符 imageSize 非法";
                    }
                    byte[] salt = Avb.slice(blob, h.saltOff, h.saltLen);
                    byte[] expectedDig = Avb.slice(blob, h.digestOff, h.digestLen);
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    md.update(salt);
                    raf.seek(0);
                    long rem = h.imageSize;
                    byte[] buf = new byte[65536];
                    while (rem > 0) {
                        int n = raf.read(buf, 0, (int) Math.min(buf.length, rem));
                        if (n <= 0) return "镜像内容截断";
                        md.update(buf, 0, n);
                        rem -= n;
                    }
                    if (!Arrays.equals(md.digest(), expectedDig)) {
                        return "镜像内容 SHA-256 与 AVB hash 描述符不符";
                    }
                }
                return null;
            } finally {
                raf.close();
            }
        } catch (Exception e) {
            return e.getMessage() != null ? e.getMessage() : e.toString();
        }
    }

    // ------------------------------------------------------------ 文件读写与校验工具

    private boolean writeSharedTextVerified(String absDstPath, String content) {
        try {
            byte[] data = content.getBytes(StandardCharsets.UTF_8);
            if (!writeSharedBytesVerified(absDstPath, data)) return false;
            String readBack = ops.readSharedText(absDstPath);
            return content.equals(readBack);
        } catch (Exception e) {
            ui.log("写文本失败(" + absDstPath + "): " + e);
            return false;
        }
    }

    private boolean writeSharedBytesVerified(String absDstPath, byte[] data) {
        File tmp = null;
        try {
            if (!cacheDir.exists()) cacheDir.mkdirs();
            tmp = File.createTempFile("avb_out_", ".tmp", cacheDir);
            WorkflowState.writeBytesAtomic(tmp, data);
            DeviceOps.OpResult r = ops.copyPrivateToShared(tmp, absDstPath);
            if (!r.ok) {
                ui.log("写入共享文件失败(" + absDstPath + "): " + r.message);
                return false;
            }
            if (ops.fileSize(absDstPath) != data.length) {
                ui.log("共享文件大小校验失败(" + absDstPath + ")");
                return false;
            }
            String expectedSha = WorkflowState.sha256Hex(data);
            String actualSha = ops.sha256File(absDstPath);
            return expectedSha.equals(actualSha);
        } catch (Exception e) {
            ui.log("保存失败(" + absDstPath + "): " + e);
            return false;
        } finally {
            if (tmp != null && tmp.exists()) tmp.delete();
        }
    }

    private boolean isAllowedBackupDir(String dir) {
        if (dir == null || !dir.startsWith(backupSignedPrefix)) return false;
        try {
            DeviceOps.requireSafeAbsolutePath(dir);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] readFilePrefix(File f, int len) throws IOException {
        RandomAccessFile raf = new RandomAccessFile(f, "r");
        try {
            int n = (int) Math.min(len, raf.length());
            byte[] b = new byte[n];
            raf.readFully(b);
            return b;
        } finally {
            raf.close();
        }
    }

    private static byte[] readSlice(File f, long offset, int len) throws IOException {
        RandomAccessFile raf = new RandomAccessFile(f, "r");
        try {
            byte[] b = new byte[len];
            raf.seek(offset);
            raf.readFully(b);
            return b;
        } finally {
            raf.close();
        }
    }

    private static void writeSlice(File f, long offset, byte[] data) throws IOException {
        RandomAccessFile raf = new RandomAccessFile(f, "rw");
        try {
            raf.seek(offset);
            raf.write(data);
            raf.getFD().sync();
        } finally {
            raf.close();
        }
    }

    private void remindBackupKeys(String fpShort) {
        ui.showInfo("⚠ 私钥已生成 · 必须先备份它",
                "这是整套方案的信任根，务必现在就备份：\n\n"
                        + "   " + keysDir + "/avb_private.pem\n"
                        + "   指纹 " + fpShort + "\n\n"
                        + "备份到手机之外：\n"
                        + "   · 电脑 / 移动硬盘 / U 盘\n"
                        + "   · 网盘（iCloud、OneDrive、百度网盘…）\n"
                        + "   · 或另一台手机\n\n"
                        + "刷入后重启会要求清空 data，手机内的 keys 目录会被一起删除。\n"
                        + "下一步「④ 全签名备份镜像」会把 keys + signed 打成一份备份。");
    }

    private String buildKeyInfoText(String fpShort, String fpSha256) {
        return "AVB 签名密钥（PD2338 一键 Root 生成）\n"
                + "时间: " + now() + "\n"
                + "算法: RSA-2048 / SHA-256\n"
                + "指纹(短): " + fpShort + "\n"
                + "指纹(SHA-256): " + fpSha256 + "\n\n"
                + "⚠ 刷入并清 data 会删除手机内的这个目录。\n"
                + "⚠ 必须复制到电脑/网盘/另一台设备，才算备份。\n";
    }

    private String buildBackupText() {
        return "点「开始备份」后，App 会做这些事：\n\n"
                + "1) 检查环境\n"
                + "   确认 root 权限、机型（PD2338）、系统版本、当前槽位（_a/_b）与分区是否齐全，\n"
                + "   并将设备与槽位信息记录到应用私有目录，后续步骤严格比对。\n\n"
                + "2) 备份 devinfo 与 7 个链式分区\n"
                + "   逐个原样导出并写入已回读校验的 manifest.txt。\n\n"
                + "3) 导出待修补镜像\n"
                + "   从当前槽位的 init_boot 去掉 AVB footer，得到：\n"
                + "   " + rawFile + "\n\n"
                + "修补要求：\n"
                + "· KernelSU / KernelSU-Next 选择文件 " + rawFile + "\n"
                + "· KMI 必须选 android13-5.15\n"
                + "· 修补产物放到 " + patchFile;
    }

    private String buildFlashText(WorkflowState.DeviceIdentity live,
                                  WorkflowState.SignedManifest manifest,
                                  WorkflowState.FlashJournal resumeJournal) {
        StringBuilder sb = new StringBuilder();
        sb.append("目标设备：").append(live.summary()).append('\n');
        sb.append("目标槽位：").append(live.slot).append("（7 个槽位分区先写，最后写 devinfo）\n");
        sb.append("公钥指纹：").append(manifest.keyFpShort).append('\n');
        if (resumeJournal != null) {
            sb.append("\n⚠ 本次为中断恢复刷写：\n").append(resumeJournal.summaryText()).append('\n');
        }
        sb.append("\n⚠ 刷入并重启后，本机将使用这把 AVB 签名密钥。\n")
                .append("  首次换 key 重启后必然进入 recovery 并要求清空 data。\n")
                .append("  清 data 会删除手机内部存储，包括：\n")
                .append("   ").append(keysDir).append('\n')
                .append("   ").append(signedDir).append("\n\n")
                .append("请确认已把私钥和全签名备份复制到手机之外。\n")
                .append("开始写入后若中断或失败，重启功能将被锁定，直到重新刷完并验证全部 8 个分区一致。");
        return sb.toString();
    }

    public static String toPem(byte[] der) {
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PRIVATE KEY-----\n");
        return sb.toString();
    }

    public static byte[] pemDecode(String pem) {
        StringBuilder sb = new StringBuilder();
        String[] lines = pem.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i].trim();
            if (l.startsWith("-----") || l.isEmpty()) continue;
            sb.append(l);
        }
        return Base64.getDecoder().decode(sb.toString());
    }

    private static String now() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }
}
