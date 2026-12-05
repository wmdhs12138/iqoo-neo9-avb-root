package com.local.avbflash;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AVB 一键 Root 核心业务引擎（纯 Java，无 Android UI 依赖，可完整离线单测）。
 *
 * 六步职责边界（Schema v3）：
 *  ① 备份当前分区：导出当前槽位 7 个分区 + 共用 devinfo，保存私有备份清单（大小 + SHA-256），导出 init_boot_raw。
 *  ② 验收修补后的 init_boot：核对 ① raw 摘要，仅由 ② 从共享/下载目录导入补丁并保存私有副本。
 *  ③ 准备签名密钥：加载已有或显式生成 RSA-2048 密钥，验证密钥对，记录完整公钥指纹并提醒机外备份；
 *     不重导补丁、不读块分区、不生成签名镜像。
 *  ④ 签名备份镜像并生成刷写包：严禁读取任何块分区；按私有记录校验 ① 的 8 份备份、② 的私有补丁与 ③ 的密钥，
 *     基于校验后的副本生成 7 个签名镜像 + devinfo.img + 刷写清单并导出可回读验证的整包备份（① 备份原样保留）。
 *  ⑤ 刷入并验证：首次刷写强校验 ④ 完成记录与本次刷写清单一致；先写 7 个槽位分区、最后写 devinfo；
 *     支持中断续刷与旧版 v2 升级恢复（恢复期间锁定 ①~④ 与 ⑥，绝不因升级清理未完成事务材料）。
 *  ⑥ 重启：仅在 ⑤ 全部 8 个分区写入并回读验证一致后解锁，经用户确认执行重启。
 */
public final class FlashEngine {

    public static final String DEFAULT_SHARED_BASE = "/sdcard/AVBRoot";
    public static final String DEFAULT_DOWNLOAD_DIR = "/sdcard/Download";

    public static final String ROLE_KEY_READY = "key_ready";
    public static final String ROLE_SIGNED_PACKAGE = "signed_package";

    /** 本刷写包会重签的 6 个链式子分区（父 vbmeta 仅更新这些子分区的 TAG_CHAIN 公钥） */
    public static final Set<String> RESIGNED_CHAIN_CHILDREN = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList(
                    "vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"
            )));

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

    /** 「升级 / 更换 SU（仅刷 init_boot，不清 data）」三步流程状态 */
    public static final class SuUiState {
        public final boolean[] done = new boolean[3];
        public final boolean[] enabled = new boolean[3];
        public boolean isYellow = false;
        public boolean hasCleanRaw = false;
        public boolean operationRunning = false;
        public String activeOperation = "";
        public boolean flashIncomplete = false;
        public String hint = "";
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
    private final AvbBackend avb;
    private final WorkflowState.PrivateStore store;
    private final String privateRootKey;
    private final File cacheDir;
    private final UiCallbacks ui;

    private static final class KeyMaterial {
        final String pemText;
        final byte[] pkmd;

        KeyMaterial(String pemText, byte[] pkmd) {
            this.pemText = pemText;
            this.pkmd = pkmd;
        }
    }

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

    public FlashEngine(DeviceOps ops, AvbBackend avb, File privateRoot, File cacheDir, UiCallbacks ui) {
        this(ops, avb, privateRoot, cacheDir, DEFAULT_SHARED_BASE, DEFAULT_DOWNLOAD_DIR, ui);
    }

    public FlashEngine(DeviceOps ops, AvbBackend avb, File privateRoot, File cacheDir,
                       String sharedBase, String downloadDir, UiCallbacks ui) {
        if (avb == null) {
            throw new IllegalArgumentException("AvbBackend 不能为空");
        }
        this.ops = ops;
        this.avb = avb;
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
            ui.log("  请直接执行「⑤ 刷入并验证」完成续刷并确认 8 个分区全部一致。");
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

    // ------------------------------------------------------------ 状态计算（区分 v3 与旧版标记）

    public UiState computeUiState() {
        UiState st = new UiState();
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        st.liveIdentity = live;
        String envErr = live.validateSupported();
        if (envErr != null) {
            st.envWarning = envErr;
        }

        WorkflowState.FlashJournal journal = store.readFlashJournal();
        if (journal != null && journal.isIncomplete()) {
            st.flashIncomplete = true;
            st.flashSummary = journal.summaryText();
        }

        Map<String, String> s1 = store.readMarker("s1_ok");
        Map<String, String> s2 = store.readMarker("s2_ok");
        Map<String, String> s3 = store.readMarker("s3_ok");
        Map<String, String> s4 = store.readMarker("s4_ok");
        Map<String, String> s5 = store.readMarker("s5_ok");
        WorkflowState.BackupManifest backupManifest = store.readBackupManifest();
        WorkflowState.SignedManifest manifest = store.readSignedManifest();

        // ① 必须为 v3 且私有备份清单与 raw 摘要一致
        if (s1 != null && WorkflowState.SCHEMA_VERSION.equals(s1.get("schema_version"))
                && backupManifest != null && envErr == null) {
            String diff = live.diffAgainst(backupManifest.identity);
            if (diff == null) {
                if (backupManifest.digestSha256().equals(s1.get("backup_manifest_sha256"))
                        && backupManifest.rawSha256.equals(ops.sha256File(rawFile))) {
                    st.done[0] = true;
                }
            } else {
                st.envWarning = "环境已变化：" + diff;
            }
        } else if (!st.flashIncomplete && envErr == null && hasLegacyMarkers(s1, s2, s3, s4)) {
            st.envWarning = "检测到旧版本流程记录（v2），请从「① 备份当前分区」重新开始新流程（不会删除已有备份）";
        }

        // ② 必须为 v3 且私有补丁副本与 ① raw_sha256 对应
        if (st.done[0] && s2 != null
                && WorkflowState.SCHEMA_VERSION.equals(s2.get("schema_version"))) {
            String expectedPatchSha = s2.get("patch_sha256");
            String expectedRawSha = s2.get("raw_sha256");
            File privPatch = store.privatePatchedInitBootFile();
            if (expectedPatchSha != null && expectedRawSha != null
                    && expectedRawSha.equals(backupManifest.rawSha256)
                    && expectedPatchSha.equals(WorkflowState.sha256Local(privPatch))) {
                st.done[1] = true;
            }
        }

        // ③ 必须为 v3 且 role=key_ready（与旧版 s3_ok="已签名" 严格区分）
        if (st.done[1] && s3 != null
                && WorkflowState.SCHEMA_VERSION.equals(s3.get("schema_version"))
                && ROLE_KEY_READY.equals(s3.get("role"))) {
            WorkflowState.DeviceIdentity s3Id = WorkflowState.DeviceIdentity.readFrom(s3);
            String fp = s3.get("fp_sha256");
            if (s3Id != null && live.diffAgainst(s3Id) == null
                    && WorkflowState.isHex(fp, 64)) {
                st.done[2] = true;
            }
        }

        // ④ 必须为 v3 且 role=signed_package，并与本次私有 SignedManifest 强绑定
        if (st.done[2] && isValidV3Step4Marker(s4, manifest, live, s3.get("fp_sha256"))) {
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
            st.done[3] = allStaged;
        }

        // ⑤ 全部写入并验证一致（同时兼容旧版 v2 中断事务恢复完成后解锁 ⑥）
        if (!st.flashIncomplete && s5 != null && manifest != null
                && envErr == null && live.diffAgainst(manifest.identity) == null
                && journal != null && journal.isCompleteAndVerified()
                && journal.matchesManifest(manifest)
                && manifest.identity.slot.equals(s5.get("slot"))
                && manifest.keyFpSha256.equals(s5.get("key_fp_sha256"))
                && manifest.time.equals(s5.get("manifest_time"))
                && (st.done[3] || "true".equals(s5.get("recovered_legacy")))) {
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
            // 存在未完成刷写时（含从旧版升级），严格拦截 ①~④ 与 ⑥；仅当未完成日志与当前清单匹配时才允许 ⑤ 续刷
            boolean canResume = (manifest != null && journal.matchesManifest(manifest));
            st.enabled[0] = false;
            st.enabled[1] = false;
            st.enabled[2] = false;
            st.enabled[3] = false;
            st.enabled[4] = canResume;
            st.enabled[5] = false;
            if (!canResume && (st.envWarning == null || st.envWarning.isEmpty())) {
                st.envWarning = "存在未完成刷写日志但与当前私有刷写清单不匹配，已中止续刷并锁定全部操作以保护旧日志与镜像";
            }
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

    private static boolean hasLegacyMarkers(Map<String, String> s1, Map<String, String> s2,
                                            Map<String, String> s3, Map<String, String> s4) {
        return isLegacy(s1) || isLegacy(s2) || isLegacy(s3) || isLegacy(s4);
    }

    private static boolean isLegacy(Map<String, String> m) {
        return m != null && !WorkflowState.SCHEMA_VERSION.equals(m.get("schema_version"));
    }

    private boolean isValidV3Step4Marker(Map<String, String> s4,
                                         WorkflowState.SignedManifest manifest,
                                         WorkflowState.DeviceIdentity live,
                                         String expectedKeyFp) {
        if (s4 == null || manifest == null || manifest.version != 3) return false;
        if (!WorkflowState.SCHEMA_VERSION.equals(s4.get("schema_version"))) return false;
        if (!ROLE_SIGNED_PACKAGE.equals(s4.get("role"))) return false;
        WorkflowState.DeviceIdentity s4Id = WorkflowState.DeviceIdentity.readFrom(s4);
        if (s4Id == null || live.diffAgainst(s4Id) != null) return false;
        if (live.diffAgainst(manifest.identity) != null) return false;
        if (expectedKeyFp != null && !expectedKeyFp.equals(manifest.keyFpSha256)) return false;
        if (!manifest.keyFpSha256.equals(s4.get("key_fp_sha256"))) return false;
        if (!manifest.identity.slot.equals(s4.get("slot"))) return false;
        if (!manifest.time.equals(s4.get("manifest_time"))) return false;
        if (!manifest.digestSha256().equals(s4.get("manifest_sha256"))) return false;
        String dir = s4.get("dir");
        return isAllowedBackupDir(dir) && ops.isDir(dir);
    }

    public boolean canReboot() {
        UiState st = computeUiState();
        return st.done[4] && !st.flashIncomplete && !st.operationRunning;
    }

    public String suCleanRawFile() {
        return workDir + "/init_boot_clean.img";
    }

    // ------------------------------------------------------------ 升级 / 更换 SU（仅刷 init_boot，不清 data）

    public SuUiState computeSuUiState() {
        SuUiState st = new SuUiState();
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String envErr = live.validateSupported();
        String vbState = ops.getProp("ro.boot.verifiedbootstate");
        st.isYellow = "yellow".equalsIgnoreCase(vbState);

        WorkflowState.FlashJournal journal = store.readFlashJournal();
        if (journal != null && journal.isIncomplete()) {
            st.flashIncomplete = true;
            st.hint = "存在未完成的 8 分区刷写事务，请先在「首次完整刷写」页完成 ⑤ 续刷";
        } else if (envErr != null) {
            st.hint = envErr;
        } else if (!st.isYellow) {
            st.hint = "当前 verifiedbootstate=" + (vbState.isEmpty() ? "未知" : vbState)
                    + "，请先完成「首次完整刷写」进入 yellow 状态后再使用本功能";
        }

        Map<String, String> su1 = store.readMarker("su_s1_ok");
        Map<String, String> su2 = store.readMarker("su_s2_ok");
        Map<String, String> su3 = store.readMarker("su_s3_ok");

        if (envErr == null && st.isYellow && su1 != null
                && WorkflowState.SCHEMA_VERSION.equals(su1.get("schema_version"))
                && store.suLiveInitBootTomlFile().isFile()) {
            WorkflowState.DeviceIdentity id1 = WorkflowState.DeviceIdentity.readFrom(su1);
            if (id1 != null && live.diffAgainst(id1) == null
                    && WorkflowState.isHex(su1.get("devinfo_fp_sha256"), 64)) {
                st.done[0] = true;
                st.hasCleanRaw = store.suCleanInitBootRawFile().isFile();
            }
        }
        if (st.done[0] && su2 != null
                && WorkflowState.SCHEMA_VERSION.equals(su2.get("schema_version"))
                && store.suStagedInitBootFile().isFile()) {
            String expectedSha = su2.get("staged_sha256");
            String expectedFp = su1.get("devinfo_fp_sha256");
            if (expectedSha != null && expectedFp != null
                    && expectedFp.equals(su2.get("devinfo_fp_sha256"))
                    && expectedSha.equals(WorkflowState.sha256Local(store.suStagedInitBootFile()))) {
                st.done[1] = true;
            }
        }
        if (st.done[1] && su3 != null
                && WorkflowState.SCHEMA_VERSION.equals(su3.get("schema_version"))
                && su2.get("staged_sha256").equals(su3.get("staged_sha256"))) {
            st.done[2] = true;
        }

        ActiveRun active = ACTIVE_RUNS.get(privateRootKey);
        if (active != null) {
            st.operationRunning = true;
            st.activeOperation = active.operationName;
        }
        if (st.operationRunning || st.flashIncomplete) {
            st.enabled[0] = false;
            st.enabled[1] = false;
            st.enabled[2] = false;
        } else {
            st.enabled[0] = (envErr == null && st.isYellow);
            st.enabled[1] = st.done[0];
            st.enabled[2] = st.done[1];
        }
        return st;
    }

    /** SU-①：核对 yellow 状态与 devinfo 根公钥匹配当前私钥、备份当前 init_boot 并自动剥离旧 SU 导出干净 init_boot_clean.img */
    public boolean runSuStepPrepare(String importedPemOrNull) throws Exception {
        ActiveRun run = tryAcquireOperation("SU-① 核对密钥并剥离旧 SU");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("SU-① 核对密钥并剥离旧 SU")) return false;
            return runSuStepPrepareLocked(importedPemOrNull);
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runSuStepPrepareLocked(String importedPemOrNull) throws Exception {
        clearAbort();
        ui.log("========== [SU 模式] ① 核对本机密钥 & 导出干净 init_boot ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }
        try {
            ui.log("AVB 引擎: " + avb.version());
        } catch (Exception e) {
            ui.log("✗ 内置原版 avbroot 不可用: " + e.getMessage());
            return false;
        }
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String envErr = live.validateSupported();
        if (envErr != null) {
            ui.log("✗ 设备/系统校验失败: " + envErr);
            return false;
        }
        String vbState = ops.getProp("ro.boot.verifiedbootstate");
        if (!"yellow".equalsIgnoreCase(vbState)) {
            ui.log("✗ 当前 verifiedbootstate=" + vbState + "，非 yellow 状态；请先使用「首次完整刷写」");
            return false;
        }
        if (!ops.mkdirs(sharedBase) || !ops.mkdirs(keysDir) || !ops.mkdirs(workDir) || !ops.mkdirs(signedDir)) {
            ui.log("✗ 无法创建工作目录: " + sharedBase);
            return false;
        }

        // 1) 实时读取本机 devinfo 根公钥（小端序 0x94）
        String devinfoNode = resolveDeviceNode("devinfo", live.slot);
        long devinfoSize = ops.deviceSize(devinfoNode);
        if (devinfoSize < DevInfo.MIN_SIZE || devinfoSize > DevInfo.MAX_SIZE) {
            ui.log("✗ devinfo 分区大小异常: " + devinfoSize);
            return false;
        }
        byte[] liveDevinfo = ops.readBlocks(devinfoNode, 0, (int) (devinfoSize / 4096L));
        byte[] livePkmd;
        try {
            livePkmd = DevInfo.extractPublicKey(liveDevinfo);
        } catch (Exception e) {
            ui.log("✗ 本机 devinfo 中未找到有效的自定义根公钥: " + e.getMessage());
            return false;
        }
        String liveFp = WorkflowState.sha256Hex(livePkmd);
        ui.log("✓ 已读取本机 devinfo 根公钥指纹: " + liveFp.substring(0, 12));

        // 2) 加载或导入私钥，强校验其推导公钥必须与本机 devinfo 逐字节一致
        KeyMaterial matchedKey;
        if (importedPemOrNull != null) {
            matchedKey = validateImportedKeyBeforeCommit(importedPemOrNull);
            if (matchedKey == null) return false;
            if (!Arrays.equals(matchedKey.pkmd, livePkmd)) {
                ui.log("✗ 导入的私钥与本机 devinfo 根公钥不匹配（已中止，未做任何改动）！");
                ui.log("  导入私钥指纹: " + WorkflowState.sha256Hex(matchedKey.pkmd).substring(0, 12));
                ui.log("  本机 devinfo: " + liveFp.substring(0, 12));
                ui.log("  · 请导入与本机 devinfo 配套的原私钥；若原私钥已丢失，请切回「首次完整刷写（6步）」整链重刷（会清 data）。");
                return false;
            }
            if (saveImportedKeyForStep3(matchedKey) == null) return false;
        } else {
            matchedKey = loadAndVerifyExistingKey(liveFp, "本机 devinfo 根公钥", true);
            if (matchedKey == null) return false;
        }

        // 3) 备份当前槽位 init_boot，并用 avbroot 解包得到实时 init_boot.toml + raw
        store.ensureDirs();
        store.clearSuMarkersFrom(1);

        String initDev = resolveDeviceNode("init_boot", live.slot);
        long initSize = ops.deviceSize(initDev);
        if (initSize <= 0) {
            ui.log("✗ 无法读取 init_boot 分区大小: " + initDev);
            return false;
        }
        String backupDir = sharedBase + "/su_backup_"
                + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        if (!ops.mkdirs(backupDir)) {
            ui.log("✗ 无法创建备份目录: " + backupDir);
            return false;
        }
        String backupPath = backupDir + "/init_boot_before_su.img";
        DeviceOps.OpResult dumpRes = ops.dumpDeviceToFile(initDev, backupPath);
        if (!dumpRes.ok || ops.fileSize(backupPath) != initSize) {
            ui.log("✗ 备份当前 init_boot 失败: " + dumpRes.message);
            return false;
        }
        ui.log("✓ 已备份当前 init_boot (" + initDev + ", " + initSize + " B) → " + backupPath);

        File tmpInit = File.createTempFile("avb_su_init_", ".img", cacheDir);
        File tmpRaw = File.createTempFile("avb_su_raw_", ".img", cacheDir);
        File tmpClean = File.createTempFile("avb_su_clean_", ".img", cacheDir);
        boolean cleanExported = false;
        String cleanSha = "";
        try {
            DeviceOps.OpResult cp = ops.copySharedToPrivate(backupPath, tmpInit);
            if (!cp.ok || tmpInit.length() != initSize) {
                ui.log("✗ 复制 init_boot 备份到私有目录失败: " + cp.message);
                return false;
            }
            avb.unpackAppended(tmpInit, store.suLiveInitBootTomlFile(), tmpRaw);
            ui.log("✓ 原版 avbroot 已解包当前 init_boot（裸镜像 " + tmpRaw.length() + " B）");

            // 4) 尝试自动剥离旧 SU 补丁还原干净 init_boot
            try {
                AvbBackend.CleanInitBootResult cr = avb.stripSuFromInitBootRaw(tmpRaw, tmpClean);
                ui.log("✓ " + cr.detail);
                WorkflowState.writeBytesAtomic(store.suCleanInitBootRawFile(), WorkflowState.readBytes(tmpClean));
                DeviceOps.OpResult expRes = ops.copyPrivateToShared(store.suCleanInitBootRawFile(), suCleanRawFile());
                if (expRes.ok && ops.fileSize(suCleanRawFile()) == tmpClean.length()) {
                    cleanExported = true;
                    cleanSha = WorkflowState.sha256Local(store.suCleanInitBootRawFile());
                    ui.log("✓ 已导出干净 init_boot 裸镜像: " + suCleanRawFile() + " (" + tmpClean.length() + " B)");
                } else {
                    ui.log("⚠ 导出干净镜像到共享目录失败: " + expRes.message);
                }
            } catch (AvbBackend.AvbBackendException stripErr) {
                ui.log("⚠ " + stripErr.getMessage());
                ui.log("  仍可继续：请使用原厂未修改的 init_boot.img 交给新 SU 管理器修补，再进入第 ② 步选择产物。");
            }
        } finally {
            safeDelete(tmpInit);
            safeDelete(tmpRaw);
            safeDelete(tmpClean);
        }

        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("schema_version", WorkflowState.SCHEMA_VERSION);
        live.writeTo(m);
        m.put("devinfo_fp_sha256", liveFp);
        m.put("init_boot_size", Long.toString(initSize));
        m.put("backup_path", backupPath);
        m.put("clean_exported", Boolean.toString(cleanExported));
        if (!cleanSha.isEmpty()) m.put("clean_sha256", cleanSha);
        m.put("time", now());
        store.writeMarker("su_s1_ok", m);

        ui.log("");
        ui.log("【下一步】");
        if (cleanExported) {
            ui.log("· 升级/换 SU：用新 SU 管理器修补 " + suCleanRawFile() + "（KMI 选 android13-5.15），再点「② 选择新 SU 补丁并重签」");
            ui.log("· 彻底去 Root：直接在「②」里选「使用刚导出的干净 init_boot（无 Root）」即可");
        } else {
            ui.log("· 请使用原厂未修改的 init_boot.img 交给新 SU 管理器修补，再点「② 选择新 SU 补丁并重签」");
        }
        return true;
    }

    /** SU-②：接收用户选择的新 SU 补丁（或原厂/干净 init_boot），用匹配 devinfo 的同把私钥重签并离线校验 */
    public boolean runSuStepSignPatched(File chosenImageFile) throws Exception {
        ActiveRun run = tryAcquireOperation("SU-② 重签新 init_boot");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("SU-② 重签新 init_boot")) return false;
            return runSuStepSignPatchedLocked(chosenImageFile);
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runSuStepSignPatchedLocked(File chosenImageFile) throws Exception {
        clearAbort();
        ui.log("========== [SU 模式] ② 重签新 init_boot ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }
        if (chosenImageFile == null || !chosenImageFile.isFile()) {
            ui.log("✗ 未选择有效的镜像文件");
            return false;
        }
        SuUiState su = computeSuUiState();
        if (!su.done[0]) {
            ui.log("✗ 请先完成 SU-① 核对本机密钥与备份");
            return false;
        }
        Map<String, String> su1 = store.readMarker("su_s1_ok");
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String expectedFp = su1.get("devinfo_fp_sha256");
        long initSize = Long.parseLong(su1.get("init_boot_size"));

        // 二次核对实时 devinfo 公钥未变更且私钥配套
        String devinfoNode = resolveDeviceNode("devinfo", live.slot);
        byte[] liveDevinfo = ops.readBlocks(devinfoNode, 0, (int) (ops.deviceSize(devinfoNode) / 4096L));
        byte[] livePkmd = DevInfo.extractPublicKey(liveDevinfo);
        if (!expectedFp.equals(WorkflowState.sha256Hex(livePkmd))) {
            ui.log("✗ 实时 devinfo 根公钥与 ① 记录不一致，请重跑 ①");
            return false;
        }
        KeyMaterial key = loadAndVerifyExistingKey(expectedFp, "本机 devinfo 根公钥", true);
        if (key == null) return false;

        store.clearSuMarkersFrom(2);

        File tmpRaw = File.createTempFile("avb_su_in_raw_", ".img", cacheDir);
        File tmpUnusedToml = File.createTempFile("avb_su_in_toml_", ".toml", cacheDir);
        File tmpPem = writeTempPrivatePem(key.pemText);
        File tmpPkmd = writeTempPrivateBytes("avb_su_pkmd_", ".bin", key.pkmd);
        File tmpOut = File.createTempFile("avb_su_signed_", ".img", cacheDir);
        try {
            // 若用户选的是带 AVB footer 的完整 8MB 原厂 init_boot.img，自动解包取裸镜像
            long chosenLen = chosenImageFile.length();
            boolean hasAvbFooter = false;
            if (chosenLen >= 64) {
                byte[] tail = readSlice(chosenImageFile, chosenLen - 64L, 64);
                hasAvbFooter = (tail[0] == 'A' && tail[1] == 'V' && tail[2] == 'B' && tail[3] == 'f');
            }
            File rawToPack;
            if (hasAvbFooter) {
                ui.log("检测到所选镜像带有 AVB footer，自动解包提取裸镜像…");
                avb.unpackAppended(chosenImageFile, tmpUnusedToml, tmpRaw);
                rawToPack = tmpRaw;
            } else {
                rawToPack = chosenImageFile;
            }

            long rawLen = rawToPack.length();
            if (rawLen < 1048576L || rawLen > initSize - 65536L) {
                ui.log("✗ 裸镜像大小异常: " + rawLen + " B（应介于 1 MB 与 " + (initSize - 65536L) + " B 之间）");
                return false;
            }
            byte[] head = readFilePrefix(rawToPack, 8);
            if (head == null || head.length < 8
                    || !"ANDROID!".equals(new String(head, 0, 8, StandardCharsets.US_ASCII))) {
                ui.log("✗ 所选文件不是有效的 Android boot/init_boot 镜像（缺少 ANDROID! 魔数）");
                return false;
            }

            ui.log("调用原版 avbroot 使用同把私钥重打包 init_boot（裸镜像 " + rawLen + " B）…");
            avb.packAppended(store.suLiveInitBootTomlFile(), rawToPack, tmpOut, tmpPem);
            if (tmpOut.length() != initSize) {
                ui.log("✗ 重签输出大小与分区不符: " + tmpOut.length() + " != " + initSize);
                return false;
            }
            avb.verifyImage(tmpOut, tmpPkmd);
            ui.log("✓ 原版 avbroot avb verify 校验通过");

            WorkflowState.writeBytesAtomic(store.suStagedInitBootFile(), WorkflowState.readBytes(tmpOut));
            String stagedSha = WorkflowState.sha256Local(store.suStagedInitBootFile());
            String exportPath = signedDir + "/init_boot_su_signed.img";
            ops.copyPrivateToShared(store.suStagedInitBootFile(), exportPath);

            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("schema_version", WorkflowState.SCHEMA_VERSION);
            live.writeTo(m);
            m.put("devinfo_fp_sha256", expectedFp);
            m.put("init_boot_size", Long.toString(initSize));
            m.put("staged_sha256", stagedSha);
            m.put("raw_size", Long.toString(rawLen));
            m.put("time", now());
            store.writeMarker("su_s2_ok", m);

            ui.log("✓ 新 init_boot 已重签并锁定（sha256=" + stagedSha.substring(0, 16) + "…）");
            ui.log("  同步导出: " + exportPath);
            ui.log("✓ SU-② 完成 —— 可以点「③ 单刷 init_boot 并真机校验」");
            return true;
        } catch (Exception e) {
            ui.log("✗ 重签新 init_boot 失败: " + e.getMessage());
            return false;
        } finally {
            safeDelete(tmpRaw);
            safeDelete(tmpUnusedToml);
            safeDelete(tmpPem);
            safeDelete(tmpPkmd);
            safeDelete(tmpOut);
        }
    }

    /** SU-③：仅刷入 init_boot_<slot>、回读 SHA-256 并运行 avbroot avb verify-device，通过后提示无损重启 */
    public boolean runSuStepFlashAndVerify() throws Exception {
        ActiveRun run = tryAcquireOperation("SU-③ 单刷 init_boot 并真机校验");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("SU-③ 单刷 init_boot 并真机校验")) return false;
            return runSuStepFlashAndVerifyLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runSuStepFlashAndVerifyLocked() throws Exception {
        clearAbort();
        ui.log("========== [SU 模式] ③ 单刷 init_boot 并真机校验 ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }
        SuUiState su = computeSuUiState();
        if (!su.done[1]) {
            ui.log("✗ 请先完成 SU-② 重签新 init_boot");
            return false;
        }
        Map<String, String> su2 = store.readMarker("su_s2_ok");
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String expectedFp = su2.get("devinfo_fp_sha256");
        String expectedSha = su2.get("staged_sha256");
        long initSize = Long.parseLong(su2.get("init_boot_size"));
        File staged = store.suStagedInitBootFile();

        if (!expectedSha.equals(WorkflowState.sha256Local(staged)) || staged.length() != initSize) {
            ui.log("✗ 私有暂存 init_boot 摘要或大小异常，请重跑 SU-②");
            return false;
        }

        String devinfoNode = resolveDeviceNode("devinfo", live.slot);
        byte[] liveDevinfo = ops.readBlocks(devinfoNode, 0, (int) (ops.deviceSize(devinfoNode) / 4096L));
        byte[] livePkmd = DevInfo.extractPublicKey(liveDevinfo);
        if (!expectedFp.equals(WorkflowState.sha256Hex(livePkmd))) {
            ui.log("✗ 本机 devinfo 根公钥已变化，已中止（零写入）");
            return false;
        }

        File tmpPkmd = writeTempPrivateBytes("avb_su_flash_pkmd_", ".bin", livePkmd);
        try {
            avb.verifyImage(staged, tmpPkmd);
            String initDev = resolveDeviceNode("init_boot", live.slot);
            if (ops.deviceSize(initDev) != initSize) {
                ui.log("✗ 目标分区大小不匹配: " + initDev);
                return false;
            }

            String confirmMsg = "目标设备：" + live.summary() + "\n"
                    + "目标分区：" + initDev + "（仅刷写此单个分区，其余 7 个分区不动）\n"
                    + "签名公钥指纹：" + expectedFp.substring(0, 12) + "（已核对与本机 devinfo 一致）\n\n"
                    + "✓ 同 Key 更新/更换 SU 管理器不会触发清 data，数据完整保留。\n"
                    + "写入后将回读 SHA-256 并运行原版 avbroot avb verify-device 真机全链核验。";
            if (!ui.confirmCountdown("SU-③ 危险性确认 · 仅刷写 init_boot", confirmMsg, "确认写入 init_boot")) {
                ui.log("✗ 已取消，未写入任何分区");
                return false;
            }

            ui.log("→ 写入 init_boot → " + initDev);
            DeviceOps.FlashStepResult wr = ops.flashFileToDevice(staged, initDev);
            ui.log("  阶段状态(init_boot): " + wr.stageSummary());
            if (!wr.allOk()) {
                ui.log("✗ 写入或同步失败: " + wr.message);
                return false;
            }

            String devSha = ops.sha256Device(initDev, initSize);
            if (!expectedSha.equals(devSha)) {
                ui.log("✗ 回读 SHA-256 不一致！");
                ui.log("  预期: " + expectedSha);
                ui.log("  实际: " + devSha);
                return false;
            }
            ui.log("✓ 回读一致 init_boot (" + initDev + ")");

            ui.log("— 原版 avbroot 实机全链核验（avbroot avb verify-device）—");
            DeviceOps.OpResult dv = ops.runAvbrootVerifyDevice(avb.binaryPath(), tmpPkmd);
            if (!dv.ok) {
                ui.log("✗ 实机 avbroot verify-device 未通过，请勿直接重启！请重刷或恢复备份:");
                ui.log("  " + dv.message);
                return false;
            }
            ui.log("✓ 原版 avbroot 实机块设备全链校验通过！");

            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("schema_version", WorkflowState.SCHEMA_VERSION);
            live.writeTo(m);
            m.put("staged_sha256", expectedSha);
            m.put("time", now());
            store.writeMarker("su_s3_ok", m);

            if (ui.confirmReboot("SU 更新完成 · 立即重启？",
                    "✓ 新 init_boot 已写入并通过原版 avbroot 真机全链校验。\n\n"
                            + "因为仍使用同一把 AVB 信任根私钥，本次重启不会清 data，开机后会直接进入系统。")) {
                ui.log("重启中…");
                ops.reboot();
            } else {
                ui.log("✓ 已刷入并校验通过，稍后手动重启即可生效");
            }
            return true;
        } finally {
            safeDelete(tmpPkmd);
        }
    }

    // ------------------------------------------------------------ ① 备份当前分区

    public boolean runStepBackup() throws Exception {
        ActiveRun run = tryAcquireOperation("① 备份当前分区");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("① 备份当前分区")) return false;
            return runStepBackupLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepBackupLocked() throws Exception {
        clearAbort();
        if (!ui.confirmCountdown("① 备份当前分区 · 这一步会做什么", buildBackupText(), "开始备份")) {
            ui.log("已取消，未做任何改动");
            return false;
        }

        WorkflowState.DeviceIdentity live = checkEnvironment();
        if (live == null) return false;

        store.ensureDirs();
        store.clearMarkersFrom(1);

        ui.log("========== ① 备份当前分区 ==========");
        String dir = sharedBase + "/backup_"
                + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        if (!ops.mkdirs(dir)) {
            ui.log("✗ 无法创建当前分区备份目录: " + dir);
            return false;
        }
        ui.log("当前分区备份目录: " + dir);

        Map<String, WorkflowState.PartEntry> entries =
                new LinkedHashMap<String, WorkflowState.PartEntry>();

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
            entries.put(p, new WorkflowState.PartEntry(p, size, sha, md5));
            ui.log("  ✓ " + p + "  sha256=" + sha.substring(0, 16) + "…");
        }

        if (!exportInitBootRaw(dir)) return false;

        String rawSha = ops.sha256File(rawFile);
        long rawSize = ops.fileSize(rawFile);
        if (rawSha.isEmpty() || rawSize <= 0) {
            ui.log("✗ init_boot_raw 校验失败");
            return false;
        }

        String ts = now();
        WorkflowState.BackupManifest backupManifest = new WorkflowState.BackupManifest(
                live, dir, rawSha, rawSize, ts, entries);

        String manifestPath = dir + "/manifest.txt";
        if (!writeSharedTextVerified(manifestPath, backupManifest.formatHumanManifest())) {
            ui.log("✗ 写入或回读校验当前分区备份 manifest.txt 失败: " + manifestPath);
            return false;
        }

        store.writeBackupManifest(backupManifest);

        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("schema_version", WorkflowState.SCHEMA_VERSION);
        live.writeTo(m);
        m.put("raw_sha256", rawSha);
        m.put("raw_size", Long.toString(rawSize));
        m.put("backup_dir", dir);
        m.put("backup_manifest_sha256", backupManifest.digestSha256());
        m.put("time", ts);
        store.writeMarker("s1_ok", m);

        ui.log("✓ 当前分区备份完成：" + dir + "（私有备份清单与 manifest.txt 已核验）");
        ui.log("⚠ 请把该备份目录复制到手机之外（清 data 会删掉手机内文件）");
        ui.log("");
        ui.log("✓ ① 完成 —— 可以点「② 验收修补后的 init_boot」");
        return true;
    }

    private WorkflowState.DeviceIdentity checkEnvironment() {
        ui.log("========== 检查环境 ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root。请先取得临时 root（KernelSU 等）");
            return null;
        }
        ui.log("root: uid=0");
        try {
            ui.log("AVB 引擎: " + avb.version());
        } catch (Exception e) {
            ui.log("✗ 内置原版 avbroot 不可用: " + e.getMessage());
            return null;
        }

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

    private boolean exportInitBootRaw(String backupDir) {
        ui.log("========== 导出 init_boot_raw（原版 avbroot 解包）==========");
        File tmpInit = null;
        File tmpToml = null;
        File tmpRaw = null;
        try {
            if (!cacheDir.exists()) cacheDir.mkdirs();
            tmpInit = File.createTempFile("avb_init_src_", ".img", cacheDir);
            tmpToml = File.createTempFile("avb_init_info_", ".toml", cacheDir);
            tmpRaw = File.createTempFile("avb_init_raw_", ".img", cacheDir);
            DeviceOps.OpResult cpIn = ops.copySharedToPrivate(backupDir + "/init_boot.img", tmpInit);
            if (!cpIn.ok || !tmpInit.isFile() || tmpInit.length() <= 0) {
                ui.log("✗ 复制 init_boot 备份失败: " + cpIn.message);
                return false;
            }
            avb.unpackAppended(tmpInit, tmpToml, tmpRaw);
            File rawToExport = tmpRaw;
            File tmpClean = File.createTempFile("avb_init_clean_", ".img", cacheDir);
            try {
                AvbBackend.CleanInitBootResult cr = avb.stripSuFromInitBootRaw(tmpRaw, tmpClean);
                if (!"ALREADY_CLEAN".equals(cr.status)) {
                    ui.log("✓ 检测到当前 init_boot 已含旧 SU：" + cr.detail);
                    ui.log("  已自动剥离旧 SU，将导出干净的 init_boot_raw.img 供重新修补");
                    rawToExport = tmpClean;
                }
            } catch (AvbBackend.AvbBackendException stripErr) {
                // 测试夹具非标准 boot v4 镜像或多重叠加修补时，保留原解包 raw 并在日志提示
                if (stripErr.getMessage() != null && stripErr.getMessage().contains("多重叠加")) {
                    ui.log("⚠ " + stripErr.getMessage());
                }
            }
            try {
                long contentSize = rawToExport.length();
                DeviceOps.OpResult cpOut = ops.copyPrivateToShared(rawToExport, rawFile);
                if (!cpOut.ok) {
                    ui.log("✗ 导出 init_boot_raw 失败: " + cpOut.message);
                    return false;
                }
                long got = ops.fileSize(rawFile);
                if (got != contentSize) {
                    ui.log("✗ 导出大小不符: " + got + " != " + contentSize);
                    return false;
                }
                ui.log("✓ 已由原版 avbroot 解包导出 " + rawFile + "  (" + contentSize + " B)");
            } finally {
                safeDelete(tmpClean);
            }
        } catch (Exception e) {
            ui.log("✗ 解包 init_boot 失败: " + e.getMessage());
            return false;
        } finally {
            safeDelete(tmpInit);
            safeDelete(tmpToml);
            safeDelete(tmpRaw);
        }
        ui.log("");
        ui.log("【下一步 · 需要你手动做一次】");
        ui.log("1. 打开 KernelSU / KernelSU-Next 管理器");
        ui.log("2. 点「安装」→「选择文件」→ 选 " + rawFile);
        ui.log("3. 如果让你选 KMI / 内核版本，必须选：android13-5.15");
        ui.log("4. 生成补丁后，把它放到：" + patchFile);
        ui.log("5. 回来点「② 验收修补后的 init_boot」");
        return true;
    }

    // ------------------------------------------------------------ ② 验收修补后的 init_boot

    public boolean runStepCheckPatch() throws Exception {
        ActiveRun run = tryAcquireOperation("② 验收修补后的 init_boot");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("② 验收修补后的 init_boot")) return false;
            return runStepCheckPatchLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepCheckPatchLocked() throws Exception {
        clearAbort();
        WorkflowState.BackupManifest bm = verifyLiveAndStep1BackupManifest();
        if (bm == null) return false;

        store.clearMarkersFrom(2);
        if (!importAndValidatePatch(bm)) return false;

        File privPatch = store.privatePatchedInitBootFile();
        String patchSha = WorkflowState.sha256Local(privPatch);
        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("schema_version", WorkflowState.SCHEMA_VERSION);
        bm.identity.writeTo(m);
        m.put("raw_sha256", bm.rawSha256);
        m.put("raw_size", Long.toString(bm.rawSize));
        m.put("patch_sha256", patchSha);
        m.put("patch_size", Long.toString(privPatch.length()));
        m.put("time", now());
        store.writeMarker("s2_ok", m);

        ui.log("✓ 私有补丁副本已锁定: sha256=" + patchSha.substring(0, 16) + "…");
        ui.log("");
        ui.log("✓ ② 完成 —— 可以点「③ 准备签名密钥」");
        return true;
    }

    /** 仅 ② 负责从共享目录或下载目录导入补丁，并保存至私有副本验收 */
    private boolean importAndValidatePatch(WorkflowState.BackupManifest bm) throws Exception {
        ui.log("========== ② 验收修补后的 init_boot ==========");
        ui.log("指定位置: " + patchFile);

        long rawLen = ops.fileSize(rawFile);
        if (rawLen <= 0 || rawLen != bm.rawSize) {
            ui.log("✗ 找不到有效的 " + rawFile + "，请先执行「① 备份当前分区」");
            return false;
        }
        String rawSha = ops.sha256File(rawFile);
        if (rawSha.isEmpty() || !rawSha.equals(bm.rawSha256)) {
            ui.log("✗ init_boot_raw.img 与 ① 记录的 SHA-256 不一致，请重跑 ①");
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

        store.ensureDirs();
        File privPatch = store.privatePatchedInitBootFile();
        DeviceOps.OpResult copyRes = ops.copySharedToPrivate(patchFile, privPatch);
        if (!copyRes.ok || !privPatch.isFile()) {
            ui.log("✗ 复制补丁到私有目录失败: " + copyRes.message);
            return false;
        }
        return validatePrivatePatchFile(privPatch, bm.rawSize, bm.rawSha256);
    }

    private boolean validatePrivatePatchFile(File privPatch, long rawLen, String rawSha) throws Exception {
        ui.log("— 补丁校验 —");
        if (!privPatch.isFile()) {
            ui.log("✗ 私有补丁副本不存在");
            return false;
        }
        long len = privPatch.length();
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

    // ------------------------------------------------------------ ③ 准备签名密钥

    /**
     * ③ 仅负责加载已有或显式生成新密钥、验证密钥对并记录完整公钥指纹。
     * 严禁在 ③ 重导补丁、读取块分区或生成签名镜像。
     */
    public boolean runStepPrepareKey() throws Exception {
        ActiveRun run = tryAcquireOperation("③ 准备签名密钥");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("③ 准备签名密钥")) return false;
            return runStepPrepareKeyLocked(null, false);
        } finally {
            releaseOperation(run);
        }
    }

    /** ③ 强制生成一把全新 RSA-2048 密钥（换 Key 场景）；若已有旧私钥会先自动归档到 keys_old_<时间>/ */
    public boolean runStepGenerateNewKey() throws Exception {
        ActiveRun run = tryAcquireOperation("③ 生成全新签名密钥");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("③ 生成全新签名密钥")) return false;
            return runStepPrepareKeyLocked(null, true);
        } finally {
            releaseOperation(run);
        }
    }

    /** ③ 导入外部无密码 PKCS#8 RSA-2048 PEM 私钥并完成编码、指纹记录与 s3_ok 提交 */
    public boolean runStepImportKey(String importedPemText) throws Exception {
        ActiveRun run = tryAcquireOperation("③ 导入签名密钥");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("③ 导入签名密钥")) return false;
            return runStepPrepareKeyLocked(importedPemText, false);
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepPrepareKeyLocked(String importedPemText, boolean forceGenerateNew) throws Exception {
        clearAbort();
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }
        WorkflowState.BackupManifest bm = verifyLiveAndStep1BackupManifest();
        if (bm == null) return false;

        Map<String, String> s2 = verifyStep2MarkerAndPrivatePatch(bm);
        if (s2 == null) return false;

        KeyMaterial prevalidatedImport = null;
        if (importedPemText != null) {
            prevalidatedImport = validateImportedKeyBeforeCommit(importedPemText);
            if (prevalidatedImport == null) {
                return false;
            }
        }

        // 清理 ③~⑤ 旧状态与任何遗留签名包，确保 ③ 完成后尚无可刷写包
        store.ensureDirs();
        store.clearMarkersFrom(3);

        KeyMaterial key;
        if (prevalidatedImport != null) {
            archiveExistingKeysIfDifferent(WorkflowState.sha256Hex(prevalidatedImport.pkmd));
            key = saveImportedKeyForStep3(prevalidatedImport);
        } else if (forceGenerateNew) {
            archiveExistingKeysIfDifferent(null);
            key = generateAndSaveNewKeyForStep3();
        } else {
            key = loadOrGenerateKeyForStep3();
        }
        if (key == null) return false;

        byte[] pkmd = key.pkmd;
        String fpSha256 = WorkflowState.sha256Hex(pkmd);
        String fpShort = fpSha256.substring(0, 12);

        // 比对本机当前状态（green 原厂 / yellow 同 Key / yellow 换新 Key）
        String vbState = ops.getProp("ro.boot.verifiedbootstate");
        String prevDevinfoFp = readBackedUpDevinfoKeyFpQuietly(bm);
        boolean isYellow = "yellow".equalsIgnoreCase(vbState);
        boolean keyChanged = !(isYellow && fpSha256.equals(prevDevinfoFp));

        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("schema_version", WorkflowState.SCHEMA_VERSION);
        m.put("role", ROLE_KEY_READY);
        bm.identity.writeTo(m);
        m.put("fp_sha256", fpSha256);
        m.put("fp_short", fpShort);
        m.put("prev_devinfo_fp", prevDevinfoFp == null ? "" : prevDevinfoFp);
        m.put("key_changed", Boolean.toString(keyChanged));
        m.put("time", now());
        store.writeMarker("s3_ok", m);

        if (isYellow && !keyChanged) {
            ui.log("✓ 检测到本机已是 yellow 自签名态，且本次沿用与 devinfo 相同的原私钥（指纹 " + fpShort + "）");
            ui.log("  → 整链重刷后重启不会触发清 data。");
        } else if (isYellow) {
            String oldShort = (prevDevinfoFp != null && prevDevinfoFp.length() >= 12)
                    ? prevDevinfoFp.substring(0, 12) : "未知";
            ui.log("⚠ 检测到本机已是 yellow 自签名态，本次将把信任根从旧密钥(" + oldShort + ")更换为新密钥(" + fpShort + ")！");
            ui.log("  → 整链重刷后重启必然进入恢复界面要求清 data（旧私钥已自动归档至 keys_old_*/）。");
        }

        remindBackupKeys(fpShort, fpSha256, isYellow && !keyChanged);
        ui.log("✓ 密钥就绪并已通过原版 avbroot 编码校验（指纹 " + fpShort + "）");
        ui.log("⚠ 此时尚未生成刷写包；请先将私钥备份到手机之外，再执行「④ 签名备份镜像并生成刷写包」");
        return true;
    }

    /** 从 ① 备份的 devinfo.img 中读取当前设备已写入的用户公钥 SHA-256（不读块分区）；若无有效公钥则返回 null */
    private String readBackedUpDevinfoKeyFpQuietly(WorkflowState.BackupManifest bm) {
        File tmp = null;
        try {
            if (bm == null || bm.backupDir == null) return null;
            if (!cacheDir.exists()) cacheDir.mkdirs();
            tmp = File.createTempFile("avb_s3_devinfo_", ".img", cacheDir);
            DeviceOps.OpResult cp = ops.copySharedToPrivate(bm.backupDir + "/devinfo.img", tmp);
            if (!cp.ok || !tmp.isFile()) return null;
            byte[] dev = WorkflowState.readBytes(tmp);
            byte[] pk = DevInfo.extractPublicKey(dev);
            return WorkflowState.sha256Hex(pk);
        } catch (Exception ignored) {
            return null;
        } finally {
            safeDelete(tmp);
        }
    }

    /** 覆盖已有私钥前，自动将其归档到 /sdcard/AVBRoot/keys_old_<时间>/，避免丢掉旧信任根私钥 */
    private void archiveExistingKeysIfDifferent(String incomingFpSha256) {
        try {
            String pemPath = keysDir + "/avb_private.pem";
            String existingPem = ops.readSharedText(pemPath);
            if (existingPem == null || existingPem.trim().isEmpty()) return;
            if (incomingFpSha256 != null) {
                try {
                    String existingFp = WorkflowState.sha256Hex(encodePublicKeyViaAvbroot(existingPem));
                    if (incomingFpSha256.equals(existingFp)) return;
                } catch (Exception ignored) {
                }
            }
            String archDir = sharedBase + "/keys_old_"
                    + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
            if (!ops.mkdirs(archDir)) return;
            ops.copySharedFile(pemPath, archDir + "/avb_private.pem");
            if (ops.fileSize(keysDir + "/avb_pkmd.bin") > 0) {
                ops.copySharedFile(keysDir + "/avb_pkmd.bin", archDir + "/avb_pkmd.bin");
            }
            if (ops.fileSize(keysDir + "/key_info.txt") > 0) {
                ops.copySharedFile(keysDir + "/key_info.txt", archDir + "/key_info.txt");
            }
            ui.log("✓ 已自动归档旧私钥到: " + archDir);
        } catch (Exception e) {
            ui.log("⚠ 归档旧私钥时出现非致命异常: " + e.getMessage());
        }
    }

    private KeyMaterial generateAndSaveNewKeyForStep3() throws Exception {
        ui.log("========== ③ 生成全新签名密钥（换 Key）==========");
        if (!ops.mkdirs(keysDir)) {
            ui.log("✗ 无法创建密钥目录: " + keysDir);
            return null;
        }
        ui.log("正在显式生成全新 RSA-2048 密钥（几秒）…");
        byte[] pkcs8 = AvbKey.generatePkcs8();
        String pem = toPem(pkcs8);
        byte[] pkmd = encodePublicKeyViaAvbroot(pem);
        return saveImportedKeyForStep3(new KeyMaterial(pem, pkmd));
    }

    private KeyMaterial validateImportedKeyBeforeCommit(String importedPemText) {
        ui.log("========== ③ 校验导入私钥 ==========");
        if (importedPemText == null || importedPemText.trim().isEmpty()) {
            ui.log("✗ 导入文件为空");
            return null;
        }
        if (importedPemText.contains("ENCRYPTED PRIVATE KEY")) {
            ui.log("✗ 暂不支持带密码的加密私钥（ENCRYPTED PRIVATE KEY），已保留原有状态未覆盖");
            ui.log("  请先导出无密码 PKCS#8 PEM（可用 openssl pkcs8 -topk8 -nocrypt 转换）");
            return null;
        }
        if (!importedPemText.contains("PRIVATE KEY")) {
            ui.log("✗ 导入文件不是 PEM 私钥（缺少 PRIVATE KEY 头）");
            return null;
        }
        try {
            byte[] der = pemDecode(importedPemText);
            AvbKey.validateRsa2048Pkcs8(der);
            String normalizedPem = toPem(der);
            byte[] pkmd = encodePublicKeyViaAvbroot(normalizedPem);
            ui.log("✓ 导入私钥已通过 RSA-2048 PKCS#8 与原版 avbroot 编码校验");
            return new KeyMaterial(normalizedPem, pkmd);
        } catch (Exception e) {
            ui.log("✗ 导入私钥校验失败（已保留原有密钥未覆盖）: " + e.getMessage());
            return null;
        }
    }

    private KeyMaterial saveImportedKeyForStep3(KeyMaterial imported) throws Exception {
        if (!ops.mkdirs(keysDir)) {
            ui.log("✗ 无法创建密钥目录: " + keysDir);
            return null;
        }
        String pemPath = keysDir + "/avb_private.pem";
        if (!writeSharedTextVerified(pemPath, imported.pemText)) {
            ui.log("✗ 写入导入私钥失败: " + pemPath);
            return null;
        }
        String reloaded = ops.readSharedText(pemPath);
        if (reloaded == null || !Arrays.equals(encodePublicKeyViaAvbroot(reloaded), imported.pkmd)) {
            ui.log("✗ 导入私钥回读重加载核对失败");
            return null;
        }
        String fpSha = WorkflowState.sha256Hex(imported.pkmd);
        String fpShort = fpSha.substring(0, 12);
        if (!writeSharedBytesVerified(keysDir + "/avb_pkmd.bin", imported.pkmd)) {
            ui.log("✗ 保存 avb_pkmd.bin 失败");
            return null;
        }
        if (!writeSharedTextVerified(keysDir + "/key_info.txt", buildKeyInfoText(fpShort, fpSha))) {
            ui.log("✗ 保存 key_info.txt 失败");
            return null;
        }
        ui.log("✓ 导入私钥已保存并回读核对通过: " + pemPath);
        ui.log("公钥指纹(SHA-256): " + fpSha);
        return imported;
    }

    /** 仅允许在 ③ 调用：存在有效 PEM 则复用，不存在则显式生成新密钥；PEM 损坏则中止 */
    private KeyMaterial loadOrGenerateKeyForStep3() throws Exception {
        ui.log("========== ③ 准备签名密钥 ==========");
        if (!ops.mkdirs(keysDir)) {
            ui.log("✗ 无法创建密钥目录: " + keysDir);
            return null;
        }
        String pemPath = keysDir + "/avb_private.pem";
        String pem = ops.readSharedText(pemPath);
        byte[] pkmd;
        if (pem != null && !pem.trim().isEmpty()) {
            if (!pem.contains("PRIVATE KEY")) {
                ui.log("✗ 已有私钥文件格式无效: " + pemPath + "，已中止（不会覆盖）");
                return null;
            }
            try {
                AvbKey.validateRsa2048Pkcs8(pemDecode(pem));
                pkmd = encodePublicKeyViaAvbroot(pem);
            } catch (Exception e) {
                ui.log("✗ 解析或编码已有私钥失败: " + e.getMessage() + "，已中止（不会覆盖）");
                return null;
            }
            ui.log("✓ 读取到已有密钥并通过原版 avbroot 编码校验: " + pemPath);
        } else {
            ui.log("未检测到已有私钥，显式生成 RSA-2048 密钥（几秒）…");
            byte[] pkcs8 = AvbKey.generatePkcs8();
            pem = toPem(pkcs8);
            pkmd = encodePublicKeyViaAvbroot(pem);
            if (!writeSharedTextVerified(pemPath, pem)) {
                ui.log("✗ 保存新私钥失败: " + pemPath);
                return null;
            }
            String reloaded = ops.readSharedText(pemPath);
            if (reloaded == null || !Arrays.equals(encodePublicKeyViaAvbroot(reloaded), pkmd)) {
                ui.log("✗ 新密钥回读重加载核对失败");
                return null;
            }
            ui.log("✓ 新密钥已保存并回读核对通过: " + pemPath);
        }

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
        ui.log("公钥指纹(SHA-256): " + fpSha);
        return new KeyMaterial(pem, pkmd);
    }

    private byte[] encodePublicKeyViaAvbroot(String pemText) throws Exception {
        File tmpPem = writeTempPrivatePem(pemText);
        try {
            return avb.encodePublicKey(tmpPem);
        } finally {
            safeDelete(tmpPem);
        }
    }

    /**
     * 供 ④ 和 ⑤ 调用的严格密钥加载：绝不自动生成新密钥！
     * 必须存在有效 PEM，经原版 avbroot 编码出的公钥 SHA-256 必须等于预期指纹。
     */
    private KeyMaterial loadAndVerifyExistingKey(String expectedFpSha256, String expectedFpLabel) throws Exception {
        return loadAndVerifyExistingKey(expectedFpSha256, expectedFpLabel, false);
    }

    private KeyMaterial loadAndVerifyExistingKey(String expectedFpSha256, String expectedFpLabel,
                                                 boolean forSuSingleFlash) throws Exception {
        ui.log("========== 核对已有私钥 ==========");
        String pemPath = keysDir + "/avb_private.pem";
        String pem = ops.readSharedText(pemPath);
        if (pem == null || !pem.contains("PRIVATE KEY")) {
            ui.log("✗ 缺少私钥文件: " + pemPath);
            if (forSuSingleFlash) {
                String shortFp = (expectedFpSha256 != null && expectedFpSha256.length() >= 12)
                        ? expectedFpSha256.substring(0, 12) : String.valueOf(expectedFpSha256);
                ui.log("  「升级 / 更换 SU」仅单刷 init_boot，必须使用与本机 devinfo（指纹 " + shortFp + "）配套的原私钥，不能生成新密钥。");
                ui.log("  · 若机外有备份：请重新点 SU-① 选择「从文件导入私钥」，或放回该路径后重试；");
                ui.log("  · 若原私钥已丢失：请切回「首次完整刷写（6步）」使用新密钥整链重刷（会清 data）。");
            } else {
                ui.log("  为防止生成不配套的新密钥，④/⑤ 不允许自动生成密钥。");
                ui.log("  请放回原私钥，或重新执行「③ 准备签名密钥」。");
            }
            return null;
        }
        byte[] pkmd;
        try {
            AvbKey.validateRsa2048Pkcs8(pemDecode(pem));
            pkmd = encodePublicKeyViaAvbroot(pem);
        } catch (Exception e) {
            ui.log("✗ 私钥解析或 avbroot 编码失败: " + e.getMessage());
            return null;
        }
        String actualFp = WorkflowState.sha256Hex(pkmd);
        if (!actualFp.equals(expectedFpSha256)) {
            ui.log("✗ 私钥与" + expectedFpLabel + "记录的公钥指纹不配套！");
            ui.log("  当前私钥推导公钥 SHA-256: " + actualFp);
            ui.log("  预期记录公钥 SHA-256:     " + expectedFpSha256);
            if (forSuSingleFlash) {
                ui.log("  · 请导入与本机 devinfo 配套的原私钥；若原私钥已丢失，请切回「首次完整刷写（6步）」整链重刷（会清 data）。");
            }
            return null;
        }
        ui.log("✓ 私钥推导公钥与" + expectedFpLabel + "一致（指纹 " + actualFp.substring(0, 12) + "）");
        return new KeyMaterial(pem, pkmd);
    }

    // ------------------------------------------------------------ ④ 签名备份镜像并生成刷写包

    public static final String BACKUP_README =
            "这是一份 AVB 完整签名刷写包备份（PD2338 一键 Root）\n"
                    + "\n"
                    + "内容：\n"
                    + "  keys/                    私钥 + AVB 公钥 + 指纹信息\n"
                    + "  *.img                    7 个已签名 AVB 镜像 + 配套 devinfo.img\n"
                    + "  manifest.txt             各镜像大小 / MD5 / SHA-256 与槽位信息\n"
                    + "  init_boot_patched.img    KernelSU 修补后的 init_boot 私有验收副本\n"
                    + "\n"
                    + "用途：\n"
                    + "  1) 以后用同一把 key 重新刷入，不需要重新签名\n"
                    + "  2) 对系统做任何改动后，可以刷回这套镜像恢复 yellow 状态\n"
                    + "  3) 私钥在这里，换机/重装也能继续用同一信任根\n"
                    + "\n"
                    + "⚠ 必须把这个整个目录复制到手机之外：\n"
                    + "   电脑 / 移动硬盘 / U 盘 / 网盘 / 另一台手机\n"
                    + "   刷入后重启要清 data，手机内的内容会被全部删除。\n";

    /**
     * ④ 使用 ① 已备份的 8 份镜像、② 已验收的私有补丁和 ③ 准备好的密钥生成完整刷写包。
     * 严禁读取任何手机块分区；保留 ① 的备份目录原样；仅整套验证通过后提交 ④ 完成状态。
     */
    public boolean runStepBuildSignedPackage() throws Exception {
        ActiveRun run = tryAcquireOperation("④ 签名备份镜像并生成刷写包");
        if (run == null) return false;
        try {
            if (rejectIfFlashIncomplete("④ 签名备份镜像并生成刷写包")) return false;
            return runStepBuildSignedPackageLocked();
        } finally {
            releaseOperation(run);
        }
    }

    private boolean runStepBuildSignedPackageLocked() throws Exception {
        clearAbort();
        ui.log("========== ④ 签名备份镜像并生成刷写包 ==========");
        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }

        // 先失效旧的 ④/⑤ 完成状态与已暂存刷写包，避免校验失败或中途失败后 ⑤ 误消费旧包/半成品
        store.ensureDirs();
        store.clearMarkersFrom(4);

        try {
            // 1) 核对实时设备身份与 ① 私有备份清单
            WorkflowState.BackupManifest bm = verifyLiveAndStep1BackupManifest();
            if (bm == null) return false;
            WorkflowState.DeviceIdentity live = bm.identity;

            // 2) 核对 ② 私有补丁（绝不回退读取共享目录或下载目录）
            Map<String, String> s2 = verifyStep2MarkerAndPrivatePatch(bm);
            if (s2 == null) return false;

            // 3) 核对 ③ 密钥就绪标记与已有私钥（绝不自动生成新密钥）
            Map<String, String> s3 = store.readMarker("s3_ok");
            if (s3 == null || !WorkflowState.SCHEMA_VERSION.equals(s3.get("schema_version"))
                    || !ROLE_KEY_READY.equals(s3.get("role"))) {
                ui.log("✗ 缺少步骤 ③ 的有效密钥准备记录，请先执行「③ 准备签名密钥」");
                return false;
            }
            WorkflowState.DeviceIdentity s3Id = WorkflowState.DeviceIdentity.readFrom(s3);
            if (s3Id == null || live.diffAgainst(s3Id) != null) {
                ui.log("✗ 步骤 ③ 记录的设备/槽位与当前不一致，请重新执行 ③");
                return false;
            }
            String expectedFp = s3.get("fp_sha256");
            if (!WorkflowState.isHex(expectedFp, 64)) {
                ui.log("✗ 步骤 ③ 密钥指纹无效");
                return false;
            }
            KeyMaterial key = loadAndVerifyExistingKey(expectedFp, "步骤 ③");
            if (key == null) return false;
            byte[] pkmd = key.pkmd;

            // 4) 核对 ① 备份目录中的全部 8 份备份文件（大小 + SHA-256，绝不读块分区）
            if (!ops.isDir(bm.backupDir)) {
                ui.log("✗ 当前分区备份目录不存在: " + bm.backupDir);
                return false;
            }
            long totalBytes = 0;
            ui.log("— 核对 ① 当前分区备份（8 份镜像）—");
            for (int i = 0; i < WorkflowState.PART.length; i++) {
                String p = WorkflowState.PART[i];
                WorkflowState.PartEntry be = bm.parts.get(p);
                String srcPath = bm.backupDir + "/" + p + ".img";
                long sz = ops.fileSize(srcPath);
                if (sz != be.size) {
                    ui.log("✗ 备份文件缺失或大小不符: " + srcPath + " (" + sz + " != " + be.size + ")");
                    return false;
                }
                String actualSha = ops.sha256File(srcPath);
                if (!be.sha256.equals(actualSha)) {
                    ui.log("✗ 备份文件 SHA-256 与 ① 私有清单不符: " + p);
                    ui.log("   清单: " + be.sha256);
                    ui.log("   实际: " + actualSha);
                    return false;
                }
                totalBytes += be.size;
            }
            ui.log("✓ ① 的 8 份当前分区备份全部校验通过");

            File privPatch = store.privatePatchedInitBootFile();
            long patchedLen = privPatch.length();
            long freeKb = ops.freeSpaceKb(sharedBase);
            if (freeKb > 0) {
                long freeMb = freeKb / 1024L;
                long needMb = (totalBytes * 3L + patchedLen) / 1048576L + 64L;
                ui.log("剩余空间约 " + freeMb + " MB，生成并导出刷写包约需 " + needMb + " MB");
                if (freeMb < needMb) {
                    ui.log("✗ 空间不足，请清理后重试");
                    return false;
                }
            }

            // 5) 基于已校验的备份副本，调用原版 avbroot 在 staged_building/ 生成全部 8 份产物（① 备份目录原样不动）
            ui.log("— 基于 ① 备份副本 + ② 私有补丁 + ③ 密钥，调用原版 avbroot 生成刷写包 —");
            File tmpPem = writeTempPrivatePem(key.pemText);
            File tmpPkmd = writeTempPrivateBytes("avb_pkmd_", ".bin", pkmd);
            List<String> discoveredChains = null;
            try {
                for (int i = 0; i < WorkflowState.PART.length; i++) {
                    if (abort) {
                        ui.log("✗ 已停止");
                        return false;
                    }
                    String p = WorkflowState.PART[i];
                    WorkflowState.PartEntry be = bm.parts.get(p);
                    String srcBackup = bm.backupDir + "/" + p + ".img";
                    File buildOut = store.buildingImageFile(p);

                    // 先将 ① 的单份备份复制到私有临时工作文件并二次复核 SHA-256（防共享目录 TOCTOU）
                    File tmpCopy = new File(store.stagedBuildingDir, p + ".src.tmp");
                    try {
                        DeviceOps.OpResult copyRes = ops.copySharedToPrivate(srcBackup, tmpCopy);
                        if (!copyRes.ok || !tmpCopy.isFile() || tmpCopy.length() != be.size) {
                            ui.log("✗ 复制备份副本失败: " + p + " " + copyRes.message);
                            return false;
                        }
                        if (!be.sha256.equals(WorkflowState.sha256Local(tmpCopy))) {
                            ui.log("✗ 备份副本二次 SHA-256 校验失败（文件在读取过程中被改动）: " + p);
                            return false;
                        }

                        if ("devinfo".equals(p)) {
                            byte[] dev = WorkflowState.readBytes(tmpCopy);
                            byte[] patchedDev = DevInfo.patch(dev, pkmd);
                            WorkflowState.writeBytesAtomic(buildOut, patchedDev);
                            ui.log("✓ devinfo.img 已基于备份写入小端序公钥（is_unlocked=0, len=520 LE）");
                        } else if ("vbmeta".equals(p)) {
                            try {
                                discoveredChains = avb.resignRootVbmeta(
                                        tmpCopy, buildOut, tmpPem, pkmd, RESIGNED_CHAIN_CHILDREN, be.size);
                            } catch (AvbBackend.AvbBackendException ae) {
                                ui.log("✗ 主 vbmeta 重签被拒绝: " + ae.getMessage());
                                return false;
                            }
                            ui.log("✓ vbmeta 已由原版 avbroot 重签（发现链式分区: " + discoveredChains + "）");
                            for (String child : RESIGNED_CHAIN_CHILDREN) {
                                if (!discoveredChains.contains(child)) {
                                    ui.log("✗ 主 vbmeta 缺少预期链式分区描述符: " + child);
                                    return false;
                                }
                            }
                            for (String found : discoveredChains) {
                                if (!RESIGNED_CHAIN_CHILDREN.contains(found)) {
                                    ui.log("⚠ 主 vbmeta 包含额外链式分区（保持原公钥未改写）: " + found);
                                }
                            }
                        } else if ("init_boot".equals(p)) {
                            File tmpToml = new File(store.stagedBuildingDir, "init_boot.toml.tmp");
                            File tmpUnusedRaw = new File(store.stagedBuildingDir, "init_boot.raw.tmp");
                            try {
                                ui.log("  init_boot 备份底本 " + be.size + " B + 私有补丁 "
                                        + patchedLen + " B → 原版 avbroot 重打包…");
                                avb.unpackAppended(tmpCopy, tmpToml, tmpUnusedRaw);
                                avb.packAppended(tmpToml, privPatch, buildOut, tmpPem);
                            } catch (AvbBackend.AvbBackendException ae) {
                                ui.log("✗ init_boot 重签失败: " + ae.getMessage());
                                return false;
                            } finally {
                                safeDelete(tmpToml);
                                safeDelete(tmpUnusedRaw);
                            }
                            ui.log("✓ init_boot 已由原版 avbroot 重签（新内容 " + patchedLen + " B）");
                        } else {
                            // vbmeta_system / boot / vendor_boot / dtbo / recovery：原版 avbroot repack --force
                            try {
                                avb.repackPartition(tmpCopy, buildOut, tmpPem, be.size);
                            } catch (AvbBackend.AvbBackendException ae) {
                                ui.log("✗ " + p + " 重签失败: " + ae.getMessage());
                                return false;
                            }
                            ui.log("✓ " + p + " 已由原版 avbroot 重签（" + buildOut.length() + " B）");
                        }
                    } finally {
                        safeDelete(tmpCopy);
                    }
                }

                // 6) 对 staged_building/ 内全部 8 份产物做大小校验 + devinfo 校验 + 原版 avbroot 整链递归校验
                Map<String, WorkflowState.PartEntry> signedEntries =
                        new LinkedHashMap<String, WorkflowState.PartEntry>();
                for (int i = 0; i < WorkflowState.PART.length; i++) {
                    String p = WorkflowState.PART[i];
                    File built = store.buildingImageFile(p);
                    long expectedSize = bm.parts.get(p).size;
                    if (!built.isFile() || built.length() != expectedSize) {
                        ui.log("✗ 生成产物大小与备份不一致: " + p + " (" + built.length() + " != " + expectedSize + ")");
                        return false;
                    }
                    String sha = WorkflowState.sha256Local(built);
                    String md5 = WorkflowState.md5Local(built);
                    if (sha.isEmpty() || md5.isEmpty()) {
                        ui.log("✗ 计算生成产物摘要失败: " + p);
                        return false;
                    }
                    signedEntries.put(p, new WorkflowState.PartEntry(p, built.length(), sha, md5));
                }

                String chainErr = verifyPackageFullChain(
                        avb, store.buildingImageFile("devinfo"), store.buildingImageFile("vbmeta"), pkmd);
                if (chainErr != null) {
                    ui.log("✗ 原版 avbroot 整链校验失败（拒绝开放 ⑤）: " + chainErr);
                    return false;
                }
                ui.log("✓ 原版 avbroot 离线整链校验通过（devinfo → vbmeta → 全部 6 个子分区与内容哈希）");

            String pkgTime = now();
            String fpShort = expectedFp.substring(0, 12);
            WorkflowState.SignedManifest manifest = new WorkflowState.SignedManifest(
                    3, live, expectedFp, fpShort, pkgTime, bm.backupDir, signedEntries);
            String humanManifest = manifest.formatHumanManifest();

            // 7) 导出到共享 signed/ 并校验
            if (!ops.mkdirs(signedDir)) {
                ui.log("✗ 无法创建共享 signed/ 目录: " + signedDir);
                return false;
            }
            for (int i = 0; i < WorkflowState.PART.length; i++) {
                String p = WorkflowState.PART[i];
                File built = store.buildingImageFile(p);
                String sharedDst = signedDir + "/" + p + ".img";
                DeviceOps.OpResult cp = ops.copyPrivateToShared(built, sharedDst);
                if (!cp.ok || !signedEntries.get(p).sha256.equals(ops.sha256File(sharedDst))) {
                    ui.log("✗ 导出或回读校验 signed/" + p + ".img 失败");
                    return false;
                }
            }
            if (!writeSharedTextVerified(signedDir + "/manifest.txt", humanManifest)) {
                ui.log("✗ 写入或回读校验 signed/manifest.txt 失败");
                return false;
            }

            // 8) 导出可机外备份的完整刷写包 signed_backup_<ts>/ 并全量回读校验
            String tsDir = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
            String exportDir = backupSignedPrefix + tsDir;
            String exportKeysDir = exportDir + "/keys";
            if (!ops.mkdirs(exportDir) || !ops.mkdirs(exportKeysDir)) {
                ui.log("✗ 无法创建可导出刷写包目录: " + exportDir);
                return false;
            }
            ui.log("可导出完整刷写包目录: " + exportDir);

            for (int i = 0; i < WorkflowState.PART.length; i++) {
                if (abort) {
                    ui.log("✗ 已停止");
                    return false;
                }
                String p = WorkflowState.PART[i];
                DeviceOps.OpResult cp = ops.copyPrivateToShared(
                        store.buildingImageFile(p), exportDir + "/" + p + ".img");
                if (!cp.ok) {
                    ui.log("✗ 导出 " + p + ".img 失败: " + cp.message);
                    return false;
                }
            }

            String pemText = ops.readSharedText(keysDir + "/avb_private.pem");
            if (pemText == null || !writeSharedTextVerified(exportKeysDir + "/avb_private.pem", pemText)) {
                ui.log("✗ 导出私钥写入或校验失败");
                return false;
            }
            if (!writeSharedBytesVerified(exportKeysDir + "/avb_pkmd.bin", pkmd)) {
                ui.log("✗ 导出 avb_pkmd.bin 写入或校验失败");
                return false;
            }
            if (!writeSharedTextVerified(exportKeysDir + "/key_info.txt",
                    buildKeyInfoText(fpShort, expectedFp))) {
                ui.log("✗ 导出 key_info.txt 写入或校验失败");
                return false;
            }
            DeviceOps.OpResult cpPatch = ops.copyPrivateToShared(
                    privPatch, exportDir + "/init_boot_patched.img");
            if (!cpPatch.ok) {
                ui.log("✗ 导出 init_boot_patched.img 失败: " + cpPatch.message);
                return false;
            }
            if (!writeSharedTextVerified(exportDir + "/manifest.txt", humanManifest)) {
                ui.log("✗ 导出 manifest.txt 写入或回读校验失败");
                return false;
            }
            if (!writeSharedTextVerified(exportDir + "/README.txt", BACKUP_README)) {
                ui.log("✗ 导出 README.txt 写入或回读校验失败");
                return false;
            }

            ui.log("— 导出包全量回读校验 —");
            for (int i = 0; i < WorkflowState.PART.length; i++) {
                String p = WorkflowState.PART[i];
                String expectedSha = signedEntries.get(p).sha256;
                if (!expectedSha.equals(ops.sha256File(exportDir + "/" + p + ".img"))) {
                    ui.log("✗ 导出包回读校验失败: " + p + ".img");
                    return false;
                }
            }
            String backedPem = ops.readSharedText(exportKeysDir + "/avb_private.pem");
            if (backedPem == null) {
                ui.log("✗ 导出包私钥无法回读");
                return false;
            }
            if (!expectedFp.equals(WorkflowState.sha256Hex(encodePublicKeyViaAvbroot(backedPem)))) {
                ui.log("✗ 导出包私钥推导公钥与清单不一致");
                return false;
            }
            if (!expectedFp.equals(ops.sha256File(exportKeysDir + "/avb_pkmd.bin"))) {
                ui.log("✗ 导出包 avb_pkmd.bin 回读不一致");
                return false;
            }
            if (!humanManifest.equals(ops.readSharedText(exportDir + "/manifest.txt"))) {
                ui.log("✗ 导出包 manifest.txt 回读内容不一致");
                return false;
            }
            if (!BACKUP_README.equals(ops.readSharedText(exportDir + "/README.txt"))) {
                ui.log("✗ 导出包 README.txt 回读内容不一致");
                return false;
            }
            if (!WorkflowState.sha256Local(privPatch)
                    .equals(ops.sha256File(exportDir + "/init_boot_patched.img"))) {
                ui.log("✗ 导出包 init_boot_patched.img 回读不一致");
                return false;
            }

            // 9) 整套校验全部通过后，原子提交私有刷写副本、SignedManifest 与 s4_ok
            for (int i = 0; i < WorkflowState.PART.length; i++) {
                String p = WorkflowState.PART[i];
                Files.move(store.buildingImageFile(p).toPath(),
                        store.stagedImageFile(p).toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            }
            store.writeSignedManifest(manifest);

            Map<String, String> s4 = new LinkedHashMap<String, String>();
            s4.put("schema_version", WorkflowState.SCHEMA_VERSION);
            s4.put("role", ROLE_SIGNED_PACKAGE);
            live.writeTo(s4);
            s4.put("dir", exportDir);
            s4.put("backup_dir", bm.backupDir);
            s4.put("key_fp_sha256", manifest.keyFpSha256);
            s4.put("key_changed", s3.getOrDefault("key_changed", "true"));
            s4.put("manifest_time", manifest.time);
            s4.put("manifest_sha256", manifest.digestSha256());
            s4.put("time", now());
            store.writeMarker("s4_ok", s4);

            ui.log("✓ 7 个已签名 AVB 镜像 + devinfo.img + 私钥 + manifest.txt + README.txt 全部校验一致");
            ui.log("✓ ④ 完成 —— 已生成完整刷写包：" + exportDir);

            ui.showInfo("④ 完整刷写包已生成 · 请复制到手机之外",
                    "导出目录：\n"
                            + "   " + exportDir + "\n\n"
                            + "里面包含：\n"
                            + "   keys/                  私钥（指纹 " + fpShort + "）\n"
                            + "   *.img                  7 个签名镜像 + devinfo.img\n"
                            + "   manifest.txt           各镜像 MD5 / SHA-256\n"
                            + "   init_boot_patched.img  私有验收后的修补镜像\n"
                            + "   README.txt             说明\n\n"
                            + "⚠ 请先把该目录复制到手机之外，再进行「⑤ 刷入并验证」。");
                return true;
            } finally {
                safeDelete(tmpPem);
                safeDelete(tmpPkmd);
            }
        } finally {
            store.clearStagedBuilding();
        }
    }

    // ------------------------------------------------------------ ⑤ 刷入并验证

    public boolean runStepFlash() throws Exception {
        ActiveRun run = tryAcquireOperation("⑤ 刷入并验证");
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
        ui.log("========== ⑤ 刷入并验证（安全预检查）==========");

        if (!ops.isRoot()) {
            ui.log("✗ 没有 root 权限");
            return false;
        }

        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String envErr = live.validateSupported();
        if (envErr != null) {
            ui.log("✗ 设备/系统校验失败: " + envErr);
            return false;
        }

        WorkflowState.SignedManifest manifest = store.readSignedManifest();
        if (manifest == null) {
            ui.log("✗ 缺少私有刷写清单，请先执行「④ 签名备份镜像并生成刷写包」");
            return false;
        }
        String diff = live.diffAgainst(manifest.identity);
        if (diff != null) {
            ui.log("✗ 实时设备状态与刷写清单不一致，已中止刷写: " + diff);
            return false;
        }

        WorkflowState.FlashJournal existingJournal = store.readFlashJournal();
        boolean hasIncompleteJournal = existingJournal != null && existingJournal.isIncomplete();
        boolean resumingSame = hasIncompleteJournal && existingJournal.matchesManifest(manifest);

        if (hasIncompleteJournal && !resumingSame) {
            // 存在未完成但不匹配的刷写日志：在确认框前立即返回失败，严禁改写旧日志、私有镜像或写入任何分区
            ui.log("✗ 检测到未完成的刷写日志，但其与当前私有刷写清单不匹配，已中止（未弹出确认框、未写入任何分区）！");
            ui.log("  旧日志事务: slot=" + existingJournal.slot
                    + " key=" + existingJournal.keyFpSha256.substring(0, 12)
                    + " manifest_time=" + existingJournal.manifestTime);
            ui.log("  当前清单:   slot=" + manifest.identity.slot
                    + " key=" + manifest.keyFpSha256.substring(0, 12)
                    + " manifest_time=" + manifest.time);
            ui.log(existingJournal.summaryText());
            ui.log("  已完整保留旧日志与原私有镜像，请核对恢复材料后再处理。");
            return false;
        }

        boolean recoveredLegacy = false;
        if (resumingSame) {
            // 中断续刷（包括从旧版 v2 升级后恢复未完成事务）：继续使用原事务绑定的私有镜像、清单和日志
            ui.log("⚠ 检测到未完成的刷写事务，将使用原事务材料进入恢复续刷流程：");
            ui.log(existingJournal.summaryText());
            Map<String, String> s4 = store.readMarker("s4_ok");
            if (manifest.version != 3 || !isValidV3Step4Marker(s4, manifest, live, null)) {
                recoveredLegacy = true;
            }
        } else {
            // 无未完成日志：首次刷写必须在引擎入口强校验 ④ 已完成且与本次刷写清单精确匹配
            if (manifest.version != 3) {
                ui.log("✗ 检测到旧版本（v" + manifest.version + "）刷写清单，首次刷写拒绝复用；请按新流程重新执行 ①~④");
                return false;
            }
            Map<String, String> s3 = store.readMarker("s3_ok");
            if (s3 == null || !WorkflowState.SCHEMA_VERSION.equals(s3.get("schema_version"))
                    || !ROLE_KEY_READY.equals(s3.get("role"))
                    || !manifest.keyFpSha256.equals(s3.get("fp_sha256"))) {
                ui.log("✗ 步骤 ③ 密钥状态缺失或与刷写清单指纹不匹配，已中止（未写入任何分区）");
                return false;
            }
            Map<String, String> s4 = store.readMarker("s4_ok");
            if (!isValidV3Step4Marker(s4, manifest, live, s3.get("fp_sha256"))) {
                ui.log("✗ 缺少有效的步骤 ④ 完成记录，或完成记录与本次刷写清单不匹配，已中止（未写入任何分区）");
                ui.log("  请先完成「④ 签名备份镜像并生成刷写包」。");
                return false;
            }
            WorkflowState.BackupManifest bm = verifyLiveAndStep1BackupManifest();
            if (bm == null) return false;
            if (!bm.backupDir.equals(s4.get("backup_dir"))) {
                ui.log("✗ 步骤 ④ 刷写包并非基于当前 ① 备份生成，请重新执行 ④");
                return false;
            }
        }

        ui.log("✓ 设备/版本/槽位核对通过: " + live.summary());

        // 严禁自动生成密钥：校验已有私钥推导公钥与清单一致
        KeyMaterial key = loadAndVerifyExistingKey(manifest.keyFpSha256, "刷写清单");
        if (key == null) return false;
        byte[] pkmd = key.pkmd;

        // 首次写入前全量校验私有暂存的 8 个镜像（大小、SHA-256、AVB 签名/公钥、目标分区大小）
        if (!verifyAllStagedImages(manifest, pkmd, true)) {
            return false;
        }
        ui.log("✓ 8 个私有镜像 SHA-256、公钥签名与目标槽位(" + live.slot + ")分区大小全部一致");

        if (abort) {
            ui.log("✗ 已取消，未写入任何分区");
            return false;
        }

        // 10 秒倒计时危险性确认（确认前取消属于普通取消）
        Map<String, String> s4KeyFlag = store.readMarker("s4_ok");
        boolean willChangeKey = (s4KeyFlag == null) || !"false".equals(s4KeyFlag.get("key_changed"));
        String confirmMsg = buildFlashText(live, manifest, resumingSame ? existingJournal : null, willChangeKey);
        if (!ui.confirmCountdown("⑤ 刷入并验证 · 危险性确认（槽位 " + live.slot + "）",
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
                    ui.log("⚠ 切勿重启！重启按钮与 ①~④ 已锁定，请重新执行「⑤ 刷入并验证」补齐剩余分区。");
                    return false;
                }

                String dev = resolveDeviceNode(part, live.slot);
                File stagedFile = store.stagedImageFile(part);
                WorkflowState.PartEntry entry = manifest.parts.get(part);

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

                inActiveFlashWrite = true;
                journal.partStatus.put(part, WorkflowState.PartStatus.WRITING);
                journal.partDetail.put(part, "setrw=PENDING write=PENDING sync=PENDING setro=PENDING readback=PENDING");
                store.writeFlashJournal(journal);

                ui.log("→ 写入 " + part + " (" + (entry.size / 1048576) + " MB) → " + dev);
                DeviceOps.FlashStepResult wr = ops.flashFileToDevice(stagedFile, dev);
                ui.log("  阶段状态(" + part + "): " + wr.stageSummary());

                if (!wr.setRwOk || !wr.ddOk) {
                    String detail = wr.stageSummary() + " readback=SKIPPED";
                    journal.partStatus.put(part, WorkflowState.PartStatus.FAILED);
                    journal.partDetail.put(part, detail);
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "写入失败(" + part + "): " + detail
                            + (wr.message.isEmpty() ? "" : " | " + wr.message);
                    store.writeFlashJournal(journal);
                    ui.log("✗ 写入失败: " + part + " (" + detail + ") " + wr.message);
                    ui.log(journal.summaryText());
                    ui.log("⚠ 切勿重启！重启按钮已禁用，请排查原因后重跑 ⑤ 或从备份恢复。");
                    return false;
                }

                if (!wr.syncOk || !wr.setRoOk) {
                    // dd 成功，但 sync 或 blockdev --setro 失败：如实记录回读与各阶段状态并立即中止
                    String devSha = ops.sha256Device(dev, entry.size);
                    boolean rbOk = entry.sha256.equals(devSha);
                    String detail = wr.stageSummary() + " readback=" + (rbOk ? "OK" : "FAIL");
                    journal.partStatus.put(part, WorkflowState.PartStatus.FAILED);
                    journal.partDetail.put(part, detail);
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "写入后续阶段失败(" + part + "): " + detail
                            + (wr.message.isEmpty() ? "" : " | " + wr.message);
                    store.writeFlashJournal(journal);
                    ui.log("✗ 写入后续阶段失败(" + part + "): " + detail
                            + (wr.message.isEmpty() ? "" : " | " + wr.message));
                    ui.log(journal.summaryText());
                    ui.log("⚠ 切勿重启！虽已写入分区，但同步或恢复只读失败，已停止后续分区写入并禁用重启。");
                    return false;
                }

                journal.partStatus.put(part, WorkflowState.PartStatus.WRITTEN);
                journal.partDetail.put(part, wr.stageSummary() + " readback=PENDING");
                store.writeFlashJournal(journal);

                String devSha = ops.sha256Device(dev, entry.size);
                if (!entry.sha256.equals(devSha)) {
                    String detail = wr.stageSummary() + " readback=FAIL";
                    journal.partStatus.put(part, WorkflowState.PartStatus.FAILED);
                    journal.partDetail.put(part, detail);
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "回读不一致(" + part + "): " + detail;
                    store.writeFlashJournal(journal);
                    ui.log("✗ 回读不一致: " + part + " (" + detail + ")");
                    ui.log("   清单 SHA-256: " + entry.sha256);
                    ui.log("   分区 SHA-256: " + devSha);
                    ui.log(journal.summaryText());
                    ui.log("⚠ 切勿重启！重启按钮已禁用，请重刷 ⑤ 或从备份恢复。");
                    return false;
                }

                journal.partStatus.put(part, WorkflowState.PartStatus.VERIFIED);
                journal.verifiedSha256.put(part, devSha);
                journal.partDetail.put(part, wr.stageSummary() + " readback=OK");
                store.writeFlashJournal(journal);
                ui.log("  ✓ 回读一致 " + part + " (" + dev + ", " + wr.stageSummary() + " readback=OK)");
            }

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

            ui.log("— 原版 avbroot 实机全链核验（avbroot avb verify-device）—");
            File tmpDevicePkmd = writeTempPrivateBytes("avb_dev_pkmd_", ".bin", pkmd);
            try {
                DeviceOps.OpResult devVerify = ops.runAvbrootVerifyDevice(avb.binaryPath(), tmpDevicePkmd);
                if (!devVerify.ok) {
                    journal.status = WorkflowState.TxStatus.FAILED;
                    journal.lastError = "实机 avbroot verify-device 失败: " + devVerify.message;
                    store.writeFlashJournal(journal);
                    ui.log("✗ 实机 avbroot verify-device 未通过，已锁定重启！");
                    ui.log("  " + devVerify.message);
                    return false;
                }
                ui.log("✓ 原版 avbroot 实机块设备全链校验通过");
            } finally {
                safeDelete(tmpDevicePkmd);
            }

            journal.status = WorkflowState.TxStatus.VERIFIED_ALL;
            journal.lastError = "";
            store.writeFlashJournal(journal);

            Map<String, String> s5 = new LinkedHashMap<String, String>();
            s5.put("schema_version", WorkflowState.SCHEMA_VERSION);
            live.writeTo(s5);
            s5.put("key_fp_sha256", manifest.keyFpSha256);
            Map<String, String> s4ForKey = store.readMarker("s4_ok");
            s5.put("key_changed", s4ForKey != null ? s4ForKey.getOrDefault("key_changed", "true") : "true");
            s5.put("manifest_time", manifest.time);
            s5.put("manifest_sha256", manifest.digestSha256());
            if (recoveredLegacy) {
                s5.put("recovered_legacy", "true");
            }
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
            ui.log("  请重新执行「⑤ 刷入并验证」完成整套写入与校验后再重启。");
            return false;
        }
        Map<String, String> s5Marker = store.readMarker("s5_ok");
        boolean keyChanged = (s5Marker == null) || !"false".equals(s5Marker.get("key_changed"));
        String msg;
        if (!keyChanged) {
            msg = "✓ 8 个分区均已写入并完成 avbroot 真机校验。\n\n"
                    + "【同 Key 整链重刷提示】\n"
                    + "本次使用的私钥与本机 devinfo 原先信任的公钥完全一致，未更换 AVB 信任根，重启后不会要求清 data，手机闪过黄字后将直接进入系统。";
        } else {
            msg = "✓ 8 个分区均已写入并完成 avbroot 真机校验。\n\n"
                    + "【更换 AVB 信任根 Key 后重启的正常现象（不要慌）】\n"
                    + "1. 开机第一屏会出现黄色感叹号 / 黄字警告，说明 Bootloader 已接受你的新自定义公钥；\n"
                    + "2. 手机大概会自动重启 2～3 次，然后进入「设备或系统受损」界面（有 修复 / 清除 / 关机 选项）；\n"
                    + "3. 请在该界面点击「清除」（清空 data），切勿点「修复」（修复会覆写回原厂分区）；\n"
                    + "4. 清除完成后手机会再重启一次（闪过黄字），随后即可正常进入系统。（以后同 Key 重刷不会再清 data）\n\n"
                    + "【为什么会这样（原理）】\n"
                    + "TEE / KeyMint 会把 /data 的加密密钥与 AVB 信任根公钥绑定。每当 AVB 信任根公钥发生变化（原厂 → 自定义，或旧 Key → 新 Key），KeyMint 都会拒绝解密旧 /data，连续启动失败 2～3 次后自动进入恢复界面要求清 data；清空后系统会用新公钥重新生成并绑定密钥。\n\n"
                    + "⚠ 清 data 会删除手机内的 " + keysDir + " 与 " + signedDir + "，请确认新私钥与刷写包已备份到手机之外！";
        }
        if (!ui.confirmReboot("⑥ 确认重启 · 重要提示", msg)) {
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

    // ------------------------------------------------------------ 前置校验辅助

    private WorkflowState.BackupManifest verifyLiveAndStep1BackupManifest() {
        WorkflowState.DeviceIdentity live = WorkflowState.DeviceIdentity.readLive(ops);
        String envErr = live.validateSupported();
        if (envErr != null) {
            ui.log("✗ 设备/系统校验失败: " + envErr);
            return null;
        }
        Map<String, String> s1 = store.readMarker("s1_ok");
        WorkflowState.BackupManifest bm = store.readBackupManifest();
        if (s1 == null || !WorkflowState.SCHEMA_VERSION.equals(s1.get("schema_version"))
                || bm == null) {
            ui.log("✗ 缺少有效的步骤 ① 当前分区备份记录，请先执行「① 备份当前分区」");
            return null;
        }
        if (!bm.digestSha256().equals(s1.get("backup_manifest_sha256"))) {
            ui.log("✗ 步骤 ① 私有备份清单摘要不匹配，请重新执行「① 备份当前分区」");
            return null;
        }
        String diff = live.diffAgainst(bm.identity);
        if (diff != null) {
            ui.log("✗ 当前设备状态与 ① 备份时不一致，已中止: " + diff);
            ui.log("  请重新从「① 备份当前分区」开始。");
            return null;
        }
        return bm;
    }

    private Map<String, String> verifyStep2MarkerAndPrivatePatch(WorkflowState.BackupManifest bm)
            throws Exception {
        Map<String, String> s2 = store.readMarker("s2_ok");
        if (s2 == null || !WorkflowState.SCHEMA_VERSION.equals(s2.get("schema_version"))) {
            ui.log("✗ 缺少步骤 ② 的私有补丁验收记录，请先执行「② 验收修补后的 init_boot」");
            return null;
        }
        if (!bm.rawSha256.equals(s2.get("raw_sha256"))) {
            ui.log("✗ 步骤 ② 记录的 raw 摘要与 ① 不一致，请重新执行 ②");
            return null;
        }
        File privPatch = store.privatePatchedInitBootFile();
        if (!validatePrivatePatchFile(privPatch, bm.rawSize, bm.rawSha256)) {
            return null;
        }
        String expectedPatchSha = s2.get("patch_sha256");
        String actualPatchSha = WorkflowState.sha256Local(privPatch);
        if (expectedPatchSha == null || !expectedPatchSha.equals(actualPatchSha)) {
            ui.log("✗ 私有补丁副本 SHA-256 与 ② 验收记录不符（疑似被改动），已中止");
            return null;
        }
        return s2;
    }

    private boolean verifyAllStagedImages(WorkflowState.SignedManifest manifest,
                                          byte[] pkmd, boolean checkLiveBlockDevices) {
        for (int i = 0; i < WorkflowState.PART.length; i++) {
            String p = WorkflowState.PART[i];
            WorkflowState.PartEntry entry = manifest.parts.get(p);
            if (entry == null) {
                ui.log("✗ 刷写清单缺少分区项: " + p);
                return false;
            }
            File staged = store.stagedImageFile(p);
            if (!staged.isFile() || staged.length() != entry.size) {
                ui.log("✗ 私有镜像缺失或大小异常: " + p + "（请重新执行 ④）");
                return false;
            }
            String actualSha = WorkflowState.sha256Local(staged);
            if (!entry.sha256.equals(actualSha)) {
                ui.log("✗ 私有镜像 SHA-256 与刷写清单不符: " + p);
                ui.log("   清单: " + entry.sha256);
                ui.log("   实际: " + actualSha);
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
        String chainErr = verifyPackageFullChain(
                avb, store.stagedImageFile("devinfo"), store.stagedImageFile("vbmeta"), pkmd);
        if (chainErr != null) {
            ui.log("✗ 私有刷写包原版 avbroot 整链核对失败: " + chainErr);
            return false;
        }
        return true;
    }

    /**
     * 独立整链父子信任关系核验：
     * 1) 校验 devinfo 小端序 0x94 长度与锁定标志，提取根公钥；
     * 2) 调用原版 `avbroot avb verify -i vbmeta.img -p <rootPkmd>` 递归校验顶层 vbmeta 及全部链式子分区与内容哈希。
     */
    static String verifyPackageFullChain(AvbBackend avb, File devinfoFile,
                                         File rootVbmetaFile, byte[] expectedPkmd) {
        File tmpPkmd = null;
        try {
            byte[] dev = WorkflowState.readBytes(devinfoFile);
            String devErr = DevInfo.verify(dev, expectedPkmd);
            if (devErr != null) {
                return devErr;
            }
            byte[] rootPkmd = DevInfo.extractPublicKey(dev);
            File dir = rootVbmetaFile.getParentFile();
            tmpPkmd = File.createTempFile("avb_verify_pkmd_", ".bin", dir);
            WorkflowState.writeBytesAtomic(tmpPkmd, rootPkmd);
            avb.verifyImage(rootVbmetaFile, tmpPkmd);
            return null;
        } catch (Exception e) {
            return e.getMessage() != null ? e.getMessage() : e.toString();
        } finally {
            safeDelete(tmpPkmd);
        }
    }

    private File writeTempPrivatePem(String pemText) throws IOException {
        return writeTempPrivateBytes("avb_key_", ".pem", pemText.getBytes(StandardCharsets.UTF_8));
    }

    private File writeTempPrivateBytes(String prefix, String suffix, byte[] data) throws IOException {
        if (!cacheDir.exists()) cacheDir.mkdirs();
        File f = File.createTempFile(prefix, suffix, cacheDir);
        WorkflowState.writeBytesAtomic(f, data);
        return f;
    }

    private static void safeDelete(File f) {
        if (f != null && f.exists()) {
            f.delete();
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

    private void remindBackupKeys(String fpShort, String fpSha256, boolean sameKeyYellow) {
        String extra = sameKeyYellow
                ? "✓ 本次沿用与当前 devinfo 相同的原私钥，整链重刷后重启不会清 data；仍建议确保机外保留私钥备份。\n"
                : "⚠ 本次将更换 AVB 信任根公钥，刷入后重启必然要求清空 data，手机内的 keys 目录会被一起删除。\n";
        ui.showInfo("⚠ 签名密钥已就绪 · 请确认私钥已机外备份",
                "这是整套方案的信任根：\n\n"
                        + "   " + keysDir + "/avb_private.pem\n"
                        + "   指纹(短): " + fpShort + "\n"
                        + "   SHA-256: " + fpSha256 + "\n\n"
                        + "备份到手机之外：\n"
                        + "   · 电脑 / 移动硬盘 / U 盘 / 网盘 / 另一台手机\n\n"
                        + extra
                        + "下一步「④ 签名备份镜像并生成刷写包」将基于 ① 备份、② 私有补丁与本密钥生成完整刷写包。");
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
                + "2) 备份当前分区（devinfo + 7 个链式分区）\n"
                + "   逐个导出当前分区备份，写入已回读校验的 manifest.txt，\n"
                + "   并把 8 份备份的大小与 SHA-256 存入应用私有备份清单，供 ④ 离线签名核验。\n\n"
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
                                  WorkflowState.FlashJournal resumeJournal,
                                  boolean willChangeKey) {
        StringBuilder sb = new StringBuilder();
        sb.append("目标设备：").append(live.summary()).append('\n');
        sb.append("目标槽位：").append(live.slot).append("（7 个槽位分区先写，最后写 devinfo）\n");
        sb.append("公钥指纹：").append(manifest.keyFpShort).append('\n');
        if (resumeJournal != null) {
            sb.append("\n⚠ 本次为中断恢复刷写：\n").append(resumeJournal.summaryText()).append('\n');
        }
        if (willChangeKey) {
            sb.append("\n⚠ 本次将更换 AVB 信任根公钥（原厂→新Key 或 旧Key→新Key）。\n")
                    .append("  重启后必然出现黄字并进入恢复界面要求清空 data。\n")
                    .append("  清 data 会删除手机内部存储，包括：\n")
                    .append("   ").append(keysDir).append('\n')
                    .append("   ").append(signedDir).append("\n\n")
                    .append("请确认已把新私钥和完整刷写包备份复制到手机之外。\n");
        } else {
            sb.append("\n✓ 本次沿用与当前 devinfo 相同的原私钥整链重刷，重启后不会清 data。\n\n");
        }
        sb.append("开始写入后若中断或失败，①~④ 与重启功能将被锁定，直到重新刷完并验证全部 8 个分区一致。");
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
