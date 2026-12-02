package com.local.avbflash;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 离线安全回归测试套件（不依赖真机、不依赖外部固件夹具，可在 CI / 本地直接运行）。
 *
 * 覆盖全部 6 项审计发现：
 *  1) [P0] A 槽完成 ①~④ → 模拟重建 Activity（全新 FlashEngine）→ 进入 ⑤ → 断言全部写向 *_a + devinfo，*_b 零写入，且 devinfo 最后写入
 *  2) [P0] 槽位/机型/构建版本不匹配拦截 + 无效槽位拒绝（无默认 _b）
 *  3) [P0] 共享目录伪造 state/s4_ok 注入无效 + Download 恶意文件名拒绝 + Shell stdin 参数传递抗注入实测
 *  4) [P1] 共享 signed/ 同尺寸篡改镜像被忽略（使用已校验私有副本）+ 私有副本损坏拒刷 + 回读不一致中止
 *  5) [P1] 首次写入前允许普通取消；写入中停止/失败持久化每分区进度并禁用重启；恢复流程补刷并验全后解锁重启
 *  6) [P1] ④/⑤ 私钥缺失中止（绝不自动生成新密钥）+ 错私钥指纹拦截 + 镜像内嵌公钥不符拦截
 *  7) [Bug] 原厂 manifest.txt、signed/manifest.txt、signed_backup/manifest.txt 与 README.txt 真实落盘且回读校验，写失败则步骤失败
 */
public final class FlashEngineTest {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        AvbKey stockKey = AvbKey.generate();
        runTest("1. P0 槽位恢复：A 槽完成 ④ → 重建 Activity → ⑤ 仅写 *_a 且 devinfo 最后写",
                () -> testSlotARecreationAndFlashTargets(stockKey));
        runTest("2. P0 设备/版本/槽位变更校验与无默认槽位",
                () -> testDeviceBuildSlotMismatchRejection(stockKey));
        runTest("3. P0 共享状态隔离、恶意下载文件名拦截与 Shell 参数防注入",
                () -> testShellInjectionAndSharedStateIsolation(stockKey));
        runTest("4. P1 同尺寸篡改镜像拦截、私有副本刷写与清单基准回读校验",
                () -> testSameSizeTamperAndReadbackVerification(stockKey));
        runTest("5. P1 写前普通取消、写中停止持久化进度、重启锁定与恢复续刷",
                () -> testStopCancelInterruptLockoutAndRecovery(stockKey));
        runTest("6. P1 私钥缺失/错配在 ④/⑤ 严格中止（绝不自动生成）",
                () -> testKeyMissingAndMismatchRejection(stockKey));
        runTest("7. 确定性缺陷：原厂/签名 manifest.txt 与 README.txt 写盘与回读核验",
                () -> testManifestAndReadmeWrittenAndVerified(stockKey));
        runTest("8. 复审 P1：刷写中断后拦截 ①~④ 保护清单，随后 ⑤ 仍可完整恢复",
                () -> testInterruptBlocksSteps1To4AndPreservesRecovery(stockKey));
        runTest("9. 复审 P1：⑤ 写入中重建第二个实例，互斥锁拒绝并发刷写/备份/重签",
                () -> testMidFlashRecreationBlocksConcurrentEngine(stockKey));
        runTest("10. 复审 P1：刷写日志原子替换故障注入（替换前后终止必可读旧或新完整记录）",
                () -> testFlashJournalAtomicReplaceFaultInjection(stockKey));
        runTest("11. 复审 P1：原子移动不支持时保留旧日志、上报失败且停止后续分区写入",
                () -> testAtomicMoveNotSupportedAbortsBeforeNextPartition(stockKey));

        System.out.println("\n==========================================");
        System.out.println("ALL " + passed + " REGRESSION TESTS PASSED ✔");
        System.out.println("==========================================");
    }

    private interface TestBody {
        void run() throws Exception;
    }

    private static void runTest(String name, TestBody body) throws Exception {
        System.out.println("\n--- " + name + " ---");
        body.run();
        passed++;
        System.out.println("PASS: " + name);
    }

    // =========================================================================
    // Test 1: A 槽完成 ①~④ → 模拟重建 Activity → ⑤ 仅写 *_a + devinfo，且 devinfo 最后
    // =========================================================================
    private static void testSlotARecreationAndFlashTargets(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng1 = env.newEngine();
            assertTrue(eng1.runStepBackup(), "step 1 backup should succeed");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng1.runStepCheckPatch(), "step 2 check patch should succeed");
            assertTrue(eng1.runStepSign(), "step 3 sign should succeed");
            assertTrue(eng1.runStepBackupSigned(), "step 4 backup signed should succeed");

            // 模拟 Android 重建 Activity：丢弃旧 FlashEngine，创建全新实例（无任何内存状态）
            FlashEngine eng2 = env.newEngine();
            FlashEngine.UiState st = eng2.computeUiState();
            assertTrue(st.done[0] && st.done[1] && st.done[2] && st.done[3], "steps 1..4 should restore");
            assertTrue(st.enabled[4], "step 5 flash should be enabled");
            assertFalse(st.enabled[5], "step 6 reboot must be disabled before flash");

            env.ops.flashOrderLog.clear();
            assertTrue(eng2.runStepFlash(), "step 5 flash should succeed on recreated engine");

            // 断言写入目标：严格 8 次，全为 *_a + devinfo，*_b 零写入，devinfo 必须最后写入
            List<String> expectedTargets = Arrays.asList(
                    "/dev/block/by-name/boot_a",
                    "/dev/block/by-name/init_boot_a",
                    "/dev/block/by-name/vendor_boot_a",
                    "/dev/block/by-name/dtbo_a",
                    "/dev/block/by-name/recovery_a",
                    "/dev/block/by-name/vbmeta_system_a",
                    "/dev/block/by-name/vbmeta_a",
                    "/dev/block/by-name/devinfo"
            );
            assertEquals(expectedTargets, env.ops.flashOrderLog, "exact flash targets and order");

            for (String dev : env.ops.flashOrderLog) {
                assertFalse(dev.endsWith("_b"), "must NEVER write to _b slot: " + dev);
            }

            // 校验 B 槽块设备完全未改动（仍为 stockKey 签名）
            byte[] stockPkmd = stockKey.pkmd();
            Avb.verify(env.ops.blockDevices.get("/dev/block/by-name/vbmeta_b"), stockPkmd, "vbmeta");
            Avb.verify(env.ops.blockDevices.get("/dev/block/by-name/boot_b"), stockPkmd, "boot");

            // 校验 A 槽块设备与 devinfo 均已用新生成密钥签名且一致
            String pem = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            AvbKey userKey = AvbKey.fromPkcs8(FlashEngine.pemDecode(pem));
            byte[] userPkmd = userKey.pkmd();
            Avb.verify(env.ops.blockDevices.get("/dev/block/by-name/vbmeta_a"), userPkmd, "vbmeta");
            Avb.verify(env.ops.blockDevices.get("/dev/block/by-name/vbmeta_system_a"), userPkmd, "vbmeta_system");
            Avb.verify(env.ops.blockDevices.get("/dev/block/by-name/init_boot_a"), userPkmd, "init_boot");
            Avb.verify(env.ops.blockDevices.get("/dev/block/by-name/boot_a"), userPkmd, "boot");
            byte[] devinfo = env.ops.blockDevices.get("/dev/block/by-name/devinfo");
            assertEquals(Avb.PKMD_SIZE, Avb.readU32(devinfo, 0x94), "devinfo pkmd length");
            assertTrue(Arrays.equals(userPkmd, Arrays.copyOfRange(devinfo, 0x98, 0x98 + Avb.PKMD_SIZE)),
                    "devinfo embedded pkmd must match user key");

            FlashEngine.UiState afterFlash = eng2.computeUiState();
            assertTrue(afterFlash.done[4] && afterFlash.enabled[5] && !afterFlash.flashIncomplete,
                    "reboot enabled only after all 8 verified");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 2: 槽位/机型/构建版本不匹配拦截 + 无默认槽位
    // =========================================================================
    private static void testDeviceBuildSlotMismatchRejection(AvbKey stockKey) throws Exception {
        // 2a: resolveDeviceNode 拒绝 null / 空 / 无效槽位
        expectThrows(() -> FlashEngine.resolveDeviceNode("boot", null), "null slot");
        expectThrows(() -> FlashEngine.resolveDeviceNode("boot", ""), "empty slot");
        expectThrows(() -> FlashEngine.resolveDeviceNode("boot", "_c"), "invalid slot _c");

        // 2b: 非 PD2338 机型在 ① 即被拒
        Env badDev = createEnv("_a", stockKey);
        try {
            badDev.ops.props.put("ro.product.device", "OTHER_PHONE");
            assertFalse(badDev.newEngine().runStepBackup(), "non-PD2338 must fail step 1");
        } finally {
            badDev.cleanup();
        }

        // 2c: A 槽完成 ①~④ 后切换实时槽位到 _b → ⑤ 必须中止且零写入
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepSign(), "step 3");
            assertTrue(eng.runStepBackupSigned(), "step 4");

            env.ops.props.put("ro.boot.slot_suffix", "_b");
            env.ops.flashOrderLog.clear();
            FlashEngine recreated = env.newEngine();
            assertFalse(recreated.computeUiState().enabled[4], "flash button must disable on slot change");
            assertFalse(recreated.runStepFlash(), "step 5 must abort when live slot changed to _b");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on slot mismatch");

            // 切回 _a 但修改构建指纹（模拟 OTA）→ ⑤ 同样必须中止
            env.ops.props.put("ro.boot.slot_suffix", "_a");
            env.ops.props.put("ro.build.fingerprint", "vivo/PD2338/PD2338:14/OTA_CHANGED:user/release-keys");
            assertFalse(recreated.runStepFlash(), "step 5 must abort when build fingerprint changed");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on build mismatch");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 3: 共享目录 state 伪造注入无效 + Download 恶意文件名拒绝 + Shell 防注入实测
    // =========================================================================
    private static void testShellInjectionAndSharedStateIsolation(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            // 3a: 在共享目录伪造旧版 state/s4_ok（带 shell 注入载荷）
            File fakeSharedState = new File(env.sharedRoot, "state/s4_ok");
            WorkflowState.writeTextAtomic(fakeSharedState, "dir='; touch /tmp/pwned; '\n");
            FlashEngine.UiState st = env.newEngine().computeUiState();
            assertFalse(st.done[3], "shared /sdcard/AVBRoot/state/s4_ok must be completely ignored");

            // 3b: Download 含 shell 注入载荷的文件名必须被跳过，仅接受安全文件名
            assertFalse(DeviceOps.isSafeDownloadFilename("a';id;.patched.img"), "single quote rejected");
            assertFalse(DeviceOps.isSafeDownloadFilename("$(id)_patched.img"), "subshell rejected");
            assertFalse(DeviceOps.isSafeDownloadFilename("../patched.img"), "path traversal rejected");
            assertFalse(DeviceOps.isSafeDownloadFilename("foo bar patched.img"), "space rejected");
            assertTrue(DeviceOps.isSafeDownloadFilename("kernelsu_patched_20261202.img"), "normal name accepted");

            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            // 放入一个恶意命名的文件和合法命名的补丁到 Download
            env.producePatchedInitBoot(env.downloadRoot + "/evil'; touch /tmp/pwn; patched.img");
            assertFalse(eng.runStepCheckPatch(), "malicious download filename alone must not be picked");
            env.producePatchedInitBoot(env.downloadRoot + "/kernelsu_patched_good.img");
            assertTrue(eng.runStepCheckPatch(), "safe download filename should be picked");

            // 3c: DeviceOps 白名单校验
            expectThrows(() -> DeviceOps.requireValidBlockDevice("/dev/block/by-name/userdata"), "non-whitelist dev");
            expectThrows(() -> DeviceOps.requireValidBlockDevice("/dev/block/by-name/boot_a;id"), "injection dev");
            expectThrows(() -> DeviceOps.requireValidPropName("ro.boot.slot_suffix;id"), "injection prop");
            expectThrows(() -> DeviceOps.requireSafeAbsolutePath("/sdcard/a\nid"), "newline in path");
            expectThrows(() -> DeviceOps.requireSafeAbsolutePath("/sdcard/../etc/passwd"), "dotdot in path");

            // 3d: 真实调用 POSIX sh 验证 Shell.execFixed 对元字符零命令执行
            String shBin = new File("/system/bin/sh").canExecute() ? "/system/bin/sh" : "/bin/sh";
            File canary = new File(env.tempDir, "should_not_exist");
            String hostile = "x'; touch " + canary.getAbsolutePath() + "; $(touch " + canary.getAbsolutePath() + ") #";
            Shell sh = new Shell(new String[]{shBin, "-c"});
            Shell.R res = sh.execFixed("IFS= read -r a && printf '%s' \"$a\"", hostile);
            assertTrue(res.ok(), "sh stdin read must succeed");
            assertEquals(hostile, res.out, "hostile string must pass through literally");
            assertFalse(canary.exists(), "command injection MUST NOT execute");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 4: 共享 signed/ 同尺寸篡改被忽略 + 私有副本损坏拒刷 + 回读异常中止
    // =========================================================================
    private static void testSameSizeTamperAndReadbackVerification(AvbKey stockKey) throws Exception {
        Env env = createEnv("_b", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepSign(), "step 3");
            assertTrue(eng.runStepBackupSigned(), "step 4");

            // 4a: 篡改共享目录 /sdcard/AVBRoot/signed/boot.img（保持完全相同尺寸！）
            File sharedBoot = new File(env.sharedRoot, "signed/boot.img");
            byte[] tampered = WorkflowState.readBytes(sharedBoot);
            tampered[128] ^= (byte) 0xFF;
            WorkflowState.writeBytesAtomic(sharedBoot, tampered);

            // ⑤ 必须使用私有已校验副本，写入结果等于私有清单 SHA-256（而不是被篡改的共享文件！）
            WorkflowState.SignedManifest manifest = eng.privateStore().readSignedManifest();
            assertTrue(env.newEngine().runStepFlash(), "step 5 should flash verified private copy");
            String flashedBootSha = env.ops.sha256Device("/dev/block/by-name/boot_b",
                    manifest.parts.get("boot").size);
            assertEquals(manifest.parts.get("boot").sha256, flashedBootSha,
                    "flashed boot must match trusted private manifest, not tampered shared file");

            // 4b: 若私有副本自身损坏（同尺寸改 1 字节），⑤ 必须在写任何分区前中止
            File stagedBoot = eng.privateStore().stagedImageFile("boot");
            byte[] origStaged = WorkflowState.readBytes(stagedBoot);
            byte[] corruptStaged = origStaged.clone();
            corruptStaged[128] ^= (byte) 0x55;
            WorkflowState.writeBytesAtomic(stagedBoot, corruptStaged);
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "corrupted private staged file must abort flash");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when pre-flash manifest check fails");

            // 恢复私有副本，但模拟块设备回读损坏 → 必须在第一个分区即中止并锁定重启
            WorkflowState.writeBytesAtomic(stagedBoot, origStaged);
            env.ops.corruptReadbackPart = "/dev/block/by-name/boot_b";
            assertFalse(env.newEngine().runStepFlash(), "readback mismatch must abort flash");
            FlashEngine.UiState st = env.newEngine().computeUiState();
            assertTrue(st.flashIncomplete, "failed readback must mark flash incomplete");
            assertFalse(st.enabled[5], "reboot must be locked out after readback failure");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 5: 写前取消 vs 写中停止持久化进度 + 禁用重启 + 恢复续刷
    // =========================================================================
    private static void testStopCancelInterruptLockoutAndRecovery(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepSign(), "step 3");
            assertTrue(eng.runStepBackupSigned(), "step 4");

            // 5a: 倒计时确认取消（首次实际写入前）→ 普通取消，零写入，无残留中断事务
            env.acceptConfirm = false;
            env.ops.flashOrderLog.clear();
            assertFalse(eng.runStepFlash(), "cancelled confirmation should return false");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on pre-write cancel");
            assertFalse(eng.computeUiState().flashIncomplete, "no incomplete journal on pre-write cancel");
            env.acceptConfirm = true;

            // 5b: 写完 2 个分区（boot_a, init_boot_a）后触发「停止」
            final FlashEngine engInterrupt = env.newEngine();
            env.ops.afterFlashHook = (dev) -> {
                if ("/dev/block/by-name/init_boot_a".equals(dev)) {
                    engInterrupt.requestStop();
                }
            };
            env.ops.flashOrderLog.clear();
            assertFalse(engInterrupt.runStepFlash(), "interrupted flash should return false");
            env.ops.afterFlashHook = null;

            assertEquals(Arrays.asList("/dev/block/by-name/boot_a", "/dev/block/by-name/init_boot_a"),
                    env.ops.flashOrderLog, "only first 2 partitions written before stop");

            // devinfo 位于写入顺序最后，此时必须尚未被改动！
            byte[] devinfoMid = env.ops.blockDevices.get("/dev/block/by-name/devinfo");
            assertEquals(0, Avb.readU32(devinfoMid, 0x94), "devinfo must remain untouched after early stop");

            // 模拟重启 App：读取持久化 FlashJournal，确认重启被彻底锁定
            FlashEngine engRestarted = env.newEngine();
            FlashEngine.UiState midState = engRestarted.computeUiState();
            assertTrue(midState.flashIncomplete, "flashIncomplete must persist across Activity restart");
            assertFalse(midState.enabled[5], "reboot button must be disabled while flash incomplete");
            assertTrue(midState.enabled[4], "flash button must remain enabled for recovery");
            assertTrue(midState.flashSummary.contains("boot") && midState.flashSummary.contains("init_boot"),
                    "summary must show verified partitions");
            assertFalse(engRestarted.runStepReboot(), "direct reboot call must be refused");
            assertFalse(env.ops.rebootCalled, "ops.reboot must NOT be called");

            // 5c: 执行恢复续刷：已验证的 2 个分区回读一致跳过重写，补刷剩余 6 个（含最后 devinfo）
            env.ops.flashOrderLog.clear();
            assertTrue(engRestarted.runStepFlash(), "recovery flash must succeed");
            assertEquals(Arrays.asList(
                    "/dev/block/by-name/vendor_boot_a",
                    "/dev/block/by-name/dtbo_a",
                    "/dev/block/by-name/recovery_a",
                    "/dev/block/by-name/vbmeta_system_a",
                    "/dev/block/by-name/vbmeta_a",
                    "/dev/block/by-name/devinfo"
            ), env.ops.flashOrderLog, "recovery must skip already-verified 2 and finish remaining 6");

            FlashEngine.UiState finalState = engRestarted.computeUiState();
            assertFalse(finalState.flashIncomplete, "flashIncomplete cleared after full verification");
            assertTrue(finalState.done[4] && finalState.enabled[5], "reboot unlocked after all 8 verified");
            assertTrue(engRestarted.runStepReboot(), "reboot allowed now");
            assertTrue(env.ops.rebootCalled, "ops.reboot called after full verification");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 6: 私钥缺失/错配在 ④ 和 ⑤ 严格中止（绝不自动生成新密钥）
    // =========================================================================
    private static void testKeyMissingAndMismatchRejection(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepSign(), "step 3");

            File pemFile = new File(env.sharedRoot, "keys/avb_private.pem");
            String origPem = WorkflowState.readText(pemFile);
            assertTrue(pemFile.delete(), "delete original PEM");

            // 6a: ④ 遇到私钥缺失必须中止，且绝不能重新生成 avb_private.pem！
            assertFalse(env.newEngine().runStepBackupSigned(), "step 4 must fail when PEM missing");
            assertFalse(pemFile.exists(), "step 4 must NOT auto-generate a new PEM");

            // 6b: ⑤ 遇到私钥缺失同样中止且绝不生成
            assertFalse(env.newEngine().runStepFlash(), "step 5 must fail when PEM missing");
            assertFalse(pemFile.exists(), "step 5 must NOT auto-generate a new PEM");

            // 6c: 放入另一把不同密钥的 PEM → ④/⑤ 均必须因公钥指纹不符而中止
            AvbKey wrongKey = AvbKey.generate();
            WorkflowState.writeTextAtomic(pemFile, FlashEngine.toPem(wrongKey.pkcs8));
            assertFalse(env.newEngine().runStepBackupSigned(), "step 4 must reject wrong PEM");
            assertFalse(env.newEngine().runStepFlash(), "step 5 must reject wrong PEM");

            // 6d: 放回原 PEM → ④ 正常通过
            WorkflowState.writeTextAtomic(pemFile, origPem);
            assertTrue(env.newEngine().runStepBackupSigned(), "step 4 succeeds with matching original PEM");

            // 6e: 即便私有清单摘要被同步改写，若镜像内嵌公钥（devinfo）与私钥不符，⑤ 仍必须中止
            File stagedDevinfo = eng.privateStore().stagedImageFile("devinfo");
            byte[] forgedDevinfo = WorkflowState.readBytes(stagedDevinfo);
            byte[] wrongPkmd = wrongKey.pkmd();
            System.arraycopy(wrongPkmd, 0, forgedDevinfo, 0x98, wrongPkmd.length);
            WorkflowState.writeBytesAtomic(stagedDevinfo, forgedDevinfo);
            WorkflowState.SignedManifest oldM = eng.privateStore().readSignedManifest();
            Map<String, WorkflowState.PartEntry> forgedParts =
                    new LinkedHashMap<String, WorkflowState.PartEntry>(oldM.parts);
            forgedParts.put("devinfo", new WorkflowState.PartEntry(
                    "devinfo", forgedDevinfo.length,
                    WorkflowState.sha256Local(stagedDevinfo),
                    WorkflowState.md5Local(stagedDevinfo)));
            eng.privateStore().writeSignedManifest(new WorkflowState.SignedManifest(
                    oldM.identity, oldM.keyFpSha256, oldM.keyFpShort, oldM.time, forgedParts));
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(),
                    "step 5 must reject image whose embedded public key mismatches private key");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when embedded key mismatches");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 7: 原厂 manifest.txt、signed/manifest.txt、signed_backup/manifest.txt + README.txt
    // =========================================================================
    private static void testManifestAndReadmeWrittenAndVerified(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");

            // 7a: 检查原厂备份目录中的 manifest.txt 真实存在且含全部 8 分区，且共享根目录无残留 *.tmp
            Map<String, String> s1 = eng.privateStore().readMarker("s1_ok");
            String stockBackupDir = s1.get("backup_dir");
            String stockManifest = env.ops.readSharedText(stockBackupDir + "/manifest.txt");
            assertTrue(stockManifest != null && stockManifest.contains("devinfo.img")
                    && stockManifest.contains("recovery.img") && stockManifest.contains("slot=_a"),
                    "stock backup manifest.txt must exist with all entries and slot");
            assertFalse(new File(env.sharedRoot, "backup_manifest.tmp").exists(),
                    "no stray backup_manifest.tmp in shared root");

            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepSign(), "step 3");

            // 7b: 检查 signed/manifest.txt 真实存在且无残留 manifest.tmp
            String signedManifest = env.ops.readSharedText(env.sharedRoot + "/signed/manifest.txt");
            assertTrue(signedManifest != null && signedManifest.contains("init_boot.img")
                    && signedManifest.contains("slot=_a"),
                    "signed/manifest.txt must exist and contain slot/entries");
            assertFalse(new File(env.sharedRoot, "manifest.tmp").exists(),
                    "no stray manifest.tmp in shared root");

            // 7c: 模拟写 README.txt 失败 → ④ 必须返回 false（不能假报校验一致）
            env.ops.failCopyOutSuffix = "/README.txt";
            assertFalse(eng.runStepBackupSigned(), "step 4 must fail if README.txt write fails");
            env.ops.failCopyOutSuffix = null;

            // 7d: 正常完成 ④ → 检查 signed_backup_*/manifest.txt 与 README.txt 真实存在且内容精确一致
            assertTrue(eng.runStepBackupSigned(), "step 4 succeeds normally");
            Map<String, String> s4 = eng.privateStore().readMarker("s4_ok");
            String signedBackupDir = s4.get("dir");
            String backedManifest = env.ops.readSharedText(signedBackupDir + "/manifest.txt");
            String backedReadme = env.ops.readSharedText(signedBackupDir + "/README.txt");
            assertEquals(signedManifest, backedManifest, "backed up manifest.txt must match");
            assertEquals(FlashEngine.BACKUP_README, backedReadme, "backed up README.txt must match");
            assertFalse(new File(env.sharedRoot, "backup_readme.tmp").exists(),
                    "no stray backup_readme.tmp in shared root");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 8: 刷写中断后在界面与引擎入口同时拦截 ①~④，保留原清单与私有镜像，⑤ 仍可完成恢复
    // =========================================================================
    private static void testInterruptBlocksSteps1To4AndPreservesRecovery(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng1 = env.newEngine();
            assertTrue(eng1.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng1.runStepCheckPatch(), "step 2");
            assertTrue(eng1.runStepSign(), "step 3");
            assertTrue(eng1.runStepBackupSigned(), "step 4");

            String origManifestText = WorkflowState.readText(eng1.privateStore().manifestFile());
            int backupDirCountBefore = countBackupDirs(new File(env.sharedRoot));

            // 写入前 2 个分区（boot_a, init_boot_a）后中断
            final FlashEngine engInterrupt = env.newEngine();
            env.ops.afterFlashHook = (dev) -> {
                if ("/dev/block/by-name/init_boot_a".equals(dev)) {
                    engInterrupt.requestStop();
                }
            };
            assertFalse(engInterrupt.runStepFlash(), "interrupted flash should return false");
            env.ops.afterFlashHook = null;

            // 重建引擎，验证 UI 状态将 ①~④ 与 ⑥ 全部禁用，仅允许 ⑤ 恢复
            FlashEngine eng2 = env.newEngine();
            FlashEngine.UiState st = eng2.computeUiState();
            assertTrue(st.flashIncomplete, "flashIncomplete must be true");
            assertFalse(st.enabled[0], "step 1 MUST be disabled while flash incomplete");
            assertFalse(st.enabled[1], "step 2 MUST be disabled while flash incomplete");
            assertFalse(st.enabled[2], "step 3 MUST be disabled while flash incomplete");
            assertFalse(st.enabled[3], "step 4 MUST be disabled while flash incomplete");
            assertTrue(st.enabled[4], "step 5 recovery MUST stay enabled");
            assertFalse(st.enabled[5], "step 6 reboot MUST stay disabled");

            // 引擎入口强制拦截 ①~④，不得删除原清单、不得产生污染的原厂备份
            assertFalse(eng2.runStepBackup(), "step 1 must be rejected at engine entry");
            assertFalse(eng2.runStepCheckPatch(), "step 2 must be rejected at engine entry");
            assertFalse(eng2.runStepSign(), "step 3 must be rejected at engine entry");
            assertFalse(eng2.runStepBackupSigned(), "step 4 must be rejected at engine entry");
            expectThrows(() -> eng2.privateStore().clearMarkersFrom(1),
                    "PrivateStore.clearMarkersFrom(1) must throw during incomplete flash");

            assertEquals(origManifestText, WorkflowState.readText(eng2.privateStore().manifestFile()),
                    "signed_manifest.txt must remain intact after rejected step 1..4");
            assertEquals(backupDirCountBefore, countBackupDirs(new File(env.sharedRoot)),
                    "no contaminated stock backup dir should be created");

            // 原恢复材料完整保留，⑤ 仍可完整续刷并解锁重启
            env.ops.flashOrderLog.clear();
            assertTrue(eng2.runStepFlash(), "step 5 recovery must still succeed after rejected step 1..4");
            assertEquals(6, env.ops.flashOrderLog.size(), "remaining 6 partitions flushed in recovery");
            FlashEngine.UiState doneState = eng2.computeUiState();
            assertFalse(doneState.flashIncomplete, "flashIncomplete cleared");
            assertTrue(doneState.done[4] && doneState.enabled[5], "reboot unlocked after recovery");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 9: ⑤ 正在写入时模拟重建 Activity（第二个 FlashEngine 实例），证明并发任务被彻底拦截
    // =========================================================================
    private static void testMidFlashRecreationBlocksConcurrentEngine(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine setup = env.newEngine();
            assertTrue(setup.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(setup.runStepCheckPatch(), "step 2");
            assertTrue(setup.runStepSign(), "step 3");
            assertTrue(setup.runStepBackupSigned(), "step 4");

            final CountDownLatch midWriteEntered = new CountDownLatch(1);
            final CountDownLatch allowContinue = new CountDownLatch(1);
            final AtomicBoolean firstFlashOk = new AtomicBoolean(false);
            final FlashEngine eng1 = env.newEngine();

            env.ops.flashOrderLog.clear();
            env.ops.afterFlashHook = (dev) -> {
                if ("/dev/block/by-name/boot_a".equals(dev)) {
                    midWriteEntered.countDown();
                    try {
                        allowContinue.await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                    }
                }
            };

            Thread t1 = new Thread(() -> {
                try {
                    firstFlashOk.set(eng1.runStepFlash());
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }, "test-flash-1");
            t1.start();

            assertTrue(midWriteEntered.await(10, TimeUnit.SECONDS), "first flash should reach mid-write");

            // 模拟 Activity 重建：构造第二个独立 FlashEngine 实例指向同一私有目录
            FlashEngine eng2 = env.newEngine();
            assertTrue(eng2.isOperationRunning(), "second instance must observe running operation");
            FlashEngine.UiState midUi = eng2.computeUiState();
            assertTrue(midUi.operationRunning, "UiState.operationRunning must be true");
            for (int i = 0; i < 6; i++) {
                assertFalse(midUi.enabled[i], "button " + i + " must be disabled while operation running");
            }

            // 第二个实例绝不能启动刷写、备份、检查、重新签名或重启
            assertFalse(eng2.runStepFlash(), "second instance MUST NOT start concurrent flash");
            assertFalse(eng2.runStepBackup(), "second instance MUST NOT start concurrent backup");
            assertFalse(eng2.runStepCheckPatch(), "second instance MUST NOT start concurrent patch check");
            assertFalse(eng2.runStepSign(), "second instance MUST NOT start concurrent sign");
            assertFalse(eng2.runStepBackupSigned(), "second instance MUST NOT start concurrent backup-signed");
            assertFalse(eng2.runStepReboot(), "second instance MUST NOT start concurrent reboot");

            // 放行第一个刷写任务，验证其完整收尾且总写入次数严格为 8（零并发写交错）
            allowContinue.countDown();
            t1.join(15000);
            env.ops.afterFlashHook = null;

            assertTrue(firstFlashOk.get(), "first flash should finish cleanly");
            assertEquals(8, env.ops.flashOrderLog.size(), "strictly 8 partition writes with zero overlap");
            assertFalse(eng2.isOperationRunning(), "operation lock must be released after finish");
            assertTrue(eng2.computeUiState().done[4], "final state should be completed");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 10: 刷写日志原子替换故障注入（替换前后终止，均至少可读完整旧记录或完整新记录）
    // =========================================================================
    private static void testFlashJournalAtomicReplaceFaultInjection(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepSign(), "step 3");

            WorkflowState.PrivateStore store = eng.privateStore();
            WorkflowState.SignedManifest manifest = store.readSignedManifest();

            // 写入完整旧记录（boot=VERIFIED, 其余 PENDING）
            WorkflowState.FlashJournal oldJournal = WorkflowState.FlashJournal.createNew(manifest);
            oldJournal.status = WorkflowState.TxStatus.INTERRUPTED;
            oldJournal.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            oldJournal.verifiedSha256.put("boot", manifest.parts.get("boot").sha256);
            store.writeFlashJournal(oldJournal);

            // 构造新记录（boot=VERIFIED, init_boot=WRITING）
            WorkflowState.FlashJournal newJournal = WorkflowState.FlashJournal.createNew(manifest);
            newJournal.status = WorkflowState.TxStatus.IN_PROGRESS;
            newJournal.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            newJournal.verifiedSha256.put("boot", manifest.parts.get("boot").sha256);
            newJournal.partStatus.put("init_boot", WorkflowState.PartStatus.WRITING);

            // 故障点 A：临时文件已落盘同步，但在原子替换前进程崩溃
            final AtomicBoolean oldStillPresentBeforeMove = new AtomicBoolean(false);
            WorkflowState.atomicWriteHook = new WorkflowState.AtomicWriteHook() {
                @Override
                public void beforeAtomicMove(File tmp, File dst) throws IOException {
                    oldStillPresentBeforeMove.set(dst.isFile() && tmp.isFile());
                    throw new IOException("simulated crash right before atomic move");
                }

                @Override
                public void afterAtomicMove(File dst) {
                }
            };
            boolean threwBefore = false;
            try {
                store.writeFlashJournal(newJournal);
            } catch (IOException expected) {
                threwBefore = true;
            } finally {
                WorkflowState.atomicWriteHook = null;
            }
            assertTrue(threwBefore, "should simulate crash before atomic move");
            assertTrue(oldStillPresentBeforeMove.get(),
                    "old dst file MUST NEVER be deleted before atomic move");

            WorkflowState.FlashJournal readAfterCrashBefore = store.readFlashJournal();
            assertTrue(readAfterCrashBefore != null && readAfterCrashBefore.isIncomplete(),
                    "must read complete old journal after crash before move");
            assertEquals(WorkflowState.PartStatus.VERIFIED, readAfterCrashBefore.partStatus.get("boot"),
                    "old record boot=VERIFIED intact");
            assertEquals(WorkflowState.PartStatus.PENDING, readAfterCrashBefore.partStatus.get("init_boot"),
                    "old record init_boot=PENDING intact");

            // 故障点 B：原子替换刚完成即崩溃
            WorkflowState.atomicWriteHook = new WorkflowState.AtomicWriteHook() {
                @Override
                public void beforeAtomicMove(File tmp, File dst) {
                }

                @Override
                public void afterAtomicMove(File dst) throws IOException {
                    throw new IOException("simulated crash right after atomic move");
                }
            };
            boolean threwAfter = false;
            try {
                store.writeFlashJournal(newJournal);
            } catch (IOException expected) {
                threwAfter = true;
            } finally {
                WorkflowState.atomicWriteHook = null;
            }
            assertTrue(threwAfter, "should simulate crash after atomic move");

            WorkflowState.FlashJournal readAfterCrashAfter = store.readFlashJournal();
            assertTrue(readAfterCrashAfter != null && readAfterCrashAfter.isIncomplete(),
                    "must read complete new journal after crash after move");
            assertEquals(WorkflowState.PartStatus.VERIFIED, readAfterCrashAfter.partStatus.get("boot"),
                    "new record boot=VERIFIED intact");
            assertEquals(WorkflowState.PartStatus.WRITING, readAfterCrashAfter.partStatus.get("init_boot"),
                    "new record init_boot=WRITING intact");

            // 故障点 C：残留损坏的 .tmp 不影响读取主日志文件
            File orphanTmp = new File(store.stateDir, "flash_journal.txt.tmp");
            FileOutputStream fos = new FileOutputStream(orphanTmp);
            fos.write("CORRUPT_TRUNCATED".getBytes(StandardCharsets.UTF_8));
            fos.close();
            WorkflowState.FlashJournal readWithCorruptTmp = store.readFlashJournal();
            assertTrue(readWithCorruptTmp != null && readWithCorruptTmp.isIncomplete(),
                    "corrupt leftover .tmp must not affect persisted journal");
        } finally {
            WorkflowState.atomicWriteHook = null;
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 11: 强制原子移动返回 AtomicMoveNotSupportedException → 保留旧日志、报告失败、不写下一分区
    // =========================================================================
    private static void testAtomicMoveNotSupportedAbortsBeforeNextPartition(AvbKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine setup = env.newEngine();
            assertTrue(setup.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(setup.runStepCheckPatch(), "step 2");
            assertTrue(setup.runStepSign(), "step 3");
            assertTrue(setup.runStepBackupSigned(), "step 4");

            final WorkflowState.PrivateStore store = setup.privateStore();
            final WorkflowState.SignedManifest manifest = store.readSignedManifest();

            // 11a: 直接调用 writeFlashJournal 遇到 AtomicMoveNotSupportedException 必须向上抛异常且保留旧日志
            WorkflowState.FlashJournal baseline = WorkflowState.FlashJournal.createNew(manifest);
            baseline.status = WorkflowState.TxStatus.INTERRUPTED;
            baseline.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            baseline.verifiedSha256.put("boot", manifest.parts.get("boot").sha256);
            store.writeFlashJournal(baseline);

            WorkflowState.atomicMover = (tmp, dst) -> {
                throw new AtomicMoveNotSupportedException(tmp.getPath(), dst.getPath(), "forced unsupported");
            };
            boolean gotAtomicEx = false;
            try {
                WorkflowState.FlashJournal next = WorkflowState.FlashJournal.createNew(manifest);
                next.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
                next.partStatus.put("init_boot", WorkflowState.PartStatus.WRITING);
                store.writeFlashJournal(next);
            } catch (AtomicMoveNotSupportedException expected) {
                gotAtomicEx = true;
            } finally {
                WorkflowState.atomicMover = WorkflowState.DEFAULT_ATOMIC_MOVER;
            }
            assertTrue(gotAtomicEx, "AtomicMoveNotSupportedException must propagate upward");
            WorkflowState.FlashJournal intact = store.readFlashJournal();
            assertTrue(intact != null && intact.isIncomplete(), "old journal must remain intact");
            assertEquals(WorkflowState.PartStatus.VERIFIED, intact.partStatus.get("boot"), "old boot=VERIFIED");
            assertEquals(WorkflowState.PartStatus.PENDING, intact.partStatus.get("init_boot"), "old init_boot=PENDING");

            // 11b: 刷写流程中，让第 1 个分区（boot_a）完成写入并验证落盘后，强制下一次日志提交不支持原子移动
            store.deleteFlashJournal();
            env.ops.flashOrderLog.clear();
            final WorkflowState.AtomicMover defaultMover = WorkflowState.DEFAULT_ATOMIC_MOVER;
            final int[] journalMoves = {0};
            WorkflowState.atomicMover = (tmp, dst) -> {
                if (dst.getName().equals("flash_journal.txt")) {
                    journalMoves[0]++;
                    // 第 1 次=boot WRITING, 第 2 次=boot WRITTEN, 第 3 次=boot VERIFIED；
                    // 第 4 次=init_boot WRITING（在写 init_boot_a 之前！）→ 强制失败
                    if (journalMoves[0] >= 4) {
                        throw new AtomicMoveNotSupportedException(
                                tmp.getPath(), dst.getPath(), "simulated atomic move unsupported");
                    }
                }
                defaultMover.moveAtomic(tmp, dst);
            };
            try {
                boolean ok = env.newEngine().runStepFlash();
                assertFalse(ok, "runStepFlash must report failure when atomic move is unsupported");
            } finally {
                WorkflowState.atomicMover = WorkflowState.DEFAULT_ATOMIC_MOVER;
            }

            // 断言：仅写了 boot_a，绝未启动 init_boot_a 的分区写入；且磁盘旧日志完整保留 boot=VERIFIED, init_boot=PENDING
            assertEquals(Collections.singletonList("/dev/block/by-name/boot_a"),
                    env.ops.flashOrderLog, "next partition write (init_boot_a) MUST NOT start");
            WorkflowState.FlashJournal saved = store.readFlashJournal();
            assertTrue(saved != null && saved.isIncomplete(), "previous complete journal must remain readable");
            assertEquals(WorkflowState.PartStatus.VERIFIED, saved.partStatus.get("boot"),
                    "boot must stay VERIFIED in preserved journal");
            assertEquals(WorkflowState.PartStatus.PENDING, saved.partStatus.get("init_boot"),
                    "init_boot must stay PENDING in preserved journal");
            assertFalse(env.newEngine().computeUiState().enabled[5], "reboot must remain disabled");
        } finally {
            WorkflowState.atomicMover = WorkflowState.DEFAULT_ATOMIC_MOVER;
            env.cleanup();
        }
    }

    private static int countBackupDirs(File sharedRoot) {
        File[] list = sharedRoot.listFiles();
        if (list == null) return 0;
        int n = 0;
        for (File f : list) {
            if (f.isDirectory() && f.getName().startsWith("backup_")) n++;
        }
        return n;
    }

    // =========================================================================
    // 合成有效 AVB2 测试镜像与模拟块设备环境
    // =========================================================================

    private static final class Env {
        final File tempDir;
        final File privateRoot;
        final File cacheDir;
        final String sharedRoot;
        final String downloadRoot;
        final FakeDeviceOps ops;
        final List<String> logs = new ArrayList<String>();
        boolean acceptConfirm = true;
        boolean acceptReboot = true;

        Env(File tempDir, FakeDeviceOps ops) {
            this.tempDir = tempDir;
            this.privateRoot = new File(tempDir, "private_avbroot");
            this.cacheDir = new File(tempDir, "cache");
            this.sharedRoot = new File(tempDir, "sdcard_AVBRoot").getAbsolutePath();
            this.downloadRoot = new File(tempDir, "sdcard_Download").getAbsolutePath();
            this.ops = ops;
            File dl = new File(this.downloadRoot);
            dl.mkdirs();
            this.ops.downloadDirRef = dl;
        }

        FlashEngine newEngine() {
            return new FlashEngine(ops, privateRoot, cacheDir, sharedRoot, downloadRoot,
                    new FlashEngine.UiCallbacks() {
                        @Override
                        public void log(String line) {
                            logs.add(line);
                        }

                        @Override
                        public boolean confirmCountdown(String title, String message, String okLabel) {
                            return acceptConfirm;
                        }

                        @Override
                        public void showInfo(String title, String message) {
                        }

                        @Override
                        public boolean confirmReboot(String title, String message) {
                            return acceptReboot;
                        }
                    });
        }

        void producePatchedInitBoot(String dstPath) throws Exception {
            byte[] raw = WorkflowState.readBytes(new File(sharedRoot, "work/init_boot_raw.img"));
            byte[] patched = new byte[raw.length + 65536];
            System.arraycopy(raw, 0, patched, 0, raw.length);
            for (int i = raw.length; i < patched.length; i++) {
                patched[i] = (byte) ((i * 31) & 0xff);
            }
            WorkflowState.writeBytesAtomic(new File(dstPath), patched);
        }

        void cleanup() {
            deleteRecursive(tempDir);
        }
    }

    private static Env createEnv(String activeSlot, AvbKey stockKey) throws Exception {
        File tmp = Files.createTempDirectory("avbflash_test_").toFile();
        FakeDeviceOps ops = new FakeDeviceOps();
        ops.props.put("ro.product.device", "PD2338");
        ops.props.put("ro.vivo.oem.model", "PD2338B");
        ops.props.put("ro.build.version.release", "14");
        ops.props.put("ro.vivo.product.version", "PD2338B_A_14.0.17.2.W10.V000L1");
        ops.props.put("ro.build.fingerprint",
                "vivo/PD2338/PD2338:14/UP1A.231005.007/compiler08072322:user/release-keys");
        ops.props.put("ro.boot.slot_suffix", activeSlot);
        ops.props.put("ro.boot.verifiedbootstate", "green");
        ops.props.put("ro.boot.vbmeta.device_state", "locked");

        // 创建两槽同尺寸的有效 AVB2 模拟块设备（含共用 devinfo）
        byte[] devinfo = new byte[4096];
        ops.blockDevices.put("/dev/block/by-name/devinfo", devinfo);

        for (String slot : new String[]{"_a", "_b"}) {
            ops.blockDevices.put("/dev/block/by-name/vbmeta" + slot,
                    buildStandaloneVbmeta(65536, stockKey));
            ops.blockDevices.put("/dev/block/by-name/vbmeta_system" + slot,
                    buildStandaloneVbmeta(65536, stockKey));
            ops.blockDevices.put("/dev/block/by-name/init_boot" + slot,
                    buildFooterPartition("init_boot", 2 * 1024 * 1024, 1200 * 1024, stockKey));
            ops.blockDevices.put("/dev/block/by-name/boot" + slot,
                    buildFooterPartition("boot", 256 * 1024, 128 * 1024, stockKey));
            ops.blockDevices.put("/dev/block/by-name/vendor_boot" + slot,
                    buildFooterPartition("vendor_boot", 256 * 1024, 128 * 1024, stockKey));
            ops.blockDevices.put("/dev/block/by-name/dtbo" + slot,
                    buildFooterPartition("dtbo", 128 * 1024, 64 * 1024, stockKey));
            ops.blockDevices.put("/dev/block/by-name/recovery" + slot,
                    buildFooterPartition("recovery", 256 * 1024, 128 * 1024, stockKey));
        }

        return new Env(tmp, ops);
    }

    private static byte[] buildStandaloneVbmeta(int totalSize, AvbKey key) throws Exception {
        byte[] blob = buildVbmetaBlob(null, null, key);
        byte[] img = new byte[totalSize];
        System.arraycopy(blob, 0, img, 0, blob.length);
        return img;
    }

    private static byte[] buildFooterPartition(String partName, int partSize, int contentSize, AvbKey key)
            throws Exception {
        byte[] content = new byte[contentSize];
        byte[] magic = "ANDROID!".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, content, 0, magic.length);
        for (int i = magic.length; i < content.length; i++) {
            content[i] = (byte) ((partName.hashCode() + i) & 0xff);
        }
        byte[] blob = buildVbmetaBlob(partName, content, key);
        int voff = ((contentSize + 4095) / 4096) * 4096;
        byte[] img = new byte[partSize];
        System.arraycopy(content, 0, img, 0, content.length);
        System.arraycopy(blob, 0, img, voff, blob.length);
        int fo = img.length - Avb.FOOTER_SIZE;
        img[fo] = 'A';
        img[fo + 1] = 'V';
        img[fo + 2] = 'B';
        img[fo + 3] = 'f';
        Avb.writeU32(img, fo + 4, 1);
        Avb.writeU32(img, fo + 8, 0);
        Avb.writeU64(img, fo + 12, contentSize);
        Avb.writeU64(img, fo + 20, voff);
        Avb.writeU64(img, fo + 28, blob.length);
        return img;
    }

    private static byte[] buildVbmetaBlob(String partName, byte[] content, AvbKey key) throws Exception {
        byte[] pkmd = key.pkmd();
        byte[] descBytes;
        if (partName != null && content != null) {
            byte[] nameBytes = partName.getBytes(StandardCharsets.UTF_8);
            byte[] salt = new byte[32];
            for (int i = 0; i < salt.length; i++) salt[i] = (byte) (i + 7);
            byte[] dig = Avb.sha256(salt, content);
            int rawBodyLen = 56 + nameBytes.length + salt.length + dig.length;
            int paddedBodyLen = ((rawBodyLen + 7) / 8) * 8;
            descBytes = new byte[16 + paddedBodyLen];
            Avb.writeU64(descBytes, 0, Avb.TAG_HASH);
            Avb.writeU64(descBytes, 8, paddedBodyLen);
            Avb.writeU64(descBytes, 16, content.length);
            Avb.writeU32(descBytes, 16 + 40, nameBytes.length);
            Avb.writeU32(descBytes, 16 + 44, salt.length);
            Avb.writeU32(descBytes, 16 + 48, dig.length);
            int p = 16 + 56;
            System.arraycopy(nameBytes, 0, descBytes, p, nameBytes.length);
            p += nameBytes.length;
            System.arraycopy(salt, 0, descBytes, p, salt.length);
            p += salt.length;
            System.arraycopy(dig, 0, descBytes, p, dig.length);
        } else {
            descBytes = new byte[0];
        }

        int authSize = 320; // 32 hash + 256 sig + 32 pad (64B aligned)
        int rawAux = descBytes.length + pkmd.length;
        int auxSize = ((rawAux + 63) / 64) * 64;
        byte[] v = new byte[256 + authSize + auxSize];
        v[0] = 'A';
        v[1] = 'V';
        v[2] = 'B';
        v[3] = '0';
        Avb.writeU64(v, 12, authSize);
        Avb.writeU64(v, 20, auxSize);
        Avb.writeU32(v, 28, Avb.ALG_SHA256_RSA2048);

        int descStart = 256 + authSize;
        System.arraycopy(descBytes, 0, v, descStart, descBytes.length);
        System.arraycopy(pkmd, 0, v, descStart + descBytes.length, pkmd.length);

        byte[] hash = Avb.sha256(Avb.slice(v, 0, 256), Avb.slice(v, descStart, auxSize));
        byte[] sig = key.sign(hash);
        System.arraycopy(hash, 0, v, 256, 32);
        System.arraycopy(sig, 0, v, 256 + 32, 256);
        return v;
    }

    // =========================================================================
    // 内存模拟块设备 + 本地临时目录 FakeDeviceOps
    // =========================================================================

    private interface AfterFlashHook {
        void onFlashed(String dev);
    }

    private static final class FakeDeviceOps implements DeviceOps {
        final Map<String, String> props = new HashMap<String, String>();
        final Map<String, byte[]> blockDevices = new LinkedHashMap<String, byte[]>();
        final List<String> flashOrderLog = new ArrayList<String>();
        boolean root = true;
        boolean rebootCalled = false;
        String corruptReadbackPart = null;
        String failCopyOutSuffix = null;
        AfterFlashHook afterFlashHook = null;

        @Override
        public boolean isRoot() {
            return root;
        }

        @Override
        public String getProp(String name) {
            DeviceOps.requireValidPropName(name);
            String v = props.get(name);
            return v == null ? "" : v;
        }

        @Override
        public String kernelRelease() {
            return "5.15.137-gc870e76526d2-dirty";
        }

        @Override
        public long deviceSize(String dev) {
            DeviceOps.requireValidBlockDevice(dev);
            byte[] b = blockDevices.get(dev);
            return b == null ? -1 : b.length;
        }

        @Override
        public byte[] readBlocks(String sourcePath, long blockSkip, int blockCount) {
            DeviceOps.requireSafeAbsolutePath(sourcePath);
            int off = (int) (blockSkip * 4096L);
            int len = blockCount * 4096;
            byte[] dev = blockDevices.get(sourcePath);
            if (dev != null) {
                if (off < 0 || off >= dev.length) return null;
                int end = Math.min(dev.length, off + len);
                return Arrays.copyOfRange(dev, off, end);
            }
            try {
                File f = new File(sourcePath);
                if (!f.isFile()) return null;
                RandomAccessFile raf = new RandomAccessFile(f, "r");
                try {
                    if (off >= raf.length()) return null;
                    int n = (int) Math.min(len, raf.length() - off);
                    byte[] out = new byte[n];
                    raf.seek(off);
                    raf.readFully(out);
                    return out;
                } finally {
                    raf.close();
                }
            } catch (Exception e) {
                return null;
            }
        }

        @Override
        public OpResult dumpDeviceToFile(String dev, String dstPath) {
            DeviceOps.requireValidBlockDevice(dev);
            DeviceOps.requireSafeAbsolutePath(dstPath);
            byte[] b = blockDevices.get(dev);
            if (b == null) return OpResult.failure("device not found");
            try {
                WorkflowState.writeBytesAtomic(new File(dstPath), b);
                return OpResult.success();
            } catch (Exception e) {
                return OpResult.failure(e.toString());
            }
        }

        @Override
        public OpResult dumpDevicePrefixToFile(String dev, String dstPath, long blockCount, long exactSize) {
            DeviceOps.requireValidBlockDevice(dev);
            DeviceOps.requireSafeAbsolutePath(dstPath);
            byte[] b = blockDevices.get(dev);
            if (b == null || exactSize > b.length) return OpResult.failure("bad device/size");
            try {
                WorkflowState.writeBytesAtomic(new File(dstPath), Arrays.copyOf(b, (int) exactSize));
                return OpResult.success();
            } catch (Exception e) {
                return OpResult.failure(e.toString());
            }
        }

        @Override
        public OpResult writeBlockAtOffset(File srcFile, String dstPath, long blockSeek) {
            DeviceOps.requireSafeAbsolutePath(dstPath);
            try {
                byte[] data = WorkflowState.readBytes(srcFile);
                RandomAccessFile raf = new RandomAccessFile(new File(dstPath), "rw");
                try {
                    raf.seek(blockSeek * 4096L);
                    raf.write(data);
                } finally {
                    raf.close();
                }
                return OpResult.success();
            } catch (Exception e) {
                return OpResult.failure(e.toString());
            }
        }

        @Override
        public OpResult flashFileToDevice(File srcPrivateFile, String dev) {
            DeviceOps.requireValidBlockDevice(dev);
            byte[] cur = blockDevices.get(dev);
            if (cur == null) return OpResult.failure("no such device");
            byte[] src = WorkflowState.readBytes(srcPrivateFile);
            if (src == null || src.length != cur.length) {
                return OpResult.failure("size mismatch");
            }
            blockDevices.put(dev, src.clone());
            flashOrderLog.add(dev);
            if (afterFlashHook != null) {
                afterFlashHook.onFlashed(dev);
            }
            return OpResult.success();
        }

        @Override
        public String sha256Device(String dev, long bytes) {
            DeviceOps.requireValidBlockDevice(dev);
            byte[] b = blockDevices.get(dev);
            if (b == null || bytes > b.length) return "";
            if (dev.equals(corruptReadbackPart)) {
                return "0000000000000000000000000000000000000000000000000000000000000000";
            }
            try {
                return WorkflowState.sha256Hex(Arrays.copyOf(b, (int) bytes));
            } catch (Exception e) {
                return "";
            }
        }

        @Override
        public String sha256File(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            return WorkflowState.sha256Local(new File(path));
        }

        @Override
        public String md5File(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            return WorkflowState.md5Local(new File(path));
        }

        @Override
        public long fileSize(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            File f = new File(path);
            return f.isFile() ? f.length() : -1;
        }

        @Override
        public long fileTime(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            File f = new File(path);
            return f.exists() ? f.lastModified() / 1000L : -1;
        }

        @Override
        public long freeSpaceKb(String path) {
            return 10L * 1024L * 1024L; // 10 GB
        }

        @Override
        public boolean isDir(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            return new File(path).isDirectory();
        }

        @Override
        public boolean mkdirs(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            File d = new File(path);
            return d.isDirectory() || d.mkdirs();
        }

        @Override
        public String readSharedText(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            return WorkflowState.readText(new File(path));
        }

        @Override
        public List<String> listDownloadFiles() {
            // Find any directory ending with sdcard_Download isn't needed if we keep reference,
            // but simpler: inspect parent temp dir? Let's pass via list in downloadDir:
            return listDownloadImpl();
        }

        File downloadDirRef;

        private List<String> listDownloadImpl() {
            if (downloadDirRef == null || !downloadDirRef.isDirectory()) {
                return Collections.emptyList();
            }
            File[] files = downloadDirRef.listFiles();
            if (files == null) return Collections.emptyList();
            Arrays.sort(files, new Comparator<File>() {
                @Override
                public int compare(File a, File b) {
                    return Long.compare(b.lastModified(), a.lastModified());
                }
            });
            List<String> names = new ArrayList<String>();
            for (File f : files) {
                if (f.isFile()) names.add(f.getName());
            }
            return names;
        }

        @Override
        public OpResult copySharedFile(String srcPath, String dstPath) {
            return copyFileRaw(new File(srcPath), new File(dstPath));
        }

        @Override
        public OpResult copySharedToPrivate(String srcPath, File dstPrivateFile) {
            return copyFileRaw(new File(srcPath), dstPrivateFile);
        }

        @Override
        public OpResult copyPrivateToShared(File srcPrivateFile, String dstPath) {
            if (failCopyOutSuffix != null && dstPath.endsWith(failCopyOutSuffix)) {
                return OpResult.failure("simulated write failure for " + dstPath);
            }
            return copyFileRaw(srcPrivateFile, new File(dstPath));
        }

        @Override
        public OpResult reboot() {
            rebootCalled = true;
            return OpResult.success();
        }

        private static OpResult copyFileRaw(File src, File dst) {
            try {
                byte[] b = WorkflowState.readBytes(src);
                if (b == null) return OpResult.failure("src missing: " + src);
                WorkflowState.writeBytesAtomic(dst, b);
                return OpResult.success();
            } catch (Exception e) {
                return OpResult.failure(e.toString());
            }
        }
    }

    // ------------------------------------------------------------ 断言工具

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError("ASSERTION FAILED: " + msg);
    }

    private static void assertFalse(boolean cond, String msg) {
        if (cond) throw new AssertionError("ASSERTION FAILED (expected false): " + msg);
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("ASSERTION FAILED (" + msg + "): expected=" + expected + ", actual=" + actual);
        }
    }

    private static void expectThrows(Runnable r, String msg) {
        try {
            r.run();
        } catch (RuntimeException expected) {
            return;
        }
        throw new AssertionError("ASSERTION FAILED (expected exception): " + msg);
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) deleteRecursive(c);
        }
        f.delete();
    }
}
