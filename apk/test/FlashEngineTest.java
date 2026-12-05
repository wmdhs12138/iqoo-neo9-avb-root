package com.local.avbflash;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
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
 * 离线安全与工作流回归测试套件（不依赖真机、不依赖外部固件夹具，可在 CI / 本地直接运行）。
 *
 * 16 组完整覆盖：
 *  - 原有 11 组安全回归（按新六步职责边界适配）：
 *     1) [P0] A 槽完成 ①~④ → 重建 Activity → ⑤ 仅写 *_a 且 devinfo 最后写
 *     2) [P0] 设备/版本/槽位变更校验与无默认槽位
 *     3) [P0] 共享状态隔离、恶意下载文件名拦截与 Shell 参数防注入
 *     4) [P1] 共享 signed/ 同尺寸篡改被忽略、私有副本损坏拒刷与清单基准回读校验
 *     5) [P1] 写前普通取消、写中停止持久化进度、重启锁定与恢复续刷
 *     6) [P1] 私钥缺失/错配在 ④/⑤ 严格中止（绝不自动生成）+ 镜像内嵌公钥不符拦截
 *     7) [Bug] 当前分区备份 manifest.txt、signed/manifest.txt、导出包 manifest.txt 与 README.txt 写盘与回读核验
 *     8) [P1] 刷写中断后拦截 ①~④ 保护清单，随后 ⑤ 仍可完整恢复
 *     9) [P1] ⑤ 写入中重建第二个实例，互斥锁拒绝并发刷写/备份/准备密钥/生成包/重启
 *    10) [P1] 刷写日志原子替换故障注入（替换前后终止必可读旧或新完整记录）
 *    11) [P1] 原子移动不支持时保留旧日志、上报失败且停止后续分区写入
 *  - 新六步边界与升级专项验收（Tests 12~16）：
 *    12) ③ 仅准备密钥（不读块分区、不重导补丁、尚无可刷写签名包）
 *    13) ④ 严禁读取块分区（模拟设备拒绝一切块读下仍成功生成并验证完整刷写包）且 ① 的 8 份备份 SHA-256 逐文件不变
 *    14) ② 完成后删除/替换共享与下载目录补丁 ④ 仍用私有副本；分别篡改 ① 备份、② 私有补丁、③ 密钥，④ 拒绝且 ⑤ 不能消费残留旧包/半成品
 *    15) 跳过 ④ 或提供不匹配/旧版 ④ 记录直接调 ⑤，分区写入次数严格为 0
 *    16) 从旧版 v2 升级遇到未完成刷写事务时保留恢复材料、锁定 ①~④ 并可用原事务续刷完成；无未完成事务时不误认旧版 s3_ok/s4_ok
 */
public final class FlashEngineTest {

    private static int passed = 0;

    private static File resolveAvbrootBinary() {
        String p = System.getProperty("avbroot.bin");
        if (p == null || p.trim().isEmpty()) {
            p = System.getenv("AVBROOT_BIN");
        }
        if (p == null || p.trim().isEmpty()) {
            throw new IllegalStateException("请通过 -Davbroot.bin=<path> 或环境变量 AVBROOT_BIN 指定官方 avbroot 可执行文件路径");
        }
        File f = new File(p);
        if (!f.isFile() || !f.canExecute()) {
            throw new IllegalStateException("avbroot 不可执行: " + f.getAbsolutePath());
        }
        return f;
    }

    private static AvbrootCli newTestAvbroot(File tmpDir) {
        return new AvbrootCli(resolveAvbrootBinary(), tmpDir);
    }

    private static final class TestKey {
        final byte[] pkcs8;
        final String pem;
        final byte[] pkmd;

        TestKey(byte[] pkcs8, String pem, byte[] pkmd) {
            this.pkcs8 = pkcs8;
            this.pem = pem;
            this.pkmd = pkmd;
        }

        byte[] pkmd() {
            return pkmd;
        }

        static TestKey generate() throws Exception {
            byte[] der = AvbKey.generatePkcs8();
            return fromPem(FlashEngine.toPem(der), der);
        }

        static TestKey fromPem(String pemText) throws Exception {
            return fromPem(pemText, FlashEngine.pemDecode(pemText));
        }

        private static TestKey fromPem(String pemText, byte[] der) throws Exception {
            AvbKey.validateRsa2048Pkcs8(der);
            File dir = Files.createTempDirectory("avb_tk_").toFile();
            try {
                File pemFile = new File(dir, "k.pem");
                WorkflowState.writeBytesAtomic(pemFile, pemText.getBytes(StandardCharsets.UTF_8));
                byte[] pkmd = newTestAvbroot(dir).encodePublicKey(pemFile);
                return new TestKey(der, pemText, pkmd);
            } finally {
                deleteRecursive(dir);
            }
        }
    }

    private static void verifySlotWithAvbroot(FakeDeviceOps ops, String slot, byte[] pkmd) throws Exception {
        File dir = Files.createTempDirectory("avb_slot_chk_").toFile();
        try {
            for (String part : new String[]{"vbmeta", "vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"}) {
                byte[] data = ops.blockDevices.get("/dev/block/by-name/" + part + slot);
                WorkflowState.writeBytesAtomic(new File(dir, part + ".img"), data);
            }
            File pk = new File(dir, "pk.bin");
            WorkflowState.writeBytesAtomic(pk, pkmd);
            newTestAvbroot(dir).verifyImage(new File(dir, "vbmeta.img"), pk);
        } finally {
            deleteRecursive(dir);
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("Using official avbroot: " + newTestAvbroot(new File(System.getProperty("java.io.tmpdir"))).version());
        TestKey stockKey = TestKey.generate();
        runTest("1. P0 槽位恢复：A 槽完成 ①~④ → 重建 Activity → ⑤ 仅写 *_a 且 devinfo 最后写",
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
        runTest("7. 确定性缺陷：当前分区备份/刷写包 manifest.txt 与 README.txt 写盘与回读核验",
                () -> testManifestAndReadmeWrittenAndVerified(stockKey));
        runTest("8. 复审 P1：刷写中断后拦截 ①~④ 保护清单，随后 ⑤ 仍可完整恢复",
                () -> testInterruptBlocksSteps1To4AndPreservesRecovery(stockKey));
        runTest("9. 复审 P1：⑤ 写入中重建第二个实例，互斥锁拒绝并发任务",
                () -> testMidFlashRecreationBlocksConcurrentEngine(stockKey));
        runTest("10. 复审 P1：刷写日志原子替换故障注入（替换前后终止必可读旧或新完整记录）",
                () -> testFlashJournalAtomicReplaceFaultInjection(stockKey));
        runTest("11. 复审 P1：原子移动不支持时保留旧日志、上报失败且停止后续分区写入",
                () -> testAtomicMoveNotSupportedAbortsBeforeNextPartition(stockKey));
        runTest("12. 新边界验收 #1：③ 仅准备密钥（可重载且指纹一致，尚无可刷写包，不读块分区）",
                () -> testStep3PreparesKeyOnlyWithoutPackageOrBlockReads(stockKey));
        runTest("13. 新边界验收 #2：④ 拒绝一切块分区读取仍生成完整刷写包，且 ① 备份逐文件 SHA-256 不变",
                () -> testStep4ZeroBlockReadsAndPreservesStep1Backups(stockKey));
        runTest("14. 新边界验收 #3：共享补丁失效 ④ 仍用私有副本；篡改 ①/②/③ 均拒且 ⑤ 不消费旧包/半成品",
                () -> testStep4UsesPrivatePatchAndRejectsTamperedInputs(stockKey));
        runTest("15. 新边界验收 #4：跳过 ④ 或 ④ 记录错配/旧版，直接调用 ⑤ 分区写入次数为 0",
                () -> testStep5RejectsMissingOrMismatchedStep4WithZeroWrites(stockKey));
        runTest("16. 新边界验收 #5：旧版 v2 升级保留未完成事务材料并完成续刷 + 旧版标记不误认",
                () -> testUpgradeFromV2PreservesIncompleteRecoveryAndSeparatesLegacyMarkers(stockKey));
        runTest("17. ⑤ 入口分流：存在未完成但不匹配的日志时在确认框前失败、0 写入、旧日志逐字节不变且保留私有镜像",
                () -> testMismatchedIncompleteJournalFailsBeforeConfirmAndPreservesState(stockKey));
        runTest("18. 整链父子信任关系：同钥/异钥两级链重签递归通过 + 断链拦截 + 不支持子公钥长度拒绝",
                () -> testFullChainSameKeyDifferentKeyAndBrokenChain(stockKey));
        runTest("19. 刷写分阶段回报：dd 成功但 sync/setro 失败必须上报失败、记录各阶段并阻断后续分区",
                () -> testPostDdSyncAndSetRoFailuresReportedAndStopFlash(stockKey));
        runTest("20. ③ 导入外部私钥：有效 RSA-2048 可端到端刷写；加密/非法私钥拒绝且保留原有密钥",
                () -> testImportExternalKeyValidationAndEndToEnd(stockKey));
        runTest("21. SU 自动剥离：KSU / Magisk 均可剥离还原原厂 init，多重叠加修补明确拦截",
                () -> testStripSuFromInitBootRaw());
        runTest("22. 升级/更换 SU 模式：非 yellow / 错私钥拦截，匹配私钥仅单刷 init_boot 且全链通过",
                () -> testSuUpgradeAndSwitchEndToEnd(stockKey));
        runTest("23. 已自签名 yellow 整链重刷：同 Key 标 key_changed=false，换新 Key 自动归档旧私钥并整链切换",
                () -> testYellowFullChainSameKeyAndKeyRotation(stockKey));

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

    /** 完成 ①→②→③→④ 辅助函数 */
    private static void runSteps1To4(Env env, FlashEngine eng) throws Exception {
        assertTrue(eng.runStepBackup(), "step 1 backup should succeed");
        env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
        assertTrue(eng.runStepCheckPatch(), "step 2 check patch should succeed");
        assertTrue(eng.runStepPrepareKey(), "step 3 prepare key should succeed");
        assertTrue(eng.runStepBuildSignedPackage(), "step 4 build signed package should succeed");
    }

    // =========================================================================
    // Test 1: A 槽完成 ①~④ → 模拟重建 Activity → ⑤ 仅写 *_a + devinfo，且 devinfo 最后
    // =========================================================================
    private static void testSlotARecreationAndFlashTargets(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng1 = env.newEngine();
            runSteps1To4(env, eng1);

            FlashEngine eng2 = env.newEngine();
            FlashEngine.UiState st = eng2.computeUiState();
            assertTrue(st.done[0] && st.done[1] && st.done[2] && st.done[3], "steps 1..4 should restore");
            assertTrue(st.enabled[4], "step 5 flash should be enabled");
            assertFalse(st.enabled[5], "step 6 reboot must be disabled before flash");

            env.ops.flashOrderLog.clear();
            assertTrue(eng2.runStepFlash(), "step 5 flash should succeed on recreated engine");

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

            byte[] stockPkmd = stockKey.pkmd();
            verifySlotWithAvbroot(env.ops, "_b", stockPkmd);

            String pem = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            TestKey userKey = TestKey.fromPem(pem);
            byte[] userPkmd = userKey.pkmd();
            verifySlotWithAvbroot(env.ops, "_a", userPkmd);

            byte[] devinfo = env.ops.blockDevices.get("/dev/block/by-name/devinfo");
            assertEquals(DevInfo.PKMD_SIZE, DevInfo.readU32LE(devinfo, 0x94), "devinfo pkmd length (LE)");
            assertTrue(Arrays.equals(new byte[]{0x08, 0x02, 0x00, 0x00}, Arrays.copyOfRange(devinfo, 0x94, 0x98)),
                    "devinfo 0x94 must be little-endian 520 (08 02 00 00)");
            // 回归拦截：大端序 00 00 02 08 的旧版错误 devinfo 必须被 DevInfo.verify 拒绝
            byte[] badBe = devinfo.clone();
            badBe[0x94] = 0x00;
            badBe[0x95] = 0x00;
            badBe[0x96] = 0x02;
            badBe[0x97] = 0x08;
            assertTrue(DevInfo.verify(badBe, userPkmd) != null,
                    "big-endian devinfo 0x94 must be rejected");
            assertTrue(Arrays.equals(userPkmd, Arrays.copyOfRange(devinfo, 0x98, 0x98 + DevInfo.PKMD_SIZE)),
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
    private static void testDeviceBuildSlotMismatchRejection(TestKey stockKey) throws Exception {
        expectThrows(() -> FlashEngine.resolveDeviceNode("boot", null), "null slot");
        expectThrows(() -> FlashEngine.resolveDeviceNode("boot", ""), "empty slot");
        expectThrows(() -> FlashEngine.resolveDeviceNode("boot", "_c"), "invalid slot _c");

        Env badDev = createEnv("_a", stockKey);
        try {
            badDev.ops.props.put("ro.product.device", "OTHER_PHONE");
            assertFalse(badDev.newEngine().runStepBackup(), "non-PD2338 must fail step 1");
        } finally {
            badDev.cleanup();
        }

        Env env = createEnv("_a", stockKey);
        try {
            runSteps1To4(env, env.newEngine());

            env.ops.props.put("ro.boot.slot_suffix", "_b");
            env.ops.flashOrderLog.clear();
            FlashEngine recreated = env.newEngine();
            assertFalse(recreated.computeUiState().enabled[4], "flash button must disable on slot change");
            assertFalse(recreated.runStepFlash(), "step 5 must abort when live slot changed to _b");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on slot mismatch");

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
    private static void testShellInjectionAndSharedStateIsolation(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            File fakeSharedState = new File(env.sharedRoot, "state/s4_ok");
            WorkflowState.writeTextAtomic(fakeSharedState, "dir='; touch /tmp/pwned; '\n");
            FlashEngine.UiState st = env.newEngine().computeUiState();
            assertFalse(st.done[3], "shared /sdcard/AVBRoot/state/s4_ok must be completely ignored");

            assertFalse(DeviceOps.isSafeDownloadFilename("a';id;.patched.img"), "single quote rejected");
            assertFalse(DeviceOps.isSafeDownloadFilename("$(id)_patched.img"), "subshell rejected");
            assertFalse(DeviceOps.isSafeDownloadFilename("../patched.img"), "path traversal rejected");
            assertFalse(DeviceOps.isSafeDownloadFilename("foo bar patched.img"), "space rejected");
            assertTrue(DeviceOps.isSafeDownloadFilename("kernelsu_patched_20261202.img"), "normal name accepted");

            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            // 严格隔离：Download 目录下的任何文件（包括正常命名与恶意命名）一律不读取
            env.producePatchedInitBoot(env.downloadRoot + "/evil'; touch /tmp/pwn; patched.img");
            env.producePatchedInitBoot(env.downloadRoot + "/kernelsu_patched_good.img");
            assertFalse(eng.runStepCheckPatch(), "step 2 must strictly ignore Download directory");

            // 仅接受专属工作目录 work/init_boot_patched.img
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2 must accept work/init_boot_patched.img");

            // 重跑 ① 必须自动清理旧的 work/init_boot_patched.img，避免下一轮误用旧补丁
            assertTrue(eng.runStepBackup(), "re-run step 1");
            assertFalse(new File(env.sharedRoot + "/work/init_boot_patched.img").exists(),
                    "re-running step 1 must delete stale work/init_boot_patched.img");
            assertFalse(eng.runStepCheckPatch(), "step 2 must fail until fresh patch is placed");

            expectThrows(() -> DeviceOps.requireValidBlockDevice("/dev/block/by-name/userdata"), "non-whitelist dev");
            expectThrows(() -> DeviceOps.requireValidBlockDevice("/dev/block/by-name/boot_a;id"), "injection dev");
            expectThrows(() -> DeviceOps.requireValidPropName("ro.boot.slot_suffix;id"), "injection prop");
            expectThrows(() -> DeviceOps.requireSafeAbsolutePath("/sdcard/a\nid"), "newline in path");
            expectThrows(() -> DeviceOps.requireSafeAbsolutePath("/sdcard/../etc/passwd"), "dotdot in path");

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
    private static void testSameSizeTamperAndReadbackVerification(TestKey stockKey) throws Exception {
        Env env = createEnv("_b", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            runSteps1To4(env, eng);

            File sharedBoot = new File(env.sharedRoot, "signed/boot.img");
            byte[] tampered = WorkflowState.readBytes(sharedBoot);
            tampered[128] ^= (byte) 0xFF;
            WorkflowState.writeBytesAtomic(sharedBoot, tampered);

            WorkflowState.SignedManifest manifest = eng.privateStore().readSignedManifest();
            assertTrue(env.newEngine().runStepFlash(), "step 5 should flash verified private copy");
            String flashedBootSha = env.ops.sha256Device("/dev/block/by-name/boot_b",
                    manifest.parts.get("boot").size);
            assertEquals(manifest.parts.get("boot").sha256, flashedBootSha,
                    "flashed boot must match trusted private manifest, not tampered shared file");

            File stagedBoot = eng.privateStore().stagedImageFile("boot");
            byte[] origStaged = WorkflowState.readBytes(stagedBoot);
            byte[] corruptStaged = origStaged.clone();
            corruptStaged[128] ^= (byte) 0x55;
            WorkflowState.writeBytesAtomic(stagedBoot, corruptStaged);
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "corrupted private staged file must abort flash");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when pre-flash manifest check fails");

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
    private static void testStopCancelInterruptLockoutAndRecovery(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            runSteps1To4(env, eng);

            env.acceptConfirm = false;
            env.ops.flashOrderLog.clear();
            assertFalse(eng.runStepFlash(), "cancelled confirmation should return false");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on pre-write cancel");
            assertFalse(eng.computeUiState().flashIncomplete, "no incomplete journal on pre-write cancel");
            env.acceptConfirm = true;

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

            byte[] devinfoMid = env.ops.blockDevices.get("/dev/block/by-name/devinfo");
            assertEquals(0, DevInfo.readU32LE(devinfoMid, 0x94), "devinfo must remain untouched after early stop");

            FlashEngine engRestarted = env.newEngine();
            FlashEngine.UiState midState = engRestarted.computeUiState();
            assertTrue(midState.flashIncomplete, "flashIncomplete must persist across Activity restart");
            assertFalse(midState.enabled[5], "reboot button must be disabled while flash incomplete");
            assertTrue(midState.enabled[4], "flash button must remain enabled for recovery");
            assertTrue(midState.flashSummary.contains("boot") && midState.flashSummary.contains("init_boot"),
                    "summary must show verified partitions");
            assertFalse(engRestarted.runStepReboot(), "direct reboot call must be refused");
            assertFalse(env.ops.rebootCalled, "ops.reboot must NOT be called");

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
    // Test 6: 私钥缺失/错配在 ④ 和 ⑤ 严格中止（绝不自动生成新密钥）+ 镜像内嵌公钥不符拦截
    // =========================================================================
    private static void testKeyMissingAndMismatchRejection(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepPrepareKey(), "step 3");

            File pemFile = new File(env.sharedRoot, "keys/avb_private.pem");
            String origPem = WorkflowState.readText(pemFile);
            assertTrue(pemFile.delete(), "delete original PEM");

            // ④ 遇到私钥缺失必须中止，且绝不能重新生成 avb_private.pem
            assertFalse(env.newEngine().runStepBuildSignedPackage(), "step 4 must fail when PEM missing");
            assertFalse(pemFile.exists(), "step 4 must NOT auto-generate a new PEM");

            // 放入另一把不同密钥的 PEM → ④ 必须因与 ③ 指纹不符而中止
            TestKey wrongKey = TestKey.generate();
            WorkflowState.writeTextAtomic(pemFile, FlashEngine.toPem(wrongKey.pkcs8));
            assertFalse(env.newEngine().runStepBuildSignedPackage(), "step 4 must reject wrong PEM");

            // 放回原 PEM → ④ 正常通过
            WorkflowState.writeTextAtomic(pemFile, origPem);
            assertTrue(env.newEngine().runStepBuildSignedPackage(), "step 4 succeeds with matching original PEM");

            // ④ 完成后删掉 PEM 或替换错 PEM → ⑤ 必须中止且绝不自动生成
            assertTrue(pemFile.delete(), "delete PEM before step 5");
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must fail when PEM missing");
            assertFalse(pemFile.exists(), "step 5 must NOT auto-generate PEM");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when PEM missing");

            WorkflowState.writeTextAtomic(pemFile, FlashEngine.toPem(wrongKey.pkcs8));
            assertFalse(env.newEngine().runStepFlash(), "step 5 must reject wrong PEM");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when PEM wrong");

            // 恢复原 PEM，但篡改私有 devinfo 内嵌公钥并同步伪造清单和 s4_ok → ⑤ 仍必须拒绝
            WorkflowState.writeTextAtomic(pemFile, origPem);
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
            WorkflowState.SignedManifest forgedManifest = new WorkflowState.SignedManifest(
                    3, oldM.identity, oldM.keyFpSha256, oldM.keyFpShort, oldM.time,
                    oldM.sourceBackupDir, forgedParts);
            eng.privateStore().writeSignedManifest(forgedManifest);
            Map<String, String> s4 = eng.privateStore().readMarker("s4_ok");
            s4.put("manifest_sha256", forgedManifest.digestSha256());
            eng.privateStore().writeMarker("s4_ok", s4);

            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(),
                    "step 5 must reject image whose embedded public key mismatches private key");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when embedded key mismatches");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 7: 当前分区备份 manifest.txt、signed/manifest.txt、导出包 manifest.txt + README.txt
    // =========================================================================
    private static void testManifestAndReadmeWrittenAndVerified(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");

            WorkflowState.BackupManifest bm = eng.privateStore().readBackupManifest();
            assertTrue(bm != null, "private backup_manifest.txt must exist");
            String backupManifestTxt = env.ops.readSharedText(bm.backupDir + "/manifest.txt");
            assertTrue(backupManifestTxt != null && backupManifestTxt.contains("当前分区备份")
                    && backupManifestTxt.contains("devinfo.img")
                    && backupManifestTxt.contains("recovery.img")
                    && backupManifestTxt.contains("slot=_a"),
                    "step 1 backup manifest.txt must exist with all entries and slot");
            assertFalse(new File(env.sharedRoot, "backup_manifest.tmp").exists(),
                    "no stray backup_manifest.tmp in shared root");

            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepPrepareKey(), "step 3");

            // 模拟写 README.txt 失败 → ④ 必须返回 false 且不提交 s4_ok
            env.ops.failCopyOutSuffix = "/README.txt";
            assertFalse(eng.runStepBuildSignedPackage(), "step 4 must fail if README.txt write fails");
            assertTrue(eng.privateStore().readMarker("s4_ok") == null, "s4_ok must not be committed on failure");
            env.ops.failCopyOutSuffix = null;

            // 正常完成 ④ → 检查 signed/manifest.txt 与 signed_backup_*/manifest.txt + README.txt
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 succeeds normally");
            String signedManifest = env.ops.readSharedText(env.sharedRoot + "/signed/manifest.txt");
            assertTrue(signedManifest != null && signedManifest.contains("init_boot.img")
                    && signedManifest.contains("slot=_a"),
                    "signed/manifest.txt must exist and contain slot/entries");
            Map<String, String> s4 = eng.privateStore().readMarker("s4_ok");
            String exportDir = s4.get("dir");
            assertEquals(signedManifest, env.ops.readSharedText(exportDir + "/manifest.txt"),
                    "exported manifest.txt must match");
            assertEquals(FlashEngine.BACKUP_README, env.ops.readSharedText(exportDir + "/README.txt"),
                    "exported README.txt must match");
            assertFalse(new File(env.sharedRoot, "manifest.tmp").exists(), "no stray manifest.tmp");
            assertFalse(new File(env.sharedRoot, "backup_readme.tmp").exists(), "no stray backup_readme.tmp");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 8: 刷写中断后在界面与引擎入口同时拦截 ①~④，保留原清单与私有镜像，⑤ 仍可完成恢复
    // =========================================================================
    private static void testInterruptBlocksSteps1To4AndPreservesRecovery(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng1 = env.newEngine();
            runSteps1To4(env, eng1);

            String origManifestText = WorkflowState.readText(eng1.privateStore().manifestFile());
            int backupDirCountBefore = countBackupDirs(new File(env.sharedRoot));

            final FlashEngine engInterrupt = env.newEngine();
            env.ops.afterFlashHook = (dev) -> {
                if ("/dev/block/by-name/init_boot_a".equals(dev)) {
                    engInterrupt.requestStop();
                }
            };
            assertFalse(engInterrupt.runStepFlash(), "interrupted flash should return false");
            env.ops.afterFlashHook = null;

            FlashEngine eng2 = env.newEngine();
            FlashEngine.UiState st = eng2.computeUiState();
            assertTrue(st.flashIncomplete, "flashIncomplete must be true");
            assertFalse(st.enabled[0], "step 1 MUST be disabled while flash incomplete");
            assertFalse(st.enabled[1], "step 2 MUST be disabled while flash incomplete");
            assertFalse(st.enabled[2], "step 3 MUST be disabled while flash incomplete");
            assertFalse(st.enabled[3], "step 4 MUST be disabled while flash incomplete");
            assertTrue(st.enabled[4], "step 5 recovery MUST stay enabled");
            assertFalse(st.enabled[5], "step 6 reboot MUST stay disabled");

            assertFalse(eng2.runStepBackup(), "step 1 must be rejected at engine entry");
            assertFalse(eng2.runStepCheckPatch(), "step 2 must be rejected at engine entry");
            assertFalse(eng2.runStepPrepareKey(), "step 3 must be rejected at engine entry");
            assertFalse(eng2.runStepBuildSignedPackage(), "step 4 must be rejected at engine entry");
            expectThrows(() -> eng2.privateStore().clearMarkersFrom(1),
                    "PrivateStore.clearMarkersFrom(1) must throw during incomplete flash");

            assertEquals(origManifestText, WorkflowState.readText(eng2.privateStore().manifestFile()),
                    "signed_manifest.txt must remain intact after rejected step 1..4");
            assertEquals(backupDirCountBefore, countBackupDirs(new File(env.sharedRoot)),
                    "no contaminated backup dir should be created");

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
    private static void testMidFlashRecreationBlocksConcurrentEngine(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            runSteps1To4(env, env.newEngine());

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

            FlashEngine eng2 = env.newEngine();
            assertTrue(eng2.isOperationRunning(), "second instance must observe running operation");
            FlashEngine.UiState midUi = eng2.computeUiState();
            assertTrue(midUi.operationRunning, "UiState.operationRunning must be true");
            for (int i = 0; i < 6; i++) {
                assertFalse(midUi.enabled[i], "button " + i + " must be disabled while operation running");
            }

            assertFalse(eng2.runStepFlash(), "second instance MUST NOT start concurrent flash");
            assertFalse(eng2.runStepBackup(), "second instance MUST NOT start concurrent backup");
            assertFalse(eng2.runStepCheckPatch(), "second instance MUST NOT start concurrent patch check");
            assertFalse(eng2.runStepPrepareKey(), "second instance MUST NOT start concurrent prepare-key");
            assertFalse(eng2.runStepBuildSignedPackage(), "second instance MUST NOT start concurrent build-package");
            assertFalse(eng2.runStepReboot(), "second instance MUST NOT start concurrent reboot");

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
    private static void testFlashJournalAtomicReplaceFaultInjection(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            runSteps1To4(env, eng);

            WorkflowState.PrivateStore store = eng.privateStore();
            WorkflowState.SignedManifest manifest = store.readSignedManifest();

            WorkflowState.FlashJournal oldJournal = WorkflowState.FlashJournal.createNew(manifest);
            oldJournal.status = WorkflowState.TxStatus.INTERRUPTED;
            oldJournal.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            oldJournal.verifiedSha256.put("boot", manifest.parts.get("boot").sha256);
            store.writeFlashJournal(oldJournal);

            WorkflowState.FlashJournal newJournal = WorkflowState.FlashJournal.createNew(manifest);
            newJournal.status = WorkflowState.TxStatus.IN_PROGRESS;
            newJournal.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            newJournal.verifiedSha256.put("boot", manifest.parts.get("boot").sha256);
            newJournal.partStatus.put("init_boot", WorkflowState.PartStatus.WRITING);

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
            assertTrue(oldStillPresentBeforeMove.get(), "old dst file MUST NEVER be deleted before atomic move");

            WorkflowState.FlashJournal readAfterCrashBefore = store.readFlashJournal();
            assertTrue(readAfterCrashBefore != null && readAfterCrashBefore.isIncomplete(),
                    "must read complete old journal after crash before move");
            assertEquals(WorkflowState.PartStatus.VERIFIED, readAfterCrashBefore.partStatus.get("boot"),
                    "old record boot=VERIFIED intact");
            assertEquals(WorkflowState.PartStatus.PENDING, readAfterCrashBefore.partStatus.get("init_boot"),
                    "old record init_boot=PENDING intact");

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
    private static void testAtomicMoveNotSupportedAbortsBeforeNextPartition(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine setup = env.newEngine();
            runSteps1To4(env, setup);

            final WorkflowState.PrivateStore store = setup.privateStore();
            final WorkflowState.SignedManifest manifest = store.readSignedManifest();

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

            store.deleteFlashJournal();
            env.ops.flashOrderLog.clear();
            final WorkflowState.AtomicMover defaultMover = WorkflowState.DEFAULT_ATOMIC_MOVER;
            final int[] journalMoves = {0};
            WorkflowState.atomicMover = (tmp, dst) -> {
                if (dst.getName().equals("flash_journal.txt")) {
                    journalMoves[0]++;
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

    // =========================================================================
    // Test 12 (新边界验收 #1): ③ 完成后密钥可重新加载且指纹一致，本轮尚无可刷写签名包，不读块分区
    // =========================================================================
    private static void testStep3PreparesKeyOnlyWithoutPackageOrBlockReads(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");

            // 禁止 ③ 读取任何块分区，同时删掉共享目录补丁证明 ③ 绝不重新导入补丁
            assertTrue(new File(env.sharedRoot, "work/init_boot_patched.img").delete(), "delete shared patch");
            env.ops.blockReadCount = 0;
            env.ops.rejectAllBlockReads = true;
            try {
                assertTrue(eng.runStepPrepareKey(), "step 3 must succeed without reading block devices or shared patch");
                assertEquals(0, env.ops.blockReadCount, "step 3 must perform 0 block device reads");
            } finally {
                env.ops.rejectAllBlockReads = false;
            }

            // 核对密钥可重新加载且完整公钥指纹一致
            Map<String, String> s3 = eng.privateStore().readMarker("s3_ok");
            assertTrue(s3 != null && WorkflowState.SCHEMA_VERSION.equals(s3.get("schema_version"))
                    && FlashEngine.ROLE_KEY_READY.equals(s3.get("role")),
                    "s3_ok must record v3 key_ready role");
            String pem = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            TestKey reloaded = TestKey.fromPem(pem);
            String reloadedFp = WorkflowState.sha256Hex(reloaded.pkmd());
            assertEquals(reloadedFp, s3.get("fp_sha256"), "reloaded key fingerprint must match s3_ok");

            // 断言本轮尚无可刷写的签名包
            assertTrue(eng.privateStore().readSignedManifest() == null,
                    "no signed_manifest.txt should exist after step 3");
            assertTrue(eng.privateStore().readMarker("s4_ok") == null,
                    "no s4_ok should exist after step 3");
            for (String p : WorkflowState.PART) {
                assertFalse(eng.privateStore().stagedImageFile(p).exists(),
                        "no staged signed image should exist after step 3: " + p);
            }
            FlashEngine.UiState st = eng.computeUiState();
            assertTrue(st.done[0] && st.done[1] && st.done[2], "steps 1..3 done");
            assertFalse(st.done[3], "step 4 not done");
            assertTrue(st.enabled[3], "step 4 enabled");
            assertFalse(st.enabled[4], "step 5 MUST remain disabled after step 3");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 13 (新边界验收 #2): 完成 ①②③ 后拒绝全部块分区读取，④ 仍能生成并验证完整刷写包，
    // 且 ① 的 8 份备份在 ④ 前后逐文件 SHA-256 相同
    // =========================================================================
    private static void testStep4ZeroBlockReadsAndPreservesStep1Backups(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepPrepareKey(), "step 3");

            // 记录 ① 备份目录中 8 份镜像在 ④ 执行前的 SHA-256
            WorkflowState.BackupManifest bm = eng.privateStore().readBackupManifest();
            Map<String, String> beforeBackupSha = new LinkedHashMap<String, String>();
            for (String p : WorkflowState.PART) {
                String path = bm.backupDir + "/" + p + ".img";
                String sha = env.ops.sha256File(path);
                assertEquals(bm.parts.get(p).sha256, sha, "backup sha matches manifest before step 4: " + p);
                beforeBackupSha.put(p, sha);
            }

            // 强制模拟设备拒绝一切块分区读取（deviceSize / readBlocks / dump / sha256Device 全抛异常）
            env.ops.blockReadCount = 0;
            env.ops.rejectAllBlockReads = true;
            try {
                assertTrue(eng.runStepBuildSignedPackage(),
                        "step 4 MUST build and verify full flash package with ALL block reads rejected");
                assertEquals(0, env.ops.blockReadCount,
                        "step 4 MUST perform strictly 0 block device reads");
            } finally {
                env.ops.rejectAllBlockReads = false;
            }

            // 断言 ① 的 8 份备份在 ④ 前后逐文件 SHA-256 完全相同（原样保留）
            for (String p : WorkflowState.PART) {
                String afterSha = env.ops.sha256File(bm.backupDir + "/" + p + ".img");
                assertEquals(beforeBackupSha.get(p), afterSha,
                        "step 1 backup file MUST remain byte-for-byte identical after step 4: " + p);
            }

            // 验证 ④ 生成的 7 个 AVB 镜像 + devinfo.img + 刷写清单全部合法且可正常执行 ⑤
            WorkflowState.SignedManifest manifest = eng.privateStore().readSignedManifest();
            assertTrue(manifest != null && manifest.version == 3, "v3 signed manifest created");
            String pem = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            byte[] userPkmd = TestKey.fromPem(pem).pkmd();
            for (String p : WorkflowState.PART) {
                File staged = eng.privateStore().stagedImageFile(p);
                assertTrue(staged.isFile(), "staged image exists: " + p);
            }
            assertEquals(null, FlashEngine.verifyPackageFullChain(
                    newTestAvbroot(env.cacheDir),
                    eng.privateStore().stagedImageFile("devinfo"),
                    eng.privateStore().stagedImageFile("vbmeta"),
                    userPkmd),
                    "staged package must pass official avbroot full-chain verify");
            System.out.println("  [EVIDENCE] step 4 blockReadCount=" + env.ops.blockReadCount
                    + " (rejectAllBlockReads=true), all 8 step-1 backup SHA-256 unchanged.");

            assertTrue(env.newEngine().runStepFlash(), "step 5 flashes package built offline by step 4");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 14 (新边界验收 #3): ② 后替换/删除共享目录补丁 ④ 仍用私有副本；
    // 分别改动 ① 备份、② 私有补丁、③ 密钥，④ 均拒绝且 ⑤ 不能消费残留旧包或半成品
    // =========================================================================
    private static void testStep4UsesPrivatePatchAndRejectsTamperedInputs(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepPrepareKey(), "step 3");

            // 14a: 删除共享 work/init_boot_patched.img 并在 Download 放入篡改文件 → ④ 仍使用 ② 验收的私有副本
            File sharedPatch = new File(env.sharedRoot, "work/init_boot_patched.img");
            assertTrue(sharedPatch.delete(), "delete shared patch after step 2");
            WorkflowState.writeTextAtomic(new File(env.downloadRoot, "kernelsu_patched_tampered.img"), "NOT_A_BOOT_IMG");
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 must use step 2 private patch even if shared patch deleted");

            // 再把共享补丁替换成不同内容 → ④ 仍成功且产出与 ② 私有副本一致
            WorkflowState.writeTextAtomic(sharedPatch, "GARBAGE_SHARED_PATCH");
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 must ignore tampered shared patch");

            WorkflowState.BackupManifest bm = eng.privateStore().readBackupManifest();

            // 14b: 篡改 ① 的一份备份（boot.img）→ ④ 拒绝，且 ⑤ 不能消费残留旧包（0 写入）
            File backupBoot = new File(bm.backupDir, "boot.img");
            byte[] origBackupBoot = WorkflowState.readBytes(backupBoot);
            byte[] tamperedBackupBoot = origBackupBoot.clone();
            tamperedBackupBoot[64] ^= (byte) 0xAA;
            WorkflowState.writeBytesAtomic(backupBoot, tamperedBackupBoot);

            assertFalse(eng.runStepBuildSignedPackage(), "step 4 must reject tampered step 1 backup");
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must NOT consume stale package after failed step 4 (backup tamper)");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes after backup tamper");

            // 恢复 ① 备份并重新生成正常包
            WorkflowState.writeBytesAtomic(backupBoot, origBackupBoot);
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 recovers once backup restored");

            // 14c: 篡改 ② 的私有补丁 → ④ 拒绝，且 ⑤ 不能消费残留旧包（0 写入）
            File privPatch = eng.privateStore().privatePatchedInitBootFile();
            byte[] origPrivPatch = WorkflowState.readBytes(privPatch);
            byte[] tamperedPrivPatch = origPrivPatch.clone();
            tamperedPrivPatch[1024] ^= (byte) 0x55;
            WorkflowState.writeBytesAtomic(privPatch, tamperedPrivPatch);

            assertFalse(eng.runStepBuildSignedPackage(), "step 4 must reject tampered step 2 private patch");
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must NOT consume stale package after failed step 4 (patch tamper)");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes after private patch tamper");

            // 恢复 ② 私有补丁并重新生成正常包
            WorkflowState.writeBytesAtomic(privPatch, origPrivPatch);
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 recovers once private patch restored");

            // 14d: 篡改 ③ 的密钥（换成另一把密钥）→ ④ 拒绝，且 ⑤ 不能消费残留旧包（0 写入）
            File pemFile = new File(env.sharedRoot, "keys/avb_private.pem");
            TestKey otherKey = TestKey.generate();
            WorkflowState.writeTextAtomic(pemFile, FlashEngine.toPem(otherKey.pkcs8));

            assertFalse(eng.runStepBuildSignedPackage(), "step 4 must reject mismatched step 3 key");
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must NOT consume stale package after failed step 4 (key tamper)");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes after key tamper");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 15 (新边界验收 #4): 跳过 ④ 或提供与本轮清单不匹配的 ④ 记录，直接调用 ⑤，写入次数必须为 0
    // =========================================================================
    private static void testStep5RejectsMissingOrMismatchedStep4WithZeroWrites(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepPrepareKey(), "step 3");

            // 15a: 直接跳过 ④ 调用 ⑤ → 拒绝且写入次数为 0
            env.ops.flashOrderLog.clear();
            assertFalse(eng.runStepFlash(), "step 5 must abort when step 4 skipped");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when step 4 skipped");

            // 完成 ④ 后制造几种不匹配的 s4_ok 场景
            assertTrue(eng.runStepBuildSignedPackage(), "step 4");
            Map<String, String> validS4 = eng.privateStore().readMarker("s4_ok");

            // 15b: s4_ok 的 manifest_sha256 与当前私有清单不匹配 → 拒绝且 0 写入
            Map<String, String> badShaS4 = new LinkedHashMap<String, String>(validS4);
            badShaS4.put("manifest_sha256",
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            eng.privateStore().writeMarker("s4_ok", badShaS4);
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must reject mismatched manifest_sha256 in s4_ok");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on mismatched s4_ok");

            // 15c: s4_ok 退化为旧版 v2 格式（无 schema_version=3 / role=signed_package）→ 拒绝且 0 写入
            Map<String, String> legacyS4 = new LinkedHashMap<String, String>();
            legacyS4.put("dir", validS4.get("dir"));
            legacyS4.put("key_fp_sha256", validS4.get("key_fp_sha256"));
            legacyS4.put("slot", "_a");
            legacyS4.put("time", validS4.get("time"));
            eng.privateStore().writeMarker("s4_ok", legacyS4);
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must reject legacy v2 s4_ok on first flash");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on legacy v2 s4_ok");

            // 15d: 删除 s4_ok（保留清单和私有镜像，模拟绕过 ④）→ 拒绝且 0 写入
            assertTrue(eng.privateStore().markerFile("s4_ok").delete(), "delete s4_ok");
            env.ops.flashOrderLog.clear();
            assertFalse(env.newEngine().runStepFlash(), "step 5 must reject missing s4_ok even if staged images exist");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes when s4_ok missing");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 16 (新边界验收 #5): 升级时遇到旧版 v2 未完成刷写事务，保留恢复材料并允许 ⑤ 续刷完成；
    // 若无未完成事务，旧版 v2 s3_ok/s4_ok 不得被误认为新版已完成
    // =========================================================================
    private static void testUpgradeFromV2PreservesIncompleteRecoveryAndSeparatesLegacyMarkers(TestKey stockKey)
            throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            // 先用正常流程产出 8 个有效私有镜像和匹配密钥，再改写成旧版 v2 磁盘布局
            FlashEngine setup = env.newEngine();
            runSteps1To4(env, setup);

            WorkflowState.PrivateStore store = setup.privateStore();
            WorkflowState.SignedManifest v3m = store.readSignedManifest();
            Map<String, String> v3s4 = store.readMarker("s4_ok");

            // 构造旧版 v2 私有状态：version=2 清单 + 无 schema_version 的 s1_ok/s2_ok/s3_ok/s4_ok，且无 backup_manifest.txt
            WorkflowState.SignedManifest v2m = new WorkflowState.SignedManifest(
                    2, v3m.identity, v3m.keyFpSha256, v3m.keyFpShort, v3m.time, "", v3m.parts);
            store.writeSignedManifest(v2m);
            assertTrue(store.backupManifestFile().delete(), "remove v3 backup_manifest.txt to emulate v2");

            Map<String, String> legS1 = new LinkedHashMap<String, String>();
            v2m.identity.writeTo(legS1);
            legS1.put("raw_sha256", env.ops.sha256File(env.sharedRoot + "/work/init_boot_raw.img"));
            legS1.put("time", v2m.time);
            store.writeMarker("s1_ok", legS1);

            Map<String, String> legS3 = new LinkedHashMap<String, String>();
            v2m.identity.writeTo(legS3);
            legS3.put("fp_sha256", v2m.keyFpSha256);
            legS3.put("fp_short", v2m.keyFpShort);
            legS3.put("time", v2m.time);
            store.writeMarker("s3_ok", legS3);

            Map<String, String> legS4 = new LinkedHashMap<String, String>();
            legS4.put("dir", v3s4.get("dir"));
            legS4.put("key_fp_sha256", v2m.keyFpSha256);
            legS4.put("slot", "_a");
            legS4.put("time", v2m.time);
            store.writeMarker("s4_ok", legS4);

            // 16a: 无未完成刷写事务时，旧版 v2 s3_ok/s4_ok 不得被误认为新版已完成，且不删除旧文件
            FlashEngine afterUpgradeIdle = env.newEngine();
            FlashEngine.UiState idleSt = afterUpgradeIdle.computeUiState();
            assertFalse(idleSt.done[2], "legacy v2 s3_ok must not be treated as v3 step 3 done");
            assertFalse(idleSt.done[3], "legacy v2 s4_ok must not be treated as v3 step 4 done");
            assertFalse(idleSt.enabled[4], "step 5 must be disabled on idle v2 upgrade");
            assertTrue(store.manifestFile().isFile(), "upgrade must NOT delete existing signed_manifest.txt");
            env.ops.flashOrderLog.clear();
            assertFalse(afterUpgradeIdle.runStepFlash(), "first flash must reject legacy v2 state");
            assertEquals(0, env.ops.flashOrderLog.size(), "zero writes on idle v2 state");

            // 16b: 模拟升级前正在刷写并在写入 2 个分区（boot_a, init_boot_a）后中断
            assertTrue(env.ops.flashFileToDevice(store.stagedImageFile("boot"), "/dev/block/by-name/boot_a").allOk(),
                    "pre-write boot_a");
            assertTrue(env.ops.flashFileToDevice(store.stagedImageFile("init_boot"), "/dev/block/by-name/init_boot_a").allOk(),
                    "pre-write init_boot_a");
            WorkflowState.FlashJournal v2Journal = WorkflowState.FlashJournal.createNew(v2m);
            v2Journal.status = WorkflowState.TxStatus.INTERRUPTED;
            v2Journal.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            v2Journal.verifiedSha256.put("boot", v2m.parts.get("boot").sha256);
            v2Journal.partStatus.put("init_boot", WorkflowState.PartStatus.VERIFIED);
            v2Journal.verifiedSha256.put("init_boot", v2m.parts.get("init_boot").sha256);
            store.writeFlashJournal(v2Journal);

            // 新版引擎启动：必须保留 v2 清单/日志/私有镜像、锁定 ①~④ 与 ⑥、开放 ⑤ 续刷
            FlashEngine upgraded = env.newEngine();
            FlashEngine.UiState recSt = upgraded.computeUiState();
            assertTrue(recSt.flashIncomplete, "must detect incomplete pre-upgrade flash transaction");
            assertFalse(recSt.enabled[0], "step 1 locked during upgraded recovery");
            assertFalse(recSt.enabled[1], "step 2 locked during upgraded recovery");
            assertFalse(recSt.enabled[2], "step 3 locked during upgraded recovery");
            assertFalse(recSt.enabled[3], "step 4 locked during upgraded recovery");
            assertTrue(recSt.enabled[4], "step 5 recovery MUST be enabled after upgrade");
            assertFalse(recSt.enabled[5], "step 6 reboot locked during upgraded recovery");

            assertTrue(store.manifestFile().isFile(), "v2 manifest preserved");
            assertTrue(store.flashJournalFile().isFile(), "v2 flash journal preserved");
            for (String p : WorkflowState.PART) {
                assertTrue(store.stagedImageFile(p).isFile(), "v2 staged image preserved: " + p);
            }
            assertFalse(upgraded.runStepBackup(), "step 1 rejected during upgraded recovery");
            assertFalse(upgraded.runStepPrepareKey(), "step 3 rejected during upgraded recovery");
            assertFalse(upgraded.runStepBuildSignedPackage(), "step 4 rejected during upgraded recovery");

            // ⑤ 用原 v2 事务材料续刷剩余 6 个分区并解锁 ⑥ 重启
            env.ops.flashOrderLog.clear();
            assertTrue(upgraded.runStepFlash(), "step 5 recovery from upgraded v2 transaction MUST succeed");
            assertEquals(Arrays.asList(
                    "/dev/block/by-name/vendor_boot_a",
                    "/dev/block/by-name/dtbo_a",
                    "/dev/block/by-name/recovery_a",
                    "/dev/block/by-name/vbmeta_system_a",
                    "/dev/block/by-name/vbmeta_a",
                    "/dev/block/by-name/devinfo"
            ), env.ops.flashOrderLog, "upgraded recovery must skip 2 verified and finish remaining 6");

            FlashEngine.UiState doneSt = upgraded.computeUiState();
            assertFalse(doneSt.flashIncomplete, "flashIncomplete cleared after upgraded recovery");
            assertTrue(doneSt.done[4] && doneSt.enabled[5], "reboot unlocked after upgraded recovery");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 17: 存在未完成但不匹配的日志时，⑤ 在确认框前返回失败，0 写入、旧日志逐字节不变、原私有镜像保留
    // =========================================================================
    private static void testMismatchedIncompleteJournalFailsBeforeConfirmAndPreservesState(TestKey stockKey)
            throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine setup = env.newEngine();
            runSteps1To4(env, setup);

            WorkflowState.PrivateStore store = setup.privateStore();
            WorkflowState.SignedManifest currentManifest = store.readSignedManifest();

            // 记录原私有镜像 SHA-256
            Map<String, String> stagedShaBefore = new LinkedHashMap<String, String>();
            for (String p : WorkflowState.PART) {
                File f = store.stagedImageFile(p);
                assertTrue(f.isFile(), "staged image exists before test: " + p);
                stagedShaBefore.put(p, WorkflowState.sha256Local(f));
            }

            // 写入一份未完成但不匹配的旧日志（例如来自另一套 manifest_time 与另一把 key）
            WorkflowState.SignedManifest otherManifest = new WorkflowState.SignedManifest(
                    3, currentManifest.identity,
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    "111111111111", "2020-01-01 00:00:00", "", currentManifest.parts);
            WorkflowState.FlashJournal mismatchedJournal = WorkflowState.FlashJournal.createNew(otherManifest);
            mismatchedJournal.status = WorkflowState.TxStatus.INTERRUPTED;
            mismatchedJournal.partStatus.put("boot", WorkflowState.PartStatus.VERIFIED);
            mismatchedJournal.verifiedSha256.put("boot", currentManifest.parts.get("boot").sha256);
            store.writeFlashJournal(mismatchedJournal);

            byte[] journalBytesBefore = WorkflowState.readBytes(store.flashJournalFile());
            assertTrue(journalBytesBefore != null && journalBytesBefore.length > 0, "journal exists before step 5");

            // 检查 UI 状态：存在未完成但不匹配的日志时，①~⑥ 全部锁定
            FlashEngine eng = env.newEngine();
            FlashEngine.UiState st = eng.computeUiState();
            assertTrue(st.flashIncomplete, "flashIncomplete must be true");
            for (int i = 0; i < 6; i++) {
                assertFalse(st.enabled[i], "button " + i + " must be disabled on mismatched incomplete journal");
            }

            // 调用 ⑤：必须在弹出确认框之前即返回失败，且 0 次写入
            env.confirmCountdownCalled = 0;
            env.ops.flashOrderLog.clear();
            assertFalse(eng.runStepFlash(), "step 5 must fail on mismatched incomplete journal");
            assertEquals(0, env.confirmCountdownCalled, "must fail BEFORE showing confirmation dialog");
            assertEquals(0, env.ops.flashOrderLog.size(), "partition write count MUST be 0");

            // 断言旧日志逐字节不变
            byte[] journalBytesAfter = WorkflowState.readBytes(store.flashJournalFile());
            assertTrue(Arrays.equals(journalBytesBefore, journalBytesAfter),
                    "old flash_journal.txt MUST remain byte-for-byte identical");

            // 断言全部 8 个原私有镜像保留且逐字节不变
            for (String p : WorkflowState.PART) {
                File f = store.stagedImageFile(p);
                assertTrue(f.isFile(), "staged image MUST remain preserved: " + p);
                assertEquals(stagedShaBefore.get(p), WorkflowState.sha256Local(f),
                        "staged image content MUST remain unchanged: " + p);
            }
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 18: 整链父子信任关系（原链同钥 / 原链异钥 / 断链拦截 / 不支持子公钥长度拒绝）
    // =========================================================================
    private static void testFullChainSameKeyDifferentKeyAndBrokenChain(TestKey parentStockKey) throws Exception {
        // 18a: 原始父 vbmeta 与全部 6 个子分区同钥 → ①~④ 生成并由原版 avbroot 整链校验通过
        Env sameEnv = createEnv("_a", parentStockKey);
        try {
            FlashEngine eng = sameEnv.newEngine();
            runSteps1To4(sameEnv, eng);
            String pem = sameEnv.ops.readSharedText(sameEnv.sharedRoot + "/keys/avb_private.pem");
            byte[] userPkmd = TestKey.fromPem(pem).pkmd();
            assertEquals(null, FlashEngine.verifyPackageFullChain(
                    newTestAvbroot(sameEnv.cacheDir),
                    eng.privateStore().stagedImageFile("devinfo"),
                    eng.privateStore().stagedImageFile("vbmeta"),
                    userPkmd), "same-key chain must pass official avbroot verify");
            assertTrue(sameEnv.newEngine().runStepFlash(), "same-key chain package flashes cleanly");
        } finally {
            sameEnv.cleanup();
        }

        // 18b: 原始父 vbmeta 与子分区（boot / init_boot / vbmeta_system）使用不同密钥，父级正确登记子公钥
        TestKey childStockKey = TestKey.generate();
        Map<String, TestKey> diffChildKeys = new LinkedHashMap<String, TestKey>();
        diffChildKeys.put("vbmeta_system", childStockKey);
        diffChildKeys.put("boot", childStockKey);
        diffChildKeys.put("init_boot", childStockKey);
        diffChildKeys.put("vendor_boot", parentStockKey);
        diffChildKeys.put("dtbo", childStockKey);
        diffChildKeys.put("recovery", parentStockKey);

        Env diffEnv = createEnvWithChildKeys("_a", parentStockKey, diffChildKeys);
        try {
            // 先独立确认原始异钥链可以通过原版 avbroot 递归校验
            verifySlotWithAvbroot(diffEnv.ops, "_a", parentStockKey.pkmd());

            // 运行 ①~④：父 vbmeta 中登记的旧子公钥必须全部更新为新用户公钥，且整链递归校验通过
            FlashEngine eng = diffEnv.newEngine();
            runSteps1To4(diffEnv, eng);
            String pem = diffEnv.ops.readSharedText(diffEnv.sharedRoot + "/keys/avb_private.pem");
            byte[] userPkmd = TestKey.fromPem(pem).pkmd();

            assertEquals(null, FlashEngine.verifyPackageFullChain(
                    newTestAvbroot(diffEnv.cacheDir),
                    eng.privateStore().stagedImageFile("devinfo"),
                    eng.privateStore().stagedImageFile("vbmeta"),
                    userPkmd),
                    "full recursive chain check MUST pass for resigned different-key package");
            assertTrue(diffEnv.newEngine().runStepFlash(), "different-key resigned package flashes cleanly");

            // 18c: 人工破坏父子链关系（父 vbmeta 中 boot 登记旧公钥但用 userKey 重签父 vbmeta）→ ⑤ 必须拦截
            TestKey userKey = TestKey.fromPem(pem);
            Map<String, byte[]> brokenChains = new LinkedHashMap<String, byte[]>();
            for (String c : new String[]{"vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"}) {
                brokenChains.put(c, "boot".equals(c) ? childStockKey.pkmd() : userPkmd);
            }
            byte[] brokenVb = buildStandaloneVbmetaWithChains(65536, userKey, brokenChains);
            File stagedVbFile = eng.privateStore().stagedImageFile("vbmeta");
            WorkflowState.writeBytesAtomic(stagedVbFile, brokenVb);
            WorkflowState.SignedManifest oldM = eng.privateStore().readSignedManifest();
            Map<String, WorkflowState.PartEntry> updatedParts = new LinkedHashMap<String, WorkflowState.PartEntry>(oldM.parts);
            updatedParts.put("vbmeta", new WorkflowState.PartEntry(
                    "vbmeta", brokenVb.length, WorkflowState.sha256Local(stagedVbFile), WorkflowState.md5Local(stagedVbFile)));
            WorkflowState.SignedManifest updatedM = new WorkflowState.SignedManifest(
                    3, oldM.identity, oldM.keyFpSha256, oldM.keyFpShort, oldM.time, oldM.sourceBackupDir, updatedParts);
            eng.privateStore().writeSignedManifest(updatedM);
            Map<String, String> s4 = eng.privateStore().readMarker("s4_ok");
            s4.put("manifest_sha256", updatedM.digestSha256());
            eng.privateStore().writeMarker("s4_ok", s4);
            eng.privateStore().deleteFlashJournal();

            diffEnv.ops.flashOrderLog.clear();
            assertFalse(diffEnv.newEngine().runStepFlash(),
                    "step 5 MUST reject broken parent->child chain");
            assertEquals(0, diffEnv.ops.flashOrderLog.size(), "zero writes on broken chain");
        } finally {
            diffEnv.cleanup();
        }

        // 18d: 不支持的链式子公钥长度（如 1032 字节 RSA-4096）→ ④ 必须明确拒绝，不开放 ⑤
        Env badLenEnv = createEnv("_a", parentStockKey);
        try {
            Map<String, byte[]> badChildPks = new LinkedHashMap<String, byte[]>();
            for (String c : new String[]{"vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"}) {
                badChildPks.put(c, "boot".equals(c) ? new byte[1032] : parentStockKey.pkmd());
            }
            badLenEnv.ops.blockDevices.put("/dev/block/by-name/vbmeta_a",
                    buildStandaloneVbmetaWithChains(65536, parentStockKey, badChildPks));
            FlashEngine eng = badLenEnv.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            badLenEnv.producePatchedInitBoot(badLenEnv.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");
            assertTrue(eng.runStepPrepareKey(), "step 3");
            assertFalse(eng.runStepBuildSignedPackage(),
                    "step 4 MUST reject unsupported 1032-byte child chain public key");
            assertTrue(eng.privateStore().readMarker("s4_ok") == null, "s4_ok must not be committed");
            assertFalse(eng.computeUiState().enabled[4], "step 5 must remain disabled");
        } finally {
            badLenEnv.cleanup();
        }
    }

    // =========================================================================
    // Test 21: 自动剥离 init_boot 中的 KSU / Magisk 补丁（基于真实 avbroot boot/cpio）
    // =========================================================================
    private static void testStripSuFromInitBootRaw() throws Exception {
        File dir = Files.createTempDirectory("avb_strip_test_").toFile();
        try {
            AvbrootCli cli = newTestAvbroot(dir);
            byte[] origInitBytes = "ORIG_STOCK_FIRST_STAGE_INIT_ELF_PAYLOAD".getBytes(StandardCharsets.UTF_8);

            // 21a: KernelSU 补丁（init.real + kernelsu.ko + ksu_config）→ 剥离后 init 还原为原厂字节
            File ksuBoot = buildSyntheticInitBootRaw(dir, "ksu", new String[]{"init", "init.real", "kernelsu.ko", "ksu_config"},
                    origInitBytes, "init.real");
            File ksuClean = new File(dir, "ksu_clean.img");
            AvbBackend.CleanInitBootResult rKsu = cli.stripSuFromInitBootRaw(ksuBoot, ksuClean);
            assertEquals("STRIPPED_KSU", rKsu.status, "must detect and strip KSU");
            assertTrue(extractInitFromBootRaw(dir, ksuClean, "chk_ksu", origInitBytes),
                    "stripped KSU init_boot must restore exact original init bytes");

            // 21b: Magisk 补丁（.backup/init + overlay.d + magisk64.xz）→ 剥离后 init 还原为原厂字节
            File magiskBoot = buildSyntheticInitBootRaw(dir, "magisk",
                    new String[]{"init", ".backup/init", ".backup/.magisk", "magisk64.xz"},
                    origInitBytes, ".backup/init");
            File magiskClean = new File(dir, "magisk_clean.img");
            AvbBackend.CleanInitBootResult rMag = cli.stripSuFromInitBootRaw(magiskBoot, magiskClean);
            assertEquals("STRIPPED_MAGISK", rMag.status, "must detect and strip Magisk");
            assertTrue(extractInitFromBootRaw(dir, magiskClean, "chk_magisk", origInitBytes),
                    "stripped Magisk init_boot must restore exact original init bytes");

            // 21c: 干净原厂 init_boot → ALREADY_CLEAN
            File cleanBoot = buildSyntheticInitBootRaw(dir, "clean", new String[]{"init"}, origInitBytes, "init");
            File cleanOut = new File(dir, "already_clean.img");
            AvbBackend.CleanInitBootResult rClean = cli.stripSuFromInitBootRaw(cleanBoot, cleanOut);
            assertEquals("ALREADY_CLEAN", rClean.status, "clean init_boot must report ALREADY_CLEAN");

            // 21d: 多重叠加修补（同时含 init.real 和 .backup/init）→ 必须拒绝并提示使用原厂未修改 init_boot.img
            File stackedBoot = buildSyntheticInitBootRaw(dir, "stacked",
                    new String[]{"init", "init.real", ".backup/init", "kernelsu.ko"},
                    origInitBytes, "init.real");
            boolean rejected = false;
            try {
                cli.stripSuFromInitBootRaw(stackedBoot, new File(dir, "stacked_out.img"));
            } catch (AvbBackend.AvbBackendException ex) {
                rejected = ex.getMessage().contains("原厂未修改的 init_boot.img");
            }
            assertTrue(rejected, "stacked SU patches must be rejected with clear stock init_boot message");
        } finally {
            deleteRecursive(dir);
        }
    }

    private static File buildSyntheticInitBootRaw(File baseDir, String tag, String[] paths,
                                                  byte[] origInitBytes, String origInitPath) throws Exception {
        File sub = new File(baseDir, "mk_" + tag);
        File tree = new File(sub, "tree");
        tree.mkdirs();
        StringBuilder toml = new StringBuilder("format = \"Gzip\"\n");
        int ino = 1;
        for (int i = 0; i < paths.length; i++) {
            String path = paths[i];
            File f = new File(tree, path);
            if (f.getParentFile() != null) f.getParentFile().mkdirs();
            byte[] data = path.equals(origInitPath)
                    ? origInitBytes
                    : ("DUMMY_" + path).getBytes(StandardCharsets.UTF_8);
            WorkflowState.writeBytesAtomic(f, data);
            toml.append("\n[[entries]]\n")
                .append("path = \"").append(path).append("\"\n")
                .append("inode = ").append(ino++).append("\n")
                .append("file_type = \"Regular\"\n")
                .append("file_mode = \"750\"\n")
                .append("nlink = 1\n");
        }
        File cpioToml = new File(sub, "cpio.toml");
        WorkflowState.writeBytesAtomic(cpioToml, toml.toString().getBytes(StandardCharsets.UTF_8));
        File ramdisk0 = new File(sub, "ramdisk.img.0");
        runAvbrootDirect(sub, "cpio", "pack",
                "--input-info", cpioToml.getAbsolutePath(),
                "--input-tree", tree.getAbsolutePath(),
                "-o", ramdisk0.getAbsolutePath(), "-q");

        String bootTomlStr = "type = \"V3Through4\"\n"
                + "os_version = 0\n"
                + "reserved = [0, 0, 0, 0]\n"
                + "cmdline = \"\"\n"
                + "v4_extra = {}\n";
        File bootToml = new File(sub, "boot.toml");
        WorkflowState.writeBytesAtomic(bootToml, bootTomlStr.getBytes(StandardCharsets.UTF_8));
        File outImg = new File(sub, "init_boot_raw.img");
        runAvbrootDirect(sub, "boot", "pack",
                "--input-header", bootToml.getAbsolutePath(),
                "--input-ramdisk-prefix", new File(sub, "ramdisk.img.").getAbsolutePath(),
                "-o", outImg.getAbsolutePath(), "-q");
        return outImg;
    }

    private static boolean extractInitFromBootRaw(File baseDir, File bootImg, String tag, byte[] expectedInit) throws Exception {
        File sub = new File(baseDir, tag);
        sub.mkdirs();
        File bt = new File(sub, "boot.toml");
        runAvbrootDirect(sub, "boot", "unpack",
                "-i", bootImg.getAbsolutePath(),
                "--output-header", bt.getAbsolutePath(),
                "--output-ramdisk-prefix", new File(sub, "ramdisk.img.").getAbsolutePath(), "-q");
        File ct = new File(sub, "cpio.toml");
        File tree = new File(sub, "tree");
        runAvbrootDirect(sub, "cpio", "unpack",
                "-i", new File(sub, "ramdisk.img.0").getAbsolutePath(),
                "--output-info", ct.getAbsolutePath(),
                "--output-tree", tree.getAbsolutePath(), "-q");
        String cpioStr = new String(WorkflowState.readBytes(ct), StandardCharsets.UTF_8);
        if (cpioStr.contains("kernelsu.ko") || cpioStr.contains("init.real")
                || cpioStr.contains(".backup") || cpioStr.contains("magisk64.xz")) {
            return false;
        }
        byte[] got = WorkflowState.readBytes(new File(tree, "init"));
        return Arrays.equals(expectedInit, got);
    }

    // =========================================================================
    // Test 23: 已运行自签名 yellow 系统的整链重刷（同 Key 不清 data vs 换新 Key 归档旧私钥并整链切换）
    // =========================================================================
    private static void testYellowFullChainSameKeyAndKeyRotation(TestKey stockKey) throws Exception {
        Env env = createEnv("_a", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            // 首次从 green 刷成 yellow（Key A）
            runSteps1To4(env, eng);
            assertEquals("true", eng.privateStore().readMarker("s3_ok").get("key_changed"),
                    "initial green -> yellow must mark key_changed=true");
            assertTrue(eng.runStepFlash(), "initial flash to yellow");
            env.ops.props.put("ro.boot.verifiedbootstate", "yellow");
            String pemA = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            byte[] pkmdA = TestKey.fromPem(pemA).pkmd();
            String fpA = WorkflowState.sha256Hex(pkmdA);

            // 23a: 已在 yellow 态，沿用同一把私钥（Key A）整链重刷 → key_changed=false
            assertTrue(eng.runStepBackup(), "re-run step 1 on yellow");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "re-run step 2 on yellow");
            assertTrue(eng.runStepPrepareKey(), "re-run step 3 with same key A");
            assertEquals("false", eng.privateStore().readMarker("s3_ok").get("key_changed"),
                    "same-key yellow full reflash must mark key_changed=false");
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 same-key yellow");
            assertEquals("false", eng.privateStore().readMarker("s4_ok").get("key_changed"),
                    "s4_ok must preserve key_changed=false");
            assertTrue(eng.runStepFlash(), "step 5 same-key yellow");
            assertEquals("false", eng.privateStore().readMarker("s5_ok").get("key_changed"),
                    "s5_ok must preserve key_changed=false");
            verifySlotWithAvbroot(env.ops, "_a", pkmdA);

            // 23b: 已在 yellow 态，选择「生成全新密钥（换 Key）」→ 旧私钥归档、key_changed=true、整链切到 Key B
            assertTrue(eng.runStepGenerateNewKey(), "step 3 force generate brand-new key B");
            Map<String, String> s3New = eng.privateStore().readMarker("s3_ok");
            assertEquals("true", s3New.get("key_changed"), "rotating to new key B must mark key_changed=true");
            assertEquals(fpA, s3New.get("prev_devinfo_fp"), "s3_ok must record previous devinfo key fp");
            String pemB = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            assertFalse(pemA.equals(pemB), "new key B PEM must differ from old key A");
            byte[] pkmdB = TestKey.fromPem(pemB).pkmd();

            // 确认旧私钥已被自动归档到 keys_old_* 目录
            File[] archivedDirs = new File(env.sharedRoot).listFiles(
                    (d, name) -> name.startsWith("keys_old_"));
            assertTrue(archivedDirs != null && archivedDirs.length >= 1, "old key A must be archived to keys_old_*");
            assertEquals(pemA, env.ops.readSharedText(new File(archivedDirs[0], "avb_private.pem").getAbsolutePath()),
                    "archived old PEM must match key A exactly");

            assertTrue(eng.runStepBuildSignedPackage(), "step 4 with rotated key B");
            assertTrue(eng.runStepFlash(), "step 5 with rotated key B");
            verifySlotWithAvbroot(env.ops, "_a", pkmdB);
            byte[] liveDevinfo = env.ops.blockDevices.get("/dev/block/by-name/devinfo");
            assertEquals(null, DevInfo.verify(liveDevinfo, pkmdB), "devinfo must now hold new key B (LE)");
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 22: 升级 / 更换 SU 模式（仅单刷 init_boot，同 Key 不清 data）
    // =========================================================================
    private static void testSuUpgradeAndSwitchEndToEnd(TestKey stockKey) throws Exception {
        Env env = createEnv("_b", stockKey);
        try {
            // 1) green 状态下禁止使用 SU 模式
            FlashEngine eng = env.newEngine();
            assertFalse(eng.computeSuUiState().enabled[0], "SU mode must be disabled on green state");
            assertFalse(eng.runSuStepPrepare(null), "SU-1 must refuse non-yellow device");

            // 2) 先完成一次完整 6 步刷写进入 yellow 态
            runSteps1To4(env, eng);
            assertTrue(eng.runStepFlash(), "initial full flash");
            env.ops.props.put("ro.boot.verifiedbootstate", "yellow");

            // 3) 用错误私钥导入必须被拦截
            TestKey wrongKey = TestKey.generate();
            assertFalse(eng.runSuStepPrepare(wrongKey.pem), "SU-1 must reject key mismatched with live devinfo");

            // 4) 使用匹配的已有私钥执行 SU-①
            assertTrue(eng.runSuStepPrepare(null), "SU-1 must succeed on yellow device with matching key");
            assertTrue(eng.computeSuUiState().done[0] && eng.computeSuUiState().enabled[1], "SU-2 unlocked");

            // 5) 构造一个新的 SU 修补 init_boot 裸镜像（故意与原镜像不同内容）执行 SU-②
            File newPatched = new File(env.tempDir, "new_ksu_next_patched.img");
            byte[] rawBytes = new byte[1300 * 1024];
            byte[] magic = "ANDROID!".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(magic, 0, rawBytes, 0, magic.length);
            for (int i = magic.length; i < rawBytes.length; i++) rawBytes[i] = (byte) ((i * 17 + 9) & 0xff);
            WorkflowState.writeBytesAtomic(newPatched, rawBytes);

            assertTrue(eng.runSuStepSignPatched(newPatched), "SU-2 sign new patched init_boot");
            assertTrue(eng.computeSuUiState().done[1] && eng.computeSuUiState().enabled[2], "SU-3 unlocked");

            // 6) 执行 SU-③：必须只写入 init_boot_b 一个分区，且通过真机 avbroot verify-device！
            env.ops.flashOrderLog.clear();
            env.acceptReboot = false;
            assertTrue(eng.runSuStepFlashAndVerify(), "SU-3 flash only init_boot and verify-device");
            assertEquals(Arrays.asList("/dev/block/by-name/init_boot_b"), env.ops.flashOrderLog,
                    "SU mode must write ONLY init_boot_<slot>");
            String pem = env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem");
            verifySlotWithAvbroot(env.ops, "_b", TestKey.fromPem(pem).pkmd());
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 20: ③ 导入外部私钥（合法 RSA-2048 PEM 端到端通过 + 非法/加密私钥拦截不覆盖）
    // =========================================================================
    private static void testImportExternalKeyValidationAndEndToEnd(TestKey stockKey) throws Exception {
        Env env = createEnv("_b", stockKey);
        try {
            FlashEngine eng = env.newEngine();
            assertTrue(eng.runStepBackup(), "step 1");
            env.producePatchedInitBoot(env.sharedRoot + "/work/init_boot_patched.img");
            assertTrue(eng.runStepCheckPatch(), "step 2");

            TestKey externalKey = TestKey.generate();
            assertTrue(eng.runStepImportKey(externalKey.pem), "importing valid RSA-2048 PKCS#8 PEM must succeed");

            FlashEngine.UiState st = eng.computeUiState();
            assertTrue(st.done[2] && st.enabled[3], "step 3 done & step 4 enabled after key import");
            String expectedFp = WorkflowState.sha256Hex(externalKey.pkmd());
            assertEquals(expectedFp, eng.privateStore().readMarker("s3_ok").get("fp_sha256"),
                    "s3_ok fp must match imported key");

            // 导入加密私钥或垃圾文本必须拒绝，且不能破坏已保存的 externalKey 与 s3_ok
            assertFalse(eng.runStepImportKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE...\n-----END ENCRYPTED PRIVATE KEY-----\n"),
                    "encrypted private key must be rejected");
            assertFalse(eng.runStepImportKey("not a pem key"),
                    "invalid text must be rejected");
            assertEquals(externalKey.pem, env.ops.readSharedText(env.sharedRoot + "/keys/avb_private.pem"),
                    "existing valid key must remain intact after rejected import");
            assertEquals(expectedFp, eng.privateStore().readMarker("s3_ok").get("fp_sha256"),
                    "s3_ok must remain intact after rejected import");

            // 用导入的密钥跑通 ④ 与 ⑤（含 verify-device）
            assertTrue(eng.runStepBuildSignedPackage(), "step 4 with imported key");
            assertTrue(eng.runStepFlash(), "step 5 with imported key");
            verifySlotWithAvbroot(env.ops, "_b", externalKey.pkmd());
        } finally {
            env.cleanup();
        }
    }

    // =========================================================================
    // Test 19: dd 成功但后续 sync 或 blockdev --setro 失败：
    //   19a) 真实 POSIX sh 执行 Shell.CMD_FLASH_DEV 验证退出码与阶段解析绝不漏报
    //   19b) 端到端 ⑤ 分别模拟 sync 失败与 setro 失败：均返回失败、记录各阶段与回读、不写下一分区、禁用重启
    // =========================================================================
    private static void testPostDdSyncAndSetRoFailuresReportedAndStopFlash(TestKey stockKey) throws Exception {
        // 19a: 用真实 /system/bin/sh + 临时 stub 二进制测试 Shell.CMD_FLASH_DEV
        File stubDir = Files.createTempDirectory("avb_shell_stub_").toFile();
        try {
            String shBin = new File("/system/bin/sh").canExecute() ? "/system/bin/sh" : "/bin/sh";
            File srcFile = new File(stubDir, "src.img");
            File dstFile = new File(stubDir, "dst.img");
            File roLog = new File(stubDir, "ro_called.txt");
            WorkflowState.writeTextAtomic(srcFile, "DATA");
            WorkflowState.writeTextAtomic(dstFile, "OLD0");

            // 场景 1：setrw=0, dd=0, sync=1（失败）, setro=0
            Shell.R rSyncFail = runFlashCmdWithStubs(shBin, stubDir, srcFile, dstFile, roLog, 0, 0, 1, 0);
            assertFalse(rSyncFail.ok(), "CMD_FLASH_DEV must exit non-zero when sync fails");
            DeviceOps.FlashStepResult pSyncFail = Shell.parseFlashStepResult(rSyncFail);
            assertTrue(pSyncFail.setRwOk && pSyncFail.ddOk && !pSyncFail.syncOk && pSyncFail.setRoOk,
                    "parsed stages must report dd=OK, sync=FAIL, ro=OK: " + pSyncFail.stageSummary());
            assertFalse(pSyncFail.allOk(), "allOk must be false when sync fails");

            // 场景 2：setrw=0, dd=0, sync=0, setro=1（失败）
            Shell.R rRoFail = runFlashCmdWithStubs(shBin, stubDir, srcFile, dstFile, roLog, 0, 0, 0, 1);
            assertFalse(rRoFail.ok(), "CMD_FLASH_DEV must exit non-zero when blockdev --setro fails");
            DeviceOps.FlashStepResult pRoFail = Shell.parseFlashStepResult(rRoFail);
            assertTrue(pRoFail.setRwOk && pRoFail.ddOk && pRoFail.syncOk && !pRoFail.setRoOk,
                    "parsed stages must report dd=OK, sync=OK, ro=FAIL: " + pRoFail.stageSummary());
            assertFalse(pRoFail.allOk(), "allOk must be false when setro fails");

            // 场景 3：setrw=0, dd=1（失败）, sync=0, setro=0 → 确认即使 dd 失败，仍尝试恢复只读
            if (roLog.exists()) roLog.delete();
            Shell.R rDdFail = runFlashCmdWithStubs(shBin, stubDir, srcFile, dstFile, roLog, 0, 1, 0, 0);
            assertFalse(rDdFail.ok(), "CMD_FLASH_DEV must exit non-zero when dd fails");
            DeviceOps.FlashStepResult pDdFail = Shell.parseFlashStepResult(rDdFail);
            assertTrue(pDdFail.setRwOk && !pDdFail.ddOk && pDdFail.syncOk && pDdFail.setRoOk,
                    "parsed stages must report dd=FAIL, sync=OK, ro=OK");
            assertTrue(roLog.isFile(), "blockdev --setro must still execute after dd failure");

            // 场景 4：全 0 → allOk=true
            Shell.R rAllOk = runFlashCmdWithStubs(shBin, stubDir, srcFile, dstFile, roLog, 0, 0, 0, 0);
            assertTrue(rAllOk.ok(), "CMD_FLASH_DEV must exit 0 when all stages succeed");
            assertTrue(Shell.parseFlashStepResult(rAllOk).allOk(), "allOk must be true");
        } finally {
            deleteRecursive(stubDir);
        }

        // 19b-1: 端到端 ⑤：boot_a 写入(dd)成功但 sync 失败 → 必须返回失败、记录各阶段并阻断 init_boot_a
        Env envSync = createEnv("_a", stockKey);
        try {
            runSteps1To4(envSync, envSync.newEngine());
            envSync.ops.failSyncOnDev = "/dev/block/by-name/boot_a";
            envSync.ops.flashOrderLog.clear();
            assertFalse(envSync.newEngine().runStepFlash(), "step 5 must fail when sync fails after dd");
            assertEquals(Collections.singletonList("/dev/block/by-name/boot_a"), envSync.ops.flashOrderLog,
                    "must stop before next partition when sync fails");
            WorkflowState.FlashJournal j = envSync.newEngine().privateStore().readFlashJournal();
            assertTrue(j != null && j.status == WorkflowState.TxStatus.FAILED, "journal must record FAILED");
            assertEquals(WorkflowState.PartStatus.FAILED, j.partStatus.get("boot"), "boot must be FAILED");
            String det = j.partDetail.get("boot");
            assertTrue(det != null && det.contains("write=OK") && det.contains("sync=FAIL")
                    && det.contains("setro=OK") && det.contains("readback=OK"),
                    "journal detail must record write/sync/setro/readback separately: " + det);
            assertFalse(envSync.newEngine().computeUiState().enabled[5], "reboot must stay disabled");
        } finally {
            envSync.cleanup();
        }

        // 19b-2: 端到端 ⑤：boot_a 写入与同步成功，但 blockdev --setro 失败 → 必须返回失败、记录各阶段并阻断后续写入
        Env envRo = createEnv("_a", stockKey);
        try {
            runSteps1To4(envRo, envRo.newEngine());
            envRo.ops.failSetRoOnDev = "/dev/block/by-name/boot_a";
            envRo.ops.flashOrderLog.clear();
            assertFalse(envRo.newEngine().runStepFlash(), "step 5 must fail when setro fails after dd");
            assertEquals(Collections.singletonList("/dev/block/by-name/boot_a"), envRo.ops.flashOrderLog,
                    "must stop before next partition when setro fails");
            WorkflowState.FlashJournal j = envRo.newEngine().privateStore().readFlashJournal();
            assertTrue(j != null && j.status == WorkflowState.TxStatus.FAILED, "journal must record FAILED");
            assertEquals(WorkflowState.PartStatus.FAILED, j.partStatus.get("boot"), "boot must be FAILED");
            String det = j.partDetail.get("boot");
            assertTrue(det != null && det.contains("write=OK") && det.contains("sync=OK")
                    && det.contains("setro=FAIL") && det.contains("readback=OK"),
                    "journal detail must record write/sync/setro/readback separately: " + det);
            assertFalse(envRo.newEngine().computeUiState().enabled[5], "reboot must stay disabled");
        } finally {
            envRo.cleanup();
        }
    }

    private static Shell.R runFlashCmdWithStubs(String shBin, File stubDir, File src, File dst,
                                                File roLog, int rwRc, int ddRc, int syncRc, int roRc)
            throws Exception {
        File binDir = new File(stubDir, "bin_" + rwRc + "_" + ddRc + "_" + syncRc + "_" + roRc);
        binDir.mkdirs();
        writeExecutable(new File(binDir, "blockdev"),
                "#!" + shBin + "\n"
                        + "if [ \"$1\" = \"--setrw\" ]; then exit " + rwRc + "; fi\n"
                        + "if [ \"$1\" = \"--setro\" ]; then echo ro > \"" + roLog.getAbsolutePath() + "\"; exit " + roRc + "; fi\n"
                        + "exit 0\n");
        writeExecutable(new File(binDir, "dd"),
                "#!" + shBin + "\nexit " + ddRc + "\n");
        writeExecutable(new File(binDir, "sync"),
                "#!" + shBin + "\nexit " + syncRc + "\n");
        Shell sh = new Shell(new String[]{shBin, "-c"});
        String wrapped = "PATH=\"" + binDir.getAbsolutePath() + ":$PATH\"; " + Shell.CMD_FLASH_DEV;
        return sh.execFixed(wrapped, src.getAbsolutePath(), dst.getAbsolutePath());
    }

    private static void writeExecutable(File f, String script) throws IOException {
        WorkflowState.writeTextAtomic(f, script);
        f.setExecutable(true);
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
        int confirmCountdownCalled = 0;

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
            return new FlashEngine(ops, newTestAvbroot(cacheDir), privateRoot, cacheDir, sharedRoot, downloadRoot,
                    new FlashEngine.UiCallbacks() {
                        @Override
                        public void log(String line) {
                            logs.add(line);
                        }

                        @Override
                        public boolean confirmCountdown(String title, String message, String okLabel) {
                            confirmCountdownCalled++;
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

    private static Env createEnv(String activeSlot, TestKey stockKey) throws Exception {
        Map<String, TestKey> childKeys = new LinkedHashMap<String, TestKey>();
        for (String c : new String[]{"vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"}) {
            childKeys.put(c, stockKey);
        }
        return createEnvWithChildKeys(activeSlot, stockKey, childKeys);
    }

    private static Env createEnvWithChildKeys(String activeSlot, TestKey parentKey,
                                              Map<String, TestKey> childKeys) throws Exception {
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

        byte[] devinfo = new byte[4096];
        ops.blockDevices.put("/dev/block/by-name/devinfo", devinfo);

        Map<String, byte[]> chainPks = new LinkedHashMap<String, byte[]>();
        for (Map.Entry<String, TestKey> e : childKeys.entrySet()) {
            chainPks.put(e.getKey(), e.getValue().pkmd());
        }

        for (String slot : new String[]{"_a", "_b"}) {
            ops.blockDevices.put("/dev/block/by-name/vbmeta" + slot,
                    buildStandaloneVbmetaWithChains(65536, parentKey, chainPks));
            ops.blockDevices.put("/dev/block/by-name/vbmeta_system" + slot,
                    buildStandaloneVbmetaWithChains(65536, childKeys.get("vbmeta_system"), null));
            ops.blockDevices.put("/dev/block/by-name/init_boot" + slot,
                    buildFooterPartition("init_boot", 2 * 1024 * 1024, 1200 * 1024, childKeys.get("init_boot")));
            ops.blockDevices.put("/dev/block/by-name/boot" + slot,
                    buildFooterPartition("boot", 256 * 1024, 128 * 1024, childKeys.get("boot")));
            ops.blockDevices.put("/dev/block/by-name/vendor_boot" + slot,
                    buildFooterPartition("vendor_boot", 256 * 1024, 128 * 1024, childKeys.get("vendor_boot")));
            ops.blockDevices.put("/dev/block/by-name/dtbo" + slot,
                    buildFooterPartition("dtbo", 128 * 1024, 64 * 1024, childKeys.get("dtbo")));
            ops.blockDevices.put("/dev/block/by-name/recovery" + slot,
                    buildFooterPartition("recovery", 256 * 1024, 128 * 1024, childKeys.get("recovery")));
        }

        return new Env(tmp, ops);
    }

    private static String toHexLower(byte[] b) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            int v = b[i] & 0xff;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0f];
        }
        return new String(out);
    }

    private static String zeroHex(int bytes) {
        StringBuilder sb = new StringBuilder(bytes * 2);
        for (int i = 0; i < bytes; i++) sb.append("00");
        return sb.toString();
    }

    private static byte[] buildStandaloneVbmetaWithChains(int totalSize, TestKey key,
                                                          Map<String, byte[]> chainChildPks) throws Exception {
        File dir = Files.createTempDirectory("avb_fixture_vb_").toFile();
        try {
            File pem = new File(dir, "k.pem");
            WorkflowState.writeBytesAtomic(pem, key.pem.getBytes(StandardCharsets.UTF_8));
            StringBuilder toml = new StringBuilder();
            toml.append("image_size = ").append(totalSize).append("\n\n");
            toml.append("[header]\n");
            toml.append("required_libavb_version_major = 1\n");
            toml.append("required_libavb_version_minor = 0\n");
            toml.append("algorithm_type = \"Sha256Rsa2048\"\n");
            toml.append("hash = \"\"\n");
            toml.append("signature = \"\"\n");
            toml.append("public_key = \"\"\n");
            toml.append("public_key_metadata = \"\"\n");
            toml.append("rollback_index = 0\n");
            toml.append("flags = 0\n");
            toml.append("rollback_index_location = 0\n");
            toml.append("release_string = \"avbtool 1.2.0\"\n");
            toml.append("reserved = \"").append(zeroHex(80)).append("\"\n");
            if (chainChildPks == null || chainChildPks.isEmpty()) {
                toml.append("descriptors = []\n");
            } else {
                int rbil = 1;
                for (Map.Entry<String, byte[]> e : chainChildPks.entrySet()) {
                    toml.append("\n[[header.descriptors]]\n");
                    toml.append("type = \"ChainPartition\"\n");
                    toml.append("rollback_index_location = ").append(rbil++).append("\n");
                    toml.append("partition_name = \"").append(e.getKey()).append("\"\n");
                    toml.append("public_key = \"").append(toHexLower(e.getValue())).append("\"\n");
                    toml.append("flags = 0\n");
                    toml.append("reserved = \"").append(zeroHex(60)).append("\"\n");
                }
            }
            File tomlFile = new File(dir, "vbmeta.toml");
            WorkflowState.writeBytesAtomic(tomlFile, toml.toString().getBytes(StandardCharsets.UTF_8));
            File outFile = new File(dir, "vbmeta.img");
            runAvbrootDirect(dir, "avb", "pack",
                    "--input-info", tomlFile.getAbsolutePath(),
                    "-o", outFile.getAbsolutePath(),
                    "-k", pem.getAbsolutePath(),
                    "--force", "-q");
            byte[] raw = WorkflowState.readBytes(outFile);
            byte[] padded = new byte[totalSize];
            System.arraycopy(raw, 0, padded, 0, raw.length);
            return padded;
        } finally {
            deleteRecursive(dir);
        }
    }

    private static byte[] buildFooterPartition(String partName, int partSize, int contentSize, TestKey key)
            throws Exception {
        File dir = Files.createTempDirectory("avb_fixture_ft_").toFile();
        try {
            byte[] content = new byte[contentSize];
            byte[] magic = "ANDROID!".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(magic, 0, content, 0, magic.length);
            for (int i = magic.length; i < contentSize; i++) {
                content[i] = (byte) ((i + partName.hashCode()) & 0xff);
            }
            File rawFile = new File(dir, "raw.img");
            WorkflowState.writeBytesAtomic(rawFile, content);
            File pem = new File(dir, "k.pem");
            WorkflowState.writeBytesAtomic(pem, key.pem.getBytes(StandardCharsets.UTF_8));

            StringBuilder toml = new StringBuilder();
            toml.append("image_size = ").append(partSize).append("\n\n");
            toml.append("[header]\n");
            toml.append("required_libavb_version_major = 1\n");
            toml.append("required_libavb_version_minor = 0\n");
            toml.append("algorithm_type = \"Sha256Rsa2048\"\n");
            toml.append("hash = \"\"\n");
            toml.append("signature = \"\"\n");
            toml.append("public_key = \"\"\n");
            toml.append("public_key_metadata = \"\"\n");
            toml.append("rollback_index = 0\n");
            toml.append("flags = 0\n");
            toml.append("rollback_index_location = 0\n");
            toml.append("release_string = \"avbtool 1.2.0\"\n");
            toml.append("reserved = \"").append(zeroHex(80)).append("\"\n\n");
            toml.append("[[header.descriptors]]\n");
            toml.append("type = \"Hash\"\n");
            toml.append("image_size = ").append(contentSize).append("\n");
            toml.append("hash_algorithm = \"sha256\"\n");
            toml.append("partition_name = \"").append(partName).append("\"\n");
            toml.append("salt = \"112233445566778899aabbccddeeff00\"\n");
            toml.append("root_digest = \"").append(zeroHex(32)).append("\"\n");
            toml.append("flags = 0\n");
            toml.append("reserved = \"").append(zeroHex(60)).append("\"\n\n");
            toml.append("[footer]\n");
            toml.append("version_major = 1\n");
            toml.append("version_minor = 0\n");
            toml.append("original_image_size = ").append(contentSize).append("\n");
            toml.append("vbmeta_offset = ").append(contentSize).append("\n");
            toml.append("vbmeta_size = 4096\n");
            toml.append("reserved = \"").append(zeroHex(28)).append("\"\n");

            File tomlFile = new File(dir, partName + ".toml");
            WorkflowState.writeBytesAtomic(tomlFile, toml.toString().getBytes(StandardCharsets.UTF_8));
            File outFile = new File(dir, partName + ".img");
            runAvbrootDirect(dir, "avb", "pack",
                    "--input-info", tomlFile.getAbsolutePath(),
                    "--input-raw", rawFile.getAbsolutePath(),
                    "-o", outFile.getAbsolutePath(),
                    "-k", pem.getAbsolutePath(),
                    "--force", "-q");
            return WorkflowState.readBytes(outFile);
        } finally {
            deleteRecursive(dir);
        }
    }

    private static void runAvbrootDirect(File workDir, String... args) throws Exception {
        List<String> argv = new ArrayList<String>();
        argv.add(resolveAvbrootBinary().getAbsolutePath());
        argv.addAll(Arrays.asList(args));
        ProcessBuilder pb = new ProcessBuilder(argv);
        pb.directory(workDir);
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = proc.getInputStream().read(buf)) > 0) out.write(buf, 0, n);
        int code = proc.waitFor();
        if (code != 0) {
            throw new IllegalStateException("avbroot fixture failed (" + code + "): "
                    + new String(out.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    private interface AfterFlashHook {
        void onFlashed(String dev);
    }

    private static final class FakeDeviceOps implements DeviceOps {
        final Map<String, String> props = new HashMap<String, String>();
        final Map<String, byte[]> blockDevices = new LinkedHashMap<String, byte[]>();
        final List<String> flashOrderLog = new ArrayList<String>();
        boolean root = true;
        boolean rebootCalled = false;
        boolean rejectAllBlockReads = false;
        int blockReadCount = 0;
        String corruptReadbackPart = null;
        String failCopyOutSuffix = null;
        String failSyncOnDev = null;
        String failSetRoOnDev = null;
        AfterFlashHook afterFlashHook = null;
        File downloadDirRef;

        private void recordBlockRead(String op, String dev) {
            blockReadCount++;
            if (rejectAllBlockReads) {
                throw new AssertionError("FORBIDDEN BLOCK DEVICE READ (" + op + "): " + dev);
            }
        }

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
            recordBlockRead("deviceSize", dev);
            byte[] b = blockDevices.get(dev);
            return b == null ? -1 : b.length;
        }

        @Override
        public byte[] readBlocks(String sourcePath, long blockSkip, int blockCount) {
            DeviceOps.requireSafeAbsolutePath(sourcePath);
            if (sourcePath.startsWith("/dev/block/")) {
                recordBlockRead("readBlocks", sourcePath);
            }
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
            recordBlockRead("dumpDeviceToFile", dev);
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
            recordBlockRead("dumpDevicePrefixToFile", dev);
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
        public FlashStepResult flashFileToDevice(File srcPrivateFile, String dev) {
            DeviceOps.requireValidBlockDevice(dev);
            byte[] cur = blockDevices.get(dev);
            if (cur == null) return FlashStepResult.writeFailure("no such device");
            byte[] src = WorkflowState.readBytes(srcPrivateFile);
            if (src == null || src.length != cur.length) {
                return FlashStepResult.writeFailure("size mismatch");
            }
            blockDevices.put(dev, src.clone());
            flashOrderLog.add(dev);
            if (afterFlashHook != null) {
                afterFlashHook.onFlashed(dev);
            }
            boolean syncOk = !dev.equals(failSyncOnDev);
            boolean setRoOk = !dev.equals(failSetRoOnDev);
            String msg = (!syncOk ? "simulated sync failure" : "")
                    + (!setRoOk ? "simulated setro failure" : "");
            return new FlashStepResult(true, true, syncOk, setRoOk, msg);
        }

        @Override
        public String sha256Device(String dev, long bytes) {
            DeviceOps.requireValidBlockDevice(dev);
            recordBlockRead("sha256Device", dev);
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
            if (path.startsWith("/dev/block/")) recordBlockRead("sha256File", path);
            return WorkflowState.sha256Local(new File(path));
        }

        @Override
        public String md5File(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            if (path.startsWith("/dev/block/")) recordBlockRead("md5File", path);
            return WorkflowState.md5Local(new File(path));
        }

        @Override
        public long fileSize(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            if (path.startsWith("/dev/block/")) recordBlockRead("fileSize", path);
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
            return 10L * 1024L * 1024L;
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
            if (path.startsWith("/dev/block/")) recordBlockRead("readSharedText", path);
            return WorkflowState.readText(new File(path));
        }

        @Override
        public List<String> listDownloadFiles() {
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
        public OpResult deleteSharedFile(String path) {
            DeviceOps.requireSafeAbsolutePath(path);
            File f = new File(path);
            if (f.exists() && !f.delete()) {
                return OpResult.failure("delete failed: " + path);
            }
            return OpResult.success();
        }

        @Override
        public OpResult copySharedFile(String srcPath, String dstPath) {
            if (srcPath.startsWith("/dev/block/")) recordBlockRead("copySharedFile", srcPath);
            return copyFileRaw(new File(srcPath), new File(dstPath));
        }

        @Override
        public OpResult copySharedToPrivate(String srcPath, File dstPrivateFile) {
            if (srcPath.startsWith("/dev/block/")) recordBlockRead("copySharedToPrivate", srcPath);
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
        public OpResult runAvbrootVerifyDevice(String avbrootBinaryPath, File pkmdFile) {
            try {
                String slot = props.get("ro.boot.slot_suffix");
                byte[] pkmd = WorkflowState.readBytes(pkmdFile);
                verifySlotWithAvbroot(this, slot, pkmd);
                return OpResult.success();
            } catch (Exception e) {
                return OpResult.failure(e.getMessage() != null ? e.getMessage() : e.toString());
            }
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
