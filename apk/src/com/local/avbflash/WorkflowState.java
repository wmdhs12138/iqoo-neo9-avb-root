package com.local.avbflash;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 私有状态持久化、设备身份快照、签名清单（SignedManifest）与刷写进度日志（FlashJournal）。
 * 所有文件均保存在应用私有目录内，使用原子写（tmp + fsync + rename）持久化。
 */
public final class WorkflowState {

    public static final String SCHEMA_VERSION = "3";

    public static final String[] PART = {
            "devinfo", "vbmeta", "vbmeta_system", "boot",
            "init_boot", "vendor_boot", "dtbo", "recovery"
    };

    public static final boolean[] PART_SLOT = {
            false, true, true, true, true, true, true, true
    };

    /**
     * 实际刷写顺序：先写 7 个槽位分区，最后写两槽共用的 devinfo。
     * 这样在前期发生中断/错误时，不会提前改写全局信任根 devinfo。
     */
    public static final String[] FLASH_ORDER = {
            "boot", "init_boot", "vendor_boot", "dtbo", "recovery",
            "vbmeta_system", "vbmeta", "devinfo"
    };

    private WorkflowState() {
    }

    // ------------------------------------------------------------ 设备身份快照

    public static final class DeviceIdentity {
        public final String device;
        public final String oemModel;
        public final String release;
        public final String buildVersion;
        public final String fingerprint;
        public final String slot;

        public DeviceIdentity(String device, String oemModel, String release,
                              String buildVersion, String fingerprint, String slot) {
            this.device = safe(device);
            this.oemModel = safe(oemModel);
            this.release = safe(release);
            this.buildVersion = safe(buildVersion);
            this.fingerprint = safe(fingerprint);
            this.slot = safe(slot);
        }

        public static DeviceIdentity readLive(DeviceOps ops) {
            String device = ops.getProp("ro.product.device");
            String oemModel = ops.getProp("ro.vivo.oem.model");
            String release = ops.getProp("ro.build.version.release");
            String buildVer = ops.getProp("ro.vivo.product.version");
            if (buildVer == null || buildVer.trim().isEmpty()) {
                buildVer = ops.getProp("ro.product.version");
            }
            if (buildVer == null || buildVer.trim().isEmpty()) {
                buildVer = ops.getProp("ro.build.display.id");
            }
            String fp = ops.getProp("ro.build.fingerprint");
            String slot = ops.getProp("ro.boot.slot_suffix");
            return new DeviceIdentity(device, oemModel, release, buildVer, fp, slot);
        }

        /** 校验是否为受支持的 PD2338 Android 14 设备及有效槽位；通过返回 null，否则返回原因 */
        public String validateSupported() {
            if (!DeviceOps.isValidSlot(slot)) {
                return "无法识别有效槽位（ro.boot.slot_suffix=" + slot + "）";
            }
            if (!"PD2338".equals(device)) {
                return "机型不匹配：仅支持 PD2338，当前 ro.product.device=" + device;
            }
            if (!oemModel.isEmpty() && !oemModel.startsWith("PD2338")) {
                return "OEM 机型不匹配：当前 ro.vivo.oem.model=" + oemModel;
            }
            if (!"14".equals(release)) {
                return "Android 版本不受支持：仅支持 Android 14，当前=" + release;
            }
            if (fingerprint.isEmpty()) {
                return "缺少构建指纹（ro.build.fingerprint 为空）";
            }
            if (buildVersion.isEmpty()) {
                return "缺少构建版本信息";
            }
            return null;
        }

        /** 与先前记录的设备身份逐项比对；一致返回 null，否则返回差异说明 */
        public String diffAgainst(DeviceIdentity recorded) {
            if (recorded == null) return "缺少先前记录的设备信息";
            if (!slot.equals(recorded.slot)) {
                return "槽位已变化（记录 " + recorded.slot + "，当前 " + slot + "）";
            }
            if (!device.equals(recorded.device) || !oemModel.equals(recorded.oemModel)) {
                return "机型已变化（记录 " + recorded.device + "/" + recorded.oemModel
                        + "，当前 " + device + "/" + oemModel + "）";
            }
            if (!release.equals(recorded.release)
                    || !buildVersion.equals(recorded.buildVersion)
                    || !fingerprint.equals(recorded.fingerprint)) {
                return "系统构建版本已变化（记录 " + recorded.buildVersion + " / " + recorded.fingerprint
                        + "，当前 " + buildVersion + " / " + fingerprint + "）";
            }
            return null;
        }

        public void writeTo(Map<String, String> map) {
            map.put("device", device);
            map.put("oem_model", oemModel);
            map.put("release", release);
            map.put("build_version", buildVersion);
            map.put("fingerprint", fingerprint);
            map.put("slot", slot);
        }

        public static DeviceIdentity readFrom(Map<String, String> map) {
            if (map == null) return null;
            String dev = map.get("device");
            String slot = map.get("slot");
            String fp = map.get("fingerprint");
            String rel = map.get("release");
            String bv = map.get("build_version");
            if (isEmpty(dev) || isEmpty(slot) || isEmpty(fp) || isEmpty(rel) || isEmpty(bv)) {
                return null;
            }
            return new DeviceIdentity(dev, safe(map.get("oem_model")), rel, bv, fp, slot);
        }

        public String summary() {
            return device + (oemModel.isEmpty() ? "" : "/" + oemModel)
                    + " | Android " + release
                    + " | " + buildVersion
                    + " | slot=" + slot;
        }
    }

    // ------------------------------------------------------------ ① 当前分区备份清单

    public static final class PartEntry {
        public final String name;
        public final long size;
        public final String sha256;
        public final String md5;

        public PartEntry(String name, long size, String sha256, String md5) {
            this.name = name;
            this.size = size;
            this.sha256 = sha256;
            this.md5 = md5;
        }
    }

    public static final class BackupManifest {
        public final DeviceIdentity identity;
        public final String backupDir;
        public final String rawSha256;
        public final long rawSize;
        public final String time;
        public final Map<String, PartEntry> parts;

        public BackupManifest(DeviceIdentity identity, String backupDir, String rawSha256,
                              long rawSize, String time, Map<String, PartEntry> parts) {
            this.identity = identity;
            this.backupDir = safe(backupDir);
            this.rawSha256 = safe(rawSha256);
            this.rawSize = rawSize;
            this.time = safe(time);
            this.parts = parts;
        }

        public String format() {
            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("version", SCHEMA_VERSION);
            identity.writeTo(m);
            m.put("backup_dir", backupDir);
            m.put("raw_sha256", rawSha256);
            m.put("raw_size", Long.toString(rawSize));
            m.put("time", time);
            for (int i = 0; i < PART.length; i++) {
                PartEntry e = parts.get(PART[i]);
                if (e != null) {
                    m.put("part." + e.name + ".size", Long.toString(e.size));
                    m.put("part." + e.name + ".sha256", e.sha256);
                    m.put("part." + e.name + ".md5", e.md5);
                }
            }
            return formatKv(m);
        }

        public String digestSha256() {
            try {
                return sha256Hex(format().getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                return "";
            }
        }

        public static BackupManifest parse(String text) {
            Map<String, String> m = parseKv(text);
            if (m == null || !SCHEMA_VERSION.equals(m.get("version"))) return null;
            DeviceIdentity id = DeviceIdentity.readFrom(m);
            if (id == null) return null;
            String dir = safe(m.get("backup_dir"));
            String rawSha = safe(m.get("raw_sha256"));
            String time = safe(m.get("time"));
            long rawSz;
            try {
                rawSz = Long.parseLong(safe(m.get("raw_size")));
            } catch (Exception e) {
                return null;
            }
            if (dir.isEmpty() || !isHex(rawSha, 64) || rawSz <= 0 || time.isEmpty()) return null;

            Map<String, PartEntry> parts = parsePartEntries(m);
            if (parts == null) return null;
            return new BackupManifest(id, dir, rawSha, rawSz, time, parts);
        }

        public String formatHumanManifest() {
            StringBuilder sb = new StringBuilder();
            sb.append("# 当前分区备份清单\n");
            sb.append("# 时间: ").append(time).append('\n');
            sb.append("# 设备: ").append(identity.summary()).append('\n');
            sb.append("# 指纹: ").append(identity.fingerprint).append('\n');
            sb.append("# <partition> <file> <size> <md5> <sha256>\n");
            for (int i = 0; i < PART.length; i++) {
                PartEntry e = parts.get(PART[i]);
                sb.append(e.name).append(' ')
                        .append(e.name).append(".img ")
                        .append(e.size).append(' ')
                        .append(e.md5).append(' ')
                        .append(e.sha256).append('\n');
            }
            return sb.toString();
        }
    }

    // ------------------------------------------------------------ ④ 刷写包签名清单

    public static final class SignedManifest {
        public final int version;
        public final DeviceIdentity identity;
        public final String keyFpSha256;
        public final String keyFpShort;
        public final String time;
        public final String sourceBackupDir;
        public final Map<String, PartEntry> parts;

        public SignedManifest(DeviceIdentity identity, String keyFpSha256, String keyFpShort,
                              String time, Map<String, PartEntry> parts) {
            this(3, identity, keyFpSha256, keyFpShort, time, "", parts);
        }

        public SignedManifest(int version, DeviceIdentity identity, String keyFpSha256,
                              String keyFpShort, String time, String sourceBackupDir,
                              Map<String, PartEntry> parts) {
            this.version = version;
            this.identity = identity;
            this.keyFpSha256 = keyFpSha256;
            this.keyFpShort = keyFpShort;
            this.time = time;
            this.sourceBackupDir = safe(sourceBackupDir);
            this.parts = parts;
        }

        public String format() {
            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("version", Integer.toString(version));
            identity.writeTo(m);
            m.put("key_fp_sha256", keyFpSha256);
            m.put("key_fp_short", keyFpShort);
            m.put("time", time);
            if (!sourceBackupDir.isEmpty()) {
                m.put("source_backup_dir", sourceBackupDir);
            }
            for (int i = 0; i < PART.length; i++) {
                PartEntry e = parts.get(PART[i]);
                if (e != null) {
                    m.put("part." + e.name + ".size", Long.toString(e.size));
                    m.put("part." + e.name + ".sha256", e.sha256);
                    m.put("part." + e.name + ".md5", e.md5);
                }
            }
            return formatKv(m);
        }

        public String digestSha256() {
            try {
                return sha256Hex(format().getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                return "";
            }
        }

        /** 兼容解析 v2（旧版升级恢复未完成刷写用）与 v3（当前版本） */
        public static SignedManifest parse(String text) {
            Map<String, String> m = parseKv(text);
            if (m == null) return null;
            String verStr = safe(m.get("version"));
            int ver;
            if ("2".equals(verStr)) ver = 2;
            else if ("3".equals(verStr)) ver = 3;
            else return null;

            DeviceIdentity id = DeviceIdentity.readFrom(m);
            if (id == null) return null;
            String fp64 = safe(m.get("key_fp_sha256"));
            String fpShort = safe(m.get("key_fp_short"));
            String time = safe(m.get("time"));
            String srcBackup = safe(m.get("source_backup_dir"));
            if (!isHex(fp64, 64) || fpShort.isEmpty() || time.isEmpty()) return null;

            Map<String, PartEntry> parts = parsePartEntries(m);
            if (parts == null) return null;
            return new SignedManifest(ver, id, fp64, fpShort, time, srcBackup, parts);
        }

        /** 生成放入共享目录/备份目录的人类可读 manifest.txt */
        public String formatHumanManifest() {
            StringBuilder sb = new StringBuilder();
            sb.append("# AVB 签名刷写包清单\n");
            sb.append("# 时间: ").append(time).append('\n');
            sb.append("# 设备: ").append(identity.summary()).append('\n');
            sb.append("# 指纹: ").append(identity.fingerprint).append('\n');
            sb.append("# 公钥SHA256: ").append(keyFpSha256).append('\n');
            sb.append("# <partition> <file> <size> <md5> <sha256>\n");
            for (int i = 0; i < PART.length; i++) {
                PartEntry e = parts.get(PART[i]);
                sb.append(e.name).append(' ')
                        .append(e.name).append(".img ")
                        .append(e.size).append(' ')
                        .append(e.md5).append(' ')
                        .append(e.sha256).append('\n');
            }
            return sb.toString();
        }
    }

    private static Map<String, PartEntry> parsePartEntries(Map<String, String> m) {
        Map<String, PartEntry> parts = new LinkedHashMap<String, PartEntry>();
        for (int i = 0; i < PART.length; i++) {
            String p = PART[i];
            String szStr = m.get("part." + p + ".size");
            String sha = safe(m.get("part." + p + ".sha256"));
            String md5 = safe(m.get("part." + p + ".md5"));
            long sz;
            try {
                sz = Long.parseLong(safe(szStr));
            } catch (Exception e) {
                return null;
            }
            if (sz <= 0 || !isHex(sha, 64) || !isHex(md5, 32)) return null;
            parts.put(p, new PartEntry(p, sz, sha, md5));
        }
        return parts;
    }

    // ------------------------------------------------------------ 刷写进度日志

    public enum TxStatus {
        IN_PROGRESS,
        INTERRUPTED,
        FAILED,
        VERIFIED_ALL
    }

    public enum PartStatus {
        PENDING,
        WRITING,
        WRITTEN,
        VERIFIED,
        FAILED
    }

    public static final class FlashJournal {
        public TxStatus status;
        public final String slot;
        public final String keyFpSha256;
        public final String manifestTime;
        public String lastError;
        public final Map<String, PartStatus> partStatus;
        public final Map<String, String> verifiedSha256;
        public final Map<String, String> partDetail;

        public FlashJournal(TxStatus status, String slot, String keyFpSha256, String manifestTime,
                            String lastError, Map<String, PartStatus> partStatus,
                            Map<String, String> verifiedSha256) {
            this(status, slot, keyFpSha256, manifestTime, lastError, partStatus, verifiedSha256,
                    new LinkedHashMap<String, String>());
        }

        public FlashJournal(TxStatus status, String slot, String keyFpSha256, String manifestTime,
                            String lastError, Map<String, PartStatus> partStatus,
                            Map<String, String> verifiedSha256,
                            Map<String, String> partDetail) {
            this.status = status;
            this.slot = safe(slot);
            this.keyFpSha256 = safe(keyFpSha256);
            this.manifestTime = safe(manifestTime);
            this.lastError = safe(lastError);
            this.partStatus = partStatus;
            this.verifiedSha256 = verifiedSha256;
            this.partDetail = partDetail;
        }

        public static FlashJournal createNew(SignedManifest manifest) {
            Map<String, PartStatus> ps = new LinkedHashMap<String, PartStatus>();
            Map<String, String> vs = new LinkedHashMap<String, String>();
            for (int i = 0; i < FLASH_ORDER.length; i++) {
                ps.put(FLASH_ORDER[i], PartStatus.PENDING);
            }
            return new FlashJournal(TxStatus.IN_PROGRESS, manifest.identity.slot,
                    manifest.keyFpSha256, manifest.time, "", ps, vs);
        }

        public boolean matchesManifest(SignedManifest m) {
            return m != null
                    && slot.equals(m.identity.slot)
                    && keyFpSha256.equals(m.keyFpSha256)
                    && manifestTime.equals(m.time);
        }

        public boolean hasAnyWriteStarted() {
            for (int i = 0; i < FLASH_ORDER.length; i++) {
                PartStatus st = partStatus.get(FLASH_ORDER[i]);
                if (st != null && st != PartStatus.PENDING) return true;
            }
            return false;
        }

        public boolean isCompleteAndVerified() {
            if (status != TxStatus.VERIFIED_ALL) return false;
            for (int i = 0; i < FLASH_ORDER.length; i++) {
                if (partStatus.get(FLASH_ORDER[i]) != PartStatus.VERIFIED) return false;
            }
            return true;
        }

        public boolean isIncomplete() {
            return hasAnyWriteStarted() && !isCompleteAndVerified();
        }

        public String summaryText() {
            List<String> verified = new ArrayList<String>();
            List<String> written = new ArrayList<String>();
            List<String> writing = new ArrayList<String>();
            List<String> failed = new ArrayList<String>();
            List<String> pending = new ArrayList<String>();
            for (int i = 0; i < FLASH_ORDER.length; i++) {
                String p = FLASH_ORDER[i];
                PartStatus st = partStatus.get(p);
                if (st == PartStatus.VERIFIED) verified.add(p);
                else if (st == PartStatus.WRITTEN) written.add(p);
                else if (st == PartStatus.WRITING) writing.add(p);
                else if (st == PartStatus.FAILED) failed.add(p);
                else pending.add(p);
            }
            StringBuilder sb = new StringBuilder();
            sb.append("刷写事务状态=").append(status.name()).append(" (slot=").append(slot).append(")\n");
            sb.append("  已写且已验证(").append(verified.size()).append("): ").append(join(verified)).append('\n');
            if (!written.isEmpty()) {
                sb.append("  已写未验证(").append(written.size()).append("): ").append(join(written)).append('\n');
            }
            if (!writing.isEmpty()) {
                sb.append("  写入中断(").append(writing.size()).append("): ").append(join(writing)).append('\n');
            }
            if (!failed.isEmpty()) {
                sb.append("  失败(").append(failed.size()).append("): ").append(join(failed)).append('\n');
                for (int i = 0; i < failed.size(); i++) {
                    String fp = failed.get(i);
                    String det = partDetail.get(fp);
                    if (det != null && !det.isEmpty()) {
                        sb.append("    · ").append(fp).append(": ").append(det).append('\n');
                    }
                }
            }
            sb.append("  未写入(").append(pending.size()).append("): ").append(join(pending));
            if (!lastError.isEmpty()) {
                sb.append("\n  原因: ").append(lastError);
            }
            return sb.toString();
        }

        public String format() {
            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("status", status.name());
            m.put("slot", slot);
            m.put("key_fp_sha256", keyFpSha256);
            m.put("manifest_time", manifestTime);
            m.put("last_error", sanitizeLine(lastError));
            for (int i = 0; i < FLASH_ORDER.length; i++) {
                String p = FLASH_ORDER[i];
                PartStatus st = partStatus.get(p);
                m.put("part." + p, st == null ? PartStatus.PENDING.name() : st.name());
                String sha = verifiedSha256.get(p);
                if (sha != null && !sha.isEmpty()) {
                    m.put("sha256." + p, sha);
                }
                String det = partDetail.get(p);
                if (det != null && !det.isEmpty()) {
                    m.put("detail." + p, sanitizeLine(det));
                }
            }
            return formatKv(m);
        }

        public static FlashJournal parse(String text) {
            Map<String, String> m = parseKv(text);
            if (m == null) return null;
            TxStatus status;
            try {
                status = TxStatus.valueOf(safe(m.get("status")));
            } catch (Exception e) {
                return null;
            }
            String slot = safe(m.get("slot"));
            String fp = safe(m.get("key_fp_sha256"));
            String mt = safe(m.get("manifest_time"));
            String err = safe(m.get("last_error"));
            if (!DeviceOps.isValidSlot(slot) || !isHex(fp, 64) || mt.isEmpty()) return null;

            Map<String, PartStatus> ps = new LinkedHashMap<String, PartStatus>();
            Map<String, String> vs = new LinkedHashMap<String, String>();
            Map<String, String> pd = new LinkedHashMap<String, String>();
            for (int i = 0; i < FLASH_ORDER.length; i++) {
                String p = FLASH_ORDER[i];
                PartStatus st;
                try {
                    st = PartStatus.valueOf(safe(m.get("part." + p)));
                } catch (Exception e) {
                    return null;
                }
                ps.put(p, st);
                String sha = safe(m.get("sha256." + p));
                if (!sha.isEmpty()) vs.put(p, sha);
                String det = safe(m.get("detail." + p));
                if (!det.isEmpty()) pd.put(p, det);
            }
            return new FlashJournal(status, slot, fp, mt, err, ps, vs, pd);
        }
    }

    // ------------------------------------------------------------ 应用私有存储

    public static final class PrivateStore {
        public final File rootDir;
        public final File stateDir;
        public final File stagedSignedDir;
        public final File stagedBuildingDir;
        public final File workDir;

        public PrivateStore(File rootDir) {
            this.rootDir = rootDir;
            this.stateDir = new File(rootDir, "state");
            this.stagedSignedDir = new File(rootDir, "staged_signed");
            this.stagedBuildingDir = new File(rootDir, "staged_building");
            this.workDir = new File(rootDir, "work");
        }

        public void ensureDirs() throws IOException {
            mkdirOrThrow(rootDir);
            mkdirOrThrow(stateDir);
            mkdirOrThrow(stagedSignedDir);
            mkdirOrThrow(stagedBuildingDir);
            mkdirOrThrow(workDir);
        }

        private static void mkdirOrThrow(File dir) throws IOException {
            if (!dir.exists() && !dir.mkdirs()) {
                throw new IOException("无法创建私有目录: " + dir.getAbsolutePath());
            }
        }

        public File markerFile(String name) {
            return new File(stateDir, name);
        }

        public File backupManifestFile() {
            return new File(stateDir, "backup_manifest.txt");
        }

        public File manifestFile() {
            return new File(stateDir, "signed_manifest.txt");
        }

        public File flashJournalFile() {
            return new File(stateDir, "flash_journal.txt");
        }

        public File operationLockFile() {
            return new File(stateDir, "operation.lock");
        }

        public File stagedImageFile(String part) {
            return new File(stagedSignedDir, part + ".img");
        }

        public File buildingImageFile(String part) {
            return new File(stagedBuildingDir, part + ".img");
        }

        public File privatePatchedInitBootFile() {
            return new File(workDir, "init_boot_patched.img");
        }

        public File suLiveInitBootTomlFile() {
            return new File(workDir, "su_live_init_boot.toml");
        }

        public File suCleanInitBootRawFile() {
            return new File(workDir, "su_clean_init_boot_raw.img");
        }

        public File suStagedInitBootFile() {
            return new File(workDir, "su_staged_init_boot.img");
        }

        public void clearSuMarkersFrom(int fromStep) {
            if (fromStep <= 1) {
                File m1 = new File(stateDir, "su_s1_ok");
                if (m1.exists()) m1.delete();
                File t = suLiveInitBootTomlFile();
                if (t.exists()) t.delete();
                File c = suCleanInitBootRawFile();
                if (c.exists()) c.delete();
            }
            if (fromStep <= 2) {
                File m2 = new File(stateDir, "su_s2_ok");
                if (m2.exists()) m2.delete();
                File st = suStagedInitBootFile();
                if (st.exists()) st.delete();
            }
            if (fromStep <= 3) {
                File m3 = new File(stateDir, "su_s3_ok");
                if (m3.exists()) m3.delete();
            }
        }

        public Map<String, String> readMarker(String name) {
            String txt = readText(markerFile(name));
            return txt == null ? null : parseKv(txt);
        }

        public void writeMarker(String name, Map<String, String> kv) throws IOException {
            ensureDirs();
            writeTextAtomic(markerFile(name), formatKv(kv));
        }

        public void clearMarkersFrom(int fromStep) {
            if (fromStep <= 4) {
                FlashJournal j = readFlashJournal();
                if (j != null && j.isIncomplete()) {
                    throw new IllegalStateException("存在未完成的刷写事务，禁止清理步骤 " + fromStep + " 的恢复清单与标记");
                }
            }
            for (int i = fromStep; i <= 5; i++) {
                File f = markerFile("s" + i + "_ok");
                if (f.exists()) f.delete();
            }
            if (fromStep <= 1) {
                File bm = backupManifestFile();
                if (bm.exists()) bm.delete();
                File privPatch = privatePatchedInitBootFile();
                if (privPatch.exists()) privPatch.delete();
            }
            if (fromStep <= 4) {
                File mf = manifestFile();
                if (mf.exists()) mf.delete();
                clearDirFiles(stagedSignedDir);
                clearDirFiles(stagedBuildingDir);
            }
        }

        public void clearStagedBuilding() {
            clearDirFiles(stagedBuildingDir);
        }

        private static void clearDirFiles(File dir) {
            if (dir == null || !dir.isDirectory()) return;
            File[] files = dir.listFiles();
            if (files == null) return;
            for (int i = 0; i < files.length; i++) {
                if (files[i].isFile()) files[i].delete();
            }
        }

        public BackupManifest readBackupManifest() {
            String txt = readText(backupManifestFile());
            return txt == null ? null : BackupManifest.parse(txt);
        }

        public void writeBackupManifest(BackupManifest manifest) throws IOException {
            ensureDirs();
            writeTextAtomic(backupManifestFile(), manifest.format());
        }

        public SignedManifest readSignedManifest() {
            String txt = readText(manifestFile());
            return txt == null ? null : SignedManifest.parse(txt);
        }

        public void writeSignedManifest(SignedManifest manifest) throws IOException {
            ensureDirs();
            writeTextAtomic(manifestFile(), manifest.format());
        }

        public FlashJournal readFlashJournal() {
            String txt = readText(flashJournalFile());
            return txt == null ? null : FlashJournal.parse(txt);
        }

        public void writeFlashJournal(FlashJournal journal) throws IOException {
            ensureDirs();
            writeTextAtomic(flashJournalFile(), journal.format());
        }

        public void deleteFlashJournal() {
            File f = flashJournalFile();
            if (f.exists()) f.delete();
        }
    }

    // ------------------------------------------------------------ 通用文件/哈希工具

    /** 仅用于故障注入测试：在原子替换前后插入断点，验证进程终止时不丢旧/新记录 */
    interface AtomicWriteHook {
        void beforeAtomicMove(File tmp, File dst) throws IOException;

        void afterAtomicMove(File dst) throws IOException;
    }

    /** 仅用于故障注入测试：替换底层原子移动实现（如模拟 AtomicMoveNotSupportedException） */
    interface AtomicMover {
        void moveAtomic(File tmp, File dst) throws IOException;
    }

    static final AtomicMover DEFAULT_ATOMIC_MOVER = new AtomicMover() {
        @Override
        public void moveAtomic(File tmp, File dst) throws IOException {
            Files.move(tmp.toPath(), dst.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        }
    };

    static volatile AtomicWriteHook atomicWriteHook = null;
    static volatile AtomicMover atomicMover = DEFAULT_ATOMIC_MOVER;

    public static void writeTextAtomic(File dst, String content) throws IOException {
        writeBytesAtomic(dst, content.getBytes(StandardCharsets.UTF_8));
    }

    public static void writeBytesAtomic(File dst, byte[] data) throws IOException {
        File parent = dst.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException("无法创建目录: " + parent.getAbsolutePath());
        }
        File tmp = new File(parent, dst.getName() + ".tmp");
        FileOutputStream fos = new FileOutputStream(tmp);
        try {
            fos.write(data);
            fos.flush();
            fos.getFD().sync();
        } finally {
            fos.close();
        }
        AtomicWriteHook hook = atomicWriteHook;
        if (hook != null) {
            hook.beforeAtomicMove(tmp, dst);
        }
        // 严禁先 delete(dst) 再 rename，也严禁在不支持原子移动时退化为非原子移动；
        // 遇到 AtomicMoveNotSupportedException 或其他 I/O 错误时保留旧 dst，清理 .tmp 并向上报错。
        AtomicMover mover = atomicMover;
        try {
            mover.moveAtomic(tmp, dst);
        } catch (IOException e) {
            tmp.delete();
            throw e;
        }
        if (parent != null) {
            syncDirBestEffort(parent);
        }
        if (hook != null) {
            hook.afterAtomicMove(dst);
        }
    }

    private static void syncDirBestEffort(File dir) {
        try {
            FileChannel ch = FileChannel.open(dir.toPath(), StandardOpenOption.READ);
            try {
                ch.force(true);
            } finally {
                ch.close();
            }
        } catch (Exception ignored) {
        }
    }

    public static String readText(File f) {
        if (f == null || !f.isFile()) return null;
        try {
            byte[] b = readBytes(f);
            return b == null ? null : new String(b, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    public static byte[] readBytes(File f) {
        if (f == null || !f.isFile()) return null;
        try {
            FileInputStream in = new FileInputStream(f);
            try {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    bos.write(buf, 0, n);
                }
                return bos.toByteArray();
            } finally {
                in.close();
            }
        } catch (Exception e) {
            return null;
        }
    }

    public static String hashLocalFile(File f, String algorithm) {
        if (f == null || !f.isFile()) return "";
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            FileInputStream in = new FileInputStream(f);
            try {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            } finally {
                in.close();
            }
            return hex(md.digest());
        } catch (Exception e) {
            return "";
        }
    }

    public static String sha256Local(File f) {
        return hashLocalFile(f, "SHA-256");
    }

    public static String md5Local(File f) {
        return hashLocalFile(f, "MD5");
    }

    public static String sha256Hex(byte[] data) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (int i = 0; i < b.length; i++) {
            sb.append(String.format("%02x", b[i]));
        }
        return sb.toString();
    }

    public static Map<String, String> parseKv(String text) {
        if (text == null) return null;
        Map<String, String> map = new LinkedHashMap<String, String>();
        String[] lines = text.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int eq = line.indexOf('=');
            if (eq <= 0) continue;
            String k = line.substring(0, eq).trim();
            String v = line.substring(eq + 1).trim();
            map.put(k, v);
        }
        return map;
    }

    public static String formatKv(Map<String, String> map) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : map.entrySet()) {
            sb.append(e.getKey()).append('=').append(sanitizeLine(e.getValue())).append('\n');
        }
        return sb.toString();
    }

    private static String sanitizeLine(String s) {
        if (s == null) return "";
        return s.replace('\r', ' ').replace('\n', ' ').trim();
    }

    private static String join(List<String> list) {
        if (list.isEmpty()) return "无";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    static boolean isHex(String s, int len) {
        if (s == null || s.length() != len) return false;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok) return false;
        }
        return true;
    }

    private static String safe(String s) {
        return s == null ? "" : s.trim();
    }

    private static boolean isEmpty(String s) {
        return s == null || s.trim().isEmpty();
    }
}
