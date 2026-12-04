# AVB 一键 Root（PD2338）· 全手机端

备份当前分区 → 验收补丁 → 准备/导入密钥 → 调用原版 `avbroot` 基于备份离线生成刷写包 → 刷入并真机校验 → 重启，**全部在手机上完成**，不需要电脑、不需要 fastboot、不需要解锁 BL。

- APK：`apk/AVB-Flash-*.apk`（约 4 MB，包名 `com.local.avbflash`，内置官方原版 `chenxiaolong/avbroot v3.41.0` ARM64 原生二进制）
- 工作目录：`/sdcard/AVBRoot/`
- 不需要任何存储权限：文件导入走系统文件选择器（`ACTION_OPEN_DOCUMENT`），分区与工作目录读写通过 `su` 执行

---

## 六个步骤（严格顺序，前一步没做完点不了下一步）

| 按钮 | 作用 | 何时可点 |
|---|---|---|
| **① 备份当前分区** | 先弹 10 秒说明框 → 校验环境与内置 `avbroot` → 导出当前槽位 7 个分区 + 共用 `devinfo`，调用 `avbroot avb unpack` 导出 `init_boot_raw.img`，并保存私有备份清单 | 始终可点（无未完成刷写时） |
| **② 验收修补后的 init_boot** | 核对 ① raw 摘要，**仅由 ②** 从共享/下载目录导入补丁，验收后保存私有副本 | ① 完成后 |
| **③ 准备签名密钥（记得备份私钥）** | 弹出选择：**使用已有 / 生成新密钥**（RSA-2048 PKCS#8），或**从文件导入外部无密码私钥**（`.pem`/`.key`）；经原版 `avbroot key encode-avb` 编码校验并记录完整公钥指纹 | ② 完成后 |
| **④ 签名备份镜像并生成刷写包** | **不读取块分区**；核对 ① 备份、② 私有补丁与 ③ 密钥后，调用原版 `avbroot` 生成 7 个签名镜像 + 小端序 `devinfo.img` + 刷写清单，经 `avbroot avb verify` 全链校验通过后导出整包备份 | ③ 完成后 |
| **⑤ 刷入并验证（危险）** | 首次刷写先验证 ④ 完成记录与清单匹配 → 10 秒倒计时确认 → 先 7 槽位分区后 `devinfo` 逐个写入并回读 SHA-256 → 运行 `avbroot avb verify-device` 实机块设备全链核验 | ④ 完成后（或中断恢复时） |
| **⑥ 重启** | 确认后重启 | ⑤ 全部写入、回读且 `verify-device` 通过后 |

完成的步骤按钮文字后面会带 `✔`；未解锁的步骤按钮是灰的、点不动。

### 状态是怎么判定的

不是只记「点过一次」，而是**实时核对设备/构建版本/槽位与私有目录内的校验清单**；所有流程状态、备份清单、刷写清单、私有刷写副本与刷写进度日志都保存在**应用私有目录**（不信任 `/sdcard/AVBRoot/` 中的状态文件），并通过 `schema_version=3` 与旧版本标记区分（升级遇到未完成刷写事务时绝不清除恢复材料）：

| 步骤 | 完成条件 |
|---|---|
| ① | 实时机型（`PD2338`）、Android 14、构建版本、槽位（`_a`/`_b`）与私有 `backup_manifest.txt` 一致，且 `work/init_boot_raw.img` SHA-256 一致 |
| ② | 私有副本 `init_boot_patched.img` 存在，且 `raw_sha256` 与 `patch_sha256` 一致 |
| ③ | 存在 v3 `role=key_ready` 标记、设备/槽位一致且已记录完整公钥 SHA-256 指纹（尚无刷写包） |
| ④ | 存在 v3 `role=signed_package` 标记，且与私有 `signed_manifest.txt`（摘要/时间/指纹/槽位）、私有 8 份镜像及导出目录完全一致 |
| ⑤ | 刷写进度日志确认 8 个分区全部写入并回读 SHA-256 与私有清单一致，且实机 `avbroot avb verify-device` 通过（中断或失败时同时锁定 ①~④ 与 ⑥ 重启） |

**重跑任何一步，会把后面所有步骤重新变灰**。例如重新执行 ①，②③④⑤ 立刻回到不可点状态——避免用旧的补丁或旧的签名产物往下走。

---

## 目录结构

```
/sdcard/AVBRoot/
├── keys/
│   ├── avb_private.pem        私钥（无密码 PKCS#8）。丢了就无法再用同一把 key 签名
│   ├── avb_pkmd.bin           AVB 公钥（520 字节），写进 devinfo 的就是它
│   └── key_info.txt           指纹、生成时间
├── backup_<时间>/
│   ├── devinfo.img            devinfo 分区（解锁状态 + 自定义公钥）
│   ├── vbmeta.img  vbmeta_system.img  boot.img  init_boot.img
│   ├── vendor_boot.img  dtbo.img  recovery.img
│   └── manifest.txt           各文件 MD5
├── work/
│   ├── init_boot_raw.img      去掉 AVB footer 的 init_boot，交给 KernelSU 修补
│   └── init_boot_patched.img  修补产物放这里（指定位置）
├── signed/                    用你的 key 重签后的 8 个镜像 + manifest.txt（仅作展示/导出；⑤ 实际使用私有已校验副本）
└── signed_backup_<时间>/      ④ 生成的整包备份（keys + signed + 修补镜像 + manifest + README）
```

> 流程状态（`s1_ok`…`s5_ok`）、私有当前分区备份清单（`backup_manifest.txt`）、私有刷写清单（`signed_manifest.txt`）、私有刷写副本（`staged_signed/`）与刷写进度日志（`flash_journal.txt`）均保存在应用私有目录，不受共享存储篡改影响。

---

## ① 备份当前分区（devinfo + 7 个链式分区）

点「① 备份当前分区」后，**先弹一个 10 秒倒计时说明框**，确认 root、内置 `avbroot` 版本、机型（`PD2338`）、Android 14 与当前槽位（`_a`/`_b`），逐个导出当前槽位的 7 个链式分区与共用 `devinfo` 到 `/sdcard/AVBRoot/backup_<时间>/`，写入并回读校验 `manifest.txt`，同时把 8 份当前分区备份的大小与 SHA-256 写入应用私有 `backup_manifest.txt` 供 ④ 离线核验，并调用 `avbroot avb unpack` 导出待修补的 `work/init_boot_raw.img`。

---

## 手动修补（唯一需要人操作的一步）

1. 打开 **KernelSU 管理器**
2. 点「安装 / Install」→「选择文件 / Select file」
3. 选 `/sdcard/AVBRoot/work/init_boot_raw.img`
4. **如果弹窗让你选择 KMI / 内核版本，必须选 `android13-5.15`**
   - 本机内核 `5.15.137-gc870e76526d2-dirty`（Android 13 GKI）
   - 选错（android12-5.10 / android14-6.1）会打进不匹配的 `kernelsu.ko`，重启后**没有 root**
   - App 的「① 备份当前分区」日志里会打印 `uname -r` 并提示该选哪个
5. 生成补丁后，**放到指定位置**：
   ```
   /sdcard/AVBRoot/work/init_boot_patched.img
   ```
   - 改名移动过去最稳妥
   - 不改名也行：「② 验收」会从「下载」里挑安全文件名且**比 `init_boot_raw.img` 更新**的 `*patched*.img`，自动复制到该位置并保存至私有副本

---

## ② 验收修补后的 init_boot

**只有 ② 负责从共享目录或下载目录导入补丁**；核对 ① 的 `raw_sha256` 后复制到应用私有目录，逐项校验（大小 ≥ 1 MB、大于 raw、SHA-256 不同于 raw、前 8 字节为 `ANDROID!`），并记录 `raw_sha256` 与 `patch_sha256`。后续步骤只使用这份已验收的私有副本，不再回读共享目录或下载目录。

---

## ③ 准备签名密钥（支持生成或导入）

点「③ 准备签名密钥」会弹出两种方式：

- **使用已有 / 生成新密钥**：如果 `keys/avb_private.pem` 存在则加载，不存在则生成一把无密码 RSA-2048 PKCS#8 私钥；
- **从文件导入私钥**：通过系统文件选择器选择电脑/网盘备份的无密码 PKCS#8 RSA-2048 PEM 文件（如 `avb_private.pem` / `avb.key`）。先在内存校验格式（明确拒绝加密私钥 `ENCRYPTED PRIVATE KEY` 与非 RSA-2048 密钥，校验失败绝不覆盖原有密钥），再写入 `keys/avb_private.pem`。

两种方式都会调用原版 `avbroot key encode-avb` 生成并回读校验 `avb_pkmd.bin` 与 `key_info.txt`，将完整公钥 SHA-256 指纹写入私有 `s3_ok`（`role=key_ready`），并弹窗提醒机外备份。

**③ 不重新导入补丁、不读取任何块分区、也不生成签名镜像。**

---

## ④ 签名备份镜像并生成刷写包

点「④ 签名备份镜像并生成刷写包」，**全程不读取手机块分区**：

1. 按 ① 私有 `backup_manifest.txt` 校验 8 份当前分区备份的大小与 SHA-256；
2. 核对 ② 私有补丁副本与 ③ 密钥指纹（私钥缺失或指纹不符直接中止，绝不自动生成新密钥）；
3. 基于校验后的备份副本，调用原版 `avbroot` 生成完整刷写包（**① 的 8 份备份目录原样保留、不做任何修改**）：
   - `vbmeta`：用 `avbroot avb unpack` 解出 `vbmeta.toml`，显式将目标 6 个 `ChainPartition`（`vbmeta_system` / `boot` / `init_boot` / `vendor_boot` / `dtbo` / `recovery`）的 `public_key` 替换为新公钥后重新 `pack --force` 并零填充至分区大小（若发现额外链式分区会保留其原公钥并在日志提示）；
   - `vbmeta_system` / `boot` / `vendor_boot` / `dtbo` / `recovery`：直接调用 `avbroot avb repack --force` 重签；
   - `init_boot`：以 ① 备份的 `init_boot.img` 解出 `toml`，配合 ② 的私有补丁执行 `avbroot avb pack --force` 重签；
   - `devinfo.img`：基于 ① 备份副本由 `DevInfo.patch` 写入 `is_unlocked=0`、`is_unlock_critical=0`、清零 `0x98..0x898` 并按 **ARM64 小端序（`08 02 00 00`）** 写入 `0x94` 长度与 520 字节用户公钥；
4. 调用 `avbroot avb verify -i vbmeta.img -p avb_pkmd.bin` 完成离线全链递归校验；
5. 同步导出到 `signed/` 与完整可机外备份目录 `signed_backup_<时间>/`，全量回读校验一致后，原子提交私有 `staged_signed/`、`signed_manifest.txt` 与 `s4_ok`（`role=signed_package`）。

---

## ⑤ 刷入并验证（危险）

点「⑤ 刷入并验证（危险）」：

- **首次刷写**：引擎入口强校验 ④ 完成记录（`s4_ok`）存在且与本次私有 `signed_manifest.txt` 精确匹配；缺失、过期或错配一律在首次分区写入前中止（零写入）。
- **中断续刷**：若存在未完成的刷写事务（包括从旧版本升级保留的未完成事务），继续使用原事务绑定的私有镜像、清单和日志续刷，恢复期间锁定 ①~④ 与 ⑥。
- 10 秒倒计时危险性确认后，按**先 7 个槽位分区、最后共用 `devinfo`** 的顺序逐个 `setrw → dd → sync → setro`（直接从应用私有目录中已通过 SHA-256 与 `avbroot avb verify` 核验的副本写入）。每写完一个**回读整个分区算 SHA-256**，与私有 `signed_manifest.txt` 比对；首次实际写入后以 POSIX 原子替换实时落盘每分区进度，后台任务跨 Activity 重建保持全局唯一互斥。
- 8 个分区全部写入并回读一致后，自动在 root 下执行 `avbroot avb verify-device -p <pkmd>` 对真机块设备做最终全链核验（包含动态分区 dm-verity 哈希树），通过后才解锁 ⑥ 重启。

---

## ⑥ 重启

点「⑥ 重启」，确认框会再提醒一次：首次刷入新 key 后重启要清 data，清 data 会删掉手机内的 `keys/` 和 `signed/`。

开机后验证：

```bash
getprop ro.boot.verifiedbootstate   # 期望 yellow
getprop ro.boot.vbmeta.device_state # locked
su -c id                            # uid=0 ... context=u:r:ksu:s0
```

---

## 正确性验证（PC / CI 侧，使用官方原版 `avbroot 3.41.0`）

CI 会下载官方 Linux x86_64 `avbroot 3.41.0`（校验 SHA-256）运行全部 20 组端到端回归测试（`FlashEngineTest`）：

```bash
mkdir -p apk/build/testclasses
javac -encoding UTF-8 -source 8 -target 8 -d apk/build/testclasses \
  apk/src/com/local/avbflash/DevInfo.java \
  apk/src/com/local/avbflash/AvbBackend.java \
  apk/src/com/local/avbflash/AvbrootCli.java \
  apk/src/com/local/avbflash/AvbKey.java \
  apk/src/com/local/avbflash/DeviceOps.java \
  apk/src/com/local/avbflash/Shell.java \
  apk/src/com/local/avbflash/WorkflowState.java \
  apk/src/com/local/avbflash/FlashEngine.java \
  apk/test/FlashEngineTest.java
java -Davbroot.bin=/path/to/avbroot -cp apk/build/testclasses com.local.avbflash.FlashEngineTest
```

---

## 技术要点

- **AVB 核心**：内置 `chenxiaolong/avbroot` v3.41.0（打包为 `lib/arm64-v8a/libavbroot.so`，配合 `android:extractNativeLibs="true"` 绕过 Android 10+ 私有数据目录 `noexec` 限制）。
- **密钥格式**：无密码 PKCS#8 RSA-2048 PEM；520 字节 AVB 公钥由 `avbroot key encode-avb` 生成。
- **`devinfo` 结构**：`0x0D` (`is_unlocked=0`)、`0x0E` (`is_unlock_critical=0`)、`0x94` 为 **ARM64 小端序 u32** 公钥长度（`520` = `08 02 00 00`）、`0x98..0x897` 为清零后写入的 520 字节公钥。

---

## 安全提醒

- **首次更换 AVB key**（原厂 → 你的 key）时，重启后必然进入 recovery 并要求清 data。这是 KeyMint 与信任根绑定的代价，不是 App 的 bug。**同 key 重做不会再触发。**
- **清 data 会连手机里的 `keys/`、`signed/` 一起删掉**，所以私钥只留在手机里等于没有备份。③ 的私钥提醒、④ 的整包备份、⑤ 的倒计时框都在强调这一点。
- 有 EDL/firehose 兜底能力再动手；`backup_*/` 就是回滚素材。
- 已装 `modules/vivo_ota_blocker.zip` 的建议保留，防止 OTA 把分区写回原厂。

---

## 构建

```powershell
cd apk
.\build.ps1
```

```bash
cd apk
ANDROID_SDK_ROOT=/path/to/sdk ./build.sh debug
```

需要 Android SDK `build-tools;34.0.0` + `platforms;android-34` + JDK 17（构建时自动下载并校验 `avbroot-3.41.0-aarch64-linux-android31.zip`）。

## 文件

- `apk/src/com/local/avbflash/` — 源码（`MainActivity` / `FlashEngine` / `WorkflowState` / `DeviceOps` / `Shell` / `AvbBackend` / `AvbrootCli` / `DevInfo` / `AvbKey`）
- `apk/test/FlashEngineTest.java` — 基于官方 `avbroot` 的 20 组离线端到端回归测试
- `apk/make_payload.ps1` — 旧的「PC 签名 + 手机刷入」流程（手动兜底）
