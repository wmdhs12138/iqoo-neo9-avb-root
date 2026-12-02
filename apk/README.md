# AVB 一键 Root（PD2338）· 全手机端

备份当前分区 → 验收补丁 → 准备密钥 → 基于备份离线生成刷写包 → 刷入验证 → 重启，**全部在手机上完成**，不需要电脑、不需要 fastboot、不需要解锁 BL。

- APK：`apk/AVB-Flash.apk`（约 56 KB，包名 `com.local.avbflash`）
- 工作目录：`/sdcard/AVBRoot/`
- 不需要任何存储权限：所有文件/分区读写都通过 `su` 执行

---

## 六个步骤（严格顺序，前一步没做完点不了下一步）

| 按钮 | 作用 | 何时可点 |
|---|---|---|
| **① 备份当前分区** | 先弹 10 秒说明框 → 导出当前槽位 7 个分区 + 共用 `devinfo` 与 `init_boot_raw.img`，并保存私有备份清单 | 始终可点（无未完成刷写时） |
| **② 验收修补后的 init_boot** | 核对 ① raw 摘要，**仅由 ②** 从共享/下载目录导入补丁，验收后保存私有副本 | ① 完成后 |
| **③ 准备签名密钥（记得备份私钥）** | 加载已有或显式生成 RSA-2048 密钥，验证密钥对、记录完整公钥指纹并提醒机外备份（不读块分区、不生成签名包） | ② 完成后 |
| **④ 签名备份镜像并生成刷写包** | **不读取块分区**；核对 ① 备份、② 私有补丁与 ③ 密钥后，基于副本生成 7 个签名镜像 + `devinfo.img` + 刷写清单并导出整包备份（① 备份原样保留） | ③ 完成后 |
| **⑤ 刷入并验证（危险）** | 首次刷写先验证 ④ 完成记录与清单匹配 → 10 秒倒计时确认 → 先 7 槽位分区后 `devinfo` 逐个写入并回读 SHA-256 | ④ 完成后（或中断恢复时） |
| **⑥ 重启** | 确认后重启 | ⑤ 全部写入并验证后 |

完成的步骤按钮文字后面会带 `✔`；未解锁的步骤按钮是灰的、点不动。

### 状态是怎么判定的

不是只记「点过一次」，而是**实时核对设备/构建版本/槽位与私有目录内的校验清单**；所有流程状态、备份清单、刷写清单、私有刷写副本与刷写进度日志都保存在**应用私有目录**（不信任 `/sdcard/AVBRoot/` 中的状态文件），并通过 `schema_version=3` 与旧版本标记区分（升级遇到未完成刷写事务时绝不清除恢复材料）：

| 步骤 | 完成条件 |
|---|---|
| ① | 实时机型（`PD2338`）、构建版本、槽位（`_a`/`_b`）与私有 `backup_manifest.txt` 一致，且 `work/init_boot_raw.img` SHA-256 一致 |
| ② | 私有副本 `init_boot_patched.img` 存在，且 `raw_sha256` 与 `patch_sha256` 一致 |
| ③ | 存在 v3 `role=key_ready` 标记、设备/槽位一致且已记录完整公钥 SHA-256 指纹（尚无刷写包） |
| ④ | 存在 v3 `role=signed_package` 标记，且与私有 `signed_manifest.txt`（摘要/时间/指纹/槽位）、私有 8 份镜像及导出目录完全一致 |
| ⑤ | 刷写进度日志确认 8 个分区全部写入并回读 SHA-256 与私有清单一致（中断或失败时同时锁定 ①~④ 与 ⑥ 重启） |

**重跑任何一步，会把后面所有步骤重新变灰**。例如重新执行 ①，②③④⑤ 立刻回到不可点状态——避免用旧的补丁或旧的签名产物往下走。

---

## 目录结构

```
/sdcard/AVBRoot/
├── keys/
│   ├── avb_private.pem        私钥（PKCS#8）。丢了就无法再用同一把 key 签名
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

点「① 备份当前分区」后，**先弹一个 10 秒倒计时说明框**，确认 root、机型（`PD2338`）、Android 版本与当前槽位（`_a`/`_b`），逐个导出当前槽位的 7 个链式分区与共用 `devinfo` 到 `/sdcard/AVBRoot/backup_<时间>/`，写入并回读校验 `manifest.txt`，同时把 8 份当前分区备份的大小与 SHA-256 写入应用私有 `backup_manifest.txt` 供 ④ 离线核验，并导出待修补的 `work/init_boot_raw.img`。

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

## ③ 准备签名密钥

点「③ 准备签名密钥」，只做密钥准备：

1. 如果 `keys/avb_private.pem` 存在则加载，不存在则显式生成一把 RSA-2048 私钥；
2. 对密钥对执行签名/验签自检，写出并回读校验 `avb_pkmd.bin` 与 `key_info.txt`；
3. 将完整公钥 SHA-256 指纹写入私有 `s3_ok`（`role=key_ready`），并弹窗提醒立刻备份私钥到手机之外。

**③ 不重新导入补丁、不读取任何块分区、也不生成签名镜像。**

---

## ④ 签名备份镜像并生成刷写包

点「④ 签名备份镜像并生成刷写包」，**全程不读取手机块分区**：

1. 按 ① 私有 `backup_manifest.txt` 校验 8 份当前分区备份的大小与 SHA-256；
2. 核对 ② 私有补丁副本与 ③ 密钥指纹（私钥缺失或指纹不符直接中止，绝不自动生成新密钥）；
3. 基于校验后的备份副本生成完整刷写包（**① 的 8 份备份目录原样保留、不做任何修改**）：
   - `vbmeta` / `vbmeta_system`、`boot` / `vendor_boot` / `dtbo` / `recovery`：基于 ① 备份副本替换公钥并重签；
   - `init_boot`：以 ① 备份的 `init_boot.img` 为底本、② 的私有补丁为新内容重签；
   - `devinfo.img`：基于 ① 备份的 `devinfo.img` 副本写入 `is_unlocked=0` 与 520 字节用户公钥；
4. 将全部 8 份产物同步输出到 `signed/` 并导出完整可机外备份目录 `signed_backup_<时间>/`（含 `keys/`、8 个镜像、`manifest.txt`、`init_boot_patched.img`、`README.txt`），全量回读校验一致后，原子提交私有 `staged_signed/`、`signed_manifest.txt` 与 `s4_ok`（`role=signed_package`）。

---

## ⑤ 刷入并验证（危险）

点「⑤ 刷入并验证（危险）」：

- **首次刷写**：引擎入口强校验 ④ 完成记录（`s4_ok`）存在且与本次私有 `signed_manifest.txt` 精确匹配；缺失、过期或错配一律在首次分区写入前中止（零写入）。
- **中断续刷**：若存在未完成的刷写事务（包括从旧版本升级保留的未完成事务），继续使用原事务绑定的私有镜像、清单和日志续刷，恢复期间锁定 ①~④ 与 ⑥。
- 10 秒倒计时危险性确认后，按**先 7 个槽位分区、最后共用 `devinfo`** 的顺序逐个 `setrw → dd → sync → setro`（直接从应用私有目录中已通过 SHA-256 与公钥签名核验的副本写入）。每写完一个**回读整个分区算 SHA-256**，与不可变的私有 `signed_manifest.txt` 比对；首次实际写入后以 POSIX 原子替换实时落盘每分区进度（不支持原子替换时保留旧日志并立即停止后续写入），后台任务跨 Activity 重建保持全局唯一互斥。遇到停止或失败会明确列出已验证/未写入分区，并**同时锁定 ①~④ 与 ⑥ 重启**以保护恢复清单与私有副本，直到重新执行 ⑤ 补齐并确认全部 8 个分区一致。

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

## 为什么这样能成

1. **锁定状态下 ABL 会接受 devinfo 里的 user key**
   `validate_vbmeta_public_key`（ABL `0x74338`）先比对 devinfo 的 user key（`0x94/0x98`），命中即 trusted → `yellow`。
2. **chain 描述符只登记公钥，不登记 hash**
   只要「主 vbmeta 的 chain 公钥」=「子分区 vbmeta 的公钥」=「devinfo 里的公钥」，整条链就自洽。
3. **AVB 只校验最终字节状态**
   分几次写、什么顺序写都不影响结果；关键是 8 个分区必须**同一把 key、同一批**。

详见 `docs/self-signed-avb-flash-guide.md`（原理）和 `analysis/devinfo-vs-bl-lock.md`（逆向）。

---

## 正确性验证（PC 侧，已通过）

App 里的 AVB 逻辑是纯 Java 重写的（`Avb.java` / `AvbKey.java`），在 PC 上做了五重校验：

| 测试 | 结果 |
|---|---|
| **幂等性**：用原 key 重签 7 个已签名镜像 | 全部**逐字节相同** |
| **复现**：用原 key + 已补丁 raw 重打包 init_boot | md5 = `1ce093ee9ff30b93fe319f41b7ff43dc`，与实机刷入的那份**完全一致** |
| **新 key 全链**：生成新 key 重签 7 个镜像 → `avbroot avb verify` | `Successfully verified all vbmeta signatures and hashes` |
| **路径等价**：blob-only 重签 vs 整镜像重签（boot / dtbo） | 逐字节相同 |
| **重建一致**：用 footer+vbmeta+内容重建 init_boot | 与原文件逐字节相同 |

复现命令：

```bash
# 离线安全回归测试（无需真机或固件夹具，CI 自动运行）
mkdir -p apk/build/testclasses
javac -encoding UTF-8 -source 8 -target 8 -d apk/build/testclasses \
  apk/src/com/local/avbflash/Avb.java \
  apk/src/com/local/avbflash/AvbKey.java \
  apk/src/com/local/avbflash/DeviceOps.java \
  apk/src/com/local/avbflash/Shell.java \
  apk/src/com/local/avbflash/WorkflowState.java \
  apk/src/com/local/avbflash/FlashEngine.java \
  apk/test/FlashEngineTest.java
java -cp apk/build/testclasses com.local.avbflash.FlashEngineTest
```

```powershell
# PC 侧实机镜像对拍测试（需本地固件夹具）
cd apk
javac -encoding UTF-8 -d testbuild src\com\local\avbflash\Avb.java src\com\local\avbflash\AvbKey.java test\AvbTest.java
java -cp testbuild AvbTest
java -Xmx3g -cp testbuild AppPathTest
```

---

## 技术要点

- **密钥格式**：RSA-2048 私钥 PKCS#8；AVB 公钥 = `key_num_bits(4) + n0inv(4) + modulus(256) + rr(256)` = 520 字节，其中 `n0inv = -1/n mod 2^32`、`rr = 2^4096 mod n`
- **签名**：PKCS#1 v1.5 + SHA-256，签名的是 `SHA256(header[0:256] || aux_block)`；RSA 运算是确定性的，同 key 同输入必然字节相同
- **vbmeta 布局**：`header(256) + hash(32) + signature(256) + pad + descriptors + public_key(520) + pad`
- **厂商保留字节**：本机 chain / hash 描述符在固定字段后有 60 字节保留区，App 不假设该值，而是用「公钥总在描述符末尾」「名字后紧跟 salt」定位，换固件版本也能用
- **大镜像不整块读**：boot 100 MB、recovery 201 MB 只读写 vbmeta 那 4 KB；二进制通过 base64 过管道，避免被改写

---

## 安全提醒

- **首次更换 AVB key**（原厂 → 你的 key）时，重启后必然进入 recovery 并要求清 data。这是 KeyMint 与信任根绑定的代价，不是 App 的 bug。**同 key 重做不会再触发。**
- **清 data 会连手机里的 `keys/`、`signed/` 一起删掉**，所以私钥只留在手机里等于没有备份。③ 的私钥提醒、④ 的整包备份、⑤ 的倒计时框都在强调这一点。
- 刷写中断电会导致链不完整（red）；App 已做写前预检查、写后回读校验、失败即中止。
- 有 EDL/firehose 兜底能力再动手；`backup_*/` 就是回滚素材。
- 已装 `modules/vivo_ota_blocker.zip` 的建议保留，防止 OTA 把分区写回原厂。

---

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 某个按钮是灰的 | 前一步还没完成 | 按顺序做，完成一步会自动解锁下一步 |
| ②③④⑤ 突然全灰了 | 重跑了 ①（或更早的步骤） | 重新按顺序点下来 |
| 「没有 root」 | 临时 root 掉了 | 重新取得临时 root |
| ②「没有可用的补丁文件」 | 还没用 KernelSU 修补 raw | 回到「手动修补」 |
| ②「不比原始 raw 大」 | 补丁没打上 / 选错文件 | 重新修补，KMI 选 `android13-5.15` |
| ③「原签名校验失败」 | 分区内容被别的东西改过 | 先刷回原厂镜像再跑 |
| ④「大小不符」 | 签名产物与分区不匹配 | 重新执行 ③ |
| ④「回读不一致」 | 写入被拒或存储异常 | 重刷；检查 `blockdev --setro` |
| 刷入按钮一直是灰的 | 倒计时还没走完 | 等 10 秒 |
| 开机 red | 某个分区不是同一把 key | 全部重刷同一批 signed 镜像 |
| 卡 recovery 要清 data | 首次换 key | 清 data（同 key 重做不会再触发） |
| 清 data 后 keys 没了 | 手机内备份被一起删掉 | **这就是必须备份到手机之外的原因**；只能换新 key 重做 |
| 重启后没 root | KMI 选错，`kernelsu.ko` 不匹配 | 重新修补（android13-5.15）再走 ②③④ |

---

## 构建

```powershell
cd apk
.\build.ps1
```

需要 Android SDK build-tools 34 + platform android-34 + JDK。

## 文件

- `apk/AVB-Flash.apk` — 成品
- `apk/src/com/local/avbflash/` — 源码（`MainActivity` / `FlashEngine` / `WorkflowState` / `DeviceOps` / `Shell` / `Avb` / `AvbKey`）
- `apk/test/` — 离线回归测试（`FlashEngineTest`）与 PC 侧实机镜像对拍测试（`AvbTest` / `AppPathTest`）
- `apk/make_payload.ps1` — 旧的「PC 签名 + 手机刷入」流程（手动兜底）
