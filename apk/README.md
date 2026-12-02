# AVB 一键 Root（PD2338）· 全手机端

生成密钥 → 备份原厂 → 全链签名 → 刷入校验 → 重启，**全部在手机上完成**，不需要电脑、不需要 fastboot、不需要解锁 BL。

- APK：`apk/AVB-Flash.apk`（约 56 KB，包名 `com.local.avbflash`）
- 工作目录：`/sdcard/AVBRoot/`
- 不需要任何存储权限：所有文件/分区读写都通过 `su` 执行

---

## 六个步骤（严格顺序，前一步没做完点不了下一步）

| 按钮 | 作用 | 何时可点 |
|---|---|---|
| **① 备份原厂镜像** | 先弹 10 秒说明框 → 备份 devinfo + 7 个链式分区，并导出待修补的 init_boot_raw | 始终可点 |
| **② 检查修补后的 init_boot** | 校验你放进来的补丁文件（大小/内容/镜像头） | ① 完成后 |
| **③ 生成签名文件（记得备份私钥）** | 生成密钥 + 全链重签，完成后弹框**重点提醒备份私钥** | ② 完成后 |
| **④ 全签名备份镜像** | 把 `keys/` + `signed/` + 修补镜像整体备份成一份 | ③ 完成后 |
| **⑤ 刷入（危险）** | 10 秒倒计时 + 危险性确认 → 逐个写入并回读校验 | ④ 完成后 |
| **⑥ 重启** | 确认后重启 | ⑤ 完成后 |

完成的步骤按钮文字后面会带 `✔`；未解锁的步骤按钮是灰的、点不动。

### 状态是怎么判定的

不是只记「点过一次」，而是**实时核对设备/构建版本/槽位与私有目录内的校验清单**；所有流程状态、签名清单、私有刷写副本与刷写进度日志都保存在**应用私有目录**（不信任 `/sdcard/AVBRoot/` 中的状态文件）：

| 步骤 | 完成条件 |
|---|---|
| ① | 实时机型（`PD2338`）、构建版本、槽位（`_a`/`_b`）与 ① 记录一致，且 `work/init_boot_raw.img` SHA-256 一致 |
| ② | 私有副本 `init_boot_patched.img` 存在，且 SHA-256 与校验通过时一致 |
| ③ | 私有 `signed_manifest.txt` 完整、槽位/设备与当前一致，且私有暂存的 8 个镜像齐全 |
| ④ | 签名备份目录存在，且私钥推导公钥与私有清单及 8 个镜像内嵌公钥一致 |
| ⑤ | 刷写进度日志确认 8 个分区全部写入并回读 SHA-256 与私有清单一致（中断或失败时强制禁用 ⑥ 重启） |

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

> 流程状态（`s1_ok`…`s5_ok`）、私有签名清单（`signed_manifest.txt`）、私有刷写副本（`staged_signed/`）与刷写进度日志（`flash_journal.txt`）均保存在应用私有目录，不受共享存储篡改影响。

---

## ① 备份原厂镜像（devinfo + 7 个链式分区）

点「① 备份原厂镜像」后，**先弹一个 10 秒倒计时说明框**，讲清楚这一步做什么、以及后面要怎么做；倒计时结束前「开始备份」按钮是灰的。

框里写的是：

```
点「开始备份」后，App 会做这些事：

1) 检查环境
   确认 root 权限、当前槽位（_a/_b）、分区是否齐全。

2) 备份 devinfo 分区
   devinfo 里存着解锁状态和 AVB 自定义公钥，
   是回滚的关键，最先单独备份。

3) 备份 7 个链式分区
   vbmeta、vbmeta_system、boot、init_boot、
   vendor_boot、dtbo、recovery
   逐个原样导出，并记录 MD5 校验值。

4) 导出待修补镜像
   从 init_boot 去掉 AVB 校验尾，得到
   /sdcard/AVBRoot/work/init_boot_raw.img

保存位置：
   /sdcard/AVBRoot/backup_<时间>/

————————————————
备份完成后，想拿到 Root 你要做：

· 前提：手机已有临时 root（没有会报错并停下）
· 安装 KernelSU 或 KernelSU-Next 管理器
· 点「安装」→「选择文件」
    选中 /sdcard/AVBRoot/work/init_boot_raw.img
· 【重要】如果要求选择 KMI / 内核版本
    必须选：android13-5.15
    （本机内核 5.15.x，选错则重启后没有 root）
· 生成补丁后，放到指定位置：
     /sdcard/AVBRoot/work/init_boot_patched.img
· 回到本 App 点「② 检查修补后的 init_boot」

————————————————
提醒：
· 全程不需要解锁 Bootloader，也不需要 fastboot，
  BL 保持锁定，走「写自定义 AVB 公钥进 devinfo」路线。
· 备份目录要复制到手机之外（清 data 会删掉手机内文件）。

                      [ 还需 7 秒… ]  [ 取消 ]
```

执行结果：`backup_<时间>/` 下 8 个镜像 + `manifest.txt`，并导出 `work/init_boot_raw.img`。

---

## 手动修补（唯一需要人操作的一步）

1. 打开 **KernelSU 管理器**
2. 点「安装 / Install」→「选择文件 / Select file」
3. 选 `/sdcard/AVBRoot/work/init_boot_raw.img`
4. **如果弹窗让你选择 KMI / 内核版本，必须选 `android13-5.15`**
   - 本机内核 `5.15.137-gc870e76526d2-dirty`（Android 13 GKI）
   - 选错（android12-5.10 / android14-6.1）会打进不匹配的 `kernelsu.ko`，重启后**没有 root**
   - App 的「① 备份」日志里会打印 `uname -r` 并提示该选哪个
5. 生成补丁后，**放到指定位置**：
   ```
   /sdcard/AVBRoot/work/init_boot_patched.img
   ```
   - 改名移动过去最稳妥
   - 不改名也行：「② 检查」会从「下载」里挑**比 `init_boot_raw.img` 更新**的 `*patched*.img`，自动复制到该位置
   - 比 raw 旧的补丁会被跳过（避免用到上次的旧文件）

---

## ② 检查修补后的 init_boot

点「② 检查修补后的 init_boot」，逐项校验：

| 检查项 | 不通过时的提示 |
|---|---|
| 能否找到 `init_boot_raw.img` | 先执行「① 备份」 |
| 补丁文件存在（指定位置或「下载」） | 列出应放的位置 |
| 大小 ≥ 1 MB | 文件太小，不像是 init_boot 补丁 |
| 比原始 raw 更大 | 补丁不比 raw 大，说明很可能没打上补丁 |
| 内容与 raw 不同（MD5） | 补丁与原始 raw 完全相同，说明没有打补丁 |
| 前 8 字节是 `ANDROID!` | 不是 Android boot 镜像 |

全部通过才会提示可以进行「③ 生成签名文件」。

---

## ③ 生成签名文件

点「③ 生成签名文件」，自动完成：

1. 如果没有密钥就生成一把 RSA-2048，存到 `keys/`；已有则加载
2. **全链重签**：
   - `vbmeta` / `vbmeta_system`：替换公钥 + 重算头部哈希 + 重新签名
   - `boot` / `vendor_boot` / `dtbo` / `recovery`：内容不变，只替换公钥并重签（只读写 vbmeta 那 1 个块）
   - `init_boot`：把修补后的 raw 按 4K 对齐写回，重算 hash 描述符，再重新签名
   - `devinfo`：`is_unlocked=0`、`is_unlock_critical=0`，并把 520 字节公钥写进 `0x98`
3. 输出到 `signed/`，逐个自校验（签名 + 内容 hash）

完成后弹出提醒框（**重点是私钥**）：

```
⚠ 私钥已生成 · 必须先备份它

这是整套方案的信任根，务必现在就备份：

   /sdcard/AVBRoot/keys/avb_private.pem
   指纹 xxxxxxxxxxxx

备份到手机之外：
   · 电脑 / 移动硬盘 / U 盘
   · 网盘（iCloud、OneDrive、百度网盘…）
   · 或另一台手机

为什么不能只留在手机里：
   刷入后重启会要求清空 data，
   手机内的 keys 目录会被一起删除。

私钥丢失的后果：
   · 以后无法再用同一把 key 签名任何镜像
   · 无法做同 key 的增量刷写或回滚
   · 只能换新 key，而换 key 又要再清一次 data

下一步「④ 全签名备份镜像」会把
keys + signed 打成一份备份，便于整体复制。
```

---

## ④ 全签名备份镜像

点「④ 全签名备份镜像」，自动完成：

1. 检查 `signed/` 里 8 个镜像齐全，统计总大小
2. 检查剩余空间（不够会直接中止）
3. 复制到新目录 `signed_backup_<时间>/`：
   - `keys/`（私钥 + 公钥 + 指纹）
   - 8 个已签名镜像 + `manifest.txt`
   - `init_boot_patched.img`（修补后的 init_boot）
   - `README.txt`（这份备份是什么、怎么用）
4. **逐个 MD5 校验**复制结果与源文件一致

完成后弹出提醒：

```
④ 全签名备份已生成 · 请复制到手机之外

备份目录：
   /sdcard/AVBRoot/signed_backup_20261203_001234

里面包含：
   keys/                  私钥（指纹 xxxxxxxxxxxx）
   *.img                  8 个已签名镜像
   manifest.txt           各镜像 MD5
   init_boot_patched.img  修补后的 init_boot
   README.txt             说明

⚠ 现在就把这个目录复制到手机之外：
   · 电脑 / 移动硬盘 / U 盘
   · 网盘（iCloud、OneDrive、百度网盘…）
   · 或另一台手机

为什么必须复制出去：
   刷入后重启会要求清空 data，
   手机内这部分内容会被一起删除。
   私钥丢了就无法再用同一把 key 签名镜像。

确认复制完成后，再进行「⑤ 刷入」。
```

这份备份的用途：

- 以后用同一把 key 重新刷入，不用重新签名
- 系统改动后刷回这套镜像即可恢复 `yellow`
- 私钥在里面，换机/重装也能继续用同一信任根

---

## ⑤ 刷入（危险）

点「⑤ 刷入（危险）」，先做预检查（8 个镜像齐全、大小与分区一致；若还没做 ④ 会给出警告），然后弹出**强制倒计时框**，「开始刷入」按钮前 10 秒是灰的：

```
⑤ 刷入 · 危险性确认

接下来会真正写入 8 个分区，请先读完：

⚠ 刷入并重启后，本机将使用一把新的 AVB 签名密钥。
  数据加密密钥与旧信任根绑定，首发换 key 会导致
  开机进入 recovery，必须清空 data 才能进入系统。

⚠ 清 data 会删除手机内部存储，包括
   /sdcard/AVBRoot/keys
   /sdcard/AVBRoot/signed

也就是说：私钥只留在手机里 = 没有备份。

请现在就确认已复制到手机之外：
   · 电脑 / 移动硬盘 / U 盘
   · 网盘（iCloud、OneDrive、百度网盘…）
   · 或另一台手机

私钥丢失的后果：
   · 以后无法再用同一把 key 签名任何镜像
   · 无法做同 key 的增量刷写或回滚
   · 只能换新 key，而换 key 又要再清一次 data

过程中不要断电；任一分区回读校验失败会立即中止。
倒计时结束后按钮才会变为可点。

              [ 还需 7 秒… ]  [ 取消 ]
```

确认后按**先 7 个槽位分区、最后共用 `devinfo`** 的顺序逐个 `setrw → dd → sync → setro`（直接从应用私有目录中已通过 SHA-256 与公钥签名核验的副本写入）。每写完一个**回读整个分区算 SHA-256**，与不可变的私有 `signed_manifest.txt` 比对；首次实际写入后以 POSIX 原子替换实时落盘每分区进度，后台任务跨 Activity 重建保持全局唯一互斥。遇到停止或失败会明确列出已验证/未写入分区，并**同时锁定 ①~④ 与 ⑥ 重启**以保护恢复清单与私有副本，直到重新执行 ⑤ 补齐并确认全部 8 个分区一致。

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
