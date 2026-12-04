# iQOO Neo 9（PD2338）AVB 一键 Root

> 基于 Android Verified Boot 用户自定义信任根机制，适配 iQOO Neo9（PD2338）Android 14 特定固件通过 `devinfo` 持久化并信任用户公钥的实现，内置官方原版 **[chenxiaolong/avbroot](https://github.com/chenxiaolong/avbroot)（v3.41.0 ARM64）** 负责全链 AVB 解包、重签与真机校验，提供在 **Bootloader 保持锁定**状态下纯手机端一键刷写与持久 Root 工具（无需电脑、fastboot 或解锁 BL）。

![status](https://img.shields.io/badge/BL-locked-blue) ![state](https://img.shields.io/badge/verifiedboot-yellow-yellow) ![api](https://img.shields.io/badge/Android-14-green) ![avbroot](https://img.shields.io/badge/avbroot-v3.41.0-orange)

---

## 这是什么

在一台 iQOO Neo 9（PD2338B / SM8550，OriginOS 14.1）上，我们验证了一条完整路径：

1. 用自己生成（或外部导入）的 RSA-2048 密钥，通过官方原版 `avbroot` 重签整条 AVB 链；
2. 把 520 字节 AVB 公钥及小端序长度写进 `devinfo`（ABL 的 `validate_vbmeta_public_key` 会接受它）；
3. 刷入后 `ro.boot.verifiedbootstate = yellow`，BL 仍是 `locked`；
4. 再把 KernelSU 打进 `init_boot` 并用同一把 key 重签，得到持久 root。

仓库里有两个东西：

- **`apk/`**：一键完成上述流程的 Android App（六步引导，内置原版 `libavbroot.so`，纯手机端运行）
- **`docs/` `analysis/`**：原理与逆向分析（ABL 反汇编、devinfo 结构、AVB 链结构）

---

## 快速开始

### 1. 下载 APK

到 [Releases](../../releases) 下载 `AVB-Flash-release.apk` 并安装（支持 `arm64-v8a`，已内置原版 `avbroot 3.41.0`）。

### 2. 手机端六步

| 步骤 | 做什么 |
|---|---|
| ① 备份当前分区 | 校验机型/版本/槽位与内置 `avbroot` 可执行性，导出当前槽位 7 个分区 + 共用 `devinfo`，并用 `avbroot avb unpack` 解包导出 `init_boot_raw.img`，将 8 份备份的大小与 SHA-256 写入应用私有备份清单 |
| ② 验收修补后的 init_boot | 核对 ① 的 raw 摘要，**仅由 ②** 从共享/下载目录导入补丁并保存已校验的私有副本 |
| ③ 准备签名密钥 | 可**复用已有 / 自动生成** RSA-2048 PKCS#8 密钥，或通过系统文件选择器**导入外部无密码私钥**（`.pem`/`.key`）；经 `avbroot key encode-avb` 编码校验、记录完整公钥指纹并提醒机外备份 |
| ④ 签名备份镜像并生成刷写包 | **严禁读取块分区**；核对 ① 备份、② 私有补丁与 ③ 密钥后，调用原版 `avbroot` 重签 7 个 AVB 镜像 + 写入小端序 `devinfo.img`，并运行 `avbroot avb verify` 离线整链校验通过后导出整包备份 |
| ⑤ 刷入并验证 | 首次刷写强校验 ④ 完成记录与私有清单匹配；10 秒确认后按「先 7 个槽位分区、最后 `devinfo`」写入并回读 SHA-256；全部写完后在 root 下运行 `avbroot avb verify-device` 实机块设备全链校验 |
| ⑥ 重启 | 全部 8 个分区写入、回读且 `avbroot avb verify-device` 通过后开放，经用户确认再重启（首次换 key 会要求清 data） |

**严格顺序**：前一步没完成，下一步按钮是灰的。

详细说明见 **[apk/README.md](apk/README.md)**。

### 3. 唯一的手动步骤

用 KernelSU / KernelSU-Next 管理器修补 `/sdcard/AVBRoot/work/init_boot_raw.img`：

- **KMI 必须选 `android13-5.15`**（本机内核 5.15.x，选错则重启后没有 root）
- 产物放到 `/sdcard/AVBRoot/work/init_boot_patched.img`（或留在 `Download/` 目录由 ② 自动识别）

---

## 原理（一句话版）

> 锁定状态下，ABL 不只看内嵌的 OEM 公钥，还会比对 `devinfo` 里 `0x94`（小端序 u32 长度）/ `0x98` 处的 **user key**；
> 而 vbmeta 的 chain 描述符**只登记公钥、不登记 hash**。
> 所以：devinfo 写入你的公钥 + 全链用同一把 key 重签 = `yellow` 启动，全程不用解锁。

完整推导（含 ABL 地址、devinfo 字段、unlock2 机制）见：

- [docs/self-signed-avb-flash-guide.md](docs/self-signed-avb-flash-guide.md) — 教程
- [analysis/devinfo-vs-bl-lock.md](analysis/devinfo-vs-bl-lock.md) — 逆向报告

---

## 验证

App 内的全部 AVB 解包、重打包、签名与递归校验均直接调用官方原版 `chenxiaolong/avbroot`（v3.41.0），并在 CI 中使用同版本官方 Linux x86_64 `avbroot` 运行 20 组端到端回归测试（涵盖槽位隔离、共享存储防篡改、私有副本刷写、原子日志故障注入、外部密钥导入、异钥/断链拦截、`devinfo` 小端序字节断言及 `sync`/`setro` 分阶段报错）：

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

## 构建

```powershell
cd apk
.\build.ps1              # Windows
```

```bash
cd apk
ANDROID_SDK_ROOT=/path/to/sdk ./build.sh debug     # Linux / macOS / CI
```

- 需要 `build-tools;34.0.0` + `platforms;android-34` + JDK 17。
- 构建脚本会自动下载并校验 SHA-256 后，将官方 `avbroot-3.41.0-aarch64-linux-android31` 打包为 `lib/arm64-v8a/libavbroot.so`。

---

## CI 与发布

GitHub Actions 会自动拉取官方 `avbroot 3.41.0` 跑完 20 组回归测试并构建 **debug** 与 **release** 两个包，在打 tag 时创建 Release 并清理旧版：

```bash
git tag v2.1.0
git push origin v2.1.0
```

发布包签名需要在仓库 Secrets 里配置密钥，步骤见 **[apk/SIGNING.md](apk/SIGNING.md)**。

---

## 其他模块

- [modules/vivo_ota_blocker.zip](modules/vivo_ota_blocker.zip) — 阻断 vivo/iQOO 系统 OTA，防止更新把分区写回原厂
- [modules/oem_unlock_force.zip](modules/oem_unlock_force.zip) — 强制 `sys.oem_unlock_allowed=1`

---

## 致谢与开源协议

- 内置的 AVB 工具核心来自 **[chenxiaolong/avbroot](https://github.com/chenxiaolong/avbroot)**（GPL-3.0-only）。

---

## 免责声明

- 仅在自己拥有的设备上使用；刷机有变砖风险，请先做好 `backup_*/` 与私钥机外备份。
- 首次更换 AVB key 后重启必然要求清空 data，这是 KeyMint 与信任根绑定的机制，不是 bug。
- 不同固件版本的 ABL 偏移可能变化，换版本前请重新核对 `analysis/` 中的结论。
- 本项目与 vivo / iQOO 无关，不含任何厂商私有代码。
