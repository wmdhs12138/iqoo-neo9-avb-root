# iQOO Neo 9（PD2338）AVB 一键 Root

> 基于 Android Verified Boot 用户自定义信任根机制，适配 iQOO Neo9（PD2338）特定固件通过 `devinfo` 持久化并信任用户公钥的实现，提供在 **Bootloader 保持锁定**状态下全链自签名、校验与刷写工具（可在此基础上实现持久 Root；全程手机端完成，无需电脑、fastboot 或解锁 BL）。

![status](https://img.shields.io/badge/BL-locked-blue) ![state](https://img.shields.io/badge/verifiedboot-yellow-yellow) ![api](https://img.shields.io/badge/Android-14-green)

---

## 这是什么

一台 iQOO Neo 9（PD2338B / SM8550，OriginOS 14.1）上，我们验证了一条完整路径：

1. 用自己生成的 RSA-2048 密钥重签整条 AVB 链；
2. 把公钥写进 `devinfo`（ABL 的 `validate_vbmeta_public_key` 会接受它）；
3. 刷入后 `ro.boot.verifiedbootstate = yellow`，BL 仍是 `locked`；
4. 再把 KernelSU 打进 `init_boot` 并用同一把 key 重签，得到持久 root。

仓库里有两个东西：

- **`apk/`**：一键完成上述流程的 Android App（六步引导，纯手机端）
- **`docs/` `analysis/`**：原理与逆向分析（ABL 反汇编、devinfo 结构、AVB 链结构）

---

## 快速开始

### 1. 下载 APK

到 [Releases](../../releases) 下载 `AVB-Flash-release.apk` 并安装。

### 2. 手机端六步

| 步骤 | 做什么 |
|---|---|
| ① 备份当前分区 | 校验机型/版本/槽位，导出当前槽位 7 个分区 + 共用 `devinfo` 与 `init_boot_raw.img`，将 8 份当前分区备份的大小与 SHA-256 写入应用私有备份清单 |
| ② 验收修补后的 init_boot | 核对 ① 的 raw 摘要，**仅由 ②** 从共享/下载目录导入补丁并保存已校验的私有副本 |
| ③ 准备签名密钥 | 加载已有或显式生成 RSA-2048 密钥，验证密钥对、记录完整公钥指纹并提醒机外备份（不重导补丁、不读块分区、不生成签名镜像） |
| ④ 签名备份镜像并生成刷写包 | **严禁读取块分区**；核对 ① 的 8 份当前分区备份、② 的私有补丁与 ③ 的密钥后，基于校验副本生成 7 个签名镜像 + `devinfo.img` + 刷写清单，并导出全量回读校验的整包备份（① 备份原样保留） |
| ⑤ 刷入并验证 | 首次刷写先核验 ④ 完成记录与本次刷写清单匹配；10 秒确认后按「先 7 个槽位分区、最后 `devinfo`」写入并对照私有清单回读 SHA-256；中断续刷锁定 ①~④ 与 ⑥ |
| ⑥ 重启 | 全部 8 个分区写入并验证一致后开放，经用户确认再重启（首次换 key 会要求清 data） |

**严格顺序**：前一步没完成，下一步按钮是灰的。

详细说明见 **[apk/README.md](apk/README.md)**。

### 3. 唯一的手动步骤

用 KernelSU / KernelSU-Next 管理器修补 `work/init_boot_raw.img`：

- **KMI 必须选 `android13-5.15`**（本机内核 5.15.x，选错则重启后没有 root）
- 产物放到 `work/init_boot_patched.img`

---

## 原理（一句话版）

> 锁定状态下，ABL 不只看内嵌的 OEM 公钥，还会比对 `devinfo` 里 `0x94/0x98` 处的 **user key**；
> 而 vbmeta 的 chain 描述符**只登记公钥、不登记 hash**。
> 所以：devinfo 写入你的公钥 + 全链用同一把 key 重签 = `yellow` 启动，全程不用解锁。

完整推导（含 ABL 地址、devinfo 字段、unlock2 机制）见：

- [docs/self-signed-avb-flash-guide.md](docs/self-signed-avb-flash-guide.md) — 教程
- [analysis/devinfo-vs-bl-lock.md](analysis/devinfo-vs-bl-lock.md) — 逆向报告

---

## 验证

App 内的 AVB 实现是纯 Java 重写的（`apk/src/com/local/avbflash/Avb.java`），在 PC 上做过五重校验：

| 测试 | 结果 |
|---|---|
| 用原 key 重签 7 个已签名镜像 | 逐字节相同 |
| 用原 key + 已补丁 raw 重打包 init_boot | md5 `1ce093ee9ff30b93fe319f41b7ff43dc`，与实机一致 |
| 新 key 全链 → `avbroot avb verify` | `Successfully verified all vbmeta signatures and hashes` |
| blob-only 重签 vs 整镜像重签 | 逐字节相同 |
| footer+vbmeta+内容重建 init_boot | 与原文件逐字节相同 |

复现：

```bash
cd apk
javac -encoding UTF-8 -d testbuild src/com/local/avbflash/Avb.java src/com/local/avbflash/AvbKey.java test/AvbTest.java
java -cp testbuild AvbTest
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

需要 `build-tools;34.0.0` + `platforms;android-34` + JDK（17 推荐）。

---

## CI 与发布

GitHub Actions 会自动构建 **debug** 与 **release** 两个包，并在打 tag 时创建 Release：

```bash
git tag v1.0.0
git push origin v1.0.0
```

发布包签名需要在仓库 Secrets 里配置密钥，步骤见 **[apk/SIGNING.md](apk/SIGNING.md)**。

---

## 其他模块

- [modules/vivo_ota_blocker.zip](modules/vivo_ota_blocker.zip) — 阻断 vivo/iQOO 系统 OTA，防止更新把分区写回原厂
- [modules/oem_unlock_force.zip](modules/oem_unlock_force.zip) — 强制 `sys.oem_unlock_allowed=1`

---

## 免责声明

- 仅在自己拥有的设备上使用；刷机有变砖风险，请先做好 `backup_*/` 与私钥备份。
- 首次更换 AVB key 后重启必然要求清空 data，这是 KeyMint 与信任根绑定的机制，不是 bug。
- 不同固件版本的 ABL 偏移可能变化，换版本前请重新核对 `analysis/` 中的结论。
- 本项目与 vivo / iQOO 无关，不含任何厂商私有代码。
