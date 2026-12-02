# APK 签名与 CI 发布

CI 会产出两个包：

| 文件 | 签名方式 | 用途 |
|---|---|---|
| `AVB-Flash-debug.apk` | debug 密钥（CI 自动生成） | 调试、内部测试 |
| `AVB-Flash-release.apk` | 仓库 Secrets 提供的发布密钥 | 正式分发 |

如果没配置发布密钥，release 包会退化成 `AVB-Flash-release-testkey.apk`（用 CI 临时密钥签名），**不能用于长期更新**，仅供验证构建。

---

## 一、生成自己的发布密钥

```bash
keytool -genkeypair -v \
  -keystore release.keystore \
  -alias avbflash \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass '你的store密码' \
  -keypass '你的key密码' \
  -dname "CN=avbflash, OU=dev, O=local, L=CN, ST=CN, C=CN"
```

> ⚠ 这个 keystore 是 APK 的签名身份，**丢失后无法覆盖安装升级**（只能卸载重装）。请和 AVB 私钥一样备份到手机之外。

## 二、转成 Base64 供 CI 使用

Linux / macOS：

```bash
base64 -w0 release.keystore > release.keystore.b64     # macOS 用 base64 -i release.keystore -o release.keystore.b64
```

Windows PowerShell：

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.keystore")) | Set-Content -NoNewline release.keystore.b64
```

## 三、配置 GitHub Secrets

仓库 → **Settings → Secrets and variables → Actions → New repository secret**：

| Secret | 值 |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | 上一步 `release.keystore.b64` 的完整内容（一行） |
| `ANDROID_KEYSTORE_PASSWORD` | keystore 的 store 密码 |
| `ANDROID_KEY_ALIAS` | `avbflash`（你指定的 alias） |
| `ANDROID_KEY_PASSWORD` | key 密码（与 store 密码相同可填同一个） |

配好后，`release` 包就会用这把正式密钥签名。

---

## 四、CI 触发方式

| 事件 | 行为 |
|---|---|
| push 到 `main` / `master` | 构建 debug + release，上传 Artifacts |
| Pull Request | 同上，仅验证 |
| push 形如 `v1.0.0` 的 tag | 额外创建 GitHub Release，附上两个 APK |
| 手动 `workflow_dispatch` | 同上 |

发版：

```bash
git tag v1.0.0
git push origin v1.0.0
```

版本号规则：

- `versionCode` = git 提交数（`git rev-list --count HEAD`），保证递增
- `versionName` = tag 去掉 `v`；非 tag 构建为 `1.0.<run_number>`

---

## 五、本地构建

Windows PowerShell：

```powershell
cd apk
.\build.ps1
```

Linux / macOS / CI：

```bash
cd apk
ANDROID_SDK_ROOT=/path/to/android-sdk ./build.sh debug
ANDROID_SDK_ROOT=/path/to/android-sdk \
  KEYSTORE_FILE=../release.keystore KEYSTORE_PASSWORD=xxx \
  KEY_ALIAS=avbflash KEY_PASSWORD=xxx \
  ./build.sh release
```

两个脚本做的事情完全一致：`aapt2 link → javac → d8 → 合并 classes.dex → zipalign → apksigner`。
