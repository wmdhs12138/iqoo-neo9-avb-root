#!/usr/bin/env bash
#
# 跨平台构建脚本（Linux / macOS / CI）
#   ./build.sh debug            生成 AVB-Flash-debug.apk
#   ./build.sh release          生成 AVB-Flash-release.apk（需提供签名密钥）
#
# 环境变量：
#   ANDROID_SDK_ROOT / ANDROID_HOME   Android SDK 路径（必须）
#   BUILD_TOOLS_VERSION               默认 34.0.0
#   VERSION_CODE / VERSION_NAME       版本号，默认 1 / 1.0
#   KEYSTORE_FILE / KEYSTORE_PASSWORD / KEY_ALIAS / KEY_PASSWORD
#                                     签名密钥（release 模式使用）
#
set -euo pipefail

MODE="${1:-debug}"
case "$MODE" in
  debug|release) ;;
  *) echo "用法: $0 [debug|release]" >&2; exit 1 ;;
esac

SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [ -z "$SDK" ]; then
  echo "错误：请设置 ANDROID_SDK_ROOT 或 ANDROID_HOME" >&2
  exit 1
fi

BT_VERSION="${BUILD_TOOLS_VERSION:-34.0.0}"
BT="$SDK/build-tools/$BT_VERSION"
PLATFORM_JAR="$SDK/platforms/android-34/android.jar"

[ -x "$BT/aapt2" ] || { echo "错误：缺少 $BT/aapt2" >&2; exit 1; }
[ -f "$PLATFORM_JAR" ] || { echo "错误：缺少 $PLATFORM_JAR" >&2; exit 1; }

VERSION_CODE="${VERSION_CODE:-1}"
VERSION_NAME="${VERSION_NAME:-1.0}"

cd "$(dirname "$0")"
ROOT="$(pwd)"
OUT="$ROOT/build/$MODE"
rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex"

echo "== 1/6 aapt2 link (versionCode=$VERSION_CODE versionName=$VERSION_NAME) =="
"$BT/aapt2" link \
  -o "$OUT/base.apk" \
  --manifest "$ROOT/AndroidManifest.xml" \
  -I "$PLATFORM_JAR" \
  --min-sdk-version 26 \
  --target-sdk-version 34 \
  --version-code "$VERSION_CODE" \
  --version-name "$VERSION_NAME"

echo "== 2/6 javac =="
find src -name '*.java' -print0 | xargs -0 javac \
  -source 8 -target 8 \
  -bootclasspath "$PLATFORM_JAR" \
  -encoding UTF-8 \
  -d "$OUT/classes"

echo "== 3/6 d8 =="
find "$OUT/classes" -name '*.class' -print0 | xargs -0 "$BT/d8" \
  --lib "$PLATFORM_JAR" \
  --min-api 26 \
  --output "$OUT/dex"

echo "== 4/6 合并 classes.dex =="
cp "$OUT/base.apk" "$OUT/merged.apk"
( cd "$OUT/dex" && zip -q -0 "$OUT/merged.apk" classes.dex )

echo "== 5/6 zipalign =="
"$BT/zipalign" -f 4 "$OUT/merged.apk" "$OUT/aligned.apk"

echo "== 6/6 签名 =="
SUFFIX=""
if [ "$MODE" = "release" ] && [ -n "${KEYSTORE_FILE:-}" ]; then
  KS="$KEYSTORE_FILE"
  KS_PASS="${KEYSTORE_PASSWORD:-}"
  ALIAS="${KEY_ALIAS:-}"
  KEY_PASS="${KEY_PASSWORD:-$KS_PASS}"
  if [ -z "$KS_PASS" ] || [ -z "$ALIAS" ]; then
    echo "错误：release 需要 KEYSTORE_PASSWORD 与 KEY_ALIAS" >&2
    exit 1
  fi
  echo "   使用发布密钥：$KS（alias=$ALIAS）"
else
  KS="$ROOT/ci-debug.keystore"
  KS_PASS="android"
  ALIAS="avbflash"
  KEY_PASS="android"
  if [ "$MODE" = "release" ]; then
    SUFFIX="-testkey"
    echo "⚠ 未提供 KEYSTORE_FILE，release 包将用 CI 临时密钥签名（不可用于长期更新）" >&2
  fi
  if [ ! -f "$KS" ]; then
    echo "   生成 CI 临时密钥：$KS"
    keytool -genkeypair -keystore "$KS" -alias "$ALIAS" \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -storepass "$KS_PASS" -keypass "$KEY_PASS" -dname "CN=avbflash" >/dev/null 2>&1
  fi
fi

TARGET="$ROOT/AVB-Flash-$MODE$SUFFIX.apk"
rm -f "$TARGET"
"$BT/apksigner" sign \
  --ks "$KS" \
  --ks-key-alias "$ALIAS" \
  --ks-pass "pass:$KS_PASS" \
  --key-pass "pass:$KEY_PASS" \
  --out "$TARGET" \
  "$OUT/aligned.apk"

"$BT/apksigner" verify --print-certs "$TARGET" | head -4

echo
echo "产物: $TARGET"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$TARGET"
else
  shasum -a 256 "$TARGET"
fi
