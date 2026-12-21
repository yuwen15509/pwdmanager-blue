#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_DIR="$ROOT_DIR/android"
MODE="${1:-debug}" # debug 或 release

echo "==> 1. 同步 Web 核心文件到 Android 资产目录..."
bash "$ROOT_DIR/scripts/sync-web-to-android.sh"

echo "==> 2. 检查 Java / Android SDK / Gradle 环境..."
if ! command -v java >/dev/null 2>&1; then
  echo "[错误] 未检测到 Java (JDK 17)。请先在 Ubuntu 安装："
  echo "  sudo apt update && sudo apt install -y openjdk-17-jdk"
  exit 1
fi

SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
if [ ! -d "$SDK_DIR" ]; then
  echo "[错误] 未检测到 Android SDK 目录 ($SDK_DIR)。"
  echo "你可以选择以下两种方式之一获取 APK："
  echo "  方式 1（零配置推荐）：推送到自己的 GitHub 私有仓库，运行 .github/workflows/build-android-apk.yml 自动打包并下载 APK"
  echo "  方式 2（本机打包）：安装 Android Command-line Tools 到 ~/Android/Sdk 后重跑本脚本"
  exit 1
fi

printf "sdk.dir=%s\n" "$SDK_DIR" > "$ANDROID_DIR/local.properties"

GRADLE_CMD=""
if [ -x "$ANDROID_DIR/gradlew" ]; then
  GRADLE_CMD="$ANDROID_DIR/gradlew"
elif command -v gradle >/dev/null 2>&1; then
  GRADLE_CMD="gradle"
else
  echo "[错误] 未找到 gradle。请安装 gradle（sudo apt install -y gradle）或在项目内生成 gradlew。"
  exit 1
fi

echo "==> 3. 开始编译 Android APK ($MODE)..."
cd "$ANDROID_DIR"
if [ "$MODE" = "release" ]; then
  "$GRADLE_CMD" assembleRelease
  echo "[完成] Release APK 位置：$ANDROID_DIR/app/build/outputs/apk/release/"
else
  "$GRADLE_CMD" assembleDebug
  echo "[完成] Debug APK 位置：$ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk"
fi
