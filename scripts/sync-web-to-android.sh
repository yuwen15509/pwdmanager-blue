#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$ROOT_DIR/web"
DST_DIR="$ROOT_DIR/android/app/src/main/assets/www"

rm -rf "$DST_DIR"
mkdir -p "$DST_DIR"
cp -r "$SRC_DIR"/. "$DST_DIR"/

echo "[OK] 已同步 web/ 到 android/app/src/main/assets/www/"
