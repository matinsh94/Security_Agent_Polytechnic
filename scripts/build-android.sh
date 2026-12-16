#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Checking Java and Gradle / Android SDK prerequisites..."
command -v java >/dev/null 2>&1 || { echo "Missing JDK 17+ (java)."; exit 1; }

GRADLE_BIN="${GRADLE_BIN:-}"
if [ -x "./android/gradlew" ]; then
  GRADLE_BIN="./gradlew"
elif command -v gradle >/dev/null 2>&1; then
  GRADLE_BIN="gradle"
else
  echo "Neither ./android/gradlew nor system gradle found. Install Gradle 8.9+ or run in CI."
  exit 1
fi

cd android
echo "[2/4] Running Android JUnit tests..."
"$GRADLE_BIN" testDebugUnitTest

echo "[3/4] Running Android Lint..."
"$GRADLE_BIN" lintDebug

echo "[4/4] Building Debug & Release APKs..."
"$GRADLE_BIN" assembleDebug assembleRelease
echo "APKs generated under android/app/build/outputs/apk/"
