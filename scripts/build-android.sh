#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Checking Java and Android Gradle Wrapper..."
command -v java >/dev/null 2>&1 || { echo "Missing JDK 17+ (java)."; exit 1; }

if [ ! -f "./android/gradlew" ] || [ ! -f "./android/gradle/wrapper/gradle-wrapper.jar" ]; then
  echo "Missing Gradle Wrapper files under android/. Expected android/gradlew and android/gradle/wrapper/gradle-wrapper.jar."
  exit 1
fi

chmod +x ./android/gradlew
cd android

echo "[2/4] Running Android JUnit tests (./gradlew testDebugUnitTest)..."
./gradlew testDebugUnitTest --no-daemon

echo "[3/4] Running Android Lint (./gradlew lintDebug)..."
./gradlew lintDebug --no-daemon

echo "[4/4] Building Debug & Release APKs (./gradlew assembleDebug assembleRelease)..."
./gradlew assembleDebug assembleRelease --no-daemon
echo "APKs generated under android/app/build/outputs/apk/"
