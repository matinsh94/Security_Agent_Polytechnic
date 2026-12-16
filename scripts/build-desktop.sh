#!/usr/bin/env bash
set -euo pipefail

echo "[1/5] Checking prerequisites (python3, node, npm, cargo)..."
for cmd in python3 node npm cargo; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Missing required tool: $cmd"; exit 1; }
done

echo "[2/5] Installing Python backend dependencies & building PyInstaller sidecar..."
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements.txt
(cd backend && pytest && pyinstaller --clean --noconfirm cti_backend.spec)
mkdir -p src-tauri/binaries
cp backend/dist/cti-backend src-tauri/binaries/cti-backend-x86_64-unknown-linux-gnu
chmod +x src-tauri/binaries/cti-backend-x86_64-unknown-linux-gnu

echo "[3/5] Installing Node dependencies & building React 19 frontend..."
npm ci
npm run build:client

echo "[4/5] Building Tauri 2 Linux packages (.deb & .AppImage)..."
npx tauri build --bundles deb,appimage

echo "[5/5] Build artifacts generated under src-tauri/target/release/bundle/"
