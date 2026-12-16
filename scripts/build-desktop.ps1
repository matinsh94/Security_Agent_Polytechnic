$ErrorActionPreference = "Stop"

Write-Host "[1/5] Checking prerequisites (python, node, npm, cargo)..."
foreach ($cmd in @("python", "node", "npm", "cargo")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "Missing required tool: $cmd"
    }
}

Write-Host "[2/5] Installing Python backend dependencies & building PyInstaller sidecar..."
python -m venv backend\.venv
& backend\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r backend\requirements.txt
Push-Location backend
pytest
pyinstaller --clean --noconfirm cti_backend.spec
Pop-Location
New-Item -ItemType Directory -Force -Path src-tauri\binaries | Out-Null
Copy-Item backend\dist\cti-backend.exe src-tauri\binaries\cti-backend-x86_64-pc-windows-msvc.exe -Force

Write-Host "[3/5] Installing Node dependencies & building React 19 frontend..."
npm ci
npm run build:client

Write-Host "[4/5] Building Tauri 2 Windows installers (.exe NSIS & .msi)..."
npx tauri build --bundles nsis,msi

Write-Host "[5/5] Build artifacts generated under src-tauri\target\release\bundle\"
