# build_windows_installer.ps1
# Rebuilds the standalone PacketSense Windows Installer (Rust Tauri v2 + Python Sidecar + Trained ML Model)
# and copies PacketSense_1.2.0_x64-setup.exe to your Downloads folder.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "=== Step 1/4: Generating crisp PacketSense app icons & checking toolchain ===" -ForegroundColor Cyan
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Force -Path "desktop\src-tauri\icons","desktop\src-tauri\binaries","desktop\ui" | Out-Null

# Copy logo & shield emblem into splash UI
Copy-Item "$root\frontend\assets\packetsense-logo.png" "$root\desktop\ui\packetsense-logo.png" -Force
Copy-Item "$root\frontend\assets\packetsense-icon.png" "$root\desktop\ui\packetsense-icon.png" -Force

# Render a crisp 256x256 white rounded-square app icon badge so it pops on both dark & light Windows taskbars/desktops
$srcIcon = [System.Drawing.Image]::FromFile("$root\frontend\assets\packetsense-icon.png")
$badge = New-Object System.Drawing.Bitmap(256, 256, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($badge)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.Clear([System.Drawing.Color]::Transparent)

# Rounded white square background with subtle royal-navy border
$path = New-Object System.Drawing.Drawing2D.GraphicsPath
$r = 52; $w = 240; $h = 240; $x0 = 8; $y0 = 8
$path.AddArc($x0, $y0, $r, $r, 180, 90)
$path.AddArc($x0 + $w - $r, $y0, $r, $r, 270, 90)
$path.AddArc($x0 + $w - $r, $y0 + $h - $r, $r, $r, 0, 90)
$path.AddArc($x0, $y0 + $h - $r, $r, $r, 90, 90)
$path.CloseFigure()

$fillBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
$borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 210, 222, 238), 4)
$g.FillPath($fillBrush, $path)
$g.DrawPath($borderPen, $path)
$g.DrawImage($srcIcon, [System.Drawing.Rectangle]::new(28, 28, 200, 200))
$g.Dispose(); $fillBrush.Dispose(); $borderPen.Dispose(); $path.Dispose(); $srcIcon.Dispose()

$iconPng = "$root\desktop\src-tauri\icons\icon.png"
$badge.Save($iconPng, [System.Drawing.Imaging.ImageFormat]::Png)

# Build multi-size Windows .ico (256, 64, 48, 32, 16) for crisp Desktop, Start Menu, Taskbar & Titlebar rendering
$sizes = @(256, 64, 48, 32, 16)
$pngBlobs = @()
foreach ($sz in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $gb = [System.Drawing.Graphics]::FromImage($bmp)
    $gb.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $gb.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $gb.DrawImage($badge, 0, 0, $sz, $sz)
    $gb.Dispose()
    $msImg = New-Object System.IO.MemoryStream
    $bmp.Save($msImg, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngBlobs += ,($msImg.ToArray())
    $msImg.Dispose(); $bmp.Dispose()
}
$badge.Dispose()

$icoStream = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($icoStream)
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$sizes.Count)
$offset = 6 + (16 * $sizes.Count)
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $dim = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
    $blob = $pngBlobs[$i]
    $bw.Write($dim); $bw.Write($dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$blob.Length)
    $bw.Write([uint32]$offset)
    $offset += $blob.Length
}
foreach ($blob in $pngBlobs) { $bw.Write($blob) }
$bw.Flush()
[System.IO.File]::WriteAllBytes("$root\desktop\src-tauri\icons\icon.ico", $icoStream.ToArray())
$bw.Dispose(); $icoStream.Dispose()

$py = Join-Path $root ".venv\Scripts\python.exe"
$pyi = Join-Path $root ".venv\Scripts\pyinstaller.exe"
if (-not (Test-Path $pyi)) {
    uv pip install --python $py pyinstaller
}
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

$modelFile = Join-Path $root "backend\models\packetsense_ml_detector.joblib"
if (-not (Test-Path $modelFile)) {
    Write-Error "Trained ML model not found at $modelFile. Run scripts\train_ml_models.py first."
    exit 1
}

Write-Host "=== Step 2/4: Building standalone backend sidecar (with ML model + UI) ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "desktop\src-tauri\binaries" | Out-Null
& $pyi --noconfirm --onefile --name "packetsense-server-x86_64-pc-windows-msvc" `
    --distpath "desktop\src-tauri\binaries" `
    --workpath "build\pyinstaller" `
    --specpath "build\pyinstaller" `
    --add-data "$root\frontend;frontend" `
    --add-data "$root\config\config.yaml;config" `
    --add-data "$modelFile;backend\models" `
    --hidden-import "engineio.async_drivers.threading" `
    --hidden-import "socketio" `
    --hidden-import "flask_socketio" `
    --hidden-import "scapy.all" `
    --hidden-import "scapy.arch.windows" `
    --hidden-import "sqlalchemy.sql.default_comparator" `
    --hidden-import "joblib" `
    --hidden-import "sklearn.ensemble._hist_gradient_boosting.gradient_boosting" `
    --hidden-import "sklearn.ensemble._voting" `
    --collect-submodules "scapy.layers" `
    --collect-submodules "sklearn.ensemble" `
    --collect-submodules "sklearn.tree" `
    --collect-submodules "sklearn.utils" `
    backend\main.py

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== Step 3/4: Building Rust Tauri v2 Windows App & NSIS Installer ===" -ForegroundColor Cyan
Push-Location (Join-Path $root "desktop")
if (-not (Test-Path "node_modules")) {
    npm install --no-audit --no-fund
}
npx tauri build
$tauriRc = $LASTEXITCODE
Pop-Location
if ($tauriRc -ne 0) { exit $tauriRc }

Write-Host "=== Step 4/4: Copying updated installer to Downloads ===" -ForegroundColor Cyan
$installer = Join-Path $root "desktop\src-tauri\target\release\bundle\nsis\PacketSense_1.2.0_x64-setup.exe"
$dst = Join-Path $env:USERPROFILE "Downloads\PacketSense_1.2.0_x64-setup.exe"
Copy-Item -Path $installer -Destination $dst -Force

$mb = [Math]::Round((Get-Item $dst).Length / 1MB, 2)
Write-Host "`nDONE! Updated installer ready at: $dst ($mb MB)" -ForegroundColor Green
Start-Process explorer.exe -ArgumentList "/select,`"$dst`""
