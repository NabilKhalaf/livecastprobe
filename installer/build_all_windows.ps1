$ErrorActionPreference = "Stop"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Compilation LiveCastProbe + FFmpeg + Setup.exe          " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

Write-Host "[1/5] Verification de Python et installation de PyInstaller..." -ForegroundColor Yellow
python -m pip install --upgrade pip pyinstaller

$FfmpegDest = Join-Path $RootDir "bin\ffmpeg.exe"
if (-Not (Test-Path $FfmpegDest)) {
    Write-Host "[2/5] Telechargement de FFmpeg Windows 64-bit..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "bin") | Out-Null
    $ZipPath = Join-Path $RootDir "ffmpeg_temp.zip"
    $ExtractPath = Join-Path $RootDir "ffmpeg_temp"

    Invoke-WebRequest -Uri "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip" -OutFile $ZipPath
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractPath -Force
    $FoundExe = Get-ChildItem -Path $ExtractPath -Filter "ffmpeg.exe" -Recurse | Select-Object -First 1
    if (-Not $FoundExe) {
        throw "Impossible de trouver ffmpeg.exe dans l'archive telechargee."
    }
    Copy-Item $FoundExe.FullName -Destination $FfmpegDest -Force
    Remove-Item $ZipPath -Force
    Remove-Item $ExtractPath -Recurse -Force
    Write-Host "      FFmpeg pret dans bin\ffmpeg.exe" -ForegroundColor Green
} else {
    Write-Host "[2/5] bin\ffmpeg.exe deja present." -ForegroundColor Green
}

Write-Host "[3/5] Compilation de l'application Windows (PyInstaller --onedir --noupx)..." -ForegroundColor Yellow
if (Test-Path "build") { Remove-Item "build" -Recurse -Force }
if (Test-Path "dist")  { Remove-Item "dist" -Recurse -Force }

pyinstaller --noconfirm --onedir --windowed --noupx `
    --name "LiveCastProbe" `
    --version-file "version_info.txt" `
    "src\stream_checker.py"

$DistBin = Join-Path $RootDir "dist\LiveCastProbe\bin"
New-Item -ItemType Directory -Force -Path $DistBin | Out-Null
Copy-Item $FfmpegDest -Destination (Join-Path $DistBin "ffmpeg.exe") -Force

Write-Host "[4/5] Creation de la version Portable ZIP..." -ForegroundColor Yellow
$ReleaseDir = Join-Path $RootDir "release_output"
New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null
$PortableZip = Join-Path $ReleaseDir "LiveCastProbe-Portable-v1.3.1.zip"
if (Test-Path $PortableZip) { Remove-Item $PortableZip -Force }
Compress-Archive -Path "dist\LiveCastProbe\*" -DestinationPath $PortableZip

Write-Host "[5/5] Generation de l'installateur Windows Setup.exe (Inno Setup)..." -ForegroundColor Yellow
$IsccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$IsccExe = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-Not $IsccExe) {
    $CmdIscc = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($CmdIscc) { $IsccExe = $CmdIscc.Source }
}

if ($IsccExe) {
    & $IsccExe "installer\setup.iss"
    Write-Host "SUCCES COMPLET ! Fichiers generes dans release_output\ :" -ForegroundColor Green
    Get-ChildItem $ReleaseDir | Format-Table Name, Length
} else {
    Write-Host "ATTENTION : Inno Setup 6 n'est pas installe sur ce PC." -ForegroundColor DarkYellow
    Write-Host "La version Portable ZIP est prete dans release_output\." -ForegroundColor Green
}
