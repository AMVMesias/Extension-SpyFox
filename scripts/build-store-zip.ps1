# Empaqueta spyfox/ en un .zip limpio listo para subir a Chrome Web Store / Edge Add-ons.
# Excluye local-secrets.js, archivos de prueba (test.html, preview.html) y cualquier .env.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'spyfox'
$dist = Join-Path $root 'dist'
$stage = Join-Path $dist 'stage'
$manifest = Get-Content (Join-Path $src 'manifest.json') -Raw | ConvertFrom-Json
$zipPath = Join-Path $dist ("spyfox-store-v$($manifest.version).zip")

$exclude = @('local-secrets.js', 'test.html', 'preview.html', '.DS_Store', 'Thumbs.db')

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

Get-ChildItem -Path $src -Recurse | ForEach-Object {
  $rel = $_.FullName.Substring($src.Length).TrimStart('\', '/')
  $name = $_.Name
  if ($exclude -contains $name) { return }
  $target = Join-Path $stage $rel
  if ($_.PSIsContainer) {
    New-Item -ItemType Directory -Path $target -Force | Out-Null
  } else {
    $parent = Split-Path -Parent $target
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    Copy-Item -Path $_.FullName -Destination $target -Force
  }
}

# Comprobación de seguridad: jamás permitir secretos dentro del paquete
$leaks = Get-ChildItem -Path $stage -Recurse -File | Select-String -Pattern 'nvapi-[A-Za-z0-9_-]{10,}|API_NVIDA'
if ($leaks) {
  Remove-Item $stage -Recurse -Force
  throw "ERROR DE SEGURIDAD: se detectó un secreto dentro del paquete de tienda."
}

Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force
Remove-Item $stage -Recurse -Force

# Sincroniza automáticamente el paquete con la landing web (Vercel)
$webDownloads = Join-Path $root 'docs\downloads'
if (-not (Test-Path $webDownloads)) { New-Item -ItemType Directory -Path $webDownloads -Force | Out-Null }
$webZipPath = Join-Path $webDownloads ("spyfox-store-v$($manifest.version).zip")
Copy-Item -Path $zipPath -Destination $webZipPath -Force

$sizeKB = [Math]::Round((Get-Item $zipPath).Length / 1KB, 1)
Write-Host "OK: paquete listo en $zipPath y sincronizado en $webZipPath ($sizeKB KB)"
