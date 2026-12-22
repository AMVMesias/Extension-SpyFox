# Sincroniza API_NVIDA desde .env hacia spyfox/local-secrets.js (ignorado por Git)
# Uso: powershell -ExecutionPolicy Bypass -File scripts/sync-env.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'
$outPath = Join-Path $root 'spyfox\local-secrets.js'

if (-not (Test-Path $envPath)) {
  Write-Error "No se encontro .env en $root. Crea .env a partir de .env.example."
  exit 1
}

$raw = Get-Content -Path $envPath -Raw
$key = ''
foreach ($line in ($raw -split "`r?`n")) {
  $trimmed = $line.Trim()
  if ($trimmed -match '^(?:API_NVIDA|NVIDIA_API_KEY)\s*=\s*["'']?([^"''\r\n]+)["'']?$') {
    $key = $Matches[1].Trim()
    break
  }
}

if (-not $key) {
  Write-Error 'No se encontro API_NVIDA ni NVIDIA_API_KEY en .env.'
  exit 1
}

$escaped = $key.Replace('\', '\\').Replace("'", "\'")
$js = @"
// Archivo autogenerado desde .env por scripts/sync-env.ps1.
// IGNORADO POR GIT — no subir nunca a repositorios publicos.
(function (global) {
  'use strict';
  global.SPYFOX_LOCAL_SECRETS = {
    nvidiaApiKey: '$escaped'
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
"@

Set-Content -Path $outPath -Value $js -Encoding UTF8
Write-Output 'OK: spyfox/local-secrets.js actualizado de forma segura (ignorado por Git).'
