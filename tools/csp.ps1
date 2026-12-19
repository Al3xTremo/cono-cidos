# Recalcula el hash SHA-256 del <script> inline de index.html y lo sincroniza en
# index.html y vercel.json. Ejecutar tras CUALQUIER cambio en el JavaScript:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools/csp.ps1
# Con -Check solo comprueba (lo usa el hook pre-commit).
param([switch]$Check)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$htmlPath = Join-Path $root 'index.html'
$vercelPath = Join-Path $root 'vercel.json'
$html = [IO.File]::ReadAllText($htmlPath)
$m = [regex]::Match($html, '<script>([\s\S]*?)</script>')
if (-not $m.Success) { Write-Error 'No se encontro el <script> inline en index.html'; exit 1 }
# El navegador normaliza los saltos de linea a LF antes de calcular el hash.
$js = $m.Groups[1].Value -replace "`r`n", "`n" -replace "`r", "`n"
$sha = [Security.Cryptography.SHA256]::Create()
$hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($js)))
$curHtml = [regex]::Match($html, "script-src 'sha256-([^']+)'").Groups[1].Value
$hasVercel = Test-Path $vercelPath
$vercel = if ($hasVercel) { [IO.File]::ReadAllText($vercelPath) } else { '' }
$curVercel = if ($hasVercel) { [regex]::Match($vercel, "script-src 'sha256-([^']+)'").Groups[1].Value } else { $hash }
if ($curHtml -eq $hash -and $curVercel -eq $hash) { Write-Output "CSP OK (sha256-$hash)"; exit 0 }
if ($Check) { [Console]::Error.WriteLine('Hash CSP desactualizado en index.html o vercel.json. Ejecuta: powershell -NoProfile -ExecutionPolicy Bypass -File tools/csp.ps1'); exit 1 }
$utf8NoBom = New-Object Text.UTF8Encoding $false
if ($curHtml -ne $hash) {
  $html = $html -replace "script-src 'sha256-[^']+'", "script-src 'sha256-$hash'"
  [IO.File]::WriteAllText($htmlPath, $html, $utf8NoBom)
}
if ($hasVercel -and $curVercel -ne $hash) {
  $vercel = $vercel -replace "script-src 'sha256-[^']+'", "script-src 'sha256-$hash'"
  [IO.File]::WriteAllText($vercelPath, $vercel, $utf8NoBom)
}
Write-Output "CSP actualizado en index.html y vercel.json: sha256-$hash"
