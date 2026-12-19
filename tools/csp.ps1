# Recalcula el hash SHA-256 del <script> inline de index.html y lo escribe en la
# Content-Security-Policy. Ejecutar tras CUALQUIER cambio en el JavaScript:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools/csp.ps1
# Con -Check solo comprueba (lo usa el hook pre-commit).
param([switch]$Check)
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '..\index.html'
$html = [IO.File]::ReadAllText($path)
$m = [regex]::Match($html, '<script>([\s\S]*?)</script>')
if (-not $m.Success) { Write-Error 'No se encontro el <script> inline en index.html'; exit 1 }
# El navegador normaliza los saltos de linea a LF antes de calcular el hash.
$js = $m.Groups[1].Value -replace "`r`n", "`n" -replace "`r", "`n"
$sha = [Security.Cryptography.SHA256]::Create()
$hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($js)))
$cur = [regex]::Match($html, "script-src 'sha256-([^']+)'").Groups[1].Value
if ($cur -eq $hash) { Write-Output "CSP OK (sha256-$hash)"; exit 0 }
if ($Check) { [Console]::Error.WriteLine('Hash CSP desactualizado. Ejecuta: powershell -NoProfile -ExecutionPolicy Bypass -File tools/csp.ps1'); exit 1 }
$html = $html -replace "script-src 'sha256-[^']+'", "script-src 'sha256-$hash'"
[IO.File]::WriteAllText($path, $html, (New-Object Text.UTF8Encoding $false))
Write-Output "CSP actualizado: sha256-$hash"
