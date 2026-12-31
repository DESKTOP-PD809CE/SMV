# Sign SMV binaries with the locally installed self-signed code-signing cert.
# The private key stays in Cert:\CurrentUser\My; no password or PFX is used.
param(
    [string]$Subject = 'CN=SMV Local Code Signing',
    [string]$Thumbprint = ''
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$cert = $null
if ($Thumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $Thumbprint -and $_.HasPrivateKey } |
        Select-Object -First 1
}
if (-not $cert) {
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
}
if (-not $cert) {
    throw "Code-signing certificate '$Subject' was not found in Cert:\CurrentUser\My. Create one with New-SelfSignedCertificate (see README), then run tools\install-smv-cert.ps1."
}

$signtool = $null
$bin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
if (Test-Path -LiteralPath $bin) {
    $signtool = Get-ChildItem -LiteralPath $bin -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
        Sort-Object FullName -Descending |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $signtool) {
    throw 'signtool.exe (x64) was not found under the Windows 10/11 SDK.'
}

$binDir = Join-Path $root 'bin'
$files = @(
    (Join-Path $binDir 'smv.exe'),
    (Join-Path $binDir 'smv_gui.exe'),
    (Join-Path $binDir 'smv_ghidra.dll')
) | Where-Object { Test-Path -LiteralPath $_ }
if ($files.Count -eq 0) {
    throw 'No SMV binaries found in bin\; run build.cmd first.'
}

foreach ($file in $files) {
    $out = & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /d 'SMV local build' $file 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ("signtool failed for {0}`n{1}" -f $file, ($out -join "`n"))
    }
}
Write-Output ("Signed {0} file(s) with {1} ({2})" -f $files.Count, $cert.Subject, $cert.Thumbprint)
