# Install the public SMV code-signing certificate into the trusted root and
# trusted publisher stores.  CurrentUser needs no elevation; -Machine needs an
# elevated PowerShell.
param(
    [switch]$Machine,
    [string]$CertFile = ''
)
$ErrorActionPreference = 'Stop'

if (-not $CertFile) {
    $CertFile = Join-Path $PSScriptRoot 'smv-codesign.cer'
}
if (-not (Test-Path -LiteralPath $CertFile)) {
    throw "Certificate file not found: $CertFile"
}

if ($Machine) {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing into LocalMachine stores requires an elevated PowerShell.'
    }
    & certutil.exe -addstore -f Root $CertFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'certutil failed to add the Root store.' }
    & certutil.exe -addstore -f TrustedPublisher $CertFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'certutil failed to add the TrustedPublisher store.' }
    Write-Output 'Installed into LocalMachine\Root and LocalMachine\TrustedPublisher.'
} else {
    & certutil.exe -user -addstore -f Root $CertFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'certutil failed to add the user Root store.' }
    & certutil.exe -user -addstore -f TrustedPublisher $CertFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'certutil failed to add the user TrustedPublisher store.' }
    Write-Output 'Installed into CurrentUser\Root and CurrentUser\TrustedPublisher.'
}

$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $CertFile
Write-Output ("Thumbprint: {0}" -f $cert.Thumbprint)
