<#
.SYNOPSIS
    Grant the SeLockMemoryPrivilege ("Lock pages in memory") user right to
    the current Windows account (or a specified account).

.DESCRIPTION
    Windows 10/11 Home does not include secpol.msc or gpedit.msc.  This
    script uses the built-in secedit.exe to add the user right to the local
    security policy.  It must be run from an elevated PowerShell session.

    The new right does not enter an existing logon token.  Sign out of
    Windows and sign back in (or reboot) before launching SMV.

.PARAMETER AccountName
    Account to receive the right.  Defaults to the current Windows identity.
#>
[CmdletBinding()]
param(
    [string]$AccountName = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
)

$ErrorActionPreference = 'Stop'

function Test-Elevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Elevated)) {
    Write-Host "This script must be run from an elevated PowerShell." -ForegroundColor Yellow
    Write-Host "Right-click PowerShell -> Run as administrator, then run this script again."
    exit 1
}

try {
    $account = New-Object System.Security.Principal.NTAccount($AccountName)
    $sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
}
catch {
    Write-Host "[ERROR] Cannot resolve account '$AccountName': $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$leafName = $AccountName.Split('\')[-1]

function Test-RightContainsAccount {
    param(
        [string]$Value,
        [string]$Sid,
        [string]$LeafName,
        [string]$FullName
    )
    if ([string]::IsNullOrEmpty($Value)) {
        return $false
    }
    $patterns = @([regex]::Escape($Sid), [regex]::Escape($LeafName))
    if ($FullName -and $FullName -ne $LeafName) {
        $patterns += [regex]::Escape($FullName)
    }
    foreach ($pattern in $patterns) {
        if ($Value -match "(?i)(^|,)\*?$pattern(,|$)") {
            return $true
        }
    }
    return $false
}

Write-Host "Account: $AccountName"
Write-Host "SID:     $sid"

$tempInf = [System.IO.Path]::GetTempFileName()
$tempSdb = [System.IO.Path]::ChangeExtension($tempInf, '.sdb')
$verifyInf = [System.IO.Path]::GetTempFileName()
$configureExit = 0

try {
    Write-Host "[1/4] Exporting current local security policy..."
    & secedit.exe /export /cfg $tempInf | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "secedit /export failed (exit code $LASTEXITCODE)."
    }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($line in (Get-Content -LiteralPath $tempInf)) {
        $lines.Add([string]$line)
    }

    $section = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -eq '[Privilege Rights]') {
            $section = $i
            break
        }
    }
    if ($section -lt 0) {
        $lines.Add('')
        $lines.Add('[Privilege Rights]')
        $section = $lines.Count - 1
    }

    $rightLine = -1
    $current = ''
    for ($i = $section + 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -match '^\[.+\]$') {
            break
        }
        if ($lines[$i] -match '^\s*SeLockMemoryPrivilege\s*=\s*(.*)$') {
            $rightLine = $i
            $current = $matches[1].Trim()
            break
        }
    }

    if (Test-RightContainsAccount -Value $current -Sid $sid -LeafName $leafName -FullName $AccountName) {
        Write-Host "[2/4] The account already has SeLockMemoryPrivilege in the policy."
    }
    else {
        $value = if ($current.Length -gt 0) { "$current,*$sid" } else { "*$sid" }
        if ($rightLine -ge 0) {
            $lines[$rightLine] = "SeLockMemoryPrivilege = $value"
        }
        else {
            $lines.Insert($section + 1, "SeLockMemoryPrivilege = *$sid")
        }

        Set-Content -LiteralPath $tempInf -Value $lines -Encoding ASCII
        Write-Host "[2/4] Adding SeLockMemoryPrivilege for $sid..."
        Write-Host "[3/4] Importing and applying the updated user rights..."

        & secedit.exe /import /db $tempSdb /cfg $tempInf | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /import failed (exit code $LASTEXITCODE)."
        }
        & secedit.exe /configure /db $tempSdb /cfg $tempInf /areas USER_RIGHTS | Out-Null
        $configureExit = $LASTEXITCODE
        if ($configureExit -ne 0) {
            Write-Host "[WARN] secedit returned exit code $configureExit; verifying the requested right..." -ForegroundColor Yellow
        }
    }

    Write-Host "[4/4] Verifying the exported local policy..."
    & secedit.exe /export /cfg $verifyInf | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "secedit verification export failed (exit code $LASTEXITCODE)."
    }
    $verifyText = Get-Content -LiteralPath $verifyInf -Raw
    $verifyMatch = [regex]::Match($verifyText, '(?im)^\s*SeLockMemoryPrivilege\s*=\s*(.*)$')
    if (-not $verifyMatch.Success -or
        -not (Test-RightContainsAccount -Value $verifyMatch.Groups[1].Value -Sid $sid -LeafName $leafName -FullName $AccountName)) {
        throw "SeLockMemoryPrivilege for $AccountName ($sid) was not found in the exported policy."
    }

    Write-Host ""
    Write-Host "[SUCCESS] SeLockMemoryPrivilege is assigned to $AccountName." -ForegroundColor Green
    if ($configureExit -ne 0) {
        Write-Host "[NOTE] secedit reported an error for another entry while applying user rights." -ForegroundColor Yellow
        Write-Host "       The requested SeLockMemoryPrivilege entry was verified above."
        Write-Host "       Details: $env:SystemRoot\security\logs\scesrv.log"
    }
    Write-Host ""
    Write-Host "IMPORTANT: Sign out of Windows and sign back in (or reboot)."
    Write-Host "The current PowerShell session and any running SMV window will not see"
    Write-Host "the new privilege until a new logon token is created."
    Write-Host ""
    Write-Host "After signing back in, verify with:"
    Write-Host "  whoami /priv | findstr /i SeLockMemoryPrivilege"
    Write-Host "  bin\smv.exe --allow-unlocked --tpm=off -c `"info`""
}
catch {
    Write-Host "[ERROR] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "The policy may have been partially updated. Check the secedit log:"
    Write-Host "  $env:SystemRoot\security\logs\scesrv.log"
    Write-Host "Then verify SeLockMemoryPrivilege with whoami /priv after signing out and back in."
    exit 1
}
finally {
    if (Test-Path -LiteralPath $tempInf) {
        Remove-Item -LiteralPath $tempInf -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tempSdb) {
        Remove-Item -LiteralPath $tempSdb -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $verifyInf) {
        Remove-Item -LiteralPath $verifyInf -Force -ErrorAction SilentlyContinue
    }
}
