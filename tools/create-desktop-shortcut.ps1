# Create a desktop shortcut to the built SMV GUI.
# Run from any working directory:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\create-desktop-shortcut.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'bin\smv_gui.exe'
if (-not (Test-Path -LiteralPath $target)) {
    throw "SMV GUI not found: $target (run build.cmd first)"
}
$desktop = [Environment]::GetFolderPath('Desktop')
$linkPath = Join-Path $desktop 'SMV Memory Relay.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($linkPath)
$shortcut.TargetPath = $target
$shortcut.WorkingDirectory = Split-Path -Parent $target
$shortcut.Description = 'SMV memory relay (in-memory vault with explicit export/pack/report/decompile)'
$shortcut.Save()
Write-Output "Created: $linkPath"
