@echo off
setlocal EnableExtensions
cd /d "%~dp0\.."

if not exist "bin\smv.exe" (
    echo [test] bin\smv.exe not found; run build.cmd first.
    exit /b 1
)
if not exist "bin\smv_gui.exe" (
    echo [test] bin\smv_gui.exe not found; run build.cmd first.
    exit /b 1
)
if not exist "bin\smv_ghidra.dll" (
    echo [test] bin\smv_ghidra.dll not found; run build.cmd first.
    exit /b 1
)

set "OUT=%~dp0smoke.out.txt"
set "ERR=%~dp0smoke.err.txt"

echo [test] built-in self-test
"bin\smv.exe" selftest > "%OUT%" 2>&1
if errorlevel 1 goto fail
findstr /C:"0 failed" "%OUT%" >nul
if errorlevel 1 goto fail

echo [test] TPM diagnostic (a missing TPM is allowed)
"bin\smv.exe" tpmcheck > "%~dp0smoke.tpm.txt" 2>&1

echo [test] GUI session core self-tests (strict lock, no window)
"bin\smv_gui.exe" --selftest "samples\sample.bin"
if errorlevel 1 goto fail
"bin\smv_gui.exe" --selftest "README.md"
if errorlevel 1 goto fail

echo [test] scripted encrypted session
"bin\smv.exe" --allow-unlocked --tpm=off < "%~dp0commands.txt" > "%OUT%" 2> "%ERR%"
if errorlevel 1 goto fail
findstr /C:"hello memory vault" "%OUT%" >nul
if errorlevel 1 goto fail
findstr /C:"encrypted: YES" "%OUT%" >nul
if errorlevel 1 goto fail
findstr /C:"aGVsbG8gbWVtb3J5IHZhdWx0" "%OUT%" >nul
if errorlevel 1 goto fail
findstr /C:"vault destroyed" "%ERR%" >nul
if errorlevel 1 goto fail

echo [test] bad CLI input is rejected
"bin\smv.exe" --size 10XB > "%OUT%" 2> "%ERR%"
if not errorlevel 1 goto fail

echo [test] PASS
del "%OUT%" "%ERR%" "%~dp0smoke.tpm.txt" >nul 2>nul
exit /b 0

:fail
echo [test] FAIL
if exist "%ERR%" type "%ERR%"
exit /b 1
