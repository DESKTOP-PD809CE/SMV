@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem Build SMV with the MSVC x64 toolchain.  No third-party libraries are
rem linked; 7za.exe (LGPL) is embedded as a resource and smv_ghidra.dll is
rem a native wrapper around the bundled Ghidra distribution (JDK 21 needed).
rem Static CRT (/MT) makes bin\smv.exe self-contained against the VC runtime.

set "VSDIR="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
)

rem If already running inside a Developer Command Prompt, use the current environment.
where cl >nul 2>nul
if not errorlevel 1 goto :have_toolchain

if not defined VSDIR if defined VSINSTALLDIR set "VSDIR=%VSINSTALLDIR%"
if not defined VSDIR (
    echo [build] Visual Studio C toolchain was not found.
    echo [build] Install Visual Studio Build Tools 2022 or newer with the
    echo [build] "Desktop development with C++" workload, then run build.cmd again.
    exit /b 1
)

call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo [build] vcvars64.bat failed.
    exit /b 1
)

:have_toolchain
if not exist build mkdir build
if not exist bin mkdir bin

cl /nologo /TC /std:c11 /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /Fe:bin\smv.exe /Fo:build\smv.obj src\smv.c ^
   /link /MANIFEST:EMBED /MANIFESTUAC:"level='asInvoker' uiAccess='false'"
if errorlevel 1 (
    echo [build] compilation failed.
    exit /b 1
)
echo [build] OK: bin\smv.exe

cl /nologo /TC /std:c11 /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /c /Fo:build\smv_session.obj src\smv_session.c
if errorlevel 1 (
    echo [build] session core compilation failed.
    exit /b 1
)
cl /nologo /TP /std:c++17 /EHsc /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /c /Fo:build\smv_gui.obj src\smv_gui.cpp
if errorlevel 1 (
    echo [build] GUI compilation failed.
    exit /b 1
)
cl /nologo /TP /std:c++17 /EHsc /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /c /Fo:build\smv_pack.obj src\smv_pack.cpp
if errorlevel 1 (
    echo [build] packaging helper compilation failed.
    exit /b 1
)
cl /nologo /TP /std:c++17 /EHsc /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /c /Fo:build\smv_report.obj src\smv_report.cpp
if errorlevel 1 (
    echo [build] report helper compilation failed.
    exit /b 1
)
cl /nologo /TP /std:c++17 /EHsc /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /c /Fo:build\smv_baseline.obj src\smv_baseline.cpp
if errorlevel 1 (
    echo [build] baseline module compilation failed.
    exit /b 1
)
rc /nologo /fo build\smv_gui.res src\smv_gui.rc
if errorlevel 1 (
    echo [build] GUI resource compilation failed.
    exit /b 1
)
rc /nologo /fo build\smv_ghidra.res src\smv_ghidra.rc
if errorlevel 1 (
    echo [build] Ghidra resource compilation failed.
    exit /b 1
)
cl /nologo /TP /std:c++17 /EHsc /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /c /Fo:build\smv_ghidra.obj src\smv_ghidra.cpp
if errorlevel 1 (
    echo [build] Ghidra DLL compilation failed.
    exit /b 1
)
link /nologo /DLL /OUT:bin\smv_ghidra.dll /IMPLIB:build\smv_ghidra.lib ^
   build\smv_ghidra.obj build\smv_ghidra.res
if errorlevel 1 (
    echo [build] Ghidra DLL link failed.
    exit /b 1
)
echo [build] OK: bin\smv_ghidra.dll
rem A running bin\smv_gui.exe can lock the target and cause LNK1104 below.
rem Close the SMV GUI window, then run build.cmd again.
cl /nologo /Fe:bin\smv_gui.exe build\smv_gui.obj build\smv_pack.obj build\smv_report.obj ^
   build\smv_session.obj build\smv_baseline.obj build\smv_gui.res ^
   /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTUAC:"level='asInvoker' uiAccess='false'"
if errorlevel 1 (
    echo [build] GUI link failed. If the error is LNK1104 for bin\smv_gui.exe,
    echo [build] close the running SMV GUI and run build.cmd again.
    exit /b 1
)
echo [build] OK: bin\smv_gui.exe
if not exist "bin\ghidra_12.2_DEV\support\analyzeHeadless.bat" (
    echo [build] NOTE: bundled Ghidra was not found at bin\ghidra_12.2_DEV.
    echo [build]       Copy the complete Ghidra 12.2 distribution there for reverse decompile.
)
if exist "tools\sign-smv.ps1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "tools\sign-smv.ps1" >nul 2>nul
    if errorlevel 1 (
        echo [build] NOTE: local code signing was skipped; run tools\sign-smv.ps1 manually.
    ) else (
        echo [build] OK: signed with the local SMV code-signing certificate.
    )
)
exit /b 0
