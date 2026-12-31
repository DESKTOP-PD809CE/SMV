@echo off
setlocal
cd /d "%~dp0\.."

rem Demo only: --allow-unlocked is used so this works without first granting
rem SeLockMemoryPrivilege.  For real use, omit it once locking is available.
"bin\smv.exe" --size 64MB --allow-unlocked --tpm=off ^
  -c "write --string \"hello memory vault\"" ^
  -c "read" ^
  -c "read --base64" ^
  -c "info" ^
  -c "destroy"
exit /b %ERRORLEVEL%
