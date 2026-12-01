@echo off
setlocal
pushd "%~dp0\.."
set "DURATION=%~1"
if "%DURATION%"=="" set "DURATION=20"
if %DURATION% LSS 16 (
  echo Duration must be at least 16 minutes to cross the 15 minute ratchet boundary.
  popd
  exit /b 2
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\run-vps-tests.ps1" -DurationMinutes %DURATION%
set "RESULT=%ERRORLEVEL%"
popd
exit /b %RESULT%
