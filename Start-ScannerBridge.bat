@echo off
title File Studio - Scanner Helper
cd /d "%~dp0"
if exist "%~dp0.venv\Scripts\python.exe" (
  "%~dp0.venv\Scripts\python.exe" "%~dp0scanner_bridge.py"
  goto :end
)
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 "%~dp0scanner_bridge.py"
  goto :end
)
where python >nul 2>nul
if %ERRORLEVEL%==0 (
  python "%~dp0scanner_bridge.py"
  goto :end
)
if exist "C:\Python315\python.exe" (
  "C:\Python315\python.exe" "%~dp0scanner_bridge.py"
  goto :end
)
echo Python 3 was not found on this computer.
echo Install Python 3 from https://www.python.org/downloads/ and run this file again.
pause
:end
