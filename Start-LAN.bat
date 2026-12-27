@echo off
title Local File Studio - LAN Mode
cd /d "%~dp0"

echo Starting Local File Studio in Home LAN mode...
echo Use the LAN link printed below on your phone or other device on the same Wi-Fi:
echo.
C:\Python315\python.exe "%~dp0app.py" --host 0.0.0.0 --port 8765 --open-browser
pause
