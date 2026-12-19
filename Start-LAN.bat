@echo off
title Local File Studio - LAN Mode (Offline)
cd /d C:\LocalFileConverter

echo Starting Local File Studio in Home LAN mode (100%% Offline)...
echo Use the LAN link printed below on your phone or other device on the same Wi-Fi:
echo.
C:\Python315\python.exe C:\LocalFileConverter\app.py --host 0.0.0.0 --port 8765 --open-browser
pause
