@echo off
title Local File Studio (Offline)
cd /d C:\LocalFileConverter

echo Starting Local File Studio (100%% Offline)...
C:\Python315\python.exe C:\LocalFileConverter\app.py --host 127.0.0.1 --open-browser
pause
