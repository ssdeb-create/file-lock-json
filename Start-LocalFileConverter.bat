@echo off
title Local File Studio
cd /d "%~dp0"

echo Starting Local File Studio...
C:\Python315\python.exe "%~dp0app.py" --host 127.0.0.1 --open-browser
pause
