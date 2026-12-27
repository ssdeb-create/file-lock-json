@echo off
setlocal
title Stop Local File Studio
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$target = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($env:APP_DIR, 'app.py')); " ^
  "$procs = Get-CimInstance Win32_Process -Filter \"Name='python.exe' OR Name='pythonw.exe'\" | Where-Object { $_.CommandLine -and $_.CommandLine.ToLower().Contains($target.ToLower()) }; " ^
  "if (-not $procs) { Write-Host 'No running Local File Studio instance found for this folder.'; exit 0 } " ^
  "foreach ($p in $procs) { Write-Host ('Stopping PID ' + $p.ProcessId + ' ...'); Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } " ^
  "Write-Host 'Stopped cleanly.'"

pause
exit /b 0
