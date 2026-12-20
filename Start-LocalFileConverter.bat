@echo off
setlocal
title Local File Studio (Localhost - No DB, No Sign-In)
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
cd /d "%APP_DIR%"

call :find_python
if errorlevel 1 (
    echo [ERROR] Python 3 was not found. Install Python 3.11+ or run Setup-Local.bat.
    pause
    exit /b 1
)

echo Starting Local File Studio (Database-less, 100%% Localhost, Zero-Retention)...
echo Folder: %APP_DIR%
echo.
"%PY_EXE%" %PY_ARGS% "%APP_DIR%\app.py" --host 127.0.0.1 --open-browser
pause
exit /b %ERRORLEVEL%

:find_python
set "PY_EXE="
set "PY_ARGS="
if exist "%APP_DIR%\.venv\Scripts\python.exe" (
    set "PY_EXE=%APP_DIR%\.venv\Scripts\python.exe"
    exit /b 0
)
if exist "C:\Python315\python.exe" (
    set "PY_EXE=C:\Python315\python.exe"
    exit /b 0
)
where py >nul 2>&1
if not errorlevel 1 (
    set "PY_EXE=py"
    set "PY_ARGS=-3"
    exit /b 0
)
where python >nul 2>&1
if not errorlevel 1 (
    set "PY_EXE=python"
    exit /b 0
)
exit /b 1
