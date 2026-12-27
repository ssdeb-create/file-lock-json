@echo off
setlocal
title Local File Studio - Setup ^& Environment Check
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
cd /d "%APP_DIR%"

call :find_python
if errorlevel 1 (
    echo [ERROR] Python 3 was not found. Please install Python 3.11+ from python.org.
    pause
    exit /b 1
)

if /I "%~1"=="--venv" (
    if not exist "%APP_DIR%\.venv\Scripts\python.exe" (
        echo Creating virtual environment in .venv ...
        "%PY_EXE%" %PY_ARGS% -m venv "%APP_DIR%\.venv"
        if errorlevel 1 (
            echo [ERROR] Failed to create .venv.
            pause
            exit /b 1
        )
    )
    set "PY_EXE=%APP_DIR%\.venv\Scripts\python.exe"
    set "PY_ARGS="
)

echo Checking and installing local dependencies from requirements.txt...
"%PY_EXE%" %PY_ARGS% -m pip install -r "%APP_DIR%\requirements.txt"
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies.
    pause
    exit /b 1
)

echo.
"%PY_EXE%" %PY_ARGS% "%APP_DIR%\scripts\check_env.py"
set "CHECK_RC=%ERRORLEVEL%"
echo.
pause
exit /b %CHECK_RC%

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
