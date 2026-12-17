@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

if not defined PORT set "PORT=5000"

set "PY="
set "FALLBACK_PY="

call :try_py "%LOCALAPPDATA%\Python\bin\python.exe"
if not defined PY call :try_py py -3
if not defined PY call :try_py py
if not defined PY (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        if not defined PY call :try_py "%%~fP"
    )
)
if not defined PY call :try_py "%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
if not defined PY call :try_py "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY call :try_py "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY call :try_py "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"

if not defined PY (
    if defined FALLBACK_PY (
        echo Flask is not installed yet. Installing dependencies from server\requirements.txt...
        !FALLBACK_PY! -m pip install -r server\requirements.txt
        if errorlevel 1 (
            echo.
            echo Failed to install dependencies.
            pause
            exit /b 1
        )
        set "PY=!FALLBACK_PY!"
    ) else (
        echo Could not find a working Python installation.
        echo Install Python 3.11+ from https://www.python.org/downloads/ and try again.
        pause
        exit /b 1
    )
)

echo Starting ServerShield demo on http://127.0.0.1:%PORT%
echo Press Ctrl+C to stop.
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:%PORT%"
!PY! demo.py
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo Demo exited with code %EXIT_CODE%.
    pause
)
exit /b %EXIT_CODE%

:try_py
set "CANDIDATE=%*"
%CANDIDATE% -c "import flask" >nul 2>&1
if not errorlevel 1 (
    set "PY=%CANDIDATE%"
    goto :eof
)
if not defined FALLBACK_PY (
    %CANDIDATE% -c "import sys" >nul 2>&1
    if not errorlevel 1 set "FALLBACK_PY=%CANDIDATE%"
)
goto :eof
