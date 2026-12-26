@echo off
setlocal
cd /d "%~dp0"
title AEGIS - Bank Cyber Defense Command Center

echo ============================================
echo  AEGIS - Bank Cyber Defense Command Center
echo ============================================
echo.
echo  Normal login : http://localhost:8080
echo  Admin login  : http://localhost:8080/admin.html
echo.
echo  Keep this window open while using AEGIS.
echo  Press Ctrl+C to stop the local server.
echo.

rem Find Python: prefer the py launcher, then python, then python3.
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY where python3 >nul 2>nul && set "PY=python3"

if not defined PY (
    echo [ERROR] Python 3 was not found on this computer.
    echo.
    echo  AEGIS needs Python 3 only to serve these files locally.
    echo  Install it free from https://www.python.org/downloads/
    echo  or from the Microsoft Store ^(search: Python 3^),
    echo  then run this file again.
    echo.
    echo  No install option - use the live site instead:
    echo    https://itspsr.github.io/aegis-bank-cyber-defense/
    echo  ^(you can also install it as an app from the browser^)
    echo.
    pause
    exit /b 1
)

echo Starting local server on port 8080 using: %PY%
echo Opening your browser...
start "" http://localhost:8080
%PY% -m http.server 8080

echo.
echo Server stopped.
pause
endlocal
