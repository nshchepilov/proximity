@echo off
title proximity
cd /d "%~dp0"

rem If the server is already running, just open the web interface.
powershell -NoProfile -Command "$c = New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1', 8765); $c.Close(); exit 0 } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    start "" http://127.0.0.1:8765
    exit /b
)

set PROXIMITY_OPEN_BROWSER=1
python app.py
if errorlevel 1 pause
