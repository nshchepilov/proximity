@echo off
cd /d "%~dp0"

rem Если сервер уже запущен — дубликат не поднимаем, просто открываем интерфейс.
powershell -NoProfile -Command "$c = New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1', 8765); $c.Close(); exit 0 } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    start "" http://127.0.0.1:8765
    exit /b
)

rem Иначе запускаем сервер без окна консоли (pythonw, лог — proximity.log)
rem и открываем интерфейс после старта.
set PROXIMITY_OPEN_BROWSER=1
where pythonw >nul 2>&1
if errorlevel 1 (
    start "" python app.py
) else (
    start "" pythonw app.py
)
