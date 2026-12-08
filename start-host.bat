@echo off
setlocal
set "BIN_DIR=C:\Users\siddh\.cargo\us-target\release"
set "PATH=C:\Users\siddh\.antigravity-tools\ffmpeg\bin;C:\Users\siddh\.antigravity-tools\mingw64\bin;%PATH%"

if not exist "%BIN_DIR%\host-service.exe" (
    echo ERROR: %BIN_DIR%\host-service.exe not found. Run release build first.
    pause
    exit /b 1
)

if not exist "%BIN_DIR%\host-agent.exe" (
    echo ERROR: %BIN_DIR%\host-agent.exe not found. Run release build first.
    pause
    exit /b 1
)

echo Starting Unified Stream Host Service (Peer ID: 0021, LAN Port: 9800, Default PIN: 123456)...
start "Unified Stream Host Service" "%BIN_DIR%\host-service.exe" --console --pin 123456 --lan-port 9800 --peer-id 0021

timeout /t 1 /nobreak >nul

if exist "%BIN_DIR%\desktop-ui.exe" (
    echo Opening Unified Stream Desktop UI...
    start "Unified Stream" "%BIN_DIR%\desktop-ui.exe"
)

echo.
echo Host is running!
echo - Peer ID: 0021
echo - LAN Port: 9800
echo - Default PIN: 123456 (you can change it in the "My PC (Host)" tab)
echo.
pause
