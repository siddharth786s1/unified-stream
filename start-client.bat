@echo off
setlocal
set "BIN_DIR=C:\Users\siddh\.cargo\us-target\release"
set "PATH=C:\Users\siddh\.antigravity-tools\ffmpeg\bin;C:\Users\siddh\.antigravity-tools\mingw64\bin;%PATH%"

if not exist "%BIN_DIR%\desktop-ui.exe" (
    echo ERROR: %BIN_DIR%\desktop-ui.exe not found. Run release build first.
    pause
    exit /b 1
)

start "Unified Stream" "%BIN_DIR%\desktop-ui.exe"
