@echo off
title FlareSuite Unified Web Dashboard (Local Engine)
cd /d "%~dp0"
echo ====================================================================
echo   Menjalankan FlareSuite Web Dashboard (Port 5080)...
echo ====================================================================
py -u main.py
if errorlevel 1 (
    python -u main.py
)
pause
