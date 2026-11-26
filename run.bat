@echo off
title FlareSuite Unified Web Dashboard (Local Engine)
cd /d "%~dp0"
echo ====================================================================
echo   Menjalankan FlareSuite Web Dashboard (Port 5080)...
echo   FlareRedirect ^| FlarePilot ^| IndexRadar
echo ====================================================================
echo Membuka http://127.0.0.1:5080 di browser default Anda...
echo (Jika browser tidak otomatis terbuka, buka: http://127.0.0.1:5080)
echo ====================================================================
py -u main.py
if errorlevel 1 (
    python -u main.py
)
pause
