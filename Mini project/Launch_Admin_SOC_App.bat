@echo off
title Transport SQLi Shield Admin & SOC
cd /d "%~dp0"

:: Kill any old instance running on port 8001
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8001') do taskkill /f /pid %%a >nul 2>&1

:: Start Admin Backend (Port 8001) minimized in background
start /min cmd /c "uvicorn admin_app:app --port 8001"

:: Wait 2 seconds for server to start
timeout /t 2 /nobreak >nul

:: Launch directly as an isolated desktop app window
start msedge --app=http://127.0.0.1:8001/
exit